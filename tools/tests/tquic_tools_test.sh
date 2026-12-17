#!/bin/bash

# Copyright (c) 2024 The TQUIC Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# This simple script contains additional end-to-end test cases for tquic tools.
# When conditions permit, it's plan to implement all of the following test cases
# in the `github.com/tquic-group/quic-interop-runner` repo.

set -e

BIN_DIR="./"
TEST_DIR="./test-`date +%Y%m%d%H%M%S`"
TEST_CASES="multipath_minrtt,multipath_roundrobin,multipath_redundant,range_request"
TEST_PID="$$"
TEST_FILE="10M"
PATH_NUM=4
LOG_LEVEL="debug"
CLI_OPTIONS=""
FIXTURE_DIR="."
EXIT_CODE=0

cleanup() {
    local status=$?
    set +e
    pkill -P $TEST_PID # Clean up any other stray processes
    echo "exit with" "$status"
    exit "$status"
}

show_help() {
    echo "Usage: $0 [options]"
    echo "  -b, Set the directory of tquic_client."
    echo "  -w, Set the output directory for testing."
    echo "  -d, Directory containing the file served by the existing HTTP/3 test server."
    echo "      127.0.8.8:8443 must serve https://example.org/ with a trusted certificate,"
    echo "      multipath support and byte ranges."
    echo "  -l, List all supported test cases."
    echo "  -t, Run the specified test cases."
    echo "  -f, Name of the shared test file, default 10M."
    echo "  -p, Path count for multipath tests (2 to 8, default 4)."
    echo "  -g, Log level. Multipath tests require debug or trace."
    echo "  -c, Extra tquic_client options, eg. ~~cid-len 10"
    echo "  -h, Display this help and exit."
}

while getopts ":b:w:t:f:p:g:c:d:lh" opt; do
    case $opt in
        b)
            BIN_DIR="$OPTARG"
            ;;
        w)
            TEST_DIR="$OPTARG"
            ;;
        t)
            TEST_CASES="$OPTARG"
            ;;
        f)
            TEST_FILE="$OPTARG"
            ;;
        p)
            PATH_NUM="$OPTARG"
            ;;
        g)
            LOG_LEVEL="$OPTARG"
            ;;
        c)
            CLI_OPTIONS="${OPTARG//\~/-}"
            ;;
        d)
            FIXTURE_DIR="$OPTARG"
            ;;
        l)
            echo $TEST_CASES
            exit 0
            ;;
        h)
            show_help
            exit 0
            ;;
        \?)
            echo "Invalid option: -$OPTARG" >&2
            show_help
            exit 1
            ;;
        :)
            echo "Option -$OPTARG requires an argument." >&2
            exit 1
            ;;
    esac
done

# Ensure that all child processes have exited.
trap 'cleanup' EXIT

if [[ ! -x "$BIN_DIR/tquic_client" ]]; then
    echo "Cannot find tquic_client. Specify its directory with '-b' option."
    show_help
    exit 1
fi

if [[ ! "$TEST_CASES" =~ ^[a-z_]+(,[a-z_]+)*$ ||
      ! "$PATH_NUM" =~ ^[1-8]$ ||
      ! "$TEST_FILE" =~ ^[a-zA-Z0-9_-][a-zA-Z0-9_.-]*$ ]]; then
    show_help
    exit 1
fi
IFS=, read -r -a selected_cases <<< "$TEST_CASES"
for selected in "${selected_cases[@]}"; do
    case "$selected" in
        multipath_minrtt|multipath_redundant|multipath_roundrobin)
            if (( PATH_NUM < 2 )); then
                echo "Multipath tests require at least two paths." >&2
                exit 1
            fi
            ;;
        range_request) ;;
        *) echo "Unknown test case: $selected" >&2; exit 1 ;;
    esac
done
original="$FIXTURE_DIR/$TEST_FILE"
if [[ ! -f "$original" || ! -r "$original" || ! -s "$original" ]]; then
    echo "Expected a readable nonempty test file at $original. See -d and -f." >&2
    exit 1
fi
CID_LIMIT=$(( PATH_NUM * 2 ))

test_multipath() {
    local test_dir=$1
    local algor=$2
    echo "[-] Running multipath test for $algor"

    # prepare environment
    local run_dir dump_dir client_log qlog_dir local_addresses
    case "$LOG_LEVEL" in
        [Dd][Ee][Bb][Uu][Gg]|[Tt][Rr][Aa][Cc][Ee]) ;;
        *) echo "Multipath tests require debug or trace logs." >&2; exit 1 ;;
    esac
    mkdir -p "$test_dir"

    # start tquic client
    run_dir=$(mktemp -d "$test_dir/run.XXXXXXXX")
    client_log="$run_dir/client.log"
    qlog_dir="$run_dir/qlog"
    dump_dir="$run_dir/dump"
    mkdir -p "$dump_dir" "$qlog_dir"
    local_addresses=`seq -s, -f "127.0.0.%g" 1 $PATH_NUM`
    RUST_BACKTRACE=1 "$BIN_DIR/tquic_client" -c 127.0.8.8:8443 --enable-multipath --multipath-algor $algor \
        --local-addresses $local_addresses --active-cid-limit $CID_LIMIT \
        --qlog-dir "$qlog_dir" --log-file "$client_log" --log-level "$LOG_LEVEL" \
        --identity-encoding --dump-dir "$dump_dir" $CLI_OPTIONS \
        "https://example.org/$TEST_FILE"

    # check files
    local files=("$dump_dir"/*)
    if [[ ${#files[@]} -ne 1 || ${files[0]} != *.body ]] ||
        ! cmp -s "${files[0]}" "$original"; then
        echo "Expected one complete response matching $original"
        EXIT_CODE=100
        exit $EXIT_CODE
    fi

    # check packets received
    local pnum
    pnum=$(awk '/recv packet OneRTT/ {
        for (i = 1; i <= NF; i++)
            if ($i ~ /^local=/ && !seen[$i]++) paths++
    } END { print paths + 0 }' "$client_log")
    if [[ "$pnum" != "$PATH_NUM" ]]; then
        echo "Not all path ($pnum/$PATH_NUM) received packets"
        EXIT_CODE=101
        exit $EXIT_CODE
    fi

    echo -e "Test $algor OK\n"
}

run_range_test_case() {
    local test_name=$1
    local range_header=$2
    local expected_status=$3
    local expected_size=$4
    local original_file=$5
    local test_dir=$6
    local run_dir dump_dir client_log client_output status_code

    echo "    -- Running test case: $test_name"

    run_dir=$(mktemp -d "$test_dir/$test_name.XXXXXXXX")
    dump_dir="$run_dir/dump"
    mkdir "$dump_dir"
    client_log="$run_dir/client.log"
    client_output=$("$BIN_DIR/tquic_client" -c 127.0.8.8:8443 \
        --log-file "$client_log" --log-level "$LOG_LEVEL" \
        --identity-encoding --dump-dir "$dump_dir" --range="$range_header" --print-res \
        $CLI_OPTIONS "https://example.org/$TEST_FILE" 2>&1)
    local files=("$dump_dir"/*)
    if [[ ${#files[@]} -ne 1 || ${files[0]} != *.body ]]; then
        echo "    [FAIL] $test_name: Expected one response body."
        exit 111
    fi
    local downloaded_file="${files[0]}"

    # Check HTTP status code
    status_code=$(printf '%s\n' "$client_output" | awk '!found && /^HTTP status: [2-5][0-9][0-9]$/ { print $3; found=1 }')
    if [ "$status_code" != "$expected_status" ]; then
        echo "    [FAIL] $test_name: Incorrect status code."
        echo "           Expected $expected_status, but got $status_code."
        EXIT_CODE=110
        exit $EXIT_CODE
    fi

    # Check file size
    local downloaded_size=0
    if [ -f "$downloaded_file" ]; then
        downloaded_size=$(stat -c%s "$downloaded_file")
    fi
    if [ "$downloaded_size" -ne "$expected_size" ]; then
        echo "    [FAIL] $test_name: Incorrect file size."
        echo "           Expected $expected_size, but got $downloaded_size."
        EXIT_CODE=111
        exit $EXIT_CODE
    fi

    # Check content if the file is not empty
    if [ "$expected_size" -ne 0 ]; then
        local start_byte=$(echo $range_header | cut -d'-' -f1)
        local count_bytes=$expected_size
        # Handle suffix range for dd
        if [[ "$range_header" == -* ]]; then
            local suffix_len=$(echo $range_header | cut -d'-' -f2)
            start_byte=$(($(stat -c%s "$original_file") - $suffix_len))
        fi

        local expected_content_file="$run_dir/expected_content"
        dd if="$original_file" of="$expected_content_file" bs=1 count=$count_bytes skip=$start_byte status=none

        if ! cmp -s "$downloaded_file" "$expected_content_file"; then
            echo "    [FAIL] $test_name: File content mismatch."
            EXIT_CODE=112
            exit $EXIT_CODE
        fi
    fi

    rm -f "$downloaded_file" # Clean up previous download
    echo "    [OK] $test_name"
}

for TEST_CASE in "${selected_cases[@]}"; do
    case $TEST_CASE in
        multipath_minrtt)
            test_multipath "$TEST_DIR/minrtt" minrtt
            ;;
        multipath_redundant)
            test_multipath "$TEST_DIR/redundant" redundant
            ;;
        multipath_roundrobin)
            test_multipath "$TEST_DIR/roundrobin" roundrobin
            ;;
        range_request)
            range_dir="$TEST_DIR/range"
            mkdir -p "$range_dir"
            size=$(stat -c%s "$original")
            count=$(( size < 1024 ? size : 1024 ))
            if (( count == 0 )); then
                exit 1
            fi
            run_range_test_case prefix "0-$((count - 1))" 206 "$count" "$original" "$range_dir"
            run_range_test_case suffix "-$count" 206 "$count" "$original" "$range_dir"
            ;;
        *)
            echo "[x] Unknown test case $TEST_CASE" >&2
            exit 1
            ;;
    esac
done

