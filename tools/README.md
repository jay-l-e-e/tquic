# TQUIC tools

[TQUIC](https://github.com/Tencent/tquic) is a high-performance, lightweight, and cross-platform library for the [IETF QUIC](https://datatracker.ietf.org/wg/quic/bout/) protocol. 

The crate contains a client based on TQUIC.
- tquic_client: A QUIC and HTTP/3 client. It's also an HTTP/3 benchmarking tool.


## Installation

```
cargo install --locked --path tools
```


## Client integration tests

Use a running HTTP/3 test server at `127.0.8.8:8443` for `https://example.org/` with a certificate trusted by the client. Enable multipath and byte ranges. The script requests identity encoding with `--identity-encoding` because it compares the received body bytes directly with the file. The CLI default still permits compressed responses. The `--max-sample` limit applies to each worker and to the final combined percentile sample. Supply the exact nonempty file served at the requested URL as the local reference. The script writes separate output directories for each run. It does not start the server or provision certificates.

```sh
bash tools/tests/tquic_tools_test.sh -b target/release -d test-data -f 10M -w test-output
```

This compares all four cases with `test-data/10M`. Multipath checks use debug or trace logs to count distinct local paths.

## Documentation

- [English version](https://tquic.net/docs/getting_started/demo/)
- [Chinese version](https://tquic.net/zh/docs/getting_started/demo/)


## License

The project is under the Apache 2.0 license.
