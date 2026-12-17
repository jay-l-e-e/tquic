# Fork of TQUIC for Generate QUIC Client That Mimics Chromium Network Stack

This client fork is based on [Tencent TQUIC](https://github.com/Tencent/tquic).

## Client API migration for 0.2.x

Use the 0.2.1 library with the headers from the same release. The bundled tools are version 0.2.0. Callers using the tools library should update their use of ApplicationProto::from_slice, recv_from, log_target and decode_http_body_to_string. The initial socket must stay registered. Sending from an unregistered source address returns `AddrNotAvailable`.

The low-level Rust client, C client and command-line client now fail the handshake by default when certificate verification fails. The high-level HTTP/3 client already required verification. Check that the certificate chain and server name are valid in the target environment before upgrading.

With the `qlog` feature, handle the `Result` returned by `Connection::set_qlog` and `Connection::finish_qlog`. Replacing an existing log finishes it first and can fail. Each log starts with the available transport parameters and current recovery metrics. For protected packets, the recorded payload length excludes the authentication tag.

Both `quic_stream_read` and `http3_recv_body` return at most 64 KiB per call even with a larger destination buffer. For each HTTP/3 DATA event, keep calling `http3_recv_body` with a nonempty buffer until it returns `-1` (Done) or another error. Waiting for a second DATA event while unread bytes remain can stall the stream. A short read alone does not indicate completion.

For C++ function pointers, use the declarations from the updated C header. Use `int` for the algorithm argument of `quic_config_set_congestion_control_algorithm` and `quic_config_set_multipath_algorithm`. The direction argument of `quic_stream_shutdown` also takes `int`. Update typed callbacks before recompiling.

When constructing `ClientProtocolOptions`, use `..Default::default()` or specify the new fields `idle_timeout_before_handshake`, `ech_config_list`, `certificate_verifier_scope`, `certificate_verifier` and `asynchronous_certificate_verifier`. Update exhaustive matches for `HttpMethod::Extension`, `RequestFailure::InvalidRequest`, `RequestFailure::Rejected` and `RequestFailure::Interrupted`. An interrupted request may have reached the server.

Manual drivers can use `read_last_request_progress` to track each exchange. On Windows, pair each service cycle with `wait(Duration::ZERO)` when an external timer drives the loop so that the socket poller drains pending registrations. Its clock starts when the request is queued and advances on partial or complete request headers, upload bytes, final response headers and response bytes. Activity on other streams does not advance it.

Use one client per HTTPS origin. The first connection binds the client to its origin. The default receive limit is now 64 MiB. Setting `response_body_limit` to `None` removes the raw body limit. Text decoding still applies the smaller of the configured limit and 64 MiB, or 64 MiB if no limit was set.

Multipath is experimental and disabled by default. With multipath and AES negotiated, one connection can send up to 8,388,608 encrypted 1-RTT packets across all paths. Multipath does not support key updates. The next send fails with `AeadLimitReached` and closes the connection, which can interrupt active requests. Keep multipath disabled for long-lived transfers that may reach this limit.

The tools accept Brotli and zlib for certificate compression. The Rust enum retains Zstd for source compatibility. The CLI rejects it.

The encoded ALPN list, including one length byte per protocol, must fit in 60 KiB. Other extensions also need space in the ClientHello.

Registering a custom certificate verifier makes its decision mandatory for new and resumed sessions. A later set_verify(false) cannot disable that verifier. When asynchronous verification delays early data, the transport calls on_conn_early_data_ready if the connection becomes eligible after creation and before the handshake completes.

Use `PacketInfo::new(source, destination, time)` for packets without ECN metadata. When the socket reports ECN, set `ecn_codepoint` explicitly. Struct literals now require that field. Use `ConnectionId::try_new(bytes)` for input that might exceed 20 bytes. The infallible constructor accepts validated lengths only.

Prefer `TlsConfig::new_client_config`. The raw `TlsConfig::new_with_ssl_ctx` constructor is unsafe. The caller owns the context, must keep it alive and must configure it exclusively, including any session and key log callbacks.

Complete C TLS setup before passing a handle to quic_config_set_tls_config or returning it from a selector. The first publication freezes the settings. Subsequent updates return an error or have no effect for void functions. The caller still releases the handle after its last use. Keep any external SSL_CTX exclusively configured and valid for its lifetime. Do not destroy a handle while a call or selector may still use it.

The low-level transport delivers received QUIC DATAGRAM payloads to `TransportHandler::on_datagram`. Override the default no-op to consume them. Set `max_datagram_frame_size` to zero before connecting to disable receipt.

C configurations start with DATAGRAM disabled because the C handler has no datagram callback. Setting a nonzero CID length enables client source IDs. Use `quic_config_set_omit_client_initial_scid` to override that choice before creating the endpoint. A custom generator determines the endpoint ID length. An endpoint with active connections ignores length changes. Use quic_endpoint_check_connection_index for connections with empty IDs.

C entry points require live, aligned handles. Keep the connection, transport and callback context alive throughout HTTP/3 dispatch. A data callback can read the body synchronously. Do not recursively dispatch, free either connection or use either handle concurrently. Header views expire on callback return. Reads copy only returned bytes and may return partial data. A null callback skips registration or fails iteration.

Check the signed return value of `quic_stream_read` before using the output or FIN flag. Negative results now identify the error. Wait for readability on `TQUIC_ERR_DONE` (-100), handle a peer reset on `TQUIC_ERR_STREAM_RESET` (-111), and handle other negative values as failures. A caller that checks only for -1 must update that check.

On Unix, `quic_conn_set_keylog_fd` and `quic_conn_set_qlog_fd` now duplicate the file descriptor. They return zero on success and a negative value on failure. In either case, the caller retains ownership of the original descriptor and must close it when done. Use the matching header and library together. Define `TQUIC_NO_QLOG` when linking without qlog.

`quic_set_logger` registers a global logger only once. If a logger is already installed, the call leaves its callback, context and log level unchanged. Keep the registered callback and context valid for the lifetime of the process.

The high-level HTTP/3 client only negotiates h3. Treat the records returned by `take_received_sessions` and `take_address_token` as opaque, process-local values. Pass them to `set_resumption` for the same HTTPS origin and verification policy. Passing two empty options clears stored values. File-backed trust stores and custom verifiers without a `certificate_verifier_scope` do not share records between clients. Use a distinct nonempty scope for each custom policy and change it when verification changes.

`Response` includes `decoded_body_limit` and `is_head_request`. Set `is_head_request` for responses to HEAD when constructing a response manually. Both `body_text` and `try_body_text` return an I/O result. Handle malformed data, unsupported encodings and decoding limits before consuming the text. Received header values must be UTF-8 by default. Calling `use_lossy_response_header_values(exchange_id)` before servicing a queued request replaces malformed UTF-8 in its response header text with U+FFFD. Field names, control characters and content lengths retain their existing checks.

`service_with_request_guard` checks the supplied predicate before opening each pending stream and again immediately before starting the headers. Returning false stops the request with an unprocessed outcome. The predicate can run more than once per exchange.

The high-level client returns only final response headers. When driving it manually, read 103 hints with `take_early_hints` before `take_outcome`. Trailers are validated and discarded. Use the HTTP/3 event API to read them. A reset event can report either a peer reset or a local validation error.

Path MTU discovery is now disabled by default. The high-level client and CLI start with a maximum UDP payload of 1,250 bytes or a smaller configured limit. Specifying a larger limit alone does not enable discovery. Early data also honors the previous peer's UDP limit.

Handle `RequestFailure::InvalidRequest` separately from `RequestFailure::Unprocessed`. The former means the local request failed validation and needs correction before it can be sent.

The CLI uses a version 2 session file. Start with a fresh path when migrating from an earlier format. Use different paths for different origins and protocol settings. Keep the directory private. Sessions are limited to 1 MiB including the scope. On Windows, reuse requires the owner-only policy created by the tool. A key log and a diagnostic log each require a new file. Response bodies and qlogs use unique file names. A response dump starts as a `.part` file and becomes a `.body` file after a successful response and flush. Incomplete output keeps its `.part` extension. Use `--enable-early-data=false` to disable early requests. The client consumes each ticket once per run and respects `--cid-len` for single connections.

## License

TQUIC is under the Apache 2.0 license. See the [LICENSE](LICENSE) file for details.
