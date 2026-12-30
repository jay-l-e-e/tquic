# Fork of TQUIC That Behaves as the QUIC Client of Chrome Does

[![License](https://img.shields.io/badge/license-Apache%202.0-green)](https://github.com/Tencent/tquic/blob/develop/LICENSE)
[![Build Status](https://img.shields.io/github/actions/workflow/status/tencent/tquic/rust.yml)](https://github.com/Tencent/tquic/actions/workflows/rust.yml)
[![codecov](https://codecov.io/gh/tencent/tquic/graph/badge.svg)](https://codecov.io/gh/tencent/tquic)
[![docs.rs](https://docs.rs/tquic/badge.svg)](https://docs.rs/tquic)
[![Website](https://img.shields.io/website?url=https%3A%2F%2Ftquic.net&up_message=tquic.net)](https://tquic.net)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/8010/badge)](https://www.bestpractices.dev/projects/8010)

An HTTP/3 client, a fork of [TQUIC](https://github.com/Tencent/tquic).

TQUIC speaks the [IETF QUIC](https://datatracker.ietf.org/wg/quic/about/) protocol in its own way. This fork holds only the client, sends what Chrome sends and answers a server as Chrome does. It is needed until TQUIC has a client that does both.

## License

TQUIC is under the Apache 2.0 license. See the [LICENSE](LICENSE) file for details.
