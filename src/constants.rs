use std::time::Duration;

/// The current QUIC wire version.
pub const QUIC_VERSION: u32 = QUIC_VERSION_V1;

/// The QUIC Version 1
pub const QUIC_VERSION_V1: u32 = 0x0000_0001;

/// The Connection ID MUST NOT exceed 20 bytes in QUIC version 1.
/// See RFC 9000 Section 17.2
pub const MAX_CID_LEN: usize = 20;

/// Max number of cid that are allowed to advertised to the peer.
pub(crate) const MAX_CID_LIMIT: u64 = 8;

/// The Stateless Reset Token is a 16-byte value.
pub(crate) const RESET_TOKEN_LEN: usize = 16;

/// For the Stateless Reset to appear as a valid QUIC packet, the Unpredictable
/// Bits field needs to include at least 38 bits of data. The minimum length of
/// a Stateless Reset Packet is 21 bytes.
pub(crate) const MIN_RESET_PACKET_LEN: usize = 21;

/// Assuming the maximum possible connection ID and packet number size, the 1RTT
/// packet size is:
/// 1 (header) + 20 (cid) + 4 (pkt num) + 1 (payload) + 16 (AEAD tag) = 42 bytes
pub(crate) const MAX_RESET_PACKET_LEN: usize = 42;

pub(crate) const MAX_CRYPTO_BUFFER_BYTES: u64 = 256 * 1024;

pub(crate) const MAX_CRYPTO_BUFFER_FRAGMENTS: usize = 4096;
pub(crate) const MAX_QUEUED_PAYLOADS: usize = 256;
pub(crate) const MAX_QUEUED_PAYLOAD_BYTES: usize = 1024 * 1024;

/// The encoded size of length field in long header.
pub(crate) const LENGTH_FIELD_LEN: usize = 2;

/// The minimum length of Initial packets sent by a client.
pub const MIN_CLIENT_INITIAL_LEN: usize = 1250;

pub(crate) const MIN_PAYLOAD_LEN: usize = 4;

pub(crate) const MAX_CLOSE_REASON_LEN: usize = 256;

pub(crate) const GOOGLE_CONNECTION_OPTIONS: [[u8; 4]; 1] = [*b"ORIG"];

pub(crate) const ACK_DECIMATION_RECEIVED_PACKETS: u64 = 100;

pub(crate) const ACK_DECIMATION_THRESHOLD: u64 = 10;

pub(crate) const ACK_DECIMATION_DELAY: f64 = 0.25;

pub(crate) const MAXIMUM_PACKETS_AFTER_NEW_MISSING: u64 = 4;

pub(crate) const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(15);

pub(crate) const MINIMUM_UNTRUSTED_INITIAL_RTT: Duration =
  Duration::from_millis(10);

pub(crate) const MAXIMUM_INITIAL_RTT: Duration = Duration::from_secs(1);

/// Ensure the ACK frame can fit in a single minimum-MTU packet.
pub(crate) const MAX_ACK_RANGES: usize = 255;

/// Default outgoing udp datagram payloads size.
pub(crate) const DEFAULT_SEND_UDP_PAYLOAD_SIZE: usize = 1250;

/// An endpoint MUST limit the amount of data it sends to the unvalidated
/// address to three times the amount of data received from that address.
pub(crate) const ANTI_AMPLIFICATION_FACTOR: usize = 3;

/// The RECOMMENDED value of the timer granularity is 1 millisecond.
/// See RFC 9002 Section 6.1
pub const TIMER_GRANULARITY: Duration = Duration::from_millis(1);

/// The largest count of streams for each type.
pub(crate) const MAX_STREAMS_PER_TYPE: u64 = 1 << 60;

/// Represents the minimum multiple by which the connection flow control window
/// needs to be greater than the stream flow control window.
pub(crate) const CONNECTION_WINDOW_FACTOR: f64 = 1.5;

/// Resumed connections over the same network MAY use the previous connection's
/// final smoothed RTT value as the resumed connection's initial RTT. When no
/// previous RTT is available, the initial RTT SHOULD be set to 333 milliseconds.
/// This results in handshakes starting with a PTO of 1 second, as recommended
/// for TCP's initial RTO
pub(crate) const INITIAL_RTT: Duration = Duration::from_millis(333);

/// Default handshake timeout is 10 seconds.
pub(crate) const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) const CLIENT_IDLE_TIMEOUT_MARGIN: Duration = Duration::from_secs(1);

///  Default linear factor for calculating the probe timeout.
pub(crate) const DEFAULT_PTO_LINEAR_FACTOR: u64 = 0;

/// Default upper limit of probe timeout.
pub(crate) const MAX_PTO: Duration = Duration::MAX;
pub(crate) mod client {
  use mio::Token;
  use std::time::Duration;

  pub(crate) const CHROMIUM_QPACK_MAX_TABLE_CAPACITY: u64 = 64 * 1024;

  pub(crate) const CHROMIUM_MAX_FIELD_SECTION_SIZE: u64 = 256 * 1024;

  pub(crate) const CHROMIUM_QPACK_BLOCKED_STREAMS: u64 = 100;

  pub(crate) const PRIORITY_HEADER_NAME: &str = "priority";

  pub(crate) const CONTENT_LENGTH_HEADER_NAME: &str = "content-length";

  pub(crate) const RESUMPTION_DIGEST_LENGTH: usize = 32;

  pub(crate) const MAXIMUM_RESOLVERS: usize = 16;

  pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

  pub(crate) const RECEIVE_BUFFER_SIZE: usize = 65536;

  pub(crate) const DECODED_BODY_LIMIT: u64 = 64 * 1024 * 1024;

  pub(crate) const POLL_EVENT_CAPACITY: usize = 16;

  pub(crate) const IPV4_SOCKET_TOKEN: Token = Token(0);

  pub(crate) const IPV6_SOCKET_TOKEN: Token = Token(1);

  pub(crate) const WAKER_TOKEN: Token = Token(2);

  pub(crate) const EARLY_HINTS_STATUS: u16 = 103;

  pub(crate) const INFORMATIONAL_STATUSES: std::ops::Range<u16> = 100..200;

  pub(crate) const TOO_EARLY_STATUS: u16 = 425;
}

#[cfg(test)]
pub(crate) mod loopback {
  use std::time::Duration;
  pub(crate) const DYNAMIC_TABLE_CAPACITY: u64 = 4096;
  pub(crate) const DYNAMIC_TABLE_BLOCKED_STREAMS: u64 = 1;
  pub(crate) const DYNAMIC_TABLE_WAIT_ROUNDS: u32 = 200;
  pub(crate) const FRAME_BUFFER_LENGTH: usize = 1024;
  pub(crate) const PROBE_HEADER_NAME: &str = "x-probe";
  pub(crate) const PROBE_HEADER_VALUE: &str = "dynamic";
  pub(crate) const PADDING_HEADER_NAME: &str = "x-padding";
  pub(crate) const PADDING_LENGTH: usize = 1500;
  pub(crate) const SMALL_STREAM_WINDOW: u32 = 512;
  pub(crate) const LAZY_ENCODER_STREAM_DELAY: Duration =
    Duration::from_millis(50);
  pub(crate) const TOO_EARLY_PATH_PREFIX: &str = "/too-early";
  pub(crate) const QUIC_EARLY_DATA_SIZE: u32 = u32::MAX;
  pub(crate) const CLIENT_DATAGRAM_LIMIT: usize = 1250;
  pub(crate) const ACKNOWLEDGEMENT_PACKET_LIMIT: usize = 60;
  pub(crate) const RELAY_READ_TIMEOUT: Duration = Duration::from_millis(50);
  pub(crate) const RELAY_DELAY: Duration = Duration::from_millis(20);
  pub(crate) const LONG_HEADER_BIT: u8 = 0x80;
  pub(crate) const LONG_PACKET_TYPE_MASK: u8 = 0x30;
  pub(crate) const INITIAL_PACKET_TYPE: u8 = 0x00;
  pub(crate) const HANDSHAKE_PACKET_TYPE: u8 = 0x20;
  pub(crate) const CHROME_ZERO_RTT_CONTROL_STREAM_PACKET_LENGTHS:
    std::ops::RangeInclusive<usize> = 67..=82;
  pub(crate) const CHROME_RESUMED_FINISHED_PACKET_LENGTH: usize = 74;
  pub(crate) const CHROME_SERVER_CONNECTION_ID_LENGTH: usize = 4;
  pub(crate) const QUINN_CONNECTION_ID_LENGTH: usize = 8;
  pub(crate) const VERIFICATION_POLL: Duration = Duration::from_millis(20);
  pub(crate) const VERIFICATION_DEADLINE: Duration = Duration::from_secs(5);
  pub(crate) const PENDING_ROUNDS: usize = 10;
}
pub(crate) mod codec {

  /// The maximum value for QUIC variable-length integer encoding
  /// See RFC 9000 Section 16
  pub const VINT_MAX: u64 = 4_611_686_018_427_387_903;
}

pub(crate) mod endpoint {

  #[cfg(test)]
  pub(crate) const MAX_ZERORTT_PACKETS_PER_CONN: usize = 10;

  pub(crate) const MAX_BUFFER_SIZE: usize = 2048;
}

pub(crate) mod frame {

  /// The largest offset delivered on a stream cannot exceed 2^62-1, as it is not
  /// possible to provide flow control credit for that data.
  pub(crate) const MAX_STREAM_SIZE: u64 = 1 << 62;

  pub(crate) const MAX_CRYPTO_OVERHEAD: usize = 8;

  // Type (1) + Stream ID (8) + Offset (8) + Length (2)
  pub(crate) const MAX_STREAM_OVERHEAD: usize = 19;
}

pub(crate) mod packet {
  use ring::aead;

  /// The most significant bit (0x80) of the first byte is set to 1 for
  /// packet that use the long header.
  pub(crate) const HEADER_LONG_FORM_BIT: u8 = 0x80;

  /// The fixed bit of the first byte of packet header.
  pub(crate) const HEADER_FIXED_BIT: u8 = 0x40;

  /// The bit indicating the key phase for 1RTT packets.
  pub(crate) const HEADER_KEY_PHASE_BIT: u8 = 0x04;

  /// The packet type bits for packet that use the long header.
  pub(crate) const PKT_TYPE_MASK: u8 = 0x30;

  /// In packet that contain a Packet Number field, the least significant two
  /// bits (those with a mask of 0x03) of the first byte contain the length of
  /// the Packet Number field.
  pub(crate) const PKT_NUM_LEN_MASK: u8 = 0x03;

  /// The packet number field is 1 to 4 bytes long.
  pub(crate) const MAX_PKT_NUM_LEN: usize = 4;

  /// The cipher suites defined in TLS13 (other than TLS_AES_128_CCM_8_SHA256)
  /// have 16-byte expansions and 16-byte header protection samples.
  pub(crate) const SAMPLE_LEN: usize = 16;

  /// The secret key for computing Retry Integrity Tag using AEAD_AES_128_GCM
  /// algorithm. It is 128 bits equal to 0xbe0c690b9f66575a1d766b54e368c84e.
  pub(crate) const RETRY_INTEGRITY_KEY_V1: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54,
    0xe3, 0x68, 0xc8, 0x4e,
  ];

  /// The nonce for computing Retry Integrity Tag using AEAD_AES_128_GCM
  /// algorithm. It is 96 bits equal to 0x461599d35d632bf2239825bb.
  pub(crate) const RETRY_INTEGRITY_NONCE_V1: [u8; aead::NONCE_LEN] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
  ];
}

pub(crate) mod trans_param {
  // Known parameter IDs to avoid colliding with
  pub(crate) const KNOWN_PARAMETER_IDENTIFIERS: &[u64] = &[
    0x0000,
    0x0001,
    0x0002,
    0x0003,
    0x0004,
    0x0005,
    0x0006,
    0x0007,
    0x0008,
    0x0009,
    0x000a,
    0x000b,
    0x000c,
    0x000d,
    0x000e,
    0x000f,
    0x0010,
    0x0011,
    0x0020,
    0x4752,
    0x3127,
    0x3128,
    0xbaad,
    0x0f739bbc1b666d05,
  ];
  pub(crate) const GREASE_SENTINEL: u64 = u64::MAX;

  pub(crate) const GREASE_VALUE_LENGTH_LIMIT: u32 = 16;

  pub(crate) const GOOGLE_CONNECTION_OPTION_TAG_LENGTH: usize = 4;
}

pub(crate) mod window {

  /// Maximum count of sequence number in the sliding window.
  pub(crate) const SEQ_NUM_WINDOW_SIZE: u64 = 128;
}

#[cfg(feature = "qlog")]
pub(crate) mod qlog {

  /// The qlog_version is 0.4 for draft-ietf-quic-qlog-main-schema-07
  pub const QLOG_VERSION: &str = "0.4";

  /// The serialization format for QlogFileSeq is JSON-SEQ
  /// See RFC 7464: JavaScript Object Notation (JSON) Text Sequences
  pub const JSON_SEQ_FORMAT: &str = "JSON-SEQ";

  /// JSON Text Sequences are very similar to JSON, except that JSON objects are
  /// serialized as individual records, each prefixed by an ASCII Record Separator
  /// (<RS>, 0x1E), and each ending with an ASCII Line Feed character (\n, 0x0A).
  pub const JSON_SEQ_RS: &[u8] = b"\x1e";
}

#[cfg(feature = "ffi")]
pub(crate) mod ffi {
  pub(crate) const RESET_TOKEN_KEY_LENGTH: usize = 64;
  pub(crate) const ADDRESS_TOKEN_KEY_LENGTH: usize = 16;
}

#[cfg(test)]
pub(crate) mod token {
  pub(crate) const MAXIMUM_ADDITIONAL_DATA_LENGTH: usize = 16 + 2 + 20;
}

#[cfg(any(
  target_os = "linux",
  target_os = "android",
  target_vendor = "apple"
))]
pub(crate) mod socket {

  pub(crate) const CONTROL_BUFFER_LENGTH: usize = 512;

  #[cfg(target_vendor = "apple")]
  pub(crate) const TOS_CONTROL_TYPE: libc::c_int = libc::IP_RECVTOS;

  #[cfg(not(target_vendor = "apple"))]
  pub(crate) const TOS_CONTROL_TYPE: libc::c_int = libc::IP_TOS;
}

#[cfg(windows)]
pub(crate) mod winsock {
  use std::mem;
  use winapi::ctypes::c_int;
  use winapi::shared::ws2def::WSACMSGHDR;
  pub(crate) const IP_ECN: c_int = 50;

  pub(crate) const IP_RECVECN: c_int = 50;

  pub(crate) const IPV6_ECN: c_int = 50;

  pub(crate) const IPV6_RECVECN: c_int = 50;

  pub(crate) const fn align_control_header(length: usize) -> usize {
    let alignment = mem::align_of::<WSACMSGHDR>();
    (length + alignment - 1) & !(alignment - 1)
  }

  pub(crate) const fn align_control_data(length: usize) -> usize {
    let alignment = mem::size_of::<usize>();
    (length + alignment - 1) & !(alignment - 1)
  }

  pub(crate) const CONTROL_BUFFER_LENGTH: usize = align_control_data(
    mem::size_of::<WSACMSGHDR>()
      + align_control_header(mem::size_of::<c_int>()),
  );
}

#[cfg(test)]
pub(crate) mod socket_tests {
  use crate::EcnCodepoint;
  use std::time::Duration;
  pub(crate) const RECEIVE_TIMEOUT: Duration = Duration::from_secs(5);

  pub(crate) const RECEIVE_RETRY_INTERVAL: Duration = Duration::from_millis(5);

  #[cfg(windows)]
  pub(crate) const SENDABLE_MARKS: [(u8, EcnCodepoint); 2] =
    [(0b10, EcnCodepoint::Ect0), (0b01, EcnCodepoint::Ect1)];

  #[cfg(not(windows))]
  pub(crate) const SENDABLE_MARKS: [(u8, EcnCodepoint); 3] = [
    (0b10, EcnCodepoint::Ect0),
    (0b01, EcnCodepoint::Ect1),
    (0b11, EcnCodepoint::Ce),
  ];
}
