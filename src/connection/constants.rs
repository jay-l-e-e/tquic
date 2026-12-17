pub(crate) mod chaos {

  pub(crate) const ADDED_CRYPTO_FRAMES_MINIMUM: u64 = 2;

  pub(crate) const ADDED_CRYPTO_FRAMES_MAXIMUM: u64 = 10;

  pub(crate) const ADDED_PING_FRAMES_MINIMUM: u64 = 2;

  pub(crate) const ADDED_PING_FRAMES_MAXIMUM: u64 = 10;

  pub(crate) const FIRST_FRAME_LENGTH_MINIMUM: u64 = 55;

  pub(crate) const FIRST_FRAME_LENGTH_RANDOM: u64 = 32;
}

pub(crate) mod cid {

  pub(crate) const LONG_HEADER_FIXED_LENGTH: usize = 1 + 4 + 1 + 1;

  pub(crate) const MINIMUM_INITIAL_DESTINATION_LENGTH: usize = 8;

  pub(crate) const MAX_CIDS_COUNT: u64 = 16;
}

pub(crate) mod path {

  pub(crate) const INITIAL_CHAL_TIMEOUT: u64 = 25;

  pub(crate) const MAX_PROBING_TIMEOUTS: usize = 8;

  pub(crate) const MAX_PATH_CHALS_RECV: usize = 8;
}

pub(crate) mod pmtu {

  /// The size of UDP payloads over IPv4 (1500-20-8)
  pub(crate) const MAX_PACKET_SIZE_IPV4: usize = 1472;

  /// The size of UDP payloads over IPv6 (1500-40-8)
  pub(crate) const MAX_PACKET_SIZE_IPV6: usize = 1452;

  /// MAX_PROBES represents the limit for the number of consecutive probe
  /// attempts of any size.
  pub(crate) const MAX_PROBE_COUNT: u8 = 3;
}

pub(crate) mod recovery {

  pub(crate) const INITIAL_PACKET_THRESHOLD: u64 = 3;

  pub(crate) const INITIAL_TIME_THRESHOLD: f64 = 9.0 / 8.0;

  pub(crate) const MAX_PTO_PROBES_COUNT: usize = 2;
}

pub(crate) mod space {

  pub const MAX_NON_ACK_ELICITING: usize = 24;

  /// Packet numbers are divided into three spaces in QUIC
  pub const SPACE_COUNT: usize = 3;
}

pub(crate) mod stream {

  #[cfg(test)]
  pub(crate) const SEND_BUFFER_SIZE: usize = 5;

  #[cfg(not(test))]
  pub(crate) const SEND_BUFFER_SIZE: usize = 4096;

  // Receiver stream flow control window default value, 32KB.
  #[cfg(test)]
  pub(crate) const DEFAULT_STREAM_WINDOW: u64 = 32 * 1024;

  // Receiver stream flow control window max value, 6MB.
  pub const MAX_STREAM_WINDOW: u64 = 6 * 1024 * 1024;

  // Receiver connection flow control window default value, 48KB.
  // Note that here we set the default value of the connection-level flow control window
  // to be 1.5 times the size of the stream-level flow control window, i.e. 1.5 * 32KB.
  #[cfg(test)]
  pub(crate) const DEFAULT_CONNECTION_WINDOW: u64 = 48 * 1024;

  // The maximum size of the receiver connection flow control window.
  pub const MAX_CONNECTION_WINDOW: u64 = 15 * 1024 * 1024;
}

#[cfg(test)]
pub(crate) mod tests {
  use std::time::Duration;
  pub(crate) const MAXIMUM_PROBE_TIMEOUT: Duration = Duration::from_secs(30);

  pub(crate) const FOUR_BYTE_GAP_PACKET_SPACING: u64 = 16_386;
}
