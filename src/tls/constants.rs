pub(crate) mod session {

  pub(crate) const SESSIONS_PER_SERVER: usize = 2;
  pub(crate) const AES_PACKET_LIMIT: u64 = 1 << 23;
  pub(crate) const AES_FAILURE_LIMIT: u64 = 1 << 52;
  pub(crate) const CHACHA_FAILURE_LIMIT: u64 = 1 << 36;
}

pub(crate) mod boringssl_tls {
  pub(crate) const MAX_ALPN_LIST_BYTES: usize = 60 * 1024;
  pub(crate) const TLS1_3_VERSION: u16 = 0x0304;
  pub(crate) const SSL_GROUP_X25519_MLKEM768: u16 = 0x11ec;

  pub(crate) const VERIFICATION_PENDING: u8 = 0;

  pub(crate) const VERIFICATION_ACCEPTED: u8 = 1;

  pub(crate) const VERIFICATION_REJECTED: u8 = 2;
}

pub(crate) mod key {
  pub(crate) const LABEL_PREFIX: &[u8] = b"tls13 ";
  pub(crate) const INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6,
    0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
  ];
}

#[cfg(test)]
pub(crate) mod tests {
  pub(crate) const TRANSPORT_PARAMETERS: &[u8] = &[0];
  pub(crate) const CLIENT_HELLO_SESSION_ID_OFFSET: usize = 38;
  pub(crate) const ALPN_EXTENSION: u16 = 16;
}
