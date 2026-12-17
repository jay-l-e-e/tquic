pub(crate) const MAXIMUM_SESSION_FILE_SIZE: usize = 1024 * 1024;
pub(crate) const MAXIMUM_BUFFER_SIZE: usize = 65536;
pub(crate) const MAXIMUM_PREVIEW_CHARACTERS: usize = 100;
pub(crate) const READ_BATCH_LIMIT: usize = 64;
pub(crate) const SHUTDOWN_TIMEOUT: std::time::Duration =
  std::time::Duration::from_secs(3);

#[cfg(windows)]
pub(crate) mod windows {
  pub(crate) const OWNER_POLICY: &str = "D:P(A;;FA;;;OW)";
  pub(crate) const FILE_OBJECT: u32 = 1;
  pub(crate) const OWNER_INFORMATION: u32 = 1;
  pub(crate) const ACCESS_INFORMATION: u32 = 4;
  pub(crate) const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
  pub(crate) const REPARSE_POINT: u32 = 0x400;
  pub(crate) const PROCESS_TOKEN: isize = -4;
  pub(crate) const TOKEN_USER: u32 = 1;
  pub(crate) const GENERIC_WRITE: u32 = 0x4000_0000;
  pub(crate) const CREATE_NEW: u32 = 1;
  pub(crate) const NORMAL_ATTRIBUTES: u32 = 0x80;
  pub(crate) const DESCRIPTOR_REVISION: u32 = 1;
}
