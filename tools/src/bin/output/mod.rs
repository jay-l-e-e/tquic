use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use super::ClientOpt;
pub(super) mod constants;
use constants::MAXIMUM_SESSION_FILE_SIZE;
#[cfg(windows)]
use constants::windows::*;

#[cfg(unix)]
pub(super) fn create_private(path: &Path) -> io::Result<File> {
  use std::os::unix::fs::OpenOptionsExt;
  File::options()
    .write(true)
    .create_new(true)
    .mode(0o600)
    .open(path)
}

#[cfg(windows)]
pub(super) fn create_private(path: &Path) -> io::Result<File> {
  use std::ffi::c_void;
  use std::os::windows::ffi::OsStrExt;
  use std::os::windows::io::FromRawHandle;
  use std::ptr::null_mut;

  #[repr(C)]
  struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit_handle: i32,
  }

  #[link(name = "advapi32")]
  unsafe extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
      text: *const u16,
      revision: u32,
      descriptor: *mut *mut c_void,
      length: *mut u32,
    ) -> i32;
  }

  #[link(name = "kernel32")]
  unsafe extern "system" {
    fn CreateFileW(
      name: *const u16,
      access: u32,
      share_mode: u32,
      security: *const SecurityAttributes,
      creation: u32,
      attributes: u32,
      template: *mut c_void,
    ) -> *mut c_void;
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
  }

  let parent = path
    .parent()
    .filter(|dir| !dir.as_os_str().is_empty())
    .unwrap_or(Path::new("."));
  let file = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
  let path = std::fs::canonicalize(parent)?.join(file);
  let mut name: Vec<_> = path.as_os_str().encode_wide().collect();
  if name.contains(&0) {
    return Err(io::ErrorKind::InvalidInput.into());
  }
  name.push(0);
  let policy: Vec<_> = OWNER_POLICY.encode_utf16().chain([0]).collect();
  let mut security = SecurityAttributes {
    length: size_of::<SecurityAttributes>() as u32,
    descriptor: null_mut(),
    inherit_handle: 0,
  };
  unsafe {
    if ConvertStringSecurityDescriptorToSecurityDescriptorW(
      policy.as_ptr(),
      DESCRIPTOR_REVISION,
      &mut security.descriptor,
      null_mut(),
    ) == 0
    {
      return Err(io::Error::last_os_error());
    }
    let handle = CreateFileW(
      name.as_ptr(),
      GENERIC_WRITE,
      0,
      &security,
      CREATE_NEW,
      NORMAL_ATTRIBUTES,
      null_mut(),
    );
    let result = if handle as isize == -1 {
      Err(io::Error::last_os_error())
    } else {
      Ok(File::from_raw_handle(handle))
    };
    LocalFree(security.descriptor);
    result
  }
}

#[cfg(unix)]
fn open_private(path: &Path) -> io::Result<File> {
  use std::os::unix::fs::MetadataExt;
  unsafe extern "C" {
    fn geteuid() -> u32;
  }

  let original = std::fs::symlink_metadata(path)?;
  if !original.is_file()
    || original.nlink() != 1
    || original.uid() != unsafe { geteuid() }
    || original.mode() & 0o077 != 0
  {
    return Err(io::ErrorKind::PermissionDenied.into());
  }
  let file = File::open(path)?;
  let actual = file.metadata()?;
  if actual.dev() != original.dev()
    || actual.ino() != original.ino()
    || actual.uid() != original.uid()
    || actual.mode() != original.mode()
    || actual.nlink() != 1
  {
    return Err(io::ErrorKind::PermissionDenied.into());
  }
  Ok(file)
}

#[cfg(windows)]
fn open_private(path: &Path) -> io::Result<File> {
  use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

  let file = File::options()
    .read(true)
    .share_mode(0)
    .custom_flags(OPEN_REPARSE_POINT)
    .open(path)?;
  let metadata = file.metadata()?;
  if !metadata.is_file() || metadata.file_attributes() & REPARSE_POINT != 0 {
    return Err(io::ErrorKind::PermissionDenied.into());
  }
  windows::verify_owner(&file)?;
  Ok(file)
}

#[cfg(windows)]
mod windows;

pub(super) struct ResponseWriter {
  file: BufWriter<File>,
  path: PathBuf,
}

impl ResponseWriter {
  pub(super) fn new(
    directory: &str,
    connection: u64,
    stream: u64,
  ) -> io::Result<Self> {
    let name =
      format!("{connection}-{stream}-{:032x}.part", rand::random::<u128>());
    let path = Path::new(directory).join(name);
    let file = BufWriter::new(create_private(&path)?);
    Ok(Self { file, path })
  }

  #[cfg(test)]
  pub(super) fn read_only(path: PathBuf) -> io::Result<Self> {
    let file = BufWriter::with_capacity(1, File::open(&path)?);
    Ok(Self { file, path })
  }

  pub(super) fn write(&mut self, data: &[u8]) -> io::Result<()> {
    self.file.write_all(data)
  }

  pub(super) fn finish(mut self) -> io::Result<()> {
    self.file.flush()?;
    drop(self.file);
    std::fs::rename(&self.path, self.path.with_extension("body"))
  }
}

pub(super) fn create_output(directory: &str, suffix: &str) -> io::Result<File> {
  let name = format!("{:032x}.{suffix}", rand::random::<u128>());
  create_private(&Path::new(directory).join(name))
}

fn session_scope(option: &ClientOpt) -> String {
  format!(
    "tquic/2 {} {} {} {}\n",
    option.urls[0].origin().ascii_serialization(),
    option
      .alpn
      .iter()
      .map(|protocol| protocol.name())
      .collect::<Vec<_>>()
      .join(","),
    option.enable_early_data,
    option.disable_encryption
  )
}

pub(super) fn read_session(option: &ClientOpt) -> io::Result<Option<Vec<u8>>> {
  let Some(path) = &option.session_file else {
    return Ok(None);
  };
  let file = match open_private(Path::new(path)) {
    Ok(file) => file,
    Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
    Err(error) => return Err(error),
  };
  let mut bytes = Vec::new();
  file
    .take((MAXIMUM_SESSION_FILE_SIZE + 1) as u64)
    .read_to_end(&mut bytes)?;
  let scope = session_scope(option);
  if bytes.len() > MAXIMUM_SESSION_FILE_SIZE
    || bytes.len() <= scope.len()
    || !bytes.starts_with(scope.as_bytes())
  {
    return Err(io::Error::new(
      io::ErrorKind::InvalidData,
      "invalid session file or scope",
    ));
  }
  bytes.drain(..scope.len());
  Ok(Some(bytes))
}

pub(super) fn write_session(
  option: &ClientOpt,
  session: &[u8],
) -> io::Result<()> {
  let Some(path) = option.session_file.as_deref().map(Path::new) else {
    return Ok(());
  };
  let scope = session_scope(option);
  if session.is_empty()
    || session.len().saturating_add(scope.len()) > MAXIMUM_SESSION_FILE_SIZE
  {
    return Err(io::ErrorKind::InvalidInput.into());
  }
  let temporary =
    path.with_file_name(format!("{:032x}.tmp", rand::random::<u128>()));
  let mut file = create_private(&temporary)?;
  let result = (|| {
    file.write_all(scope.as_bytes())?;
    file.write_all(session)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&temporary, path)
  })();
  if result.is_err() {
    let _ = std::fs::remove_file(temporary);
  }
  result
}
