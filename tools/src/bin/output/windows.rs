use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::ptr::null_mut;

use super::constants::windows::*;

type Pointer = *mut c_void;

#[link(name = "advapi32")]
unsafe extern "system" {
  fn GetSecurityInfo(
    handle: Pointer,
    object_type: u32,
    information: u32,
    owner: *mut Pointer,
    group: *mut Pointer,
    access: *mut Pointer,
    audit: *mut Pointer,
    descriptor: *mut Pointer,
  ) -> u32;
  fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
    descriptor: Pointer,
    revision: u32,
    information: u32,
    text: *mut *mut u16,
    length: *mut u32,
  ) -> i32;
  fn EqualSid(left: Pointer, right: Pointer) -> i32;
  fn GetTokenInformation(
    token: Pointer,
    class: u32,
    buffer: Pointer,
    capacity: u32,
    length: *mut u32,
  ) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
  fn LocalFree(memory: Pointer) -> Pointer;
}

struct LocalAllocation(Pointer);

impl Drop for LocalAllocation {
  fn drop(&mut self) {
    unsafe { LocalFree(self.0) };
  }
}

fn check_private_policy(text: &[u16]) -> bool {
  text
    .strip_suffix(&[0])
    .unwrap_or(text)
    .iter()
    .copied()
    .eq(OWNER_POLICY.encode_utf16())
}

#[test]
fn only_accepts_the_private_policy() {
  let private = OWNER_POLICY.encode_utf16().collect::<Vec<_>>();
  assert!(check_private_policy(&private));
  assert!(!check_private_policy(&[]));
  let mut extra = private;
  extra.extend("(A;;FR;;;WD)".encode_utf16());
  assert!(!check_private_policy(&extra));
}

pub(super) fn verify_owner(file: &File) -> io::Result<()> {
  let mut token = [0_usize; 32];
  let mut length = 0;
  let mut owner = null_mut();
  let mut descriptor = null_mut();
  let mut access = null_mut();

  unsafe {
    if GetTokenInformation(
      PROCESS_TOKEN as Pointer,
      TOKEN_USER,
      token.as_mut_ptr().cast(),
      std::mem::size_of_val(&token) as u32,
      &mut length,
    ) == 0
    {
      return Err(io::Error::last_os_error());
    }

    let error = GetSecurityInfo(
      file.as_raw_handle(),
      FILE_OBJECT,
      OWNER_INFORMATION | ACCESS_INFORMATION,
      &mut owner,
      null_mut(),
      &mut access,
      null_mut(),
      &mut descriptor,
    );
    if error != 0 {
      return Err(io::Error::from_raw_os_error(error as i32));
    }
    let _descriptor = LocalAllocation(descriptor);
    if owner.is_null()
      || access.is_null()
      || descriptor.is_null()
      || EqualSid(owner, token[0] as Pointer) == 0
    {
      return Err(io::ErrorKind::PermissionDenied.into());
    }

    let mut text = null_mut();
    if ConvertSecurityDescriptorToStringSecurityDescriptorW(
      descriptor,
      DESCRIPTOR_REVISION,
      ACCESS_INFORMATION,
      &mut text,
      &mut length,
    ) == 0
    {
      return Err(io::Error::last_os_error());
    }
    let _policy = LocalAllocation(text.cast());
    if text.is_null()
      || !check_private_policy(std::slice::from_raw_parts(
        text,
        length as usize,
      ))
    {
      return Err(io::ErrorKind::PermissionDenied.into());
    }
  }
  Ok(())
}
