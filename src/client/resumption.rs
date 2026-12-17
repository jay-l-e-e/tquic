use std::sync::LazyLock;

use ring::{digest, hmac};

use super::ClientProtocolOptions;
use crate::constants::client::RESUMPTION_DIGEST_LENGTH;

static PROCESS_KEY: LazyLock<hmac::Key> = LazyLock::new(|| {
  hmac::Key::new(
    hmac::HMAC_SHA256,
    &rand::random::<[u8; RESUMPTION_DIGEST_LENGTH]>(),
  )
});

type OriginDigest = [u8; RESUMPTION_DIGEST_LENGTH];

#[derive(Clone, Copy)]
pub(super) enum Record {
  Session,
  AddressToken,
}

pub(super) struct Resumption {
  key: hmac::Key,
  origin: Option<OriginDigest>,
}

fn identify_origin(origin: &url::Origin) -> OriginDigest {
  let mut result = [0; RESUMPTION_DIGEST_LENGTH];
  result.copy_from_slice(
    digest::digest(&digest::SHA256, origin.ascii_serialization().as_bytes())
      .as_ref(),
  );
  result
}

fn derive_key(options: &ClientProtocolOptions) -> hmac::Key {
  let mut context = hmac::Context::with_key(&PROCESS_KEY);
  let has_custom_verifier = options.certificate_verifier.is_some()
    || options.asynchronous_certificate_verifier.is_some();
  context.update(&[
    u8::from(options.certificate_verifier.is_some()),
    u8::from(options.asynchronous_certificate_verifier.is_some()),
    u8::from(options.disable_encryption == Some(true)),
  ]);
  if options.root_certificates.is_some()
    || (has_custom_verifier
      && options.certificate_verifier_scope.is_none_or(str::is_empty))
  {
    context.update(&rand::random::<[u8; RESUMPTION_DIGEST_LENGTH]>());
  }
  for value in [
    options.certificate_verifier_scope.map(str::as_bytes),
    options.root_certificates_pem.as_deref(),
    options.requested_trust_anchors.as_deref(),
    options.ech_config_list.as_deref(),
  ] {
    context.update(&[u8::from(value.is_some())]);
    if let Some(bytes) = value {
      context.update(digest::digest(&digest::SHA256, bytes).as_ref());
    }
  }
  hmac::Key::new(hmac::HMAC_SHA256, context.sign().as_ref())
}

impl Resumption {
  pub(super) fn new(options: &ClientProtocolOptions) -> Self {
    Self {
      key: derive_key(options),
      origin: None,
    }
  }

  pub(super) fn check_and_bind(&mut self, origin: &url::Origin) -> bool {
    let digest = identify_origin(origin);
    self
      .origin
      .replace(digest)
      .is_none_or(|previous| previous == digest)
  }

  pub(super) fn clear(&mut self) {
    self.origin = None;
  }

  fn seal(&self, kind: Record, origin: OriginDigest, data: &[u8]) -> Vec<u8> {
    let mut record =
      Vec::with_capacity(data.len() + 2 * RESUMPTION_DIGEST_LENGTH + 1);
    record.push(kind as u8);
    record.extend_from_slice(&origin);
    record.extend_from_slice(data);
    let tag = hmac::sign(&self.key, &record);
    record.extend_from_slice(tag.as_ref());
    record
  }

  fn open<'a>(
    &self,
    kind: Record,
    data: &'a [u8],
  ) -> Option<(OriginDigest, &'a [u8])> {
    let (record, tag) =
      data.split_at(data.len().checked_sub(RESUMPTION_DIGEST_LENGTH)?);
    hmac::verify(&self.key, record, tag).ok()?;
    let (&identifier, rest) = record.split_first()?;
    let (origin, payload) = rest.split_at_checked(RESUMPTION_DIGEST_LENGTH)?;
    if identifier != kind as u8 || payload.is_empty() {
      return None;
    }
    Some((origin.try_into().ok()?, payload))
  }

  pub(super) fn import(
    &mut self,
    kind: Record,
    data: &[u8],
  ) -> Option<Vec<u8>> {
    let (origin, payload) = self.open(kind, data)?;
    if *self.origin.get_or_insert(origin) != origin {
      return None;
    }
    Some(payload.to_vec())
  }

  pub(super) fn export(&self, kind: Record, data: &[u8]) -> Option<Vec<u8>> {
    Some(self.seal(kind, self.origin?, data))
  }

  pub(super) fn copy_session(
    &self,
    data: &[u8],
    copy: impl FnOnce(&[u8]) -> Option<Vec<u8>>,
  ) -> Option<Vec<u8>> {
    let (origin, payload) = self.open(Record::Session, data)?;
    Some(self.seal(Record::Session, origin, &copy(payload)?))
  }
}
