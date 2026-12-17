use serde_json::Value;

use crate::constants::client::DECODED_BODY_LIMIT;

#[derive(Clone)]
pub struct Response {
  pub status: u16,
  pub status_text: String,
  pub headers: Value,
  pub body: Vec<u8>,
  pub decoded_body_limit: Option<usize>,
  pub is_head_request: bool,
}

#[derive(Clone)]
pub struct ResponseHead {
  pub status: u16,
  pub headers: Value,
}

impl std::fmt::Debug for Response {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    formatter
      .debug_struct("Response")
      .field("status", &self.status)
      .field("body_length", &self.body.len())
      .finish_non_exhaustive()
  }
}

impl std::fmt::Debug for ResponseHead {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    formatter
      .debug_struct("ResponseHead")
      .field("status", &self.status)
      .finish_non_exhaustive()
  }
}

impl Response {
  fn check_raw_block(bytes: &[u8]) -> bool {
    let [first, low, high, inverse_low, inverse_high, rest @ ..] = bytes else {
      return false;
    };
    first & 7 == 0
      && *low == !*inverse_low
      && *high == !*inverse_high
      && rest.len() > usize::from(u16::from_le_bytes([*low, *high]))
  }

  fn read_deflate_stream(
    limit: u64,
    bytes: &[u8],
    is_wrapped: bool,
  ) -> std::io::Result<Vec<u8>> {
    use flate2::{Decompress, FlushDecompress, Status};
    use std::io::ErrorKind;
    let mut decoder = Decompress::new(is_wrapped);
    let mut decoded = Vec::new();
    let mut buffer = [0; 8192];
    loop {
      let input = decoder.total_in() as usize;
      let length = decoder.total_out() as usize;
      let status = decoder
        .decompress(&bytes[input..], &mut buffer, FlushDecompress::None)
        .map_err(|_| ErrorKind::InvalidData)?;
      if decoder.total_out() > limit {
        return Err(std::io::Error::other(
          "decoded response exceeds its limit",
        ));
      }
      let written = decoder.total_out() as usize - length;
      decoded.extend_from_slice(&buffer[..written]);
      if status == Status::StreamEnd {
        if decoder.total_in() as usize != bytes.len() {
          return Err(ErrorKind::InvalidData.into());
        }
        return Ok(decoded);
      }
      if written == 0 && decoder.total_in() as usize == input {
        return Err(ErrorKind::UnexpectedEof.into());
      }
    }
  }

  fn read_deflate(limit: u64, bytes: &[u8]) -> std::io::Result<Vec<u8>> {
    let is_wrapped = bytes.first_chunk::<2>().is_some_and(|header| {
      header[0] & 15 == 8
        && header[0] >> 4 <= 7
        && u16::from_be_bytes(*header).is_multiple_of(31)
    });
    match Self::read_deflate_stream(limit, bytes, is_wrapped) {
      Err(_) if is_wrapped && Self::check_raw_block(bytes) => {
        Self::read_deflate_stream(limit, bytes, false)
      }
      result => result,
    }
  }

  fn read_decoded(
    limit: u64,
    reader: impl std::io::Read,
  ) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut decoded = Vec::new();
    reader.take(limit + 1).read_to_end(&mut decoded)?;
    if decoded.len() as u64 > limit {
      return Err(std::io::Error::other("decoded response exceeds its limit"));
    }
    Ok(decoded)
  }

  pub fn try_body_text(&self) -> std::io::Result<String> {
    use std::io::ErrorKind;
    if self.body.is_empty()
      && (self.is_head_request || matches!(self.status, 204 | 205 | 304))
    {
      return Ok(String::new());
    }
    let encodings = match self.headers.get("content-encoding") {
      Some(Value::String(value)) => value.clone(),
      Some(Value::Array(values)) => values
        .iter()
        .map(Value::as_str)
        .collect::<Option<Vec<_>>>()
        .ok_or(ErrorKind::InvalidData)?
        .join(","),
      None => String::new(),
      _ => return Err(ErrorKind::InvalidData.into()),
    };
    Self::decode_text(&self.body, &encodings, self.decoded_body_limit)
  }

  pub fn decode_text(
    bytes: &[u8],
    encodings: &str,
    maximum: Option<usize>,
  ) -> std::io::Result<String> {
    use std::borrow::Cow;
    use std::io::ErrorKind;
    let limit = maximum.map_or(DECODED_BODY_LIMIT, |size| {
      DECODED_BODY_LIMIT.min(size as u64)
    });
    let mut body = Cow::Borrowed(bytes);
    if !encodings.is_empty() {
      for (index, encoding) in encodings.rsplit(',').enumerate() {
        if index >= 8 {
          return Err(ErrorKind::InvalidData.into());
        }
        let bytes = body.as_ref();
        body =
          Cow::Owned(match encoding.trim().to_ascii_lowercase().as_str() {
            "identity" => continue,
            "gzip" => Self::read_decoded(
              limit,
              flate2::read::MultiGzDecoder::new(bytes),
            )?,
            "deflate" => Self::read_deflate(limit, bytes)?,
            "br" => {
              use std::io::Read;

              let mut decoder = brotli::Decompressor::new(bytes, 4096);
              let decoded = Self::read_decoded(limit, &mut decoder)?;
              if !matches!(decoder.read(&mut [0]), Ok(0))
                || !decoder.get_ref().is_empty()
              {
                return Err(ErrorKind::InvalidData.into());
              }
              decoded
            }
            "zstd" => Self::read_decoded(limit, zstd::Decoder::new(bytes)?)?,
            _ => return Err(ErrorKind::Unsupported.into()),
          });
      }
    }
    if body.len() as u64 > limit {
      return Err(ErrorKind::InvalidData.into());
    }
    String::from_utf8(body.into_owned())
      .map_err(|_| ErrorKind::InvalidData.into())
  }

  pub fn body_text(&self) -> std::io::Result<String> {
    self.try_body_text()
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use serde_json::json;
  use std::io::Write;

  #[test]
  fn test_response_body_text_plain_utf8() {
    let body = b"hello world".to_vec();
    let response = Response {
      decoded_body_limit: None,
      is_head_request: false,
      status: 200,
      status_text: "OK".into(),
      headers: json!({"content-type": "text/plain"}),
      body,
    };

    assert_eq!(response.body_text().unwrap(), "hello world");
  }

  #[test]
  fn layered_content_and_corrupt_members() {
    let mut members = Vec::new();
    for data in [b"first".as_slice(), b"second"] {
      let mut encoder = flate2::write::GzEncoder::new(
        &mut members,
        flate2::Compression::default(),
      );
      encoder.write_all(data).unwrap();
      encoder.finish().unwrap();
    }
    let mut response = Response {
      decoded_body_limit: None,
      is_head_request: false,
      status: 200,
      status_text: String::new(),
      headers: json!({"content-encoding":["gzip","zstd"]}),
      body: zstd::encode_all(members.as_slice(), 1).unwrap(),
    };
    assert_eq!(response.try_body_text().unwrap(), "firstsecond");
    response.body.truncate(2);
    assert!(response.try_body_text().is_err());
    assert!(response.body_text().is_err());
  }

  #[test]
  fn test_response_body_text_gzip() {
    let mut encoder =
      flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());

    encoder.write_all(b"hello gzip").unwrap();

    let body = encoder.finish().unwrap();
    let response = Response {
      decoded_body_limit: None,
      is_head_request: false,
      status: 200,
      status_text: "OK".into(),
      headers: json!({"content-encoding": "gzip"}),
      body,
    };

    assert_eq!(response.body_text().unwrap(), "hello gzip");
  }

  #[test]
  fn raw_deflate_can_start_with_a_valid_zlib_header() {
    for length in [156u16, 2972, 8286] {
      let mut compressed = vec![0x78];
      compressed.extend_from_slice(&length.to_le_bytes());
      compressed.extend_from_slice(&(!length).to_le_bytes());
      let length = usize::from(length);
      compressed.resize(5 + length, b'a');
      if length == 8286 {
        compressed[5..7].copy_from_slice(b"^ ");
      }
      compressed.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
      assert_eq!(
        Response::decode_text(&compressed, "deflate", Some(length)).unwrap(),
        std::str::from_utf8(&compressed[5..5 + length]).unwrap()
      );
      assert!(
        Response::decode_text(&compressed, "deflate", Some(length - 1))
          .is_err()
      );
      compressed.push(0);
      assert!(Response::decode_text(&compressed, "deflate", None).is_err());
    }
  }

  #[test]
  fn test_response_body_text_deflate() {
    let mut encoder = flate2::write::DeflateEncoder::new(
      Vec::new(),
      flate2::Compression::default(),
    );

    encoder.write_all(b"hello deflate").unwrap();

    let body = encoder.finish().unwrap();
    let response = Response {
      decoded_body_limit: None,
      is_head_request: false,
      status: 200,
      status_text: "OK".into(),
      headers: json!({"content-encoding": "deflate"}),
      body,
    };

    assert_eq!(response.body_text().unwrap(), "hello deflate");
    let mut limited = response;
    limited.decoded_body_limit = Some(4);
    assert!(limited.try_body_text().is_err());
    limited.decoded_body_limit = None;
    limited.body.push(1);
    assert!(limited.try_body_text().is_err());
    limited.body.pop();
    limited.body.pop();
    assert!(limited.try_body_text().is_err());
  }

  #[test]
  fn test_response_body_text_brotli() {
    let mut compressed = Vec::new();

    {
      let mut writer =
        brotli::CompressorWriter::new(&mut compressed, 4096, 5, 22);
      writer.write_all(b"hello br").unwrap();
    }

    let response = Response {
      decoded_body_limit: None,
      is_head_request: false,
      status: 200,
      status_text: "OK".into(),
      headers: json!({"content-encoding": "br"}),
      body: compressed,
    };

    assert_eq!(response.body_text().unwrap(), "hello br");
    let mut trailing = response.body;
    trailing.push(0);
    for size in [trailing.len(), 4096, 4097, 8192] {
      trailing.resize(size, 0);
      assert_eq!(
        Response::decode_text(&trailing, "br", None)
          .unwrap_err()
          .kind(),
        std::io::ErrorKind::InvalidData,
      );
    }
  }

  #[test]
  fn test_response_body_text_zstd() {
    let body = zstd::stream::encode_all(&b"hello zstd"[..], 0).unwrap();
    let response = Response {
      decoded_body_limit: None,
      is_head_request: false,
      status: 200,
      status_text: "OK".into(),
      headers: json!({"content-encoding": "zstd"}),
      body,
    };

    assert_eq!(response.body_text().unwrap(), "hello zstd");
  }
}
