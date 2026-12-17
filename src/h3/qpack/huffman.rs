// Copyright (c) 2023 The TQUIC Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// TODO: generate the DECODE_TABLE from the ENCODE_TABLE instead of
// hard encoding in this file.

use crate::codec::Decoder;
use crate::codec::Encoder;
use crate::h3::Http3Error;
use crate::h3::Result;
use crate::h3::constants::qpack_huffman::*;

struct HuffmanDecoder {
  state: usize,
  has_valid_padding: bool,
}

impl HuffmanDecoder {
  fn new() -> Self {
    Self {
      state: 0,
      has_valid_padding: false,
    }
  }

  fn check_flag(flags: u8, flag: u8) -> bool {
    flags & flag == flag
  }

  // Decode 4 bits
  fn decode_nibble(&mut self, input: u8) -> Result<Option<u8>> {
    let (next, byte, flags) = DECODE_TABLE[self.state][input as usize];
    if Self::check_flag(flags, FLAG_ERROR) {
      // Data followed the EOS marker
      return Err(Http3Error::QpackDecompressionFailed);
    }

    let decoded = if Self::check_flag(flags, FLAG_DECODED) {
      Some(byte)
    } else {
      None
    };
    self.state = next;
    self.has_valid_padding = Self::check_flag(flags, FLAG_MAYBE_EOS);

    Ok(decoded)
  }

  fn check_final(&self) -> bool {
    self.state == 0 || self.has_valid_padding
  }
}

/// Encode a string using Huffman algorithm.
///
/// See RFC 7541 Appendix B
pub fn encode(
  source: &[u8],
  mut buffer: &mut [u8],
  should_lowercase: bool,
) -> Result<usize> {
  let capacity = buffer.len();

  // A sliding bits window for output encoded bytes.
  let mut window: u64 = 0;

  // Number of used bytes in the bits window.
  let mut bits_used = 0;

  for &byte in source {
    // Lookup the Huffman code for the byte.
    let byte = if should_lowercase {
      byte.to_ascii_lowercase()
    } else {
      byte
    };
    let (bit_count, code) = ENCODE_TABLE[byte as usize];

    // Append bits of the code to current bits window.
    window |= code << (64 - bits_used - bit_count);
    bits_used += bit_count;

    // Output current bytes in the bits windnow.
    while bits_used >= 8 {
      buffer.write_u8((window >> 56) as u8)?;
      window <<= 8;
      bits_used -= 8;
    }
  }

  // Output the remaining bits and the the EOS token.
  if bits_used != 0 {
    window |= (1 << (64 - bits_used)) - 1;
    buffer.write_u8((window >> 56) as u8)?;
  }

  Ok(capacity - buffer.len())
}

/// Return the length of the encoded string.
pub fn encode_output_length(source: &[u8], should_lowercase: bool) -> usize {
  let mut bits: usize = 0;

  // Total bits of the encoded string.
  for &byte in source {
    let byte = if should_lowercase {
      byte.to_ascii_lowercase()
    } else {
      byte
    };
    let (bit_count, _) = ENCODE_TABLE[byte as usize];
    bits += bit_count;
  }

  // Total bytes of the encoded string.
  bits.div_ceil(8)
}

/// Decode a string using Huffman algorithm.
pub fn decode(mut buffer: &[u8]) -> Result<Vec<u8>> {
  let mut decoder = HuffmanDecoder::new();

  // The compression ratio is >= 0.5
  let mut output = Vec::with_capacity(buffer.len() << 1);
  while !buffer.is_empty() {
    let byte = buffer.read_u8()?;
    if let Some(byte) = decoder.decode_nibble(byte >> 4)? {
      output.push(byte);
    }
    if let Some(byte) = decoder.decode_nibble(byte & 0xf)? {
      output.push(byte);
    }
  }

  if !decoder.check_final() {
    return Err(Http3Error::QpackDecompressionFailed);
  }
  Ok(output)
}

#[cfg(test)]
mod tests {
  use super::*;

  /// Unit tests for RFC 7541 Appendix C.4
  #[test]
  fn huffman_encode_and_decode() {
    let cases = [
      (
        b"www.example.com".to_vec(),
        vec![
          0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4,
          0xff,
        ],
      ),
      (
        b"no-cache".to_vec(),
        vec![0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf],
      ),
      (
        b"custom-key".to_vec(),
        vec![0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f],
      ),
      (
        b"custom-value".to_vec(),
        vec![0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf],
      ),
    ];

    let mut buffer = vec![0; 128];
    for (input, encoded) in cases {
      let length = encode(&input, &mut buffer, true).unwrap();
      assert_eq!(&encoded, &buffer[..length]);
      assert_eq!(encode_output_length(&input, false), encoded.len());

      let decoded = decode(&encoded).unwrap();
      assert_eq!(input, decoded);
    }
  }

  #[test]
  fn huffman_decode_invalid_without_eos() {
    let buffer = vec![0x3f, 0xff, 0xff, 0xfe];
    assert_eq!(decode(&buffer), Err(Http3Error::QpackDecompressionFailed));
  }
}
