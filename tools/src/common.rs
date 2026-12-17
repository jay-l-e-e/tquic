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

use std::net::SocketAddr;

use clap::ValueEnum;
use clap::builder::PossibleValue;
use env_logger::Target;
use log::*;
use mio::Interest;
use mio::Registry;
use mio::Token;
use mio::net::UdpSocket;
use rustc_hash::FxHashMap;
use slab::Slab;

use tquic_mimic_chromium_client::PacketInfo;
use tquic_mimic_chromium_client::PacketSendHandler;
use tquic_mimic_chromium_client::{
  CertCompressionAlgorithm, EcnCodepoint, EcnSocket,
};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Certificate compression algorithm for clap parsing
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, ValueEnum, Debug)]
pub enum CertCompressionAlgorithmArg {
  /// zlib compression (RFC 1950)
  Zlib,
  /// Brotli compression (RFC 7932)
  Brotli,
  /// Zstandard compression (RFC 8478)
  #[value(skip)]
  Zstd,
}

impl From<CertCompressionAlgorithmArg> for CertCompressionAlgorithm {
  fn from(arg: CertCompressionAlgorithmArg) -> Self {
    match arg {
      CertCompressionAlgorithmArg::Zlib => CertCompressionAlgorithm::Zlib,
      CertCompressionAlgorithmArg::Brotli => CertCompressionAlgorithm::Brotli,
      CertCompressionAlgorithmArg::Zstd => CertCompressionAlgorithm::Zstd,
    }
  }
}

/// Supported application protocols.
#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub enum ApplicationProto {
  /// Proto for QUIC interop, see https://github.com/quic-interop/quic-interop-runner
  Interop,

  /// HTTP/0.9, see https://http.dev/0.9
  Http09,

  /// HTTP/3, see https://www.rfc-editor.org/rfc/rfc9114.html
  #[default]
  H3,
}

impl ApplicationProto {
  pub fn name(&self) -> &'static str {
    match self {
      Self::Interop => "hq-interop",
      Self::Http09 => "http/0.9",
      Self::H3 => "h3",
    }
  }

  /// Create a new ApplicationProto from byte slice.
  pub fn from_slice(protocol: &[u8]) -> Result<Self> {
    Self::value_variants()
      .iter()
      .copied()
      .find(|value| value.to_slice() == protocol)
      .ok_or_else(|| "unsupported application protocol".into())
  }

  /// Convert an ApplicationProto into a byte slice.
  pub fn to_slice(&self) -> &[u8] {
    self.name().as_bytes()
  }

  /// Convert an ApplicationProto slice to a two-dimension byte vector.
  pub fn convert_to_vec(protos: &[Self]) -> Vec<Vec<u8>> {
    protos
      .iter()
      .map(|proto| proto.to_slice().to_vec())
      .collect()
  }
}

impl ValueEnum for ApplicationProto {
  fn to_possible_value(&self) -> Option<PossibleValue> {
    Some(PossibleValue::new(self.name()))
  }

  fn value_variants<'a>() -> &'a [Self] {
    &[Self::Interop, Self::Http09, Self::H3]
  }
}

/// UDP socket wrapper for QUIC
pub struct QuicSocket {
  /// The underlying UDP sockets for QUIC Endpoint.
  sockets: Slab<EcnSocket>,

  /// The mappings between local address and socket identifier.
  addresses: FxHashMap<SocketAddr, usize>,

  /// Local address of the initial socket.
  local_addr: SocketAddr,
}

impl QuicSocket {
  pub fn new(local: &SocketAddr, registry: &Registry) -> Result<Self> {
    let mut sockets = Self {
      sockets: Slab::new(),
      addresses: FxHashMap::default(),
      local_addr: *local,
    };
    sockets.local_addr = sockets.add(local, registry)?;
    Ok(sockets)
  }

  /// Return the local address of the initial socket.
  pub fn local_addr(&self) -> SocketAddr {
    self.local_addr
  }

  /// Add additional socket binding with given local address.
  pub fn add(
    &mut self,
    local: &SocketAddr,
    registry: &Registry,
  ) -> Result<SocketAddr> {
    let mut socket = UdpSocket::bind(*local)?;
    let local_addr = socket.local_addr()?;
    let entry = self.sockets.vacant_entry();
    let identifier = entry.key();
    registry.register(&mut socket, Token(identifier), Interest::READABLE)?;
    entry.insert(EcnSocket::create(std::sync::Arc::new(socket)));
    self.addresses.insert(local_addr, identifier);
    Ok(local_addr)
  }

  /// Delete socket binding with given local address.
  pub fn del(&mut self, local: &SocketAddr, registry: &Registry) -> Result<()> {
    if *local == self.local_addr {
      return Err("cannot remove the initial socket".into());
    }
    let identifier = match self.addresses.get(local) {
      Some(identifier) => *identifier,
      None => return Ok(()),
    };

    let socket = match self.sockets.get_mut(identifier) {
      Some(socket) => socket,
      None => return Ok(()),
    };

    socket.deregister(registry)?;
    self.addresses.remove(local);
    self.sockets.remove(identifier);
    Ok(())
  }

  /// Receive data from the socket.
  pub fn recv_from(
    &self,
    buf: &mut [u8],
    token: mio::Token,
  ) -> std::io::Result<(usize, SocketAddr, SocketAddr, EcnCodepoint)> {
    let socket = match self.sockets.get(token.0) {
      Some(socket) => socket,
      None => {
        return Err(std::io::Error::other("invalid token"));
      }
    };

    match socket.receive_from(buf) {
      Ok((len, remote, mark)) => {
        Ok((len, socket.socket().local_addr()?, remote, mark))
      }
      Err(e) => Err(e),
    }
  }

  /// Send data on the socket to the given address.
  /// Note: packets with unknown src address are dropped.
  pub fn send_to(
    &self,
    buf: &[u8],
    src: SocketAddr,
    dst: SocketAddr,
  ) -> std::io::Result<usize> {
    let socket = self
      .addresses
      .get(&src)
      .and_then(|index| self.sockets.get(*index))
      .ok_or(std::io::ErrorKind::AddrNotAvailable)?;
    socket.socket().send_to(buf, dst)
  }
}

impl PacketSendHandler for QuicSocket {
  fn on_packets_send(
    &self,
    packets: &[(Vec<u8>, PacketInfo)],
  ) -> tquic_mimic_chromium_client::Result<usize> {
    let mut count = 0;
    for (packet, info) in packets {
      if let Err(e) = self.send_to(packet, info.src, info.dst) {
        if count > 0 {
          return Ok(count);
        }
        if matches!(
          e.kind(),
          std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
        ) {
          debug!("socket send would block");
          return Ok(count);
        }
        return Err(tquic_mimic_chromium_client::Error::InvalidOperation(
          format!("socket send_to(): {:?}", e),
        ));
      }
      debug!("written {} bytes", packet.len());
      count += 1;
    }
    Ok(count)
  }
}

/// Get the target for the log output.
pub fn log_target(log_file: Option<std::fs::File>) -> Target {
  match log_file {
    Some(file) => Target::Pipe(Box::new(file)),
    None => Target::Stderr,
  }
}

pub fn decode_http_body_to_string(
  body: &[u8],
  content_encoding: Option<&[u8]>,
) -> std::io::Result<String> {
  let encoding = content_encoding
    .map(std::str::from_utf8)
    .transpose()
    .map_err(|_| std::io::ErrorKind::InvalidData)?;
  // Fallback: try UTF-8 directly, else report the decoding error
  tquic_mimic_chromium_client::client::Response::decode_text(
    body,
    encoding.unwrap_or_default(),
    Some(1024 * 1024),
  )
}
