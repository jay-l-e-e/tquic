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

use log::*;
use std::time::Instant;

use crate::Error;
use crate::MultipathConfig;
use crate::Result;
use crate::connection::path::PathMap;
use crate::connection::space::BufferType;
use crate::connection::space::PacketNumSpaceMap;
use crate::connection::space::SentPacket;
use crate::connection::stream::StreamMap;
use crate::frame::Frame;
use crate::multipath_scheduler::MultipathScheduler;

/// RedundantScheduler sends all packets redundantly on all available paths.
///
/// The scheduler utilizes additional bandwidth to minimize latency, thereby
/// reducing the overall flow completion time for applications with bounded
/// bandwidth requirements that can be met by a single path.
/// In scenarios where two paths with varying available bandwidths are present,
/// it ensures a goodput at least equivalent to the best single path.
pub struct RedundantScheduler {}

impl RedundantScheduler {
  pub fn new(_configuration: &MultipathConfig) -> RedundantScheduler {
    RedundantScheduler {}
  }
}

impl MultipathScheduler for RedundantScheduler {
  /// Select a path with sufficient congestion window.
  fn on_select(
    &mut self,
    paths: &mut PathMap,
    spaces: &mut PacketNumSpaceMap,
    _streams: &mut StreamMap,
  ) -> Result<usize> {
    let has_preferred = paths.check_has_preferred_path();
    let mut available = None;
    for (path_id, path) in paths.iter_mut() {
      // Skip the path that is not ready for sending non-probing packets.
      if !path.check_sendable(has_preferred) {
        continue;
      }
      if spaces
        .get(path.space_id)
        .is_some_and(|space| space.check_pending_buffered_frames())
      {
        return Ok(path_id);
      }
      available.get_or_insert(path_id);
    }
    available.ok_or(Error::Done)
  }

  /// Try to reinject the sent packet to other available paths.
  fn on_sent(
    &mut self,
    packet: &SentPacket,
    _now: Instant,
    path_id: usize,
    paths: &mut PathMap,
    spaces: &mut PacketNumSpaceMap,
    _streams: &mut StreamMap,
  ) {
    let fresh = packet
      .frames
      .iter()
      .filter(|frame| matches!(frame, Frame::Stream { .. }))
      .skip(packet.buffer_flags.stream_count);

    // Reinject the frames to other active paths.
    if fresh.clone().next().is_none() {
      return;
    }
    let has_preferred = paths.check_has_preferred_path();
    for (destination, path) in paths.iter_mut() {
      if destination == path_id || !path.check_sendable(has_preferred) {
        continue;
      }
      let space = match spaces.get_mut(path.space_id) {
        Some(space) => space,
        None => continue,
      };
      let available = path.recovery.remaining_window();
      for frame in fresh.clone() {
        let remaining =
          available.saturating_sub(space.buffered.buffered_bytes());
        if frame.wire_len() > remaining {
          continue;
        }
        debug!(
          "RedundantScheduler: inject {:?} on path {:?}",
          frame, destination
        );
        space.buffered.push_back(frame.clone(), BufferType::High);
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::multipath_scheduler::tests::MultipathTester;

  #[test]
  fn mixed_packets_only_reinject_new_stream_frames() -> Result<()> {
    let mut tester = MultipathTester::new()?;
    let path = tester.add_path("127.0.0.1:443", "127.0.0.2:8443", 50)?;
    let space = tester.spaces.add();
    tester.paths.get_mut(path)?.space_id = space;
    let mut scheduler = RedundantScheduler {};
    let frame = |stream_id| Frame::Stream {
      stream_id,
      offset: 0,
      length: 2,
      fin: true,
      data: bytes::Bytes::from_static(b"xy"),
    };
    let mut packet = SentPacket {
      frames: vec![frame(0), frame(4)],
      ..SentPacket::default()
    };
    packet.buffer_flags.mark(BufferType::High);
    for _ in 0..10 {
      scheduler.on_sent(
        &packet,
        Instant::now(),
        0,
        &mut tester.paths,
        &mut tester.spaces,
        &mut tester.streams,
      );
    }
    assert_eq!(
      scheduler.on_select(
        &mut tester.paths,
        &mut tester.spaces,
        &mut tester.streams
      )?,
      path
    );
    packet.frames[1] = frame(8);
    scheduler.on_sent(
      &packet,
      Instant::now(),
      0,
      &mut tester.paths,
      &mut tester.spaces,
      &mut tester.streams,
    );
    let buffered = &mut tester.spaces.get_mut(space).unwrap().buffered;
    assert_eq!(buffered.len(), 2);
    assert_eq!(
      buffered.buffered_bytes(),
      frame(4).wire_len() + frame(8).wire_len()
    );
    assert_eq!(buffered.pop_front(), Some((frame(4), BufferType::High)));
    assert_eq!(buffered.pop_front(), Some((frame(8), BufferType::High)));
    assert_eq!(buffered.buffered_bytes(), 0);
    buffered.push_front(frame(4), BufferType::High);
    buffered.push_back(frame(4), BufferType::High);
    assert_eq!(buffered.len(), 1);
    assert_eq!(buffered.pop_front(), Some((frame(4), BufferType::High)));
    let limits = crate::TransportParams {
      initial_max_data: 16,
      initial_max_stream_data_bidi_remote: 16,
      initial_max_streams_bidi: 2,
      ..Default::default()
    };
    tester.streams.update_peer_stream_transport_params(
      crate::connection::stream::StreamTransportParams::from(&limits),
    );
    tester
      .streams
      .stream_write(4, bytes::Bytes::from_static(b"xy"), true)?;
    let stream = tester.streams.get_mut(4).unwrap();
    assert_eq!(stream.send.read(&mut [0; 2]), Ok((2, true)));
    buffered.push_back(frame(4), BufferType::High);
    buffered.discard_acknowledged(&tester.streams);
    assert_eq!(buffered.len(), 1);
    for offset in [0, 1] {
      tester.streams.on_stream_frame_acked(4, offset, 1, false);
      buffered.discard_acknowledged(&tester.streams);
      assert_eq!(buffered.len(), 1);
    }
    tester.streams.on_stream_frame_acked(4, 2, 0, true);
    assert!(tester.streams.get_mut(4).is_some());
    buffered.discard_acknowledged(&tester.streams);
    assert!(buffered.is_empty());
    Ok(())
  }

  #[test]
  fn redundant_select() -> Result<()> {
    let mut tester = MultipathTester::new()?;
    tester.add_path("127.0.0.1:443", "127.0.0.2:8443", 50)?;

    let mut scheduler = RedundantScheduler {};
    assert_eq!(
      scheduler.on_select(
        &mut tester.paths,
        &mut tester.spaces,
        &mut tester.streams
      )?,
      0
    );

    tester.set_path_active(0, false)?;
    assert_eq!(
      scheduler.on_select(
        &mut tester.paths,
        &mut tester.spaces,
        &mut tester.streams
      )?,
      1
    );

    tester.set_path_active(1, false)?;
    assert_eq!(
      scheduler.on_select(
        &mut tester.paths,
        &mut tester.spaces,
        &mut tester.streams
      ),
      Err(Error::Done)
    );
    Ok(())
  }
}
