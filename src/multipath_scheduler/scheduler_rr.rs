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

use crate::Error;
use crate::MultipathConfig;
use crate::Path;
use crate::Result;
use crate::connection::path::PathMap;
use crate::connection::space::PacketNumSpaceMap;
use crate::connection::stream::StreamMap;
use crate::multipath_scheduler::MultipathScheduler;

/// RoundRobinScheduler iterates over the available paths and select the next
/// one whose congestion window is open.
///
/// The simple scheduler aims to guarantee that the capacity of each path is
/// fully utilized as the distribution across all path is equal. It is for
/// testing purposes only.
pub struct RoundRobinScheduler {
  last: Option<usize>,
}

impl RoundRobinScheduler {
  pub fn new(_configuration: &MultipathConfig) -> RoundRobinScheduler {
    RoundRobinScheduler { last: None }
  }
}

impl RoundRobinScheduler {
  /// Iterate and find the last used path
  fn check_last_path(
    &self,
    paths_iterator: &mut slab::IterMut<Path>,
    last: usize,
  ) -> bool {
    for (path_id, _) in paths_iterator.by_ref() {
      if path_id != last {
        continue;
      }
      return true;
    }
    false
  }

  /// Try to select an available path
  fn select(
    &mut self,
    paths_iterator: &mut slab::IterMut<Path>,
    has_preferred: bool,
  ) -> Option<usize> {
    for (path_id, path) in paths_iterator.by_ref() {
      // Skip the path that is not ready for sending non-probing packets.
      if !path.check_sendable(has_preferred) {
        continue;
      }

      self.last = Some(path_id);
      return Some(path_id);
    }
    None
  }
}

impl MultipathScheduler for RoundRobinScheduler {
  /// Select the next path with sufficient congestion window.
  fn on_select(
    &mut self,
    paths: &mut PathMap,
    _spaces: &mut PacketNumSpaceMap,
    _streams: &mut StreamMap,
  ) -> Result<usize> {
    let has_preferred = paths.check_has_preferred_path();
    let mut paths_iterator = paths.iter_mut();
    let mut has_last_path = false;

    // Iterate and find the last used path
    if let Some(last) = self.last {
      if self.check_last_path(&mut paths_iterator, last) {
        has_last_path = true;
      } else {
        // The last path has been abandoned
        paths_iterator = paths.iter_mut();
      }
    }

    // Find the next available path
    if let Some(path_id) = self.select(&mut paths_iterator, has_preferred) {
      return Ok(path_id);
    }
    if !has_last_path {
      return Err(Error::Done);
    }

    let mut paths_iterator = paths.iter_mut();
    if let Some(path_id) = self.select(&mut paths_iterator, has_preferred) {
      return Ok(path_id);
    }
    Err(Error::Done)
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::multipath_scheduler::tests::*;

  #[test]
  fn round_robin_single_available_path() -> Result<()> {
    let mut tester = MultipathTester::new()?;

    let mut scheduler = RoundRobinScheduler::new(&MultipathConfig::default());
    assert_eq!(
      scheduler.on_select(
        &mut tester.paths,
        &mut tester.spaces,
        &mut tester.streams
      )?,
      0
    );
    assert_eq!(
      scheduler.on_select(
        &mut tester.paths,
        &mut tester.spaces,
        &mut tester.streams
      )?,
      0
    );
    Ok(())
  }

  #[test]
  fn round_robin_multi_available_path() -> Result<()> {
    let mut tester = MultipathTester::new()?;
    tester.add_path("127.0.0.1:443", "127.0.0.2:8443", 50)?;
    tester.add_path("127.0.0.1:443", "127.0.0.3:8443", 150)?;
    tester.add_path("127.0.0.1:443", "127.0.0.4:8443", 100)?;

    let mut scheduler = RoundRobinScheduler::new(&MultipathConfig::default());
    assert_eq!(
      scheduler.on_select(
        &mut tester.paths,
        &mut tester.spaces,
        &mut tester.streams
      )?,
      0
    );
    assert_eq!(
      scheduler.on_select(
        &mut tester.paths,
        &mut tester.spaces,
        &mut tester.streams
      )?,
      1
    );
    assert_eq!(
      scheduler.on_select(
        &mut tester.paths,
        &mut tester.spaces,
        &mut tester.streams
      )?,
      2
    );
    assert_eq!(
      scheduler.on_select(
        &mut tester.paths,
        &mut tester.spaces,
        &mut tester.streams
      )?,
      3
    );

    tester.set_path_active(1, false)?;
    assert_eq!(
      scheduler.on_select(
        &mut tester.paths,
        &mut tester.spaces,
        &mut tester.streams
      )?,
      0
    );
    assert_eq!(
      scheduler.on_select(
        &mut tester.paths,
        &mut tester.spaces,
        &mut tester.streams
      )?,
      2
    );

    tester.set_path_active(3, false)?;
    assert_eq!(
      scheduler.on_select(
        &mut tester.paths,
        &mut tester.spaces,
        &mut tester.streams
      )?,
      0
    );
    Ok(())
  }

  #[test]
  fn round_robin_no_available_path() -> Result<()> {
    let mut tester = MultipathTester::new()?;
    tester.set_path_active(0, false)?;

    let mut scheduler = RoundRobinScheduler::new(&MultipathConfig::default());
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
