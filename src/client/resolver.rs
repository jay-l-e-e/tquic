use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use url::Url;

use super::{Client, RequestFailure};
use crate::constants::client::MAXIMUM_RESOLVERS;

static RESOLVERS: AtomicUsize = AtomicUsize::new(0);

struct ResolverPermit;

impl ResolverPermit {
  fn acquire() -> Result<Self, RequestFailure> {
    RESOLVERS
      .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
        (count < MAXIMUM_RESOLVERS).then_some(count + 1)
      })
      .map(|_| Self)
      .map_err(|_| RequestFailure::Unprocessed("resolver busy".into()))
  }
}

impl Drop for ResolverPermit {
  fn drop(&mut self) {
    RESOLVERS.fetch_sub(1, Ordering::Relaxed);
  }
}

fn select_address(
  addresses: Vec<SocketAddr>,
  has_ipv4: bool,
  has_ipv6: bool,
) -> Result<SocketAddr, RequestFailure> {
  addresses
    .into_iter()
    .find(|address| {
      !address.ip().to_canonical().is_unspecified()
        && address.port() != 0
        && if address.is_ipv4() {
          has_ipv4
        } else {
          has_ipv6
        }
    })
    .ok_or_else(|| {
      RequestFailure::Unprocessed("no usable remote address".into())
    })
}

fn resolution_failure(error: impl std::fmt::Display) -> RequestFailure {
  RequestFailure::Unprocessed(error.to_string())
}

fn resolve_remote(
  target: &Url,
  has_ipv4: bool,
  has_ipv6: bool,
) -> Result<SocketAddr, RequestFailure> {
  let addresses = target
    .socket_addrs(|| Some(443))
    .map_err(resolution_failure)?;
  select_address(addresses, has_ipv4, has_ipv6)
}

impl Client {
  pub(super) fn resolve_now(
    &self,
    target: &Url,
  ) -> Result<SocketAddr, RequestFailure> {
    resolve_remote(
      target,
      self.socket_ipv4.is_some(),
      self.socket_ipv6.is_some(),
    )
  }

  async fn wait_for_address(
    &mut self,
    mut receiver: futures::channel::oneshot::Receiver<
      Result<SocketAddr, RequestFailure>,
    >,
    deadline: Instant,
  ) -> Result<SocketAddr, RequestFailure> {
    loop {
      let remaining = deadline.saturating_duration_since(Instant::now());
      if remaining.is_zero() {
        return Err(RequestFailure::Unprocessed("resolution timed out".into()));
      }
      let wait = std::pin::pin!(self.poll_async(remaining));
      match futures::future::select(&mut receiver, wait).await {
        futures::future::Either::Left((result, _)) => {
          return result.map_err(resolution_failure)?;
        }
        futures::future::Either::Right((ready, _)) => {
          ready.map_err(resolution_failure)?
        }
      }
    }
  }

  pub(super) async fn resolve_address(
    &mut self,
    target: &Url,
    deadline: Instant,
  ) -> Result<SocketAddr, RequestFailure> {
    if target.domain().is_none() {
      return self.resolve_now(target);
    }

    let target = target.clone();
    let has_ipv4 = self.socket_ipv4.is_some();
    let has_ipv6 = self.socket_ipv6.is_some();
    let permit = ResolverPermit::acquire()?;
    let (sender, receiver) = futures::channel::oneshot::channel();
    std::thread::Builder::new()
      .spawn(move || {
        let _permit = permit;
        if !sender.is_canceled() {
          let result = resolve_remote(&target, has_ipv4, has_ipv6);
          let _ = sender.send(result);
        }
      })
      .map_err(resolution_failure)?;

    self.wait_for_address(receiver, deadline).await
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn failed_workers_leave_the_request_unsent() {
    let mut client = Client::new(None).unwrap();
    let (requests, worker) = futures::channel::mpsc::channel(0);
    drop(worker);
    client.poll_requests = Some(requests);
    for is_cancelled in [true, false] {
      let (sender, receiver) = futures::channel::oneshot::channel();
      if is_cancelled {
        drop(sender);
      }
      let deadline = Instant::now() + std::time::Duration::from_secs(1);
      let failure = futures::executor::block_on(
        client.wait_for_address(receiver, deadline),
      );
      assert!(matches!(failure, Err(RequestFailure::Unprocessed(_))));
    }
  }

  #[test]
  fn skips_unusable_addresses() {
    for url in [
      "https://0.0.0.0/",
      "https://[::]/",
      "https://[::ffff:0:0]/",
      "https://127.0.0.1:0/",
    ] {
      assert!(resolve_remote(&Url::parse(url).unwrap(), true, true).is_err());
    }
    let first = "[::1]:443".parse().unwrap();
    let second = "127.0.0.1:443".parse().unwrap();
    assert_eq!(select_address(vec![first, second], true, false), Ok(second));
    assert_eq!(select_address(vec![second, first], false, true), Ok(first));
  }
}
