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

use std::cell::RefCell;
use std::cell::RefMut;
use std::time::Duration;

mod output;
use output::constants::*;
use std::cmp::max;
use std::fs::File;
use std::fs::create_dir_all;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::Instant;

use bytes::Bytes;
use clap::CommandFactory;
use clap::Parser;
use clap::error::ErrorKind;
use log::debug;
use log::error;
use log::info;
use mio::Token;
use rand::Rng;
use rand::seq::SliceRandom;
use rustc_hash::FxHashMap;
use statrs::statistics::Data;
use statrs::statistics::OrderStatistics;
use tquic_mimic_chromium_client::h3::NameValue;
use url::Url;

use tquic_mimic_chromium_client::CertCompressionAlgorithm;
use tquic_mimic_chromium_client::Config;
use tquic_mimic_chromium_client::CongestionControlAlgorithm;
use tquic_mimic_chromium_client::Connection;
use tquic_mimic_chromium_client::Endpoint;
use tquic_mimic_chromium_client::MultipathAlgorithm;
use tquic_mimic_chromium_client::PacketInfo;
use tquic_mimic_chromium_client::TlsConfig;
use tquic_mimic_chromium_client::TransportHandler;
use tquic_mimic_chromium_client::client::check_response_field;
use tquic_mimic_chromium_client::connection::ConnectionStats;
use tquic_mimic_chromium_client::error::Error;
use tquic_mimic_chromium_client::h3::Header;
use tquic_mimic_chromium_client::h3::Http3Config;
use tquic_mimic_chromium_client::h3::connection::Http3Connection;
use tquic_tools::ApplicationProto;
use tquic_tools::CertCompressionAlgorithmArg;
use tquic_tools::QuicSocket;
use tquic_tools::Result;
use tquic_tools::decode_http_body_to_string;

#[cfg(unix)]
#[global_allocator]
static GLOBAL: jemallocator::Jemalloc = jemallocator::Jemalloc;

#[derive(Parser, Debug, Clone)]
#[clap(name = "client", version=env!("CARGO_PKG_VERSION"))]
pub struct ClientOpt {
  /// Server's address.
  #[clap(short, long, value_name = "ADDR")]
  pub connect_to: Option<SocketAddr>,

  /// Optional local IP addresses for client. e.g 192.168.1.10,192.168.2.20
  #[clap(long, value_delimiter = ',', value_name = "ADDR")]
  pub local_addresses: Vec<IpAddr>,

  /// Request URLs. The host of the first url is used as TLS SNI.
  #[clap(value_delimiter = ' ')]
  pub urls: Vec<Url>,

  /// Number of threads.
  #[clap(
    short,
    long,
    default_value = "1",
    value_name = "NUM",
    help_heading = "Concurrency"
  )]
  pub threads: u32,

  /// Number of concurrent connections per thread.
  #[clap(
    long,
    default_value = "1",
    value_name = "NUM",
    help_heading = "Concurrency"
  )]
  pub max_concurrent_conns: u32,

  /// Number of concurrent requests per connection.
  #[clap(
    long,
    default_value = "100",
    value_name = "NUM",
    help_heading = "Concurrency"
  )]
  pub max_concurrent_requests: u64,

  /// Number of max requests per connection before re-establishment. "0" means infinity mode.
  #[clap(
    long,
    default_value = "1",
    value_name = "NUM",
    help_heading = "Concurrency"
  )]
  pub max_requests_per_conn: u64,

  /// Total number of requests to send per thread. "0" means infinity mode.
  /// Values below number of urls will be considered as number of urls.
  #[clap(
    long,
    default_value = "1",
    value_name = "NUM",
    help_heading = "Concurrency"
  )]
  pub total_requests_per_thread: u64,

  /// Benchmarking duration in seconds. "0" means infinity mode.
  /// Client will exit upon reaching the total_requests_per_thread or duration limit.
  #[clap(
    short,
    long,
    default_value = "0",
    value_name = "TIME",
    help_heading = "Concurrency"
  )]
  pub duration: u64,

  /// ALPN, separated by ",".
  #[clap(
    short,
    long,
    value_delimiter = ',',
    default_value = "h3",
    value_name = "STR",
    help_heading = "Protocol"
  )]
  pub alpn: Vec<ApplicationProto>,

  /// File used for session resumption.
  #[clap(short, long, value_name = "FILE", help_heading = "Protocol")]
  pub session_file: Option<String>,

  /// Enable early data.
  #[clap(short, long, default_value = "true", action = clap::ArgAction::Set, num_args = 0..=1, require_equals = true, default_missing_value = "true", help_heading = "Protocol")]
  pub enable_early_data: bool,

  /// Enable certificate compression.
  #[clap(
    long,
    value_name = "STR",
    default_value = "brotli",
    help_heading = "Protocol"
  )]
  pub certificate_compression: Vec<CertCompressionAlgorithmArg>,

  /// Disable stateless reset.
  #[clap(long, help_heading = "Protocol")]
  pub disable_stateless_reset: bool,

  /// Congestion control algorithm.
  #[clap(long, default_value = "BBR", help_heading = "Protocol")]
  pub congestion_control_algor: CongestionControlAlgorithm,

  /// Initial congestion window in packets.
  #[clap(
    long,
    default_value = "32",
    value_name = "NUM",
    help_heading = "Protocol"
  )]
  pub initial_congestion_window: u64,

  /// Minimum congestion window in packets.
  #[clap(
    long,
    default_value = "4",
    value_name = "NUM",
    help_heading = "Protocol"
  )]
  pub min_congestion_window: u64,

  /// Enable multipath transport.
  #[clap(long, help_heading = "Protocol")]
  pub enable_multipath: bool,

  /// Multipath scheduling algorithm.
  #[clap(long, default_value = "MINRTT", help_heading = "Protocol")]
  pub multipath_algor: MultipathAlgorithm,

  /// Set active_connection_id_limit transport parameter. Values lower than 2 will be ignored.
  #[clap(
    long,
    default_value = "2",
    value_name = "NUM",
    help_heading = "Protocol"
  )]
  pub active_cid_limit: u64,

  /// Set max_udp_payload_size transport parameter.
  #[clap(
    long,
    default_value = "1472",
    value_name = "NUM",
    help_heading = "Protocol"
  )]
  pub recv_udp_payload_size: u16,

  /// Set the maximum outgoing UDP payload size.
  #[clap(
    long,
    default_value = "1250",
    value_name = "NUM",
    help_heading = "Protocol"
  )]
  pub send_udp_payload_size: usize,

  /// Handshake timeout in milliseconds.
  #[clap(
    long,
    default_value = "10000",
    value_name = "TIME",
    help_heading = "Protocol"
  )]
  pub handshake_timeout: u64,

  /// Connection idle timeout in milliseconds.
  #[clap(
    long,
    default_value = "30000",
    value_name = "TIME",
    help_heading = "Protocol"
  )]
  pub idle_timeout: u64,

  /// Initial RTT in milliseconds.
  #[clap(
    long,
    default_value = "333",
    value_name = "TIME",
    help_heading = "Protocol"
  )]
  pub initial_rtt: u64,

  /// Linear factor for calculating the probe timeout.
  #[clap(
    long,
    default_value = "10",
    value_name = "NUM",
    help_heading = "Protocol"
  )]
  pub pto_linear_factor: u64,

  /// Upper limit of probe timeout in milliseconds.
  #[clap(
    long,
    default_value = "10000",
    value_name = "TIME",
    help_heading = "Protocol"
  )]
  pub max_pto: u64,

  /// Length of connection id in bytes.
  #[clap(
    long,
    default_value = "8",
    value_name = "NUM",
    help_heading = "Protocol"
  )]
  pub cid_len: usize,

  /// Print HTTP status, header names with redacted values and up to 100 escaped body characters.
  #[clap(short, long, help_heading = "Output")]
  pub print_res: bool,

  /// Dump response body into the given directory.
  /// If the specified directory does not exist, a new directory will be created.
  #[clap(long, value_name = "DIR", help_heading = "Output")]
  pub dump_dir: Option<String>,

  /// Log level, support OFF/ERROR/WARN/INFO/DEBUG/TRACE.
  /// Defaults to DEBUG in debug builds, INFO in release builds.
  #[clap(long, value_name = "STR", help_heading = "Output")]
  pub log_level: Option<log::LevelFilter>,

  /// Log file path. If no file is specified, logs will be written to `stderr`.
  #[clap(long, value_name = "FILE", help_heading = "Output")]
  pub log_file: Option<String>,

  /// Save TLS key log into the given file.
  #[clap(short, long, value_name = "FILE", help_heading = "Output")]
  pub keylog_file: Option<String>,

  /// Save qlog file with a unique name into the given directory.
  #[clap(long, value_name = "DIR", help_heading = "Output")]
  pub qlog_dir: Option<String>,

  /// Client will exit if consecutive failures reach the threshold.
  #[clap(
    long,
    default_value = "10",
    value_name = "NUM",
    help_heading = "Misc"
  )]
  pub connection_failure_threshold: u64,

  /// Batch size for sending packets.
  #[clap(long, default_value = "1", value_name = "NUM", help_heading = "Misc")]
  pub send_batch_size: usize,

  /// Disable encryption on 1-RTT packets.
  #[clap(long, help_heading = "Misc")]
  pub disable_encryption: bool,

  /// Number of max samples per thread used for request time statistics.
  #[clap(
    long,
    default_value = "100000",
    value_name = "NUM",
    help_heading = "Misc",
    help = "Maximum percentile samples per worker and in the merged result"
  )]
  pub max_sample: usize,

  /// The range of the request, like "0-1023".
  #[clap(long, value_name = "RANGE", help_heading = "Protocol")]
  pub range: Option<String>,

  #[clap(
    long = "identity-encoding",
    help_heading = "Protocol",
    help = "Request an uncompressed HTTP/3 response"
  )]
  pub is_identity_encoding_requested: bool,
}

/// Multi-threads QUIC client.
struct Client {
  /// Client option.
  option: ClientOpt,

  /// Context shared between threads.
  context: Arc<Mutex<ClientContext>>,

  /// Client start time.
  start_time: Instant,

  /// If terminated by system signal.
  terminated: Arc<AtomicBool>,
}

impl Client {
  /// Create a new multi-threads client.
  pub fn new(option: ClientOpt) -> Result<Self> {
    let client_ctx = Arc::new(Mutex::new(ClientContext {
      keylog: option
        .keylog_file
        .as_deref()
        .map(Path::new)
        .map(output::create_private)
        .transpose()?,
      session: output::read_session(&option)?,
      ..Default::default()
    }));
    let terminated = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(
      signal_hook::consts::SIGINT,
      Arc::clone(&terminated),
    )?;

    Ok(Self {
      option,
      context: client_ctx,
      start_time: Instant::now(),
      terminated,
    })
  }

  /// Start the client.
  pub fn start(&mut self) -> Result<()> {
    self.start_time = Instant::now();
    let mut threads = vec![];
    let mut failure = None;
    for _ in 0..self.option.threads {
      let client_opt = self.option.clone();
      let client_ctx = self.context.clone();
      let terminated = self.terminated.clone();
      let thread = thread::Builder::new().spawn(move || {
        let result = std::panic::catch_unwind(|| {
          Worker::new(client_opt, client_ctx, terminated.clone())
            .and_then(|mut worker| worker.start())
            .map_err(|error| error.to_string())
        })
        .unwrap_or_else(|_| Err("worker panicked".into()));
        if result.is_err() {
          terminated.store(true, Ordering::Release);
        }
        result
      });
      match thread {
        Ok(thread) => threads.push(thread),
        Err(error) => {
          self.terminated.store(true, Ordering::Release);
          failure = Some(error.to_string());
          break;
        }
      }
    }

    for thread in threads {
      if let Err(error) = thread
        .join()
        .unwrap_or_else(|_| Err("worker panicked".into()))
      {
        failure.get_or_insert(error);
        self.terminated.store(true, Ordering::Relaxed);
      }
    }
    let summary = self.finish();
    if let Some(error) = failure {
      return Err(error.into());
    }
    summary
  }

  fn finish(&self) -> Result<()> {
    // Print stats.
    self.stats();

    // Write session resumption file.
    let context = self
      .context
      .lock()
      .unwrap_or_else(|error| error.into_inner());
    if let Some(session) = &context.session {
      output::write_session(&self.option, session)?;
    }
    Ok(())
  }

  fn stats(&self) {
    let context = self
      .context
      .lock()
      .unwrap_or_else(|error| error.into_inner());
    let duration = context
      .end_time
      .unwrap_or_else(Instant::now)
      .duration_since(self.start_time);

    // TODO: support more statistical items.
    println!();
    println!(
      "finished in {:?}, {:.2} req/s",
      duration,
      context.request_success as f64 / duration.as_secs_f64().max(1e-9)
    );
    println!(
      "conns: total {}, finish {}, success {}, failure {}, cancelled {}",
      context.conn_total,
      context.conn_finish,
      context.conn_finish_success,
      context.conn_finish_failed,
      context.conn_finish_cancelled,
    );
    println!(
      "requests: sent {}, finish {}, success {}, failure {}, cancelled {}",
      context.request_sent,
      context.request_done,
      context.request_success,
      context.request_done - context.request_success,
      context.request_cancelled,
    );

    let timings = &context.timings;
    if !timings.samples.is_empty() {
      let mut s = Data::new(timings.samples.clone());
      println!("time for request(µs):");
      println!(
        "\tmin: {:.2}, max: {:.2}, mean: {:.2}, sd: {:.2}",
        timings.min,
        timings.max,
        timings.mean,
        timings.standard_deviation(),
      );
      println!(
        "\tmedian: {:.2}, p80: {:.2}, p90: {:.2}, p99: {:.2}",
        s.median(),
        s.percentile(80),
        s.percentile(90),
        s.percentile(99),
      );
    }

    println!(
      "recv pkts: {}, sent pkts: {}, lost pkts: {}",
      context.conn_stats.recv_count,
      context.conn_stats.sent_count,
      context.conn_stats.lost_count
    );
    println!(
      "recv bytes: {}, sent bytes: {}, lost bytes: {}",
      context.conn_stats.recv_bytes,
      context.conn_stats.sent_bytes,
      context.conn_stats.lost_bytes
    );
    println!();
  }
}

#[derive(Default)]
struct RequestTimings {
  count: u64,
  min: f64,
  max: f64,
  mean: f64,
  squared_deviations: f64,
  samples: Vec<f64>,
}

impl RequestTimings {
  fn record(&mut self, value: f64, limit: usize) {
    if limit == 0 {
      return;
    }
    self.count += 1;
    self.min = if self.count == 1 {
      value
    } else {
      self.min.min(value)
    };
    self.max = self.max.max(value);
    let difference = value - self.mean;
    self.mean += difference / self.count as f64;
    self.squared_deviations += difference * (value - self.mean);
    if self.samples.len() < limit {
      self.samples.push(value);
    } else {
      let index = rand::rng().random_range(0..self.count);
      if index < limit as u64 {
        self.samples[index as usize] = value;
      }
    }
  }

  fn merge(&mut self, mut worker: Self, limit: usize) {
    if worker.count == 0 {
      return;
    }
    if self.count == 0 {
      *self = worker;
      return;
    }
    let total = self.count + worker.count;
    let difference = worker.mean - self.mean;
    let fraction = worker.count as f64 / total as f64;
    self.mean += difference * fraction;
    self.squared_deviations += worker.squared_deviations
      + difference * difference * self.count as f64 * fraction;
    self.min = self.min.min(worker.min);
    self.max = self.max.max(worker.max);
    self.count = total;
    if total > limit as u64 {
      let mut random = rand::rng();
      let mut incoming = 0;
      for index in 0..limit as u64 {
        if random.random_range(0..total - index) < worker.count - incoming {
          incoming += 1;
        }
      }
      self.samples.shuffle(&mut random);
      self.samples.truncate(limit - incoming as usize);
      worker.samples.shuffle(&mut random);
      worker.samples.truncate(incoming as usize);
    }
    self.samples.append(&mut worker.samples);
  }

  fn standard_deviation(&self) -> f64 {
    (self.squared_deviations / self.count.saturating_sub(1).max(1) as f64)
      .sqrt()
  }
}

/// Context used for single thread client.
#[derive(Default)]
struct ClientContext {
  keylog: Option<File>,
  session: Option<Vec<u8>>,
  request_sent: u64,
  request_done: u64,
  request_success: u64,
  request_cancelled: u64,
  timings: RequestTimings,
  conn_total: u64,
  conn_handshake_success: u64,
  conn_finish: u64,
  conn_finish_success: u64,
  conn_finish_failed: u64,
  conn_finish_cancelled: u64,
  end_time: Option<Instant>,
  conn_stats: ConnectionStats,
}

fn update_conn_stats(total: &mut ConnectionStats, one: &ConnectionStats) {
  total.recv_count += one.recv_count;
  total.sent_count += one.sent_count;
  total.lost_count += one.lost_count;
  total.recv_bytes += one.recv_bytes;
  total.sent_bytes += one.sent_bytes;
  total.lost_bytes += one.lost_bytes;
}

/// Client worker with single thread.
struct Worker {
  /// Client option.
  option: ClientOpt,

  /// QUIC endpoint.
  endpoint: Endpoint,

  /// Event poll.
  poll: mio::Poll,

  /// Remote socket address.
  remote: SocketAddr,

  /// Socket connecting to server.
  sock: Rc<QuicSocket>,

  /// Worker context.
  worker_ctx: Rc<RefCell<WorkerContext>>,

  /// Context shared between workers.
  client_ctx: Arc<Mutex<ClientContext>>,

  /// Request senders.
  senders: Rc<RefCell<FxHashMap<u64, RequestSender>>>,

  /// Packet read buffer.
  recv_buf: Vec<u8>,

  /// Worker start time.
  start_time: Instant,

  /// Worker end time.
  end_time: Option<Instant>,

  /// If terminated by system signal.
  terminated: Arc<AtomicBool>,
}

impl Worker {
  /// Create a new single thread client.
  pub fn new(
    option: ClientOpt,
    client_ctx: Arc<Mutex<ClientContext>>,
    terminated: Arc<AtomicBool>,
  ) -> Result<Self> {
    let mut config = Config::new()?;
    config.enable_stateless_reset(!option.disable_stateless_reset);
    config.set_max_handshake_timeout(option.handshake_timeout);
    config.set_max_idle_timeout(option.idle_timeout);
    config.set_initial_rtt(option.initial_rtt);
    config.set_pto_linear_factor(option.pto_linear_factor);
    config.set_max_pto(option.max_pto);
    config.set_max_concurrent_conns(option.max_concurrent_conns);
    config.set_cid_len(option.cid_len);
    config.set_omit_client_initial_scid(option.cid_len == 0);
    config.set_send_batch_size(option.send_batch_size);
    config.set_recv_udp_payload_size(option.recv_udp_payload_size);
    config.set_send_udp_payload_size(option.send_udp_payload_size);
    config.set_congestion_control_algorithm(option.congestion_control_algor);
    config.set_initial_congestion_window(option.initial_congestion_window);
    config.set_min_congestion_window(option.min_congestion_window);
    config.enable_multipath(option.enable_multipath);
    config.set_multipath_algorithm(option.multipath_algor);
    config.set_active_connection_id_limit(option.active_cid_limit);
    config.enable_encryption(!option.disable_encryption);
    let mut tls_config = TlsConfig::new_client_config(
      ApplicationProto::convert_to_vec(&option.alpn),
      option.enable_early_data,
    )?;

    // Configure certificate compression if specified
    if !option.certificate_compression.is_empty() {
      let compression_algorithms: Vec<CertCompressionAlgorithm> = option
        .certificate_compression
        .iter()
        .map(|&arg| arg.into())
        .collect();

      tls_config.enable_certificate_compression(compression_algorithms)?;
      let algorithm_names: Vec<String> = option
        .certificate_compression
        .iter()
        .map(|arg| format!("{:?}", arg).to_lowercase())
        .collect();
      info!(
        "Enabled certificate compression: {}",
        algorithm_names.join(", ")
      );
    }

    config.set_tls_config(tls_config);

    let poll = mio::Poll::new()?;
    let registry = poll.registry();
    let mut context = client_ctx
      .lock()
      .map_err(|_| "client context unavailable")?;
    let worker_ctx = Rc::new(RefCell::new(WorkerContext::new(
      &mut context,
      option.max_sample,
    )));
    let keylog = context.keylog.as_ref().map(File::try_clone).transpose()?;
    drop(context);
    let senders = Rc::new(RefCell::new(FxHashMap::default()));

    // Use unspecified local addr or the given local addr
    let remote = option.connect_to.unwrap();
    let local = if !option.local_addresses.is_empty() {
      SocketAddr::new(option.local_addresses[0], 0)
    } else {
      match remote.is_ipv4() {
        true => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        false => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
      }
    };
    let mut sock = QuicSocket::new(&local, registry)?;

    let mut assigned_addrs = Vec::new();
    assigned_addrs.push(sock.local_addr());
    if let Some(addrs) = option.local_addresses.get(1..) {
      for local in addrs {
        let addr = sock.add(&SocketAddr::new(*local, 0), registry)?;
        assigned_addrs.push(addr);
      }
    }
    let sock = Rc::new(sock);

    let handlers = WorkerHandler::new(
      keylog,
      &option,
      &assigned_addrs,
      worker_ctx.clone(),
      senders.clone(),
    );

    Ok(Worker {
      option,
      endpoint: Endpoint::new(
        Box::new(config),
        Box::new(handlers),
        sock.clone(),
      ),
      poll,
      remote,
      sock,
      worker_ctx,
      client_ctx,
      senders,
      recv_buf: vec![0u8; MAXIMUM_BUFFER_SIZE],
      start_time: Instant::now(),
      end_time: None,
      terminated,
    })
  }

  /// Start the worker.
  pub fn start(&mut self) -> Result<()> {
    let result = self.run();
    if result.is_err() {
      self.worker_ctx.borrow_mut().is_stopping = true;
      self.endpoint.close(true);
    }
    self.finish();
    result
  }

  fn run(&mut self) -> Result<()> {
    debug!("worker start, endpoint({:?})", self.endpoint.trace_id());

    self.start_time = Instant::now();
    let mut events = mio::Events::with_capacity(1024);
    let mut readable = std::collections::HashSet::new();
    loop {
      if self.process()? {
        debug!("worker tasks finished, exit");
        break;
      }

      let mut timeout = self
        .endpoint
        .timeout()
        .unwrap_or(Duration::from_secs(1))
        .min(Duration::from_secs(1));
      if self.option.duration > 0 && self.end_time.is_none() {
        timeout = timeout.min(
          Duration::from_secs(self.option.duration)
            .saturating_sub(self.start_time.elapsed()),
        );
      }
      if let Some(end) = self.end_time {
        timeout = timeout.min(SHUTDOWN_TIMEOUT.saturating_sub(end.elapsed()));
      }
      if !readable.is_empty() {
        timeout = Duration::ZERO;
      }
      if let Err(error) = self.poll.poll(&mut events, Some(timeout))
        && error.kind() != std::io::ErrorKind::Interrupted
      {
        return Err(error.into());
      }

      // Process IO events
      for event in events.iter() {
        if event.is_readable() {
          readable.insert(event.token());
        }
      }

      for token in std::mem::take(&mut readable) {
        if self.process_read_event(token)? {
          readable.insert(token);
        }
      }

      // Process timeout events.
      // Note: Since `poll()` doesn't clearly tell if there was a timeout when it returns,
      // it is up to the endpoint to check for a timeout and deal with it.
      self.endpoint.on_timeout(Instant::now());
    }

    let mut context = self.worker_ctx.borrow_mut();
    if let Some(error) = context.failure.take() {
      return Err(error.into());
    }
    if context.request_done > context.request_success {
      return Err("one or more requests failed".into());
    }
    Ok(())
  }

  fn check_exit(&self) -> bool {
    if self.terminated.load(Ordering::Relaxed) {
      info!(
        "worker terminated by system signal and waiting for tasks to finish."
      );
      return true;
    }

    let worker_ctx = self.worker_ctx.borrow();
    debug!("worker concurrent conns {}", worker_ctx.connections.len());

    if worker_ctx.is_stopping || worker_ctx.failure.is_some() {
      return true;
    }
    if (self.option.duration > 0
      && (Instant::now() - self.start_time).as_secs() >= self.option.duration)
      || (self.option.total_requests_per_thread > 0
        && worker_ctx.request_done >= self.option.total_requests_per_thread)
    {
      debug!(
        "worker should exit, concurrent conns {}, request sent {}, request done {}",
        worker_ctx.connections.len(),
        worker_ctx.request_sent,
        worker_ctx.request_done,
      );
      return true;
    }

    false
  }

  fn process(&mut self) -> Result<bool> {
    // Process connections.
    if self.check_exit() {
      self.worker_ctx.borrow_mut().is_stopping = true;
    }
    self.endpoint.process_connections()?;

    // Check exit.
    if self.check_exit() {
      self.worker_ctx.borrow_mut().is_stopping = true;
      // Close endpoint.
      self.endpoint.close(false);

      // Close connections.
      let indices = self.worker_ctx.borrow().connections.clone();
      for index in &indices {
        if self.worker_ctx.borrow().failure.is_none()
          && self
            .senders
            .borrow()
            .get(index)
            .is_some_and(|sender| sender.concurrent_requests > 0)
        {
          continue;
        }
        if let Some(conn) = self.endpoint.conn_get_mut(*index) {
          let _ = conn.close(true, 0x00, b"ok");
        }
      }

      // Update worker end time.
      if self.end_time.is_none() {
        debug!("worker stopping, waiting for active requests and connections.");
        self.end_time = Some(Instant::now());
      }

      if indices.is_empty() {
        // All connections are closed.
        return Ok(true);
      }

      if self
        .end_time
        .is_some_and(|end| end.elapsed() >= SHUTDOWN_TIMEOUT)
      {
        self.worker_ctx.borrow_mut().is_cancelling = true;
        self.endpoint.close(true);
        return Ok(true);
      }
      return Ok(false);
    }

    // Check and create new connections.
    self.create_new_conns()?;

    // Try to send requests.
    self.try_send_requests();

    Ok(false)
  }

  fn create_new_conns(&mut self) -> Result<()> {
    let mut waiting = if self.option.total_requests_per_thread > 0
      && self.worker_ctx.borrow().connections.len()
        < self.option.max_concurrent_conns as usize
    {
      let senders = self.senders.borrow();
      self
        .worker_ctx
        .borrow()
        .connections
        .iter()
        .filter(|index| {
          senders
            .get(*index)
            .is_none_or(|sender| sender.request_sent == 0)
        })
        .count() as u64
    } else {
      0
    };
    loop {
      let worker_ctx = self.worker_ctx.borrow();
      if worker_ctx.connections.len()
        >= self.option.max_concurrent_conns as usize
        || !worker_ctx.check_request_available(&self.option)
        || (self.option.total_requests_per_thread > 0
          && self
            .option
            .total_requests_per_thread
            .saturating_sub(worker_ctx.request_sent)
            <= waiting)
      {
        break;
      }
      drop(worker_ctx);
      let session = self.worker_ctx.borrow_mut().session.take();
      match self.endpoint.connect(
        self.sock.local_addr(),
        self.remote,
        self.option.urls[0]
          .host_str()
          .map(|host| host.trim_matches(['[', ']'])),
        session.as_deref(),
        None,
        None,
      ) {
        Ok(index) => {
          let mut worker_ctx = self.worker_ctx.borrow_mut();
          worker_ctx.connections.insert(index);
          worker_ctx.conn_total += 1;
          waiting += 1;
        }
        Err(e) => {
          return Err(format!("connect error: {:?}", e).into());
        }
      };
    }

    Ok(())
  }

  fn try_send_requests(&mut self) {
    let mut senders = self.senders.borrow_mut();
    for (index, sender) in senders.iter_mut() {
      if let Some(conn) = self.endpoint.conn_get_mut(*index) {
        sender.send_requests(conn);
      }
    }
  }

  fn process_read_event(&mut self, token: Token) -> Result<bool> {
    for _ in 0..READ_BATCH_LIMIT {
      // Read datagram from the socket.
      // TODO: support recvmmsg
      let (len, local, remote, ecn_codepoint) =
        match self.sock.recv_from(&mut self.recv_buf, token) {
          Ok(v) => v,
          Err(e) => {
            if e.kind() == std::io::ErrorKind::WouldBlock {
              debug!("socket recv would block");
              return Ok(false);
            }
            if e.kind() == std::io::ErrorKind::InvalidData {
              continue;
            }
            return Err(format!("socket recv error: {:?}", e).into());
          }
        };
      debug!("socket recv {} bytes from {:?}", len, remote);

      let pkt_buf = &mut self.recv_buf[..len];
      let pkt_info = PacketInfo {
        src: remote,
        dst: local,
        time: Instant::now(),
        ecn_codepoint,
      };

      // Process the incoming packet.
      match self.endpoint.recv(pkt_buf, &pkt_info) {
        Ok(_) => {}
        Err(e) => {
          error!("recv failed: {:?}", e);
          continue;
        }
      };
    }

    Ok(true)
  }

  fn finish(&mut self) {
    debug!("worker finished in {:?}", Instant::now() - self.start_time);

    let mut worker_ctx = self.worker_ctx.borrow_mut();
    let mut client_ctx = self.client_ctx.lock().unwrap();
    if worker_ctx.has_new_session
      && let Some(session) = worker_ctx.session.take()
    {
      client_ctx.session = Some(session);
    }
    client_ctx.request_sent += worker_ctx.request_sent;
    client_ctx.request_done += worker_ctx.request_done;
    client_ctx.request_success += worker_ctx.request_success;
    client_ctx.request_cancelled += worker_ctx.request_cancelled;
    client_ctx.conn_total += worker_ctx.conn_total;
    client_ctx.conn_handshake_success += worker_ctx.conn_handshake_success;
    client_ctx.conn_finish += worker_ctx.conn_finish;
    client_ctx.conn_finish_success += worker_ctx.conn_finish_success;
    client_ctx.conn_finish_failed += worker_ctx.conn_finish_failed;
    client_ctx.conn_finish_cancelled += worker_ctx.conn_finish_cancelled;
    let limit = worker_ctx.max_sample;
    client_ctx
      .timings
      .merge(std::mem::take(&mut worker_ctx.timings), limit);
    client_ctx.end_time = client_ctx
      .end_time
      .max(self.end_time)
      .max(worker_ctx.last_success);
    update_conn_stats(&mut client_ctx.conn_stats, &worker_ctx.conn_stats);
  }
}

/// Context used for single thread worker.
#[derive(Default)]
struct WorkerContext {
  /// Current index of URLs.
  next_url_index: usize,
  session: Option<Vec<u8>>,
  request_sent: u64,
  request_done: u64,
  request_success: u64,
  request_cancelled: u64,
  last_success: Option<Instant>,
  max_sample: usize,
  timings: RequestTimings,
  conn_total: u64,
  conn_handshake_success: u64,
  conn_finish: u64,
  conn_finish_success: u64,
  conn_finish_failed: u64,
  conn_finish_cancelled: u64,
  connections: std::collections::HashSet<u64>,
  conn_stats: ConnectionStats,
  consecutive_failures: u64,
  is_stopping: bool,
  is_cancelling: bool,
  has_new_session: bool,
  failure: Option<String>,
}

impl WorkerContext {
  fn new(context: &mut ClientContext, max_sample: usize) -> Self {
    Self {
      max_sample,
      session: context.session.take(),
      ..Default::default()
    }
  }

  fn record_connection_failure(&mut self, threshold: u64) {
    self.conn_finish_failed += 1;
    if self.is_stopping {
      return;
    }
    self.consecutive_failures = self.consecutive_failures.saturating_add(1);
    if self.consecutive_failures >= threshold && self.failure.is_none() {
      self.failure = Some("connection failure threshold reached".into());
    }
  }

  fn record_unfinished(&mut self, count: u64) {
    if self.is_cancelling {
      self.request_cancelled += count;
    } else {
      self.request_done += count;
    }
  }

  fn record_request(&mut self, url_count: usize) {
    self.request_sent += 1;
    self.next_url_index = (self.next_url_index + 1) % url_count;
  }

  fn check_request_available(&self, option: &ClientOpt) -> bool {
    !self.is_stopping
      && self.failure.is_none()
      && (option.total_requests_per_thread == 0
        || self.request_sent < option.total_requests_per_thread)
  }
}
struct Request {
  line: Bytes,          // Used in http/0.9.
  headers: Vec<Header>, // Used in h3.
  response_writer: Option<output::ResponseWriter>,
  start_time: Option<Instant>,
  response_content_encoding: Option<Vec<u8>>,
  response_buffer: Vec<u8>,
  has_pending_headers: bool,
  has_final_headers: bool,
  expected_body_length: Option<u64>,
  received_body_length: u64,
  is_preview_truncated: bool,
}

impl Request {
  /// Make a response body writer.
  /// Each response has a unique file name.
  fn make_response_writer(
    directory: &str,
    connection: u64,
    stream: u64,
  ) -> std::io::Result<output::ResponseWriter> {
    output::ResponseWriter::new(directory, connection, stream)
  }

  fn check_and_receive_headers(&mut self, headers: &[Header]) -> bool {
    if self.has_final_headers {
      return !headers.iter().any(|field| {
        !check_response_field(field) || field.name() == b"content-length"
      });
    }
    let Some((status, fields)) = headers.split_first() else {
      return false;
    };
    if status.name() != b":status"
      || !matches!(status.value(), [b'1'..=b'5', b'0'..=b'9', b'0'..=b'9'])
      || status.value() == b"101"
      || !fields.iter().all(check_response_field)
    {
      return false;
    }
    let mut length = None;
    for field in fields
      .iter()
      .filter(|field| field.name() == b"content-length")
    {
      if status.value()[0] == b'1'
        || status.value() == b"204"
        || !field.value().iter().all(u8::is_ascii_digit)
      {
        return false;
      }
      let Some(value) = std::str::from_utf8(field.value())
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
      else {
        return false;
      };
      if length.is_some_and(|previous| previous != value)
        || (status.value() == b"205" && value != 0)
      {
        return false;
      }
      length = Some(value);
    }
    if status.value()[0] == b'1' {
      return true;
    }
    self.has_final_headers = true;
    if matches!(status.value(), b"204" | b"205" | b"304") {
      self.expected_body_length = Some(0);
      return true;
    }
    self.expected_body_length = length;
    for field in headers
      .iter()
      .filter(|field| field.name() == b"content-encoding")
    {
      let encodings =
        self.response_content_encoding.get_or_insert_with(Vec::new);
      if !encodings.is_empty() {
        encodings.push(b',');
      }
      encodings.extend_from_slice(field.value());
    }
    true
  }

  fn check_response_complete(&self) -> bool {
    self.has_final_headers
      && self
        .expected_body_length
        .is_none_or(|length| length == self.received_body_length)
  }

  fn capture_preview(&mut self, chunk: &[u8]) {
    let available =
      MAXIMUM_BUFFER_SIZE.saturating_sub(self.response_buffer.len());
    self.is_preview_truncated |= chunk.len() > available;
    self
      .response_buffer
      .extend_from_slice(&chunk[..chunk.len().min(available)]);
  }

  fn preview(&self) -> String {
    if self.is_preview_truncated {
      return "[response exceeds preview limit]".into();
    }
    match decode_http_body_to_string(
      &self.response_buffer,
      self.response_content_encoding.as_deref(),
    ) {
      Ok(text) => text
        .chars()
        .take(MAXIMUM_PREVIEW_CHARACTERS)
        .flat_map(char::escape_debug)
        .collect(),
      Err(_) => "[response could not be decoded]".into(),
    }
  }

  fn write_response(
    &mut self,
    data: &[u8],
    is_finished: bool,
  ) -> std::io::Result<()> {
    if let Some(writer) = &mut self.response_writer {
      writer.write(data)?;
    }
    if is_finished && let Some(writer) = self.response_writer.take() {
      writer.finish()?;
    }
    Ok(())
  }

  fn write_line(
    &mut self,
    connection: &mut Connection,
    stream_id: u64,
  ) -> Result<()> {
    match connection.stream_write(stream_id, self.line.clone(), true) {
      Ok(written) => self.line = self.line.slice(written..),
      Err(Error::Done) => {}
      Err(error) => return Err(error.into()),
    }
    if !self.line.is_empty() {
      connection.stream_want_write(stream_id, true)?;
    }
    Ok(())
  }
  // TODO: support custom headers.
  fn new(
    method: &str,
    url: &Url,
    body: &Option<Vec<u8>>,
    range: &Option<String>,
    is_identity_encoding_requested: bool,
  ) -> Self {
    let path = &url[url::Position::BeforePath..url::Position::AfterQuery];
    let authority = match url.port() {
      Some(port) => format!("{}:{}", url.host_str().unwrap(), port),
      None => url.host_str().unwrap().to_string(),
    };

    let encoding: &[u8] = if is_identity_encoding_requested {
      b"identity"
    } else {
      b"gzip, deflate, br, zstd"
    };
    let mut headers = vec![
            Header::new(b":authority", authority.as_bytes()),
            Header::new(b":method", method.as_bytes()),
            Header::new(b":path", path.as_bytes()),
            Header::new(b":scheme", url.scheme().as_bytes()),
            Header::new(b"accept", b"*/*"),
            Header::new(b"accept-encoding", encoding),
            Header::new(b"accept-language", b"ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7"),
            Header::new(b"cache-control", b"no-cache"),
            Header::new(b"pragma", b"no-cache"),
            Header::new(b"priority", b"u=0, i"),
            Header::new(b"sec-ch-ua", b"\"Google Chrome\";v=\"141\", \"Not?A_Brand\";v=\"8\", \"Chromium\";v=\"141\""),
            Header::new(b"sec-ch-ua-arch", b"\"x86\""),
            Header::new(b"sec-ch-ua-bitness", b"\"64\""),
            Header::new(b"sec-ch-ua-full-version", b"\"141.0.7390.108\""),
            Header::new(b"sec-ch-ua-full-version-list", b"Google Chrome;v=\"141.0.7390.108\", Not?A_Brand;v=\"8.0.0.0\", Chromium;v=\"141.0.7390.108\""),
            Header::new(b"sec-ch-ua-mobile", b"?0"),
            Header::new(b"sec-ch-ua-model", b"\"\""),
            Header::new(b"sec-ch-ua-platform", b"\"Windows\""),
            Header::new(b"sec-ch-ua-platform-version", b"\"19.0.0\""),
            Header::new(b"sec-fetch-dest", b"document"),
            Header::new(b"sec-fetch-mode", b"navigate"),
            Header::new(b"sec-fetch-site", b"same-origin"),
            Header::new(b"sec-fetch-user", b"?1"),
            Header::new(b"upgrade-insecure-requests", b"1"),
            Header::new(b"user-agent", b"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"),
        ];
    if let Some(range_val) = range {
      headers.push(Header::new(
        b"range",
        format!("bytes={}", range_val).as_bytes(),
      ));
    }
    if let Some(body) = body {
      headers.push(Header::new(
        b"content-length",
        body.len().to_string().as_bytes(),
      ));
    }

    Self {
      line: Bytes::from(format!("GET {path}\r\n")),
      headers,
      response_writer: None,
      start_time: None,
      response_content_encoding: None,
      response_buffer: Vec::new(),
      has_pending_headers: false,
      has_final_headers: false,
      expected_body_length: None,
      received_body_length: 0,
      is_preview_truncated: false,
    }
  }
}

/// Used for sending http/0.9 or h3 requests. One connection has only one request sender.
struct RequestSender {
  /// Sender option.
  option: ClientOpt,

  /// Concurrent requests of this sender.
  concurrent_requests: u64,

  /// Requests already sent of this sender.
  request_sent: u64,

  request_success: u64,

  /// Requests already done of this sender.
  request_done: u64,

  /// Read buffer.
  buf: Vec<u8>,

  /// Mapping stream id to request.
  streams: FxHashMap<u64, Request>,

  /// Worker context.
  worker_ctx: Rc<RefCell<WorkerContext>>,

  /// Application protocol, http/0.9 or h3.
  app_proto: ApplicationProto,

  /// Next available stream id, used in http/0.9 mode.
  next_stream_id: u64,

  /// H3 connection, used in h3 mode.
  h3_conn: Option<Http3Connection>,
  has_goaway: bool,
  blocked_stream_limit: Option<u64>,
}

impl RequestSender {
  /// Create a new request sender.
  pub fn new(
    option: &ClientOpt,
    conn: &mut Connection,
    worker_ctx: Rc<RefCell<WorkerContext>>,
  ) -> Result<Self> {
    let mut sender = Self {
      option: option.clone(),
      concurrent_requests: 0,
      request_sent: 0,
      request_done: 0,
      request_success: 0,
      buf: vec![0; MAXIMUM_BUFFER_SIZE],
      streams: FxHashMap::default(),
      worker_ctx,
      app_proto: ApplicationProto::from_slice(conn.application_proto())?,
      next_stream_id: 0,
      h3_conn: None,
      has_goaway: false,
      blocked_stream_limit: None,
    };

    if sender.app_proto == ApplicationProto::H3 {
      sender.h3_conn = Some(Http3Connection::new_with_quic_conn(
        conn,
        &Http3Config::new()?,
      )?);
    }

    Ok(sender)
  }

  /// Send requests.
  pub fn send_requests(&mut self, conn: &mut Connection) {
    debug!(
      "{} send requests {} {} {} {}",
      conn.trace_id(),
      self.concurrent_requests,
      self.option.max_concurrent_requests,
      self.request_sent,
      self.option.max_requests_per_conn
    );

    if self.blocked_stream_limit == Some(conn.peer_max_streams(true)) {
      return;
    }
    self.blocked_stream_limit = None;
    while !self.has_goaway
      && !conn.is_closing()
      && !conn.is_draining()
      && !conn.is_closed()
      && self
        .worker_ctx
        .borrow()
        .check_request_available(&self.option)
      && self.concurrent_requests < self.option.max_concurrent_requests
      && (self.option.max_requests_per_conn == 0
        || self.request_sent < self.option.max_requests_per_conn)
    {
      if let Err(error) = self.send_request(conn) {
        match error.downcast_ref::<Error>() {
          Some(Error::StreamLimitError) => {
            self.blocked_stream_limit = Some(conn.peer_max_streams(true));
          }
          Some(Error::Done) => {}
          _ => {
            self.worker_ctx.borrow_mut().failure = Some(error.to_string());
            let _ = conn.close(true, 0x102, b"request failed");
          }
        }
        break;
      }
    }
  }

  /// Receive responses.
  pub fn recv_responses(&mut self, conn: &mut Connection, stream_id: u64) {
    if self.app_proto != ApplicationProto::H3
      && !self.streams.contains_key(&stream_id)
    {
      debug!("{} stream {} request not exist", conn.trace_id(), stream_id);
      return;
    }

    _ = conn.stream_want_read(stream_id, true);

    match self.app_proto {
      ApplicationProto::Interop | ApplicationProto::Http09 => {
        self.recv_http09_responses(conn, stream_id)
      }
      ApplicationProto::H3 => self.recv_h3_responses(conn, stream_id),
    }
  }

  fn send_request(&mut self, conn: &mut Connection) -> Result<()> {
    let index = self.worker_ctx.borrow().next_url_index;
    let url = &self.option.urls[index];
    let mut request = Request::new(
      "GET",
      url,
      &None,
      &self.option.range,
      self.option.is_identity_encoding_requested,
    );
    debug!(
      "{} send request to {} current index {}",
      conn.trace_id(),
      url.origin().ascii_serialization(),
      index
    );

    let s = match self.app_proto {
      ApplicationProto::Interop | ApplicationProto::Http09 => {
        self.send_http09_request(conn, &mut request)?
      }
      ApplicationProto::H3 => self.send_h3_request(conn, &mut request)?,
    };

    if let Some(directory) = &self.option.dump_dir {
      match Request::make_response_writer(directory, conn.index().unwrap(), s) {
        Ok(writer) => request.response_writer = Some(writer),
        Err(error) => {
          self.worker_ctx.borrow_mut().failure = Some(error.to_string());
          return Err(error.into());
        }
      }
    }
    request.start_time = Some(Instant::now());
    self.streams.insert(s, request);
    self.concurrent_requests += 1;
    self.request_sent += 1;
    self
      .worker_ctx
      .borrow_mut()
      .record_request(self.option.urls.len());

    Ok(())
  }

  fn send_http09_request(
    &mut self,
    conn: &mut Connection,
    request: &mut Request,
  ) -> Result<u64> {
    let s = self.next_stream_id;
    request.write_line(conn, s)?;
    self.next_stream_id += 4;
    Ok(s)
  }

  fn send_h3_request(
    &mut self,
    conn: &mut Connection,
    request: &mut Request,
  ) -> Result<u64> {
    let s = match self.h3_conn.as_mut().unwrap().stream_new(conn) {
      Ok(v) => v,
      Err(tquic_mimic_chromium_client::h3::Http3Error::TransportError(
        Error::StreamLimitError,
      )) => {
        return Err(Error::StreamLimitError.into());
      }
      Err(e) => {
        return Err(format!("HTTP/3 request failed: {e:?}").into());
      }
    };

    match self.h3_conn.as_mut().unwrap().send_headers(
      conn,
      s,
      &request.headers,
      true,
    ) {
      Ok(v) => v,
      Err(tquic_mimic_chromium_client::h3::Http3Error::StreamBlocked) => {
        request.has_pending_headers = true;
      }
      Err(error) => {
        let _ = self.h3_conn.as_mut().unwrap().stream_cancel(conn, s);
        return Err(error.into());
      }
    };

    Ok(s)
  }

  fn sample_request_time(
    request: &Request,
    worker_ctx: &mut RefMut<WorkerContext>,
  ) {
    let now = Instant::now();
    worker_ctx.last_success = Some(now);
    if let Some(start_time) = request.start_time {
      let request_time = now - start_time;
      let limit = worker_ctx.max_sample;
      worker_ctx
        .timings
        .record(request_time.as_micros() as f64, limit);
    }
  }

  fn print_headers(headers: &[Header]) {
    for header in headers {
      if let Ok(name) = std::str::from_utf8(header.name()) {
        println!("{}: [redacted]", name.escape_debug());
      }
    }
  }

  fn write_chunk<'a>(
    streams: &'a mut FxHashMap<u64, Request>,
    stream_id: u64,
    data: &[u8],
    is_finished: bool,
  ) -> std::io::Result<Option<&'a mut Request>> {
    let std::collections::hash_map::Entry::Occupied(mut entry) =
      streams.entry(stream_id)
    else {
      return Ok(None);
    };
    if let Err(error) = entry.get_mut().write_response(data, is_finished) {
      entry.remove();
      return Err(error);
    }
    let request = entry.into_mut();
    request.received_body_length += data.len() as u64;
    Ok(Some(request))
  }

  fn recv_http09_responses(&mut self, conn: &mut Connection, stream_id: u64) {
    let mut worker_ctx = self.worker_ctx.borrow_mut();
    loop {
      let (read, fin) = match conn.stream_read(stream_id, &mut self.buf) {
        Ok((0, false)) | Err(Error::Done) => return,
        Ok(result) => result,
        Err(error) => {
          worker_ctx.failure = Some(error.to_string());
          return;
        }
      };
      debug!("{} received {} bytes", conn.trace_id(), read);

      let stream_buf = &self.buf[..read];
      debug!(
        "{} stream {} has {} bytes (fin? {})",
        conn.trace_id(),
        stream_id,
        stream_buf.len(),
        fin
      );

      let request = match Self::write_chunk(
        &mut self.streams,
        stream_id,
        stream_buf,
        fin,
      ) {
        Ok(Some(request)) => request,
        Ok(None) => return,
        Err(error) => {
          self.request_done += 1;
          self.concurrent_requests -= 1;
          worker_ctx.request_done += 1;
          worker_ctx.failure = Some(error.to_string());
          return;
        }
      };
      // Accumulate; decode/print on FIN to avoid splitting compressed streams
      if self.option.print_res {
        request.capture_preview(stream_buf);
        if fin {
          println!("{}", request.preview());
        }
      }

      if stream_id.is_multiple_of(4) && fin {
        debug!(
          "{} done requests {}, total {}",
          conn.trace_id(),
          self.request_done,
          self.option.max_requests_per_conn
        );

        self.request_done += 1;
        self.concurrent_requests -= 1;
        self.request_success += 1;
        worker_ctx.request_success += 1;
        worker_ctx.request_done += 1;
        Self::sample_request_time(request, &mut worker_ctx);
        if !request.line.is_empty() {
          let _ = conn.stream_shutdown(
            stream_id,
            tquic_mimic_chromium_client::Shutdown::Write,
            0,
          );
        }
        self.streams.remove(&stream_id);
        return;
      }
    }
  }

  fn recv_h3_responses(&mut self, conn: &mut Connection, _stream_id: u64) {
    let mut worker_ctx = self.worker_ctx.borrow_mut();
    let h3_conn = self.h3_conn.as_mut().unwrap();
    loop {
      match h3_conn.poll(conn) {
        Ok((
          stream_id,
          tquic_mimic_chromium_client::h3::Http3Event::Headers {
            headers, ..
          },
        )) => {
          debug!(
            "{} got {} response headers on stream id {}",
            conn.trace_id(),
            headers.len(),
            stream_id
          );
          // Cache content-encoding for this stream
          let Some(request) = self.streams.get_mut(&stream_id) else {
            continue;
          };
          let is_awaiting_final = !request.has_final_headers;
          if !request.check_and_receive_headers(&headers) {
            if let Err(error) = h3_conn.stream_cancel(conn, stream_id) {
              worker_ctx.failure = Some(error.to_string());
            }
            self.streams.remove(&stream_id);
            self.request_done += 1;
            self.concurrent_requests -= 1;
            worker_ctx.request_done += 1;
          } else if self.option.print_res {
            if is_awaiting_final
              && request.has_final_headers
              && let Ok(status) = std::str::from_utf8(headers[0].value())
            {
              println!("HTTP status: {status}");
            }
            Self::print_headers(&headers);
          }
        }
        Ok((stream_id, tquic_mimic_chromium_client::h3::Http3Event::Data)) => {
          loop {
            let read = match h3_conn.recv_body(conn, stream_id, &mut self.buf) {
              Ok(0)
              | Err(tquic_mimic_chromium_client::h3::Http3Error::Done) => break,
              Ok(length) => length,
              Err(error) => {
                worker_ctx.failure = Some(error.to_string());
                return;
              }
            };
            debug!(
              "{} got {} bytes of response data on stream {}",
              conn.trace_id(),
              read,
              stream_id
            );

            let request = match Self::write_chunk(
              &mut self.streams,
              stream_id,
              &self.buf[..read],
              false,
            ) {
              Ok(Some(request)) => request,
              Ok(None) => return,
              Err(error) => {
                self.request_done += 1;
                self.concurrent_requests -= 1;
                worker_ctx.request_done += 1;
                worker_ctx.failure = Some(error.to_string());
                return;
              }
            };
            if self.option.print_res {
              request.capture_preview(&self.buf[..read]);
            }
          }
        }
        Ok((
          stream_id,
          tquic_mimic_chromium_client::h3::Http3Event::Finished,
        )) => {
          debug!(
            "{} done requests {}, total {}",
            conn.trace_id(),
            self.request_done,
            self.option.max_requests_per_conn
          );

          let Some(mut request) = self.streams.remove(&stream_id) else {
            continue;
          };
          self.request_done += 1;
          self.concurrent_requests -= 1;
          worker_ctx.request_done += 1;
          if request.has_pending_headers
            && let Err(error) = h3_conn.stream_cancel(conn, stream_id)
          {
            worker_ctx.failure = Some(error.to_string());
            return;
          }
          if !request.check_response_complete() {
            continue;
          }
          if let Err(error) = request.write_response(&[], true) {
            worker_ctx.failure = Some(error.to_string());
            return;
          }
          self.request_success += 1;
          worker_ctx.request_success += 1;

          if self.option.print_res {
            println!("{}", request.preview());
          }

          Self::sample_request_time(&request, &mut worker_ctx);
        }
        Ok((
          stream_id,
          tquic_mimic_chromium_client::h3::Http3Event::Reset(e),
        )) => {
          if self.streams.remove(&stream_id).is_none() {
            continue;
          }
          error!(
            "{} request on stream {} was reset with {}",
            conn.trace_id(),
            stream_id,
            e
          );
          self.request_done += 1;
          self.concurrent_requests -= 1;
          worker_ctx.request_done += 1;
        }
        Ok((
          prioritized_element_id,
          tquic_mimic_chromium_client::h3::Http3Event::PriorityUpdate,
        )) => {
          debug!(
            "{} PRIORITY_UPDATE triggered for element ID={}",
            conn.trace_id(),
            prioritized_element_id
          );
        }
        Ok((
          goaway_id,
          tquic_mimic_chromium_client::h3::Http3Event::GoAway,
        )) => {
          self.has_goaway = true;
          let previous = self.streams.len();
          self.streams.retain(|id, _| {
            if *id < goaway_id {
              return true;
            }
            if let Err(error) = h3_conn.stream_cancel(conn, *id) {
              worker_ctx.failure = Some(error.to_string());
            }
            false
          });
          let refused = (previous - self.streams.len()) as u64;
          self.concurrent_requests -= refused;
          worker_ctx.request_done += refused;
          self.request_done += refused;
          if self.concurrent_requests == 0 {
            let _ = conn.close(true, 0x100, b"goaway");
          }
          debug!("{} got GOAWAY with ID {} ", conn.trace_id(), goaway_id);
        }
        Err(tquic_mimic_chromium_client::h3::Http3Error::Done) => {
          return;
        }
        Err(e) => {
          worker_ctx.failure = Some(e.to_string());
          error!("{} HTTP/3 processing failed: {:?}", conn.trace_id(), e);
          return;
        }
      }
    }
  }
}

struct WorkerHandler {
  keylog: Option<File>,
  /// Worker option.
  option: ClientOpt,

  /// Worker context.
  worker_ctx: Rc<RefCell<WorkerContext>>,

  /// Mapping connection index to request sender.
  senders: Rc<RefCell<FxHashMap<u64, RequestSender>>>,

  /// Remote server.
  remote: SocketAddr,

  /// Local address list
  local_addresses: Vec<SocketAddr>,
}

impl WorkerHandler {
  fn new(
    keylog: Option<File>,
    option: &ClientOpt,
    local_addresses: &[SocketAddr],
    worker_ctx: Rc<RefCell<WorkerContext>>,
    senders: Rc<RefCell<FxHashMap<u64, RequestSender>>>,
  ) -> Self {
    Self {
      option: option.clone(),
      worker_ctx,
      senders,
      keylog,
      remote: option.connect_to.unwrap(),
      local_addresses: local_addresses.to_owned(),
    }
  }

  fn try_new_request_sender(&mut self, conn: &mut Connection) {
    let index = conn.index().unwrap();
    let mut senders = self.senders.borrow_mut();
    let sender = senders.get(&index);
    if sender.is_some() {
      return;
    }

    let sender =
      RequestSender::new(&self.option, conn, self.worker_ctx.clone());
    match sender {
      Ok(sender) => {
        senders.insert(index, sender);
      }
      Err(error) => {
        self.worker_ctx.borrow_mut().failure = Some(error.to_string());
        let _ = conn.close(true, 0x102, b"http initialization");
      }
    }
  }

  fn try_close_conn(&mut self, conn: &mut Connection) {
    let index = conn.index().unwrap();
    let senders = self.senders.borrow_mut();
    let sender = senders.get(&index);
    if let Some(s) = sender
      && s.concurrent_requests == 0
      && (s.has_goaway
        || (s.option.max_requests_per_conn > 0
          && s.request_done >= s.option.max_requests_per_conn))
      && !(conn.is_closing() || conn.is_closed())
    {
      debug!(
        "{} all requests finished, close connection",
        conn.trace_id()
      );
      match conn.close(true, 0x00, b"ok") {
        Ok(_) | Err(Error::Done) => (),
        Err(e) => error!("error closing connection: {e:?}"),
      }
    }
  }

  fn try_send_request(&mut self, conn: &mut Connection) {
    let index = conn.index().unwrap();
    let mut senders = self.senders.borrow_mut();
    let sender = senders.get_mut(&index);
    if let Some(s) = sender {
      s.send_requests(conn);
    } else {
      error!("{} sender not exist", conn.trace_id());
    }
  }
}

impl TransportHandler for WorkerHandler {
  fn on_conn_created(&mut self, conn: &mut Connection) {
    debug!("{} connection is created", conn.trace_id());

    if let Some(keylog) = &self.keylog {
      if let Ok(file) = keylog.try_clone() {
        conn.set_keylog(Box::new(file));
      } else {
        self.worker_ctx.borrow_mut().failure =
          Some("key log unavailable".into());
      }
    }

    if let Some(qlog_dir) = &self.option.qlog_dir {
      if let Ok(qlog) = output::create_output(qlog_dir, "qlog") {
        if let Err(error) = conn.set_qlog(
          Box::new(qlog),
          "client qlog".into(),
          format!("id={}", conn.trace_id()),
        ) {
          self.worker_ctx.borrow_mut().failure = Some(error.to_string());
        }
      } else {
        self.worker_ctx.borrow_mut().failure = Some("qlog unavailable".into());
      }
    }

    if conn.is_in_early_data() {
      self.try_new_request_sender(conn);
    }
  }

  fn on_conn_established(&mut self, conn: &mut Connection) {
    debug!(
      "{} connection is established, is_resumed: {}",
      conn.trace_id(),
      conn.is_resumed()
    );
    {
      let mut worker_ctx = self.worker_ctx.borrow_mut();
      worker_ctx.conn_handshake_success += 1;
    }

    // Try to add additional paths
    if let Some(addrs) = self.local_addresses.get(1..) {
      for local in addrs {
        match conn.add_path(*local, self.remote) {
          Ok(_) => debug!(
            "{} add new path {}-{}",
            conn.trace_id(),
            *local,
            self.remote
          ),
          Err(e) => debug!(
            "{} fail to add path {}-{}: {}",
            conn.trace_id(),
            *local,
            self.remote,
            e
          ),
        }
      }
    }

    self.try_new_request_sender(conn);
  }

  fn on_conn_closed(&mut self, conn: &mut Connection) {
    if let Err(error) = conn.finish_qlog() {
      self.worker_ctx.borrow_mut().failure = Some(error.to_string());
    }
    debug!("{} connection is closed", conn.trace_id());

    let mut worker_ctx = self.worker_ctx.borrow_mut();
    update_conn_stats(&mut worker_ctx.conn_stats, conn.stats());

    let mut senders = self.senders.borrow_mut();
    let index = conn.index().unwrap();
    worker_ctx.connections.remove(&index);
    let sender = senders.remove(&index);
    if let Some(sender) = &sender {
      worker_ctx.record_unfinished(sender.concurrent_requests);
    }

    if self.option.session_file.is_some() {
      debug!(
        "{} session resumption enabled, save session to context",
        conn.trace_id()
      );
      if let Some(session) = conn.take_received_sessions().pop() {
        worker_ctx.has_new_session = true;
        worker_ctx.session = Some(session);
      }
    }
    worker_ctx.conn_finish += 1;
    let has_completed_requests = sender.as_ref().is_some_and(|sender| {
      sender.request_sent > 0 && sender.request_sent == sender.request_success
    });
    let mut errors = conn.local_error().into_iter().chain(conn.peer_error());
    let has_closure = errors.clone().next().is_some();
    let is_clean = errors.all(|error| {
      error.error_code == 0 || (error.is_app && error.error_code == 0x100)
    });
    if worker_ctx.is_stopping
      && is_clean
      && (has_closure || worker_ctx.is_cancelling)
      && sender.as_ref().is_none_or(|sender| {
        sender.request_sent == 0
          || (worker_ctx.is_cancelling
            && sender.request_success == sender.request_done
            && sender.request_sent > sender.request_done)
      })
    {
      worker_ctx.conn_finish_cancelled += 1;
      return;
    }
    if has_completed_requests && has_closure && is_clean {
      // For local and remote closure, concurrent_conns is decreased here.
      worker_ctx.consecutive_failures = 0;
      worker_ctx.conn_finish_success += 1;
      return;
    }

    debug!(
      "{} connection failed, local error: {:?}, peer error: {:?}, idle timeout {}, handshake timeout {}",
      conn.trace_id(),
      conn.local_error(),
      conn.peer_error(),
      conn.is_idle_timeout(),
      conn.is_handshake_timeout()
    );
    worker_ctx
      .record_connection_failure(self.option.connection_failure_threshold);
  }

  fn on_stream_created(&mut self, conn: &mut Connection, stream_id: u64) {
    debug!("{} stream {} is created", conn.trace_id(), stream_id);
  }

  fn on_stream_readable(&mut self, conn: &mut Connection, stream_id: u64) {
    _ = conn.stream_want_read(stream_id, false);

    let index = conn.index().unwrap();
    let mut senders = self.senders.borrow_mut();
    let sender = senders.get_mut(&index);
    if let Some(s) = sender {
      s.recv_responses(conn, stream_id);
    } else {
      debug!("{} stream {} sender not exist", conn.trace_id(), stream_id);
    }
    drop(senders);
    self.try_close_conn(conn);
  }

  fn on_stream_writable(&mut self, conn: &mut Connection, stream_id: u64) {
    use tquic_mimic_chromium_client::h3::Http3Error;
    _ = conn.stream_want_write(stream_id, false);
    let mut senders = self.senders.borrow_mut();
    let Some(sender) = conn.index().and_then(|index| senders.get_mut(&index))
    else {
      return;
    };
    let Some(request) = sender.streams.get_mut(&stream_id) else {
      if let Some(http3) = sender.h3_conn.as_mut()
        && let Err(error) = http3.flush_qpack_streams(conn)
        && !matches!(error, Http3Error::StreamBlocked | Http3Error::Done)
      {
        self.worker_ctx.borrow_mut().failure = Some(error.to_string());
      }
      return;
    };
    if sender.h3_conn.is_none()
      && !request.line.is_empty()
      && let Err(error) = request.write_line(conn, stream_id)
    {
      self.worker_ctx.borrow_mut().failure = Some(error.to_string());
    }
    if request.has_pending_headers
      && let Some(http3) = sender.h3_conn.as_mut()
    {
      match http3.send_body(conn, stream_id, Bytes::new(), true) {
        Ok(_) | Err(Http3Error::NoError) => request.has_pending_headers = false,
        Err(Http3Error::StreamBlocked | Http3Error::Done) => {
          _ = conn.stream_want_write(stream_id, true);
        }
        Err(Http3Error::TransportError(Error::StreamStopped(code)))
          if code == Http3Error::NoError.to_wire() => {}
        Err(error) => {
          self.worker_ctx.borrow_mut().failure = Some(error.to_string());
          _ = http3.stream_cancel(conn, stream_id);
          _ = conn.close(true, 0x102, b"failed to send headers");
        }
      }
    }
  }

  fn on_stream_closed(&mut self, conn: &mut Connection, stream_id: u64) {
    debug!("{} stream {} is closed", conn.trace_id(), stream_id);

    if let Some(index) = conn.index()
      && let Some(sender) = self.senders.borrow_mut().get_mut(&index)
      && sender.streams.remove(&stream_id).is_some()
    {
      sender.concurrent_requests -= 1;
      let mut worker = self.worker_ctx.borrow_mut();
      if !worker.is_cancelling {
        sender.request_done += 1;
      }
      worker.record_unfinished(1);
    }
    self.try_send_request(conn);
    self.try_close_conn(conn);
  }

  fn on_new_token(&mut self, _conn: &mut Connection, _token: Vec<u8>) {}
}

fn process_connect_address(option: &mut ClientOpt) -> Result<()> {
  let addresses = match option.connect_to {
    Some(remote) => vec![remote],
    None => option.urls[0].socket_addrs(|| None)?,
  };
  option.connect_to = addresses.into_iter().find(|address| {
    !address.ip().to_canonical().is_unspecified()
      && address.port() != 0
      && option
        .local_addresses
        .iter()
        .all(|local| local.is_ipv4() == address.is_ipv4())
  });
  if option.connect_to.is_none() {
    return Err("no usable address for request host".into());
  }
  Ok(())
}

fn validate_options(
  mut option: ClientOpt,
) -> std::result::Result<ClientOpt, clap::error::Error> {
  if option.urls.is_empty() {
    return Err(ClientOpt::command().error(
      ErrorKind::MissingRequiredArgument,
      "Specify at least one request URL",
    ));
  }

  let origin = option.urls[0].origin();
  if option.urls.iter().any(|url| {
    !matches!(url.scheme(), "https" | "http")
      || url.host().is_none()
      || url.origin() != origin
      || !url.username().is_empty()
      || url.password().is_some()
  }) {
    return Err(ClientOpt::command().error(
      ErrorKind::ValueValidation,
      "Request URLs must share one origin and contain no credentials",
    ));
  }
  if option.threads == 0
    || option.send_batch_size == 0
    || option.connection_failure_threshold == 0
    || option
      .certificate_compression
      .iter()
      .any(|value| matches!(value, CertCompressionAlgorithmArg::Zstd))
    || option.max_concurrent_conns == 0
    || option.max_concurrent_requests == 0
    || option.cid_len > 20
    || ((option.enable_multipath || option.max_concurrent_conns > 1)
      && option.cid_len == 0)
  {
    return Err(ClientOpt::command().error(
      ErrorKind::ValueValidation,
      "Invalid concurrency, batch, threshold, connection ID length or unsupported certificate compression",
    ));
  }

  if option.total_requests_per_thread != 0 {
    option.total_requests_per_thread =
      max(option.total_requests_per_thread, option.urls.len() as u64);
  }

  Ok(option)
}

fn process_option(option: &mut ClientOpt) -> Result<()> {
  let level = option.log_level.unwrap_or({
    if cfg!(debug_assertions) {
      log::LevelFilter::Debug
    } else {
      log::LevelFilter::Info
    }
  });

  env_logger::builder()
    .target(tquic_tools::log_target(
      option
        .log_file
        .as_deref()
        .map(Path::new)
        .map(output::create_private)
        .transpose()?,
    ))
    .filter_level(level)
    .format_timestamp_millis()
    .init();

  if let Some(dump_dir) = &option.dump_dir {
    create_dir_all(dump_dir)?;
  }

  if let Some(qlog_dir) = &option.qlog_dir {
    create_dir_all(qlog_dir)?;
  }

  process_connect_address(option)
}

fn main() -> Result<()> {
  // Parse client option.
  let mut option = match validate_options(ClientOpt::parse()) {
    Ok(option) => option,
    Err(e) => e.exit(),
  };

  // Process client option.
  process_option(&mut option)?;

  // Create client.
  let mut client = Client::new(option)?;

  // Start client.
  client.start()
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn session_files_require_matching_scope() {
    let mut options =
      ClientOpt::parse_from(["client", "https://example.invalid/"]);
    let path = std::env::temp_dir()
      .join(format!("{:032x}.session", rand::random::<u128>()));
    options.session_file = Some(path.to_str().unwrap().to_owned());
    assert_eq!(output::read_session(&options).unwrap(), None);
    assert!(output::write_session(&options, &[]).is_err());
    assert!(
      output::write_session(&options, &vec![0; MAXIMUM_SESSION_FILE_SIZE])
        .is_err()
    );
    output::write_session(&options, b"first").unwrap();
    output::write_session(&options, b"second").unwrap();
    assert_eq!(output::read_session(&options).unwrap().unwrap(), b"second");
    assert!(output::create_private(&path).is_err());
    options.urls[0] = Url::parse("https://other.invalid/").unwrap();
    assert!(output::read_session(&options).is_err());
    std::fs::remove_file(path).unwrap();
  }
  #[test]
  fn workers_consume_a_session_once() {
    let mut client = ClientContext {
      session: Some(vec![1]),
      ..Default::default()
    };
    let mut first = WorkerContext::new(&mut client, 0);
    let second = WorkerContext::new(&mut client, 0);
    assert_eq!(first.session.take(), Some(vec![1]));
    assert!(first.session.is_none());
    assert!(second.session.is_none());
  }

  #[test]
  fn successive_connections_share_the_url_sequence() {
    let mut worker = WorkerContext::default();
    for expected in [0, 1, 2, 0] {
      assert_eq!(worker.next_url_index, expected);
      worker.record_request(3);
    }
    assert_eq!(worker.request_sent, 4);
  }

  #[test]
  fn the_failure_limit_survives_a_later_success_in_the_same_batch() {
    let mut worker = WorkerContext::default();
    worker.record_connection_failure(2);
    assert!(worker.failure.is_none());
    worker.record_connection_failure(2);
    worker.consecutive_failures = 0;
    assert!(worker.failure.is_some());
    assert_eq!(worker.conn_finish_failed, 2);
  }

  #[test]
  fn shutdown_cancellations_do_not_hide_failed_requests() {
    let mut worker = WorkerContext::default();
    worker.record_unfinished(1);
    worker.is_stopping = true;
    worker.record_unfinished(1);
    worker.is_cancelling = true;
    worker.record_unfinished(3);
    assert_eq!(worker.request_done, 2);
    assert_eq!(worker.request_cancelled, 3);
    assert!(worker.request_done > worker.request_success);
  }

  #[test]
  fn response_success_requires_a_final_status_and_the_declared_length() {
    let url = Url::parse("https://example.invalid/").unwrap();
    let mut request = Request::new("GET", &url, &None, &None, false);
    let length = Header::new(b"content-length", b"3");
    let status = Header::new(b":status", b"200");
    assert!(!request.check_and_receive_headers(std::slice::from_ref(&length)));
    assert!(
      request.check_and_receive_headers(&[Header::new(b":status", b"103")])
    );
    assert!(!request.check_response_complete());
    assert!(!request.check_and_receive_headers(&[
      status.clone(),
      length.clone(),
      Header::new(b"content-length", b"4")
    ]));
    assert!(request.check_and_receive_headers(&[status, length]));
    request.received_body_length = 2;
    assert!(!request.check_response_complete());
    request.received_body_length = 3;
    assert!(request.check_response_complete());
    request.received_body_length = 4;
    assert!(!request.check_response_complete());

    let mut cached = Request::new("GET", &url, &None, &None, false);
    assert!(cached.check_and_receive_headers(&[
      Header::new(b":status", b"304"),
      Header::new(b"content-length", b"7")
    ]));
    assert!(cached.check_response_complete());
  }

  #[test]
  fn invalid_headers_and_trailers_do_not_count_as_success() {
    let url = Url::parse("https://example.invalid/").unwrap();
    for field in [
      Header::new(b"Content-Length", b"3"),
      Header::new(b"connection", b"close"),
      Header::new(b"invalid field", b"x"),
    ] {
      let mut request = Request::new("GET", &url, &None, &None, false);
      let status = Header::new(b":status", b"200");
      assert!(
        !request.check_and_receive_headers(&[status.clone(), field.clone()])
      );
      assert!(request.check_and_receive_headers(&[status]));
      assert!(!request.check_and_receive_headers(&[field]));
    }
    for code in [b"204", b"205", b"304"] {
      let mut request = Request::new("GET", &url, &None, &None, false);
      assert!(request.check_and_receive_headers(&[
        Header::new(b":status", code),
        Header::new(b"content-encoding", b"gzip"),
      ]));
      assert!(request.check_response_complete());
      assert!(request.preview().is_empty());
    }
  }

  #[test]
  fn a_failed_chunk_cannot_be_completed_later() -> std::io::Result<()> {
    let url = Url::parse("https://example.invalid/").unwrap();
    for is_finished in [false, true] {
      let path = std::env::temp_dir()
        .join(format!("{:032x}.part", rand::random::<u128>()));
      drop(output::create_private(&path)?);
      let mut request = Request::new("GET", &url, &None, &None, false);
      request.response_writer =
        Some(output::ResponseWriter::read_only(path.clone())?);
      let mut streams = FxHashMap::default();
      streams.insert(0, request);
      assert!(
        RequestSender::write_chunk(&mut streams, 0, b"last", is_finished)
          .is_err()
      );
      assert!(streams.remove(&0).is_none());
      assert!(
        RequestSender::write_chunk(&mut streams, 0, &[], true)?.is_none()
      );
      assert!(path.is_file());
      assert!(!path.with_extension("body").exists());
      std::fs::remove_file(path)?;
    }
    Ok(())
  }

  #[test]
  fn only_completed_responses_have_body_files() -> std::io::Result<()> {
    let directory = std::env::temp_dir()
      .join(format!("tquic-{:032x}", rand::random::<u128>()));
    std::fs::create_dir(&directory)?;
    let url = Url::parse("https://example.invalid/").unwrap();
    for id in [0, 4] {
      let mut request = Request::new("GET", &url, &None, &None, false);
      request.response_writer = Some(Request::make_response_writer(
        directory.to_str().unwrap(),
        3,
        id,
      )?);
      request.write_response(b"first", false)?;
      if id == 4 {
        request.write_response(b"second", true)?;
      }
    }
    let mut completed = 0;
    let mut partial = 0;
    for entry in std::fs::read_dir(&directory)? {
      let path = entry?.path();
      if path.extension().unwrap() == "body" {
        assert_eq!(std::fs::read(&path)?, b"firstsecond");
        completed += 1;
      } else {
        assert_eq!(path.extension().unwrap(), "part");
        partial += 1;
      }
      std::fs::remove_file(path)?;
    }
    assert_eq!((completed, partial), (1, 1));
    std::fs::remove_dir(directory)
  }

  #[test]
  fn response_preview_obeys_final_encoding_and_escapes_controls() {
    let url = Url::parse("https://example.invalid/").unwrap();
    let mut request = Request::new("GET", &url, &None, &None, false);
    let encoding = Header::new(b"content-encoding", b"gzip");
    request.check_and_receive_headers(&[
      Header::new(b":status", b"103"),
      encoding.clone(),
    ]);
    request.check_and_receive_headers(&[Header::new(b":status", b"200")]);
    request.check_and_receive_headers(&[encoding]);
    assert!(request.response_content_encoding.is_none());
    let body = format!("\u{1b}{}", "€".repeat(120));
    request.capture_preview(&body.as_bytes()[..100]);
    request.capture_preview(&body.as_bytes()[100..]);
    let text = request.preview();
    assert!(!text.contains(char::from(27)));
    assert_eq!(text.matches('€').count(), 99);
    request.capture_preview(&vec![0; MAXIMUM_BUFFER_SIZE]);
    assert!(request.is_preview_truncated);
  }

  #[test]
  fn concurrency_limits_and_protocol_options_are_explicit() {
    let options = ClientOpt::parse_from([
      "client",
      "--enable-early-data=false",
      "--max-requests-per-conn",
      "1",
      "https://example.invalid/",
      "https://example.invalid/next",
    ]);
    let options = validate_options(options).unwrap();
    assert!(!options.enable_early_data);
    assert_eq!(options.max_requests_per_conn, 1);
    assert_eq!(options.total_requests_per_thread, 2);
    assert!(ApplicationProto::from_slice(b"unknown").is_err());
    let mut invalid = ClientOpt::parse_from(["client", "https://0.0.0.0/"]);
    assert!(process_connect_address(&mut invalid).is_err());
  }

  #[test]
  fn response_time_statistics_weight_every_request_equally() {
    let mut fast = RequestTimings::default();
    let mut slow = RequestTimings::default();
    for _ in 0..1000 {
      fast.record(1.0, 100);
    }
    for _ in 0..100 {
      slow.record(10.0, 100);
    }
    fast.merge(slow, 100);
    assert_eq!(fast.count, 1100);
    assert_eq!(fast.samples.len(), 100);
    assert_eq!((fast.min, fast.max), (1.0, 10.0));
    assert!((fast.mean - 20.0 / 11.0).abs() < 1e-12);
    assert!(
      (fast.standard_deviation().powi(2) - 81000.0 / (11.0 * 1099.0)).abs()
        < 1e-12
    );
  }

  #[test]
  fn request_budget_is_reserved_before_responses() {
    let mut options =
      ClientOpt::parse_from(["client", "https://example.invalid/"]);
    let mut context = WorkerContext::default();
    assert!(context.check_request_available(&options));
    context.request_sent = 1;
    assert!(!context.check_request_available(&options));
    options.total_requests_per_thread = 0;
    assert!(context.check_request_available(&options));
    context.is_stopping = true;
    assert!(!context.check_request_available(&options));
  }
  #[test]
  fn request_origins_are_validated_before_resolution() {
    for other in [
      "https://other.invalid/",
      "https://example.invalid:444/",
      "http://example.invalid/",
      "https://user@example.invalid/",
    ] {
      let options =
        ClientOpt::parse_from(["client", "https://example.invalid/", other]);
      assert!(validate_options(options).is_err());
    }
    let options = ClientOpt::parse_from([
      "client",
      "https://example.invalid/",
      "https://example.invalid:443/next",
    ]);
    assert!(validate_options(options).is_ok());
  }

  #[test]
  fn byte_comparisons_can_request_an_uncompressed_response() {
    let url = Url::parse("https://example.invalid/file").unwrap();
    for (identity, expected) in
      [(false, "gzip, deflate, br, zstd"), (true, "identity")]
    {
      let request = Request::new("GET", &url, &None, &None, identity);
      let encodings: Vec<_> = request
        .headers
        .iter()
        .filter(|header| header.name() == b"accept-encoding")
        .map(|header| header.value())
        .collect();
      assert_eq!(encodings, vec![expected.as_bytes()]);
    }
  }

  #[test]
  fn request_path_excludes_the_fragment() {
    let url =
      Url::parse("https://example.invalid/test?key=value#local").unwrap();
    let request = Request::new("GET", &url, &None, &None, false);
    let path = request
      .headers
      .iter()
      .find(|header| header.name() == b":path")
      .unwrap();
    assert_eq!(path.value(), b"/test?key=value");
    assert_eq!(request.line.as_ref(), b"GET /test?key=value\r\n");
  }
}
