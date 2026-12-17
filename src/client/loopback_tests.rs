use super::*;
use crate::constants::loopback::*;
use crate::h3::frame::{HEADERS_FRAME_TYPE, Http3Frame};
use crate::h3::qpack::{QpackDecoder, QpackEncoder};
use crate::h3::stream::{
  HTTP3_CONTROL_STREAM_TYPE, QPACK_DECODER_STREAM_TYPE,
  QPACK_ENCODER_STREAM_TYPE,
};
use bytes::Buf;
use serde_json::Value;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};

type AnswerCounts = Arc<Mutex<std::collections::HashMap<String, usize>>>;

struct Loopback {
  answers: AnswerCounts,
  address: SocketAddr,
  roots: tempfile::NamedTempFile,
  _runtime: tokio::runtime::Runtime,
}

#[derive(Default)]
struct DynamicTableRecord {
  uni_streams: Vec<(u64, u64)>,
  sections: Vec<(usize, u64)>,
  padding: Option<Vec<u8>>,
}

#[derive(Clone, Copy, PartialEq)]
enum Departure {
  Stays,
  GoesAwayAfterAccepting,
  ClosesAfterAnswering,
}

fn serve_with_early_data<F: Future<Output = ()> + Send + 'static>(
  stream_window: u32,
  max_early_data_size: u32,
  serve_endpoint: impl FnOnce(quinn::Endpoint, AnswerCounts) -> F,
) -> Loopback {
  let mut parameters = rcgen::CertificateParams::new(vec![
    "localhost".to_string(),
    "127.0.0.1".to_string(),
  ])
  .unwrap();
  let key_pair = rcgen::KeyPair::generate().unwrap();
  parameters.distinguished_name.push(
    rcgen::DnType::CommonName,
    format!("loopback-{:016x}", rand::random::<u64>()),
  );
  let certificate = parameters.self_signed(&key_pair).unwrap();
  let mut roots = tempfile::NamedTempFile::new().unwrap();

  roots.write_all(certificate.pem().as_bytes()).unwrap();
  roots.flush().unwrap();

  let key =
    rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der());
  let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
    rustls::crypto::ring::default_provider(),
  ))
  .with_protocol_versions(&[&rustls::version::TLS13])
  .unwrap()
  .with_no_client_auth()
  .with_single_cert(vec![certificate.der().clone()], key.into())
  .unwrap();

  tls.alpn_protocols = vec![b"h3".to_vec()];
  tls.max_early_data_size = max_early_data_size;

  let mut server = quinn::ServerConfig::with_crypto(Arc::new(
    quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
  ));
  let mut transport = quinn::TransportConfig::default();

  transport.stream_receive_window(quinn::VarInt::from_u32(stream_window));
  server.transport_config(Arc::new(transport));

  let runtime = tokio::runtime::Builder::new_multi_thread()
    .worker_threads(1)
    .enable_all()
    .build()
    .unwrap();
  let endpoint = {
    let _entered = runtime.enter();

    quinn::Endpoint::server(
      server,
      SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .unwrap()
  };
  let address = endpoint.local_addr().unwrap();

  let answers = AnswerCounts::default();
  runtime.spawn(serve_endpoint(endpoint, answers.clone()));

  Loopback {
    answers,
    address,
    roots,
    _runtime: runtime,
  }
}

fn serve<F: Future<Output = ()> + Send + 'static>(
  stream_window: u32,
  serve_endpoint: impl FnOnce(quinn::Endpoint) -> F,
) -> Loopback {
  serve_with_early_data(stream_window, 0, |endpoint, _| {
    serve_endpoint(endpoint)
  })
}

async fn answer_request(
  counts: AnswerCounts,
  request: http::Request<()>,
  mut stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
) {
  let mut received = 0;

  while let Ok(Some(chunk)) = stream.recv_data().await {
    received += chunk.remaining();
  }

  match request.uri().path() {
    "/reset" => {
      stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);

      return;
    }

    "/rejected" => {
      stream.stop_stream(h3::error::Code::H3_REQUEST_REJECTED);

      return;
    }

    "/informational" => {
      let early_hints = http::Response::builder()
        .status(EARLY_HINTS_STATUS)
        .header("alt-svc", "h3=\":443\"")
        .body(())
        .unwrap();
      let continuing = http::Response::builder().status(100).body(()).unwrap();
      let response = http::Response::builder()
        .status(200)
        .header("x-final", "yes")
        .body(())
        .unwrap();
      let mut trailers = http::HeaderMap::new();

      trailers.insert("x-trailer", http::HeaderValue::from_static("yes"));

      if stream.send_response(early_hints).await.is_ok()
        && stream.send_response(continuing).await.is_ok()
        && stream.send_response(response).await.is_ok()
        && stream.send_data(Bytes::from_static(b"body")).await.is_ok()
        && stream.send_trailers(trailers).await.is_ok()
      {
        let _ = stream.finish().await;
      }

      return;
    }

    _ => {}
  }

  let path = request.uri().path().to_string();
  let answers = {
    let mut answered = counts.lock().unwrap();
    let answers = answered.entry(path.clone()).or_default();

    *answers += 1;
    *answers
  };
  let status = if path.starts_with(TOO_EARLY_PATH_PREFIX) && answers == 1 {
    TOO_EARLY_STATUS
  } else {
    200
  };
  let response = http::Response::builder().status(status).body(()).unwrap();
  let body = if request.uri().path() == "/large" {
    Bytes::from(vec![b'a'; 64 * 1024])
  } else {
    Bytes::from(received.to_string())
  };

  if stream.send_response(response).await.is_ok() {
    if path == "/empty-data" {
      let _ = stream.send_data(Bytes::new()).await;
    }
    let _ = stream.send_data(body).await;
    let _ = stream.finish().await;
  }
}

async fn serve_connections(
  endpoint: quinn::Endpoint,
  departure: Departure,
  counts: AnswerCounts,
) {
  let mut connections = 0;

  while let Some(incoming) = endpoint.accept().await {
    connections += 1;

    let departure = if connections == 1 {
      departure
    } else {
      Departure::Stays
    };

    let counts = counts.clone();
    tokio::spawn(async move {
      let Ok(connection) = incoming.await else {
        return;
      };
      let closer = connection.clone();
      let Ok(mut http3) = h3::server::Connection::<_, Bytes>::new(
        h3_quinn::Connection::new(connection),
      )
      .await
      else {
        return;
      };

      while let Ok(Some(resolver)) = http3.accept().await {
        let closer = closer.clone();

        if departure == Departure::GoesAwayAfterAccepting {
          let _ = http3.shutdown(1).await;
        }

        let counts = counts.clone();
        tokio::spawn(async move {
          if let Ok((request, stream)) = resolver.resolve_request().await {
            answer_request(counts, request, stream).await;
          }

          if departure == Departure::ClosesAfterAnswering {
            tokio::time::sleep(Duration::from_millis(100)).await;
            closer.close(0u32.into(), b"done");
          }
        });
      }

      tokio::time::sleep(Duration::from_secs(1)).await;
    });
  }
}

fn serve_loopback_departing(
  stream_window: u32,
  departure: Departure,
) -> Loopback {
  serve_with_early_data(stream_window, 0, move |endpoint, counts| {
    serve_connections(endpoint, departure, counts)
  })
}

fn serve_loopback(stream_window: u32) -> Loopback {
  serve_loopback_departing(stream_window, Departure::Stays)
}

async fn read_varint(stream: &mut quinn::RecvStream) -> Option<u64> {
  let mut first = [0u8; 1];
  stream.read_exact(&mut first).await.ok()?;

  let length = 1 << (first[0] >> 6);
  let mut bytes = [0u8; 8];
  bytes[0] = first[0] & 0x3f;
  stream.read_exact(&mut bytes[1..length]).await.ok()?;

  Some(
    bytes[..length]
      .iter()
      .fold(0, |value, byte| (value << 8) | u64::from(*byte)),
  )
}

async fn read_headers_frame(stream: &mut quinn::RecvStream) -> Option<Vec<u8>> {
  loop {
    let frame_type = read_varint(stream).await?;
    let length = read_varint(stream).await?;
    let mut payload = vec![0; usize::try_from(length).ok()?];
    stream.read_exact(&mut payload).await.ok()?;

    if frame_type == HEADERS_FRAME_TYPE {
      return Some(payload);
    }
  }
}

fn encode_frame(frame: Http3Frame) -> Vec<u8> {
  let mut bytes = vec![0; FRAME_BUFFER_LENGTH];
  let length = frame.encode(&mut bytes).unwrap();
  bytes.truncate(length);

  bytes
}

async fn read_uni_stream(
  mut stream: quinn::RecvStream,
  decoder: Arc<Mutex<QpackDecoder>>,
  record: Arc<Mutex<DynamicTableRecord>>,
) {
  let Some(stream_type) = read_varint(&mut stream).await else {
    return;
  };

  record
    .lock()
    .unwrap()
    .uni_streams
    .push((u64::from(stream.id()), stream_type));

  let mut buffer = [0u8; FRAME_BUFFER_LENGTH];
  while let Ok(Some(read)) = stream.read(&mut buffer).await {
    if stream_type == QPACK_ENCODER_STREAM_TYPE {
      decoder.lock().unwrap().process(&buffer[..read]).unwrap();
    }
  }
}

async fn decode_request(
  decoder: &Mutex<QpackDecoder>,
  stream_id: u64,
  section: &[u8],
) -> Option<(Vec<Header>, u64, Vec<u8>)> {
  let required_insert_count = decoder
    .lock()
    .unwrap()
    .read_required_insert_count(section)
    .ok()?;

  for _ in 0..DYNAMIC_TABLE_WAIT_ROUNDS {
    if decoder.lock().unwrap().inserted_count() >= required_insert_count {
      break;
    }

    tokio::time::sleep(Duration::from_millis(10)).await;
  }

  let mut decoder = decoder.lock().unwrap();
  let (headers, _) = decoder.decode(section, u64::MAX).ok()?;
  decoder
    .finish_section(stream_id, required_insert_count)
    .ok()?;

  Some((headers, required_insert_count, decoder.take_instructions()))
}

async fn serve_dynamic_table_connection(
  connection: quinn::Connection,
  record: Arc<Mutex<DynamicTableRecord>>,
) {
  let decoder = Arc::new(Mutex::new(QpackDecoder::with_maximum_capacity(
    DYNAMIC_TABLE_CAPACITY,
  )));
  let mut settings = vec![HTTP3_CONTROL_STREAM_TYPE as u8];
  settings.extend(encode_frame(Http3Frame::Settings {
    max_field_section_size: None,
    qpack_max_table_capacity: Some(DYNAMIC_TABLE_CAPACITY),
    qpack_blocked_streams: Some(DYNAMIC_TABLE_BLOCKED_STREAMS),
    connect_protocol_enabled: None,
    raw: None,
  }));

  let Ok(mut control) = connection.open_uni().await else {
    return;
  };
  let Ok(mut decoder_stream) = connection.open_uni().await else {
    return;
  };
  if control.write_all(&settings).await.is_err()
    || decoder_stream
      .write_all(&[QPACK_DECODER_STREAM_TYPE as u8])
      .await
      .is_err()
  {
    return;
  }

  let uni_connection = connection.clone();
  let uni_decoder = decoder.clone();
  let uni_record = record.clone();
  tokio::spawn(async move {
    while let Ok(stream) = uni_connection.accept_uni().await {
      tokio::spawn(read_uni_stream(
        stream,
        uni_decoder.clone(),
        uni_record.clone(),
      ));
    }
  });

  while let Ok((mut send, mut receive)) = connection.accept_bi().await {
    let Some(section) = read_headers_frame(&mut receive).await else {
      return;
    };
    let Some((headers, required_insert_count, instructions)) =
      decode_request(&decoder, u64::from(receive.id()), &section).await
    else {
      return;
    };

    {
      let mut record = record.lock().unwrap();
      record.sections.push((section.len(), required_insert_count));
      record.padding = headers
        .iter()
        .find(|field| field.name() == PADDING_HEADER_NAME.as_bytes())
        .map(|field| field.value().to_vec());
    }

    if decoder_stream.write_all(&instructions).await.is_err() {
      return;
    }

    let probe = headers
      .iter()
      .find(|header| header.name() == PROBE_HEADER_NAME.as_bytes())
      .map(|header| header.value().to_vec())
      .unwrap_or_default();
    let mut response = encode_frame(Http3Frame::Headers {
      field_section: QpackEncoder::new()
        .encode(0, &[Header::new(b":status", b"200")])
        .unwrap(),
    });
    response.extend(encode_frame(Http3Frame::Data { data: probe }));

    if send.write_all(&response).await.is_err() {
      return;
    }

    let _ = send.finish();
  }
}

async fn serve_dynamic_table_connections(
  endpoint: quinn::Endpoint,
  record: Arc<Mutex<DynamicTableRecord>>,
) {
  while let Some(incoming) = endpoint.accept().await {
    let record = record.clone();

    tokio::spawn(async move {
      if let Ok(connection) = incoming.await {
        serve_dynamic_table_connection(connection, record).await;
      }
    });
  }
}

fn serve_dynamic_table_loopback(
  stream_window: u32,
) -> (Loopback, Arc<Mutex<DynamicTableRecord>>) {
  let record = Arc::new(Mutex::new(DynamicTableRecord::default()));
  let served_record = record.clone();
  let loopback = serve(stream_window, move |endpoint| {
    serve_dynamic_table_connections(endpoint, served_record)
  });

  (loopback, record)
}

async fn answer_before_typing_the_encoder_stream(
  connection: quinn::Connection,
  is_section_blocking: Arc<AtomicBool>,
) {
  let mut settings = vec![HTTP3_CONTROL_STREAM_TYPE as u8];
  settings.extend(encode_frame(Http3Frame::Settings {
    max_field_section_size: None,
    qpack_max_table_capacity: None,
    qpack_blocked_streams: None,
    connect_protocol_enabled: None,
    raw: None,
  }));

  let Ok(mut control) = connection.open_uni().await else {
    return;
  };
  if control.write_all(&settings).await.is_err() {
    return;
  }

  let Ok((mut send, mut receive)) = connection.accept_bi().await else {
    return;
  };
  if read_headers_frame(&mut receive).await.is_none() {
    return;
  }

  let mut encoder = QpackEncoder::new();
  if encoder
    .update_capacity(CHROMIUM_QPACK_MAX_TABLE_CAPACITY, DYNAMIC_TABLE_CAPACITY)
    .is_err()
  {
    return;
  }
  encoder.update_blocked_streams(CHROMIUM_QPACK_BLOCKED_STREAMS);
  encoder.update_encoder_stream_buffered(Some(0));

  let Ok(field_section) = encoder.encode(
    u64::from(send.id()),
    &[
      Header::new(b":status", b"204"),
      Header::new(PROBE_HEADER_NAME.as_bytes(), PROBE_HEADER_VALUE.as_bytes()),
    ],
  ) else {
    return;
  };

  is_section_blocking
    .store(field_section.first() != Some(&0), Ordering::SeqCst);

  if send
    .write_all(&encode_frame(Http3Frame::Headers { field_section }))
    .await
    .is_err()
  {
    return;
  }
  let _ = send.finish();

  tokio::time::sleep(LAZY_ENCODER_STREAM_DELAY).await;

  let Ok(mut encoder_stream) = connection.open_uni().await else {
    return;
  };
  let mut instructions = vec![QPACK_ENCODER_STREAM_TYPE as u8];
  instructions.extend(encoder.take_instructions());
  if encoder_stream.write_all(&instructions).await.is_err() {
    return;
  }

  connection.closed().await;
}

fn serve_lazy_encoder_stream_loopback() -> (Loopback, Arc<AtomicBool>) {
  let is_section_blocking = Arc::new(AtomicBool::new(false));
  let served_flag = is_section_blocking.clone();
  let loopback = serve(1 << 20, move |endpoint| async move {
    while let Some(incoming) = endpoint.accept().await {
      let served_flag = served_flag.clone();

      tokio::spawn(async move {
        if let Ok(connection) = incoming.await {
          answer_before_typing_the_encoder_stream(connection, served_flag)
            .await;
        }
      });
    }
  });

  (loopback, is_section_blocking)
}

fn read_failure(outcome: AnyError<Response>) -> Option<RequestFailure> {
  outcome
    .err()
    .and_then(|error| error.downcast_ref::<RequestFailure>().cloned())
}

fn request_loopback(
  client: &mut Client,
  loopback: &Loopback,
  path: &str,
  body: Option<Vec<u8>>,
) -> AnyError<Response> {
  let url = Url::parse(&format!(
    "https://127.0.0.1:{}{path}",
    loopback.address.port()
  ))
  .unwrap();
  let options: RequestOptions<String, String> = RequestOptions {
    method: if body.is_some() {
      HttpMethod::Post
    } else {
      HttpMethod::Get
    },
    headers: None,
    body,
  };

  futures::executor::block_on(client.request(&url, options))
}

fn build_trusting_client(loopback: &Loopback) -> Client {
  Client::new(Some(ClientProtocolOptions {
    root_certificates_pem: Some(std::fs::read(loopback.roots.path()).unwrap()),
    ..Default::default()
  }))
  .unwrap()
}

fn request_probe(
  client: &mut Client,
  loopback: &Loopback,
  padding: Option<&str>,
) -> Vec<u8> {
  let url =
    Url::parse(&format!("https://127.0.0.1:{}/", loopback.address.port()))
      .unwrap();
  let mut headers = vec![(PROBE_HEADER_NAME, PROBE_HEADER_VALUE)];
  headers.extend(padding.map(|padding| (PADDING_HEADER_NAME, padding)));
  let options = RequestOptions {
    method: HttpMethod::Get,
    headers: Some(headers),
    body: None,
  };

  futures::executor::block_on(client.request(&url, options))
    .unwrap()
    .body
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum WirePacket {
  Initial,
  ZeroRtt,
  Handshake,
  Short,
}

struct Relay {
  worker: Option<std::thread::JoinHandle<()>>,
  address: SocketAddr,
  datagrams: Arc<Mutex<Vec<Vec<u8>>>>,
  is_stopped: Arc<AtomicBool>,
  is_server_muted: Arc<AtomicBool>,
}

impl Drop for Relay {
  fn drop(&mut self) {
    self.is_stopped.store(true, Ordering::SeqCst);
    if let Some(worker) = self.worker.take()
      && let Err(error) = worker.join()
      && !std::thread::panicking()
    {
      std::panic::resume_unwind(error);
    }
  }
}

fn read_wire_varint(bytes: &[u8], offset: &mut usize) -> Option<usize> {
  let first = *bytes.get(*offset)?;
  let length = 1usize << (first >> 6);
  let mut value = u64::from(first & 0x3f);

  for index in 1..length {
    value = (value << 8) | u64::from(*bytes.get(*offset + index)?);
  }

  *offset += length;

  usize::try_from(value).ok()
}

fn read_wire_packets(datagram: &[u8]) -> Option<Vec<(WirePacket, usize)>> {
  let mut packets = Vec::new();
  let mut offset = 0;

  while offset < datagram.len() {
    let first = datagram[offset];

    if first & LONG_HEADER_BIT == 0 {
      packets.push((WirePacket::Short, datagram.len() - offset));

      return Some(packets);
    }

    let start = offset;
    let packet_type = match first & LONG_PACKET_TYPE_MASK {
      INITIAL_PACKET_TYPE => WirePacket::Initial,
      HANDSHAKE_PACKET_TYPE => WirePacket::Handshake,
      _ => WirePacket::ZeroRtt,
    };

    offset += 5;
    offset += 1 + usize::from(*datagram.get(offset)?);
    offset += 1 + usize::from(*datagram.get(offset)?);

    if packet_type == WirePacket::Initial {
      let token_length = read_wire_varint(datagram, &mut offset)?;

      offset += token_length;
    }

    let length = read_wire_varint(datagram, &mut offset)?;

    offset += length;
    packets.push((packet_type, offset - start));
  }

  (offset == datagram.len()).then_some(packets)
}

fn relay_to(server: SocketAddr) -> Relay {
  let socket = std::net::UdpSocket::bind(SocketAddr::new(
    IpAddr::V4(Ipv4Addr::LOCALHOST),
    0,
  ))
  .unwrap();
  let address = socket.local_addr().unwrap();
  let datagrams = Arc::new(Mutex::new(Vec::new()));
  let is_stopped = Arc::new(AtomicBool::new(false));
  let record = datagrams.clone();
  let stop = is_stopped.clone();
  let is_server_muted = Arc::new(AtomicBool::new(false));
  let mute = is_server_muted.clone();

  socket.set_read_timeout(Some(RELAY_READ_TIMEOUT)).unwrap();
  let worker = std::thread::spawn(move || {
    std::thread::scope(|scope| {
      let (sender, receiver) = std::sync::mpsc::channel::<Vec<u8>>();
      let outbound = &socket;
      let stopped = &stop;
      scope.spawn(move || {
        for datagram in receiver {
          if stopped.load(Ordering::SeqCst) {
            break;
          }
          std::thread::sleep(RELAY_DELAY);
          outbound.send_to(&datagram, server).unwrap();
        }
      });

      let mut buffer = vec![0u8; RECEIVE_BUFFER_SIZE];
      let mut client = None;
      while !stop.load(Ordering::SeqCst) {
        let (length, source) = match socket.recv_from(&mut buffer) {
          Ok(datagram) => datagram,
          Err(error)
            if matches!(
              error.kind(),
              std::io::ErrorKind::WouldBlock
                | std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::Interrupted
            ) =>
          {
            continue;
          }
          Err(error) => panic!("loopback receive failed: {error}"),
        };

        if source == server {
          if let Some(client) = client
            && !mute.load(Ordering::SeqCst)
          {
            let _ = socket.send_to(&buffer[..length], client);
          }
          continue;
        }

        client = Some(source);
        let datagram = buffer[..length].to_vec();
        record.lock().unwrap().push(datagram.clone());
        if sender.send(datagram).is_err() {
          break;
        }
      }
    });
  });

  Relay {
    worker: Some(worker),
    address,
    datagrams,
    is_stopped,
    is_server_muted,
  }
}

fn request_address(
  client: &mut Client,
  address: SocketAddr,
  path: &str,
) -> AnyError<Response> {
  let url =
    Url::parse(&format!("https://127.0.0.1:{}{path}", address.port())).unwrap();
  let options: RequestOptions<String, String> =
    RequestOptions::new(HttpMethod::Get);

  futures::executor::block_on(client.request(&url, options))
}

#[test]
fn a_full_handshake_acknowledges_the_server_flight_before_its_finished_as_chrome_does()
 {
  let loopback = serve_loopback(1 << 20);
  let relay = relay_to(loopback.address);
  let mut client = build_trusting_client(&loopback);
  let recorder = FlightRecorder::attach(&mut client);
  *recorder.first.borrow_mut() = None;
  let status = request_address(&mut client, relay.address, "/")
    .map(|response| response.status)
    .ok();
  let shapes = recorder.shapes.borrow();
  let received = read_shapes(&relay);
  assert!(
    shapes
      .iter()
      .flatten()
      .any(|(packet, _)| *packet == WirePacket::Initial)
  );
  let first_handshake = shapes
    .iter()
    .position(|packets| {
      packets
        .iter()
        .any(|(kind, _)| *kind == WirePacket::Handshake)
    })
    .unwrap();
  let acknowledgement = &shapes[first_handshake];
  let finished = shapes
    .get(first_handshake + 1)
    .unwrap_or_else(|| panic!("no following datagram in {shapes:?}"));

  assert_eq!(status, Some(200));
  assert!(
    shapes.iter().chain(&received).all(|packets| {
      packets.iter().map(|(_, length)| length).sum::<usize>()
        <= CLIENT_DATAGRAM_LIMIT
    }),
    "Chrome never sends a datagram above 1250 bytes, path MTU probes included"
  );
  assert!(
    shapes.iter().chain(&received).all(|packets| {
      !packets.iter().any(|(kind, _)| *kind == WirePacket::Initial)
        || packets.iter().map(|(_, length)| length).sum::<usize>()
          == CLIENT_DATAGRAM_LIMIT
    }),
    "a datagram with an Initial packet is 1250 bytes long and its padding is inside the Initial packet, so its packets cover it whole"
  );
  assert!(
    acknowledgement
      .iter()
      .all(|(kind, length)| *kind != WirePacket::Short
        && (*kind != WirePacket::Handshake
          || *length < ACKNOWLEDGEMENT_PACKET_LIMIT)),
    "the first Handshake packet only acknowledges the server flight, as Chrome's does while it verifies the certificate, sent {shapes:?}, received {received:?}"
  );
  assert_eq!(
    finished.iter().map(|(kind, _)| *kind).collect::<Vec<_>>(),
    vec![WirePacket::Handshake, WirePacket::Short],
    "the Finished leaves after the acknowledgement, coalesced with the control streams in a 1-RTT packet"
  );
}

#[test]
fn a_session_and_round_trip_time_kept_from_one_client_resume_the_connection_of_the_next()
 {
  let loopback = serve_loopback(1 << 20);
  let mut first = build_trusting_client(&loopback);
  let first_status = request_loopback(&mut first, &loopback, "/", None)
    .map(|response| response.status)
    .ok();
  let sessions = first.take_received_sessions();
  let smoothed_rtt = first.read_smoothed_rtt();
  let was_first_resumed = first.check_resumed();
  let mut next = build_trusting_client(&loopback);

  next.set_resumption(sessions.last().cloned(), first.take_address_token());
  next.set_initial_rtt_estimate(smoothed_rtt);

  let sent_rtt = next
    .compose_connection_config()
    .and_then(|config| config.local_transport_params.google_initial_rtt);
  let next_status = request_loopback(&mut next, &loopback, "/", None)
    .map(|response| response.status)
    .ok();

  assert_eq!(
    (
      first_status,
      was_first_resumed,
      sessions.is_empty(),
      next_status,
      next.check_resumed()
    ),
    (Some(200), false, false, Some(200), true),
    "the tickets a connection received resume a later connection made by another client, as Chrome's session cache outlives the session"
  );
  assert_eq!(
    sent_rtt,
    smoothed_rtt.and_then(|rtt| u32::try_from(rtt.as_micros()).ok())
  );
}

fn read_finished_packet_lengths() -> std::ops::RangeInclusive<usize> {
  let length = CHROME_RESUMED_FINISHED_PACKET_LENGTH
    - CHROME_SERVER_CONNECTION_ID_LENGTH
    + QUINN_CONNECTION_ID_LENGTH;

  length..=length + 1
}

fn serve_loopback_with_early_data() -> Loopback {
  serve_with_early_data(1 << 20, QUIC_EARLY_DATA_SIZE, |endpoint, counts| {
    serve_connections(endpoint, Departure::Stays, counts)
  })
}

fn issue_sessions(
  issuer: &Loopback,
  destination: SocketAddr,
  additional_roots: Option<&Loopback>,
) -> (Client, Vec<Vec<u8>>) {
  let mut roots = std::fs::read(issuer.roots.path()).unwrap();
  if let Some(additional) = additional_roots {
    roots.extend(std::fs::read(additional.roots.path()).unwrap());
  }
  let options = ClientProtocolOptions {
    root_certificates_pem: Some(roots),
    ..Default::default()
  };
  let mut issued = Client::new(Some(options.clone())).unwrap();
  let origin = Url::parse(&format!("https://{destination}/")).unwrap();
  issued.open(&origin, issuer.address).unwrap();
  request_address(&mut issued, destination, "/").unwrap();
  let sessions = issued.take_received_sessions();
  assert!(!sessions.is_empty());
  (Client::new(Some(options)).unwrap(), sessions)
}

#[test]
fn resumption_requires_matching_origin_and_verifier() {
  let issuer = serve_loopback_with_early_data();
  let other = serve_loopback_with_early_data();
  let (mut client, sessions) = issue_sessions(&issuer, other.address, None);
  let ticket = sessions.last().unwrap();
  let mut different = build_trusting_client(&other);
  different.set_resumption(Some(ticket.clone()), None);
  assert!(different.state.borrow().sessions.is_empty());

  let mut modified = ticket.clone();
  modified[0] ^= 1;
  client.set_resumption(Some(modified), Some(ticket.clone()));
  assert!(client.state.borrow().sessions.is_empty());
  assert!(client.state.borrow().address_token.is_none());

  client.set_resumption(Some(ticket.clone()), None);
  assert_eq!(client.state.borrow().sessions.len(), 1);
  client.set_resumption(None, None);
  assert!(client.state.borrow().sessions.is_empty());

  client.set_resumption(Some(ticket.clone()), None);
  request_loopback(&mut client, &issuer, "/wrong-origin", None).unwrap();
  assert!(!client.check_resumed());
  assert!(!check_early_data_accepted(&mut client));
}

type Flight = Vec<(Vec<u8>, PacketInfo)>;

struct FlightRecorder {
  sender: UdpSender,
  first: RefCell<Option<Flight>>,
  shapes: RefCell<Vec<Vec<(WirePacket, usize)>>>,
}

impl PacketSendHandler for FlightRecorder {
  fn on_packets_send(
    &self,
    packets: &[(Vec<u8>, PacketInfo)],
  ) -> crate::Result<usize> {
    if let Some(first) = self.first.borrow_mut().as_mut() {
      first.extend_from_slice(packets);
      return Ok(packets.len());
    }
    let sent = self.sender.on_packets_send(packets)?;
    self.shapes.borrow_mut().extend(
      packets[..sent]
        .iter()
        .map(|(bytes, _)| read_wire_packets(bytes).unwrap()),
    );
    Ok(sent)
  }
}

impl FlightRecorder {
  fn attach(client: &mut Client) -> Rc<Self> {
    let recorder = Rc::new(Self {
      sender: UdpSender {
        socket_ipv4: Some(
          client.socket_ipv4.as_ref().unwrap().udp_socket.clone(),
        ),
        socket_ipv6: None,
      },
      first: RefCell::new(Some(Vec::new())),
      shapes: RefCell::default(),
    });
    client.endpoint = Endpoint::new(
      Box::new(client.config.clone()),
      Box::new(ClientHandler::new(client.state.clone())),
      recorder.clone(),
    );
    recorder
  }

  fn request(&self, client: &mut Client, url: &Url) -> u16 {
    let options: RequestOptions<String, String> =
      RequestOptions::new(HttpMethod::Get);
    let exchange = client.start_request(url, options).unwrap();
    client.service().unwrap();
    let first = self.first.take().unwrap();
    assert_eq!(self.on_packets_send(&first).unwrap(), first.len());

    let socket = self.sender.socket_ipv4.as_ref().unwrap();
    let local = socket.local_addr().unwrap();
    let index = client.state.borrow().current_connection_index.unwrap();
    let deadline = Instant::now() + VERIFICATION_DEADLINE;
    while !client
      .endpoint
      .conn_get_mut(index)
      .unwrap()
      .is_established()
    {
      assert!(Instant::now() < deadline);
      match socket.recv_from(&mut client.receive_buffer) {
        Ok((length, peer)) => {
          let packet = PacketInfo::new(peer, local, Instant::now());
          client
            .endpoint
            .recv(&mut client.receive_buffer[..length], &packet)
            .unwrap();
        }
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
          client.wait(VERIFICATION_POLL).unwrap();
        }
        Err(error) => panic!("loopback receive failed: {error}"),
      }
    }
    client.endpoint.process_connections().unwrap();
    drive_exchange(client, exchange).unwrap()
  }
}

fn read_shapes(relay: &Relay) -> Vec<Vec<(WirePacket, usize)>> {
  relay
    .datagrams
    .lock()
    .unwrap()
    .iter()
    .map(|datagram| read_wire_packets(datagram).unwrap())
    .collect()
}

fn list_kinds(shapes: &[Vec<(WirePacket, usize)>]) -> Vec<Vec<WirePacket>> {
  shapes
    .iter()
    .map(|packets| packets.iter().map(|(kind, _)| *kind).collect())
    .collect()
}

fn list_zero_rtt_lengths(shapes: &[Vec<(WirePacket, usize)>]) -> Vec<usize> {
  shapes
    .iter()
    .flatten()
    .filter(|(kind, _)| *kind == WirePacket::ZeroRtt)
    .map(|(_, length)| *length)
    .collect()
}

fn check_early_data_accepted(client: &mut Client) -> bool {
  let index = client.state.borrow().current_connection_index;

  index
    .and_then(|index| client.endpoint.conn_get_mut(index))
    .is_some_and(|connection| connection.check_early_data_accepted())
}

fn count_answers(server: &Loopback, path: &str) -> usize {
  server
    .answers
    .lock()
    .unwrap()
    .get(path)
    .copied()
    .unwrap_or(0)
}

#[test]
fn a_resumed_connection_sends_its_control_stream_and_then_its_request_in_0_rtt_as_chrome_does()
 {
  let loopback = serve_loopback_with_early_data();
  let (mut client, sessions) =
    issue_sessions(&loopback, loopback.address, None);
  let recorder = FlightRecorder::attach(&mut client);
  let path = "/early-data/accepted";
  let url = Url::parse(&format!("https://{}{path}", loopback.address)).unwrap();

  client.set_resumption(sessions.last().cloned(), None);
  let status = recorder.request(&mut client, &url);
  let shapes = recorder.shapes.borrow();
  let lengths: Vec<usize> = shapes
    .iter()
    .map(|packets| packets.iter().map(|(_, length)| length).sum())
    .collect();
  let kinds = list_kinds(&shapes);

  assert_eq!(
    (
      status,
      check_early_data_accepted(&mut client),
      count_answers(&loopback, path)
    ),
    (200, true, 1)
  );
  assert_eq!(
    kinds.get(..5),
    Some(
      &[
        vec![WirePacket::Initial],
        vec![WirePacket::Initial],
        vec![WirePacket::ZeroRtt],
        vec![WirePacket::ZeroRtt],
        vec![WirePacket::Handshake],
      ][..]
    ),
    "Chrome sends its ClientHello in two Initial datagrams, its control stream in a 0-RTT datagram of its own, its request in the next one, and its Finished alone in a Handshake datagram, got {kinds:?} of {lengths:?}"
  );
  assert!(
    lengths[..2] == [CLIENT_DATAGRAM_LIMIT, CLIENT_DATAGRAM_LIMIT]
      && CHROME_ZERO_RTT_CONTROL_STREAM_PACKET_LENGTHS.contains(&lengths[2])
      && read_finished_packet_lengths().contains(&lengths[4]),
    "the control stream packet is as long as Chrome's, 75 to 82 bytes as QuicSendControlStream draws a GREASE setting value of four or eight bytes and zero to three bytes of GREASE frame payload, 77 to 81 in the capture, and four bytes less for each GREASE identifier it draws below 2^30, and the Finished packet is Chrome's but for the server's connection ID and an acknowledgement delay of up to two bytes, got {lengths:?}"
  );
}

#[test]
fn a_connection_opened_before_its_request_sends_the_request_in_0_rtt_after_its_control_stream()
 {
  let loopback = serve_loopback_with_early_data();
  let (mut client, sessions) =
    issue_sessions(&loopback, loopback.address, None);
  let recorder = FlightRecorder::attach(&mut client);
  let path = "/early-data/opened";
  let url = Url::parse(&format!("https://{}{path}", loopback.address)).unwrap();

  client.set_resumption(sessions.last().cloned(), None);
  client.open(&url, loopback.address).unwrap();
  client.service().unwrap();

  let is_in_early_data = client.check_in_early_data();
  let status = recorder.request(&mut client, &url);
  let kinds = list_kinds(&recorder.shapes.borrow());

  assert_eq!(
    (
      is_in_early_data,
      status,
      check_early_data_accepted(&mut client),
      count_answers(&loopback, path)
    ),
    (true, 200, true, 1)
  );
  assert_eq!(
    kinds.get(..5),
    Some(
      &[
        vec![WirePacket::Initial],
        vec![WirePacket::Initial],
        vec![WirePacket::ZeroRtt],
        vec![WirePacket::ZeroRtt],
        vec![WirePacket::Handshake],
      ][..]
    ),
    "a connection opened before its request is usable in 0-RTT once its control stream left, as Chrome's session is before its stream, and the request follows in the next 0-RTT datagram, got {kinds:?}"
  );
}

#[test]
fn a_connection_that_requires_confirmation_sends_only_its_control_stream_in_0_rtt()
 {
  let loopback = serve_loopback_with_early_data();
  let relay = relay_to(loopback.address);
  let (mut client, sessions) = issue_sessions(&loopback, relay.address, None);
  let path = "/early-data/confirmed";

  client.set_resumption(sessions.last().cloned(), None);
  client.set_confirmation_required(true);

  let status = request_address(&mut client, relay.address, path)
    .map(|response| response.status)
    .ok();
  let shapes = read_shapes(&relay);

  let zero_rtt_lengths = list_zero_rtt_lengths(&shapes);

  assert_eq!(
    (status, check_early_data_accepted(&mut client)),
    (Some(200), true)
  );
  assert!(
    zero_rtt_lengths.len() == 1
      && CHROME_ZERO_RTT_CONTROL_STREAM_PACKET_LENGTHS
        .contains(&zero_rtt_lengths[0]),
    "a session that requires confirmation still sends its SETTINGS in 0-RTT and holds its requests until the handshake completes, got {:?} of {:?}",
    list_kinds(&shapes),
    zero_rtt_lengths
  );
}

#[test]
fn a_server_that_rejects_early_data_receives_the_request_again_after_the_handshake()
 {
  let issuer = serve_loopback_with_early_data();
  let rejecting =
    serve_with_early_data(16, QUIC_EARLY_DATA_SIZE, |endpoint, counts| {
      serve_connections(endpoint, Departure::Stays, counts)
    });
  let relay = relay_to(rejecting.address);
  let (mut client, sessions) =
    issue_sessions(&issuer, relay.address, Some(&rejecting));
  let path = "/early-data/rejected";
  let kept = sessions.first().cloned().unwrap();

  client.set_resumption(Some(kept.clone()), None);
  client.set_resumption(sessions.last().cloned(), None);

  let status = request_address(&mut client, relay.address, path)
    .map(|response| response.status)
    .ok();
  let kinds = list_kinds(&read_shapes(&relay));
  let first_handshake = kinds
    .iter()
    .position(|packets| packets.contains(&WirePacket::Handshake))
    .unwrap_or(kinds.len());

  assert_eq!(
    (
      status,
      client.check_early_data_rejected(),
      count_answers(&rejecting, path),
      client.take_received_sessions().contains(&kept)
    ),
    (Some(200), true, 1, false)
  );
  assert!(
    kinds[..first_handshake]
      .iter()
      .flatten()
      .any(|kind| *kind == WirePacket::ZeroRtt)
      && !kinds[first_handshake..]
        .iter()
        .flatten()
        .any(|kind| *kind == WirePacket::ZeroRtt)
      && kinds[first_handshake..]
        .iter()
        .flatten()
        .any(|kind| *kind == WirePacket::Short),
    "the request sent in 0-RTT goes again in 1-RTT and nothing more leaves in 0-RTT once the server rejects it, got {kinds:?}"
  );
}

#[test]
fn a_rejection_of_early_data_and_a_completed_handshake_are_still_reported_once_the_connection_closed()
 {
  let issuer = serve_loopback_with_early_data();
  let rejecting = serve_loopback_with_early_data();
  let (mut client, sessions) =
    issue_sessions(&issuer, rejecting.address, Some(&rejecting));

  client.set_resumption(sessions.last().cloned(), None);
  request_loopback(&mut client, &rejecting, "/early-data/closed", None)
    .unwrap();
  client.close(0, b"70:net error").unwrap();

  let deadline = Instant::now() + Duration::from_secs(5);

  while client.check_open() {
    assert!(Instant::now() < deadline);
    client.service().unwrap();
    client.wait(Duration::from_millis(10)).unwrap();
  }

  assert_eq!(
    (
      client.check_early_data_rejected(),
      client.check_handshake_completed()
    ),
    (true, true),
    "a caller that learns of the rejection after the connection closed still clears early data from the tickets it keeps, as TlsClientHandshaker::HandleZeroRttReject does at the moment of the rejection"
  );
}

#[test]
fn a_ticket_copied_without_early_data_by_a_client_without_a_connection_resumes_without_0_rtt()
 {
  let loopback = serve_loopback_with_early_data();
  let relay = relay_to(loopback.address);
  let (mut copier, sessions) = issue_sessions(&loopback, relay.address, None);
  let original = sessions.last().cloned().unwrap();
  let copied = copier.copy_session_without_early_data(&original).unwrap();
  let mut client = build_trusting_client(&loopback);

  client.set_resumption(Some(copied.clone()), None);

  let status =
    request_address(&mut client, relay.address, "/early-data/copied")
      .map(|response| response.status)
      .ok();
  let shapes = read_shapes(&relay);

  assert_eq!(
    (
      status,
      client.check_resumed(),
      copied == original,
      list_zero_rtt_lengths(&shapes)
    ),
    (Some(200), true, false, vec![])
  );
}

#[test]
fn a_too_early_answer_is_sent_again_once_only_when_the_server_accepted_early_data()
 {
  let loopback = serve_loopback_with_early_data();
  let (mut resumed, sessions) =
    issue_sessions(&loopback, loopback.address, None);
  let mut full = build_trusting_client(&loopback);
  let resumed_path = "/too-early/resumed";
  let full_path = "/too-early/full";

  resumed.set_resumption(sessions.last().cloned(), None);

  let resumed_status =
    request_loopback(&mut resumed, &loopback, resumed_path, None)
      .map(|response| response.status)
      .ok();
  let full_status = request_loopback(&mut full, &loopback, full_path, None)
    .map(|response| response.status)
    .ok();

  assert_eq!(
    (
      resumed_status,
      count_answers(&loopback, resumed_path),
      full_status,
      count_answers(&loopback, full_path)
    ),
    (Some(200), 2, Some(TOO_EARLY_STATUS), 1)
  );
}

#[test]
fn requests_started_together_share_one_connection() {
  let loopback = serve_loopback(1 << 20);
  let mut client = build_trusting_client(&loopback);
  let url =
    Url::parse(&format!("https://127.0.0.1:{}/", loopback.address.port()))
      .unwrap();
  assert_eq!(
    client
      .start_request_on_existing(&url, RequestOptions::new(HttpMethod::Get)),
    Ok(None)
  );
  assert!(!client.check_open());
  let first = client
    .start_request(&url, RequestOptions::new(HttpMethod::Get))
    .unwrap();
  let second = client
    .start_request_on_existing(&url, RequestOptions::new(HttpMethod::Get))
    .unwrap()
    .unwrap();
  let mut outcomes = BTreeMap::new();
  let deadline = Instant::now() + REQUEST_TIMEOUT;

  while outcomes.len() < 2 && Instant::now() < deadline {
    client.service().unwrap();

    for exchange_id in [first, second] {
      if let Some(outcome) = client.take_outcome(exchange_id) {
        outcomes.insert(exchange_id, outcome.map(|response| response.status));
      }
    }

    if outcomes.len() < 2 {
      client
        .wait(deadline.saturating_duration_since(Instant::now()))
        .unwrap();
    }
  }

  assert_eq!(
    outcomes.into_values().collect::<Vec<_>>(),
    vec![Ok(200), Ok(200)]
  );
  assert!(client.check_usable() && client.check_idle());
}

async fn answer_with_status(send: &mut quinn::SendStream, status: &[u8]) {
  let section = QpackEncoder::new()
    .encode(0, &[Header::new(b":status", status)])
    .unwrap();
  send
    .write_all(&encode_frame(Http3Frame::Headers {
      field_section: section,
    }))
    .await
    .unwrap();
  send.finish().unwrap();
}

fn serve_interrupted_request(
  should_answer_early: bool,
) -> (Loopback, std::sync::mpsc::Receiver<u64>) {
  let (sender, headers) = std::sync::mpsc::channel();
  let loopback = serve(16 * 1024, move |endpoint| async move {
    let connection = endpoint.accept().await.unwrap().await.unwrap();
    let mut control = connection.open_uni().await.unwrap();
    control
      .write_all(&[HTTP3_CONTROL_STREAM_TYPE as u8, 4, 0])
      .await
      .unwrap();
    let (mut send, mut receive) = connection.accept_bi().await.unwrap();
    read_headers_frame(&mut receive).await.unwrap();
    sender.send(u64::from(receive.id())).unwrap();
    let stopped = async {
      let reset = if should_answer_early {
        answer_with_status(&mut send, b"413").await;
        receive.received_reset().await.unwrap()
      } else {
        send.stopped().await.unwrap()
      };
      reset.is_some_and(|code| {
        code.into_inner() == Http3Error::RequestCancelled.to_wire()
      })
    };
    let has_stopped = tokio::time::timeout(VERIFICATION_DEADLINE, stopped)
      .await
      .unwrap_or(false);
    let (mut next, mut body) = connection.accept_bi().await.unwrap();
    read_headers_frame(&mut body).await.unwrap();
    answer_with_status(&mut next, if has_stopped { b"200" } else { b"500" })
      .await;
    connection.closed().await;
  });
  (loopback, headers)
}

#[test]
fn a_cancelled_request_leaves_its_connection_usable() {
  let (loopback, headers) = serve_interrupted_request(false);
  let mut client = build_trusting_client(&loopback);
  let url =
    Url::parse(&format!("https://127.0.0.1:{}/", loopback.address.port()))
      .unwrap();
  let cancelled = client
    .start_request(&url, RequestOptions::new(HttpMethod::Get))
    .unwrap();

  let stream_id = wait_for_signal(&mut client, &headers);
  assert_eq!(
    client.state.borrow().exchanges[&cancelled].stream_id,
    Some(stream_id)
  );
  let connection = client.state.borrow().current_connection_index.unwrap();
  client.cancel_request(cancelled);

  let next = request_loopback(&mut client, &loopback, "/", None)
    .map(|response| response.status)
    .ok();

  assert_eq!(
    (
      next,
      client.take_outcome(cancelled).is_none(),
      client.state.borrow().current_connection_index
    ),
    (Some(200), true, Some(connection)),
    "Chrome resets the stream of a cancelled request and keeps its session for the next one"
  );
}

#[test]
fn a_closed_connection_sends_its_transport_error_and_reason_once() {
  let (closings, closed) = std::sync::mpsc::channel();
  let loopback = serve(1 << 20, move |endpoint| async move {
    if let Some(incoming) = endpoint.accept().await
      && let Ok(connection) = incoming.await
    {
      let _ = closings.send(connection.closed().await);
    }
  });
  let mut client = build_trusting_client(&loopback);
  let without_connection = client.close(0, b"70:net error").is_ok();
  let url =
    Url::parse(&format!("https://127.0.0.1:{}/", loopback.address.port()))
      .unwrap();

  client
    .start_request(&url, RequestOptions::new(HttpMethod::Get))
    .unwrap();

  let handshake_deadline = Instant::now() + Duration::from_secs(5);
  let check_confirmed = |client: &mut Client| {
    let index = client.state.borrow().current_connection_index;

    index
      .and_then(|index| client.endpoint.conn_get_mut(index))
      .is_some_and(|connection| connection.is_confirmed())
  };

  while !check_confirmed(&mut client) {
    assert!(Instant::now() < handshake_deadline);
    client.service().unwrap();
    client.wait(Duration::from_millis(10)).unwrap();
  }

  let first = client.close(0, b"70:net error").is_ok();
  let second = client.close(0, b"70:net error").is_ok();
  let is_usable = client.check_usable();
  let received = match closed.recv_timeout(Duration::from_secs(5)).unwrap() {
    quinn::ConnectionError::ConnectionClosed(close) => {
      Some((close.error_code, close.reason.to_vec()))
    }
    _ => None,
  };

  assert_eq!(
    (without_connection, first, second, is_usable, received),
    (
      false,
      true,
      false,
      false,
      Some((
        quinn::TransportErrorCode::NO_ERROR,
        b"70:net error".to_vec()
      )),
    ),
    "a close sends one transport CONNECTION_CLOSE with the given code and reason phrase, as QuicConnection::CloseConnection does with SEND_CONNECTION_CLOSE_PACKET, leaves the connection unusable, and is refused without a connection or once the connection is closing"
  );
}

#[test]
fn a_close_before_the_handshake_is_confirmed_leaves_at_every_level_the_client_holds_keys_for()
 {
  let (closings, closed) = std::sync::mpsc::channel();
  let loopback = serve(1 << 20, move |endpoint| async move {
    if let Some(incoming) = endpoint.accept().await {
      let close = match incoming.await {
        Ok(connection) => connection.closed().await,
        Err(error) => error,
      };
      let _ = closings.send(close);
    }
  });
  let relay = relay_to(loopback.address);
  let mut client = build_trusting_client(&loopback);
  let url = Url::parse(&format!("https://127.0.0.1:{}/", relay.address.port()))
    .unwrap();

  client
    .start_request(&url, RequestOptions::new(HttpMethod::Get))
    .unwrap();

  let deadline = Instant::now() + Duration::from_secs(5);

  while !client.check_handshake_completed() {
    assert!(Instant::now() < deadline);
    client.service().unwrap();
    client.wait(Duration::from_millis(10)).unwrap();
  }

  relay.is_server_muted.store(true, Ordering::SeqCst);

  let index = client.state.borrow().current_connection_index.unwrap();
  let expected = client
    .endpoint
    .conn_get_mut(index)
    .unwrap()
    .list_close_packet_types()
    .into_iter()
    .map(|packet_type| match packet_type {
      crate::packet::PacketType::Initial => WirePacket::Initial,
      crate::packet::PacketType::Handshake => WirePacket::Handshake,
      crate::packet::PacketType::ZeroRTT => WirePacket::ZeroRtt,
      _ => WirePacket::Short,
    })
    .collect::<Vec<_>>();
  let sent = client
    .endpoint
    .conn_get_mut(index)
    .unwrap()
    .stats()
    .sent_count;
  let sent_before = loop {
    let shapes = read_shapes(&relay);
    let recorded = shapes.iter().map(Vec::len).sum::<usize>() as u64;
    if recorded >= sent {
      assert_eq!(recorded, sent);
      break shapes.len();
    }
    assert!(Instant::now() < deadline);
    std::thread::yield_now();
  };

  client.close(0, b"70:net error").unwrap();

  let received = match closed.recv_timeout(Duration::from_secs(5)).unwrap() {
    quinn::ConnectionError::ConnectionClosed(close) => {
      Some((close.error_code, close.reason.to_vec()))
    }
    _ => None,
  };
  let datagrams = relay.datagrams.lock().unwrap()[sent_before..].to_vec();
  let packets = datagrams
    .first()
    .and_then(|datagram| read_wire_packets(datagram))
    .unwrap_or_default();
  let packet_types = packets
    .iter()
    .map(|(packet_type, _)| *packet_type)
    .collect::<Vec<_>>();
  let expected_length = if expected.contains(&WirePacket::Initial) {
    CLIENT_DATAGRAM_LIMIT
  } else {
    packets.iter().map(|(_, length)| length).sum()
  };

  assert!(expected.ends_with(&[WirePacket::Handshake, WirePacket::Short]));
  assert_eq!(
    (
      datagrams.len(),
      packet_types,
      datagrams.first().map(Vec::len),
      received
    ),
    (
      1,
      expected,
      Some(expected_length),
      Some((
        quinn::TransportErrorCode::NO_ERROR,
        b"70:net error".to_vec()
      )),
    ),
    "QuicConnection::SendConnectionClosePacket sends the CONNECTION_CLOSE at every encryption level it still holds keys for, coalesced into one datagram from Initial to 1-RTT, and a datagram that carries an Initial packet is padded to the full packet size, so a server whose handshake is not confirmed yet reads the close"
  );
}

#[test]
fn a_server_with_a_dynamic_table_reads_the_fields_the_encoder_stream_inserts() {
  let (loopback, record) = serve_dynamic_table_loopback(1 << 20);
  let mut client = build_trusting_client(&loopback);

  let bodies: Vec<Vec<u8>> = (0..3)
    .map(|_| request_probe(&mut client, &loopback, None))
    .collect();
  let record = record.lock().unwrap();
  let mut uni_streams = record.uni_streams.clone();
  uni_streams.sort();

  assert_eq!(bodies, vec![PROBE_HEADER_VALUE.as_bytes().to_vec(); 3]);
  assert_eq!(
    uni_streams,
    vec![
      (2, HTTP3_CONTROL_STREAM_TYPE),
      (10, QPACK_ENCODER_STREAM_TYPE)
    ],
    "the decoder stream is reserved before the encoder stream and stays unsent while it has nothing to say"
  );
  assert!(
    record.sections[2].1 > 0,
    "the fields of a request are inserted into the dynamic table of a server that allows one, got {:?}",
    record.sections
  );
  assert_eq!(
    record.sections[1], record.sections[2],
    "a request repeating acknowledged fields refers to their entries again"
  );
}

#[test]
fn fields_larger_than_the_window_of_the_encoder_stream_arrive_whole() {
  let (loopback, record) = serve_dynamic_table_loopback(SMALL_STREAM_WINDOW);
  let mut client = build_trusting_client(&loopback);
  let padding = "a".repeat(PADDING_LENGTH);

  let bodies = [
    request_probe(&mut client, &loopback, None),
    request_probe(&mut client, &loopback, Some(&padding)),
  ];

  assert_eq!(bodies, [PROBE_HEADER_VALUE.as_bytes(); 2]);
  let record = record.lock().unwrap();
  assert_eq!(record.padding.as_deref(), Some(padding.as_bytes()));
  let (section_length, insert_count) = record.sections[1];
  assert!(
    insert_count > 0 && section_length < SMALL_STREAM_WINDOW as usize,
    "the padding goes into the dynamic table through an encoder stream whose window it outgrows"
  );
}

#[test]
fn a_body_less_answer_waiting_for_inserts_from_an_encoder_stream_typed_after_it_arrives()
 {
  let (loopback, is_section_blocking) = serve_lazy_encoder_stream_loopback();
  let mut client = build_trusting_client(&loopback);

  let response = request_loopback(&mut client, &loopback, "/", None).unwrap();

  assert!(
    is_section_blocking.load(Ordering::SeqCst),
    "the answer refers to an entry the encoder stream inserts after it"
  );
  assert_eq!(response.status, 204);
  assert_eq!(response.headers[PROBE_HEADER_NAME], PROBE_HEADER_VALUE);
}

#[test]
fn a_client_with_a_certificate_verifier_of_its_own_loads_no_trust_anchor() {
  let immediate: CertificateVerifier = Arc::new(|_chain: &[&[u8]]| true);
  let asynchronous: AsynchronousCertificateVerifier = Arc::new(
    |_chain: Vec<Vec<u8>>, _verification: crate::CertificateVerification| {},
  );
  let counts = [
    ClientProtocolOptions {
      certificate_verifier: Some(immediate),
      ..Default::default()
    },
    ClientProtocolOptions {
      asynchronous_certificate_verifier: Some(asynchronous),
      ..Default::default()
    },
  ]
  .iter()
  .map(|protocol_options| {
    create_client_tls_config(protocol_options)
      .unwrap()
      .count_trust_anchors()
  })
  .collect::<Vec<_>>();
  let default_count =
    create_client_tls_config(&ClientProtocolOptions::default())
      .unwrap()
      .count_trust_anchors();

  assert!(
    counts == [0, 0] && (cfg!(not(windows)) || default_count > 0),
    "a verifier the caller gives decides the handshake from the peer chain alone, so the store of its context is never read and the system roots are not loaded into it, while a client without one verifies against them, {counts:?}, {default_count}"
  );
}

#[test]
fn a_certificate_verifier_decides_the_handshake_from_the_peer_chain_alone() {
  let loopback = serve_loopback(1 << 20);
  let mut outcomes = Vec::new();

  for is_accepted in [true, false] {
    let chains = Arc::new(Mutex::new(Vec::new()));
    let verifier: CertificateVerifier = Arc::new({
      let chains = chains.clone();

      move |chain: &[&[u8]]| {
        chains.lock().unwrap().push(
          chain
            .iter()
            .map(|certificate| certificate.len())
            .collect::<Vec<_>>(),
        );

        is_accepted
      }
    });
    let mut client = Client::new(Some(ClientProtocolOptions {
      certificate_verifier: Some(verifier),
      ..Default::default()
    }))
    .unwrap();
    let response = request_loopback(&mut client, &loopback, "/", None);
    let chains = chains.lock().unwrap().clone();

    outcomes.push((
      response.map(|response| response.status).ok(),
      chains.len() == 1 && chains[0].iter().all(|length| *length > 0),
    ));
  }

  assert_eq!(
    outcomes,
    [(Some(200), true), (None, true)],
    "TlsHandshaker::VerifyCert hands the peer chain to the proof verifier in place of BoringSSL's own verification, so a server no root signs is accepted when the verifier says so and refused when it does not"
  );
}

fn drive_exchange(client: &mut Client, exchange_id: u64) -> Option<u16> {
  let deadline = Instant::now() + VERIFICATION_DEADLINE;
  loop {
    assert!(Instant::now() < deadline);
    if let Err(error) = client.service() {
      client
        .state
        .borrow_mut()
        .fail_exchange(exchange_id, error.to_string());
    }

    if let Some(outcome) = client.take_outcome(exchange_id) {
      return outcome.ok().map(|response| response.status);
    }

    client.wait(VERIFICATION_POLL).unwrap();
  }
}

fn build_asynchronous_client(
  verifier: AsynchronousCertificateVerifier,
) -> Client {
  Client::new(Some(ClientProtocolOptions {
    asynchronous_certificate_verifier: Some(verifier),
    ..Default::default()
  }))
  .unwrap()
}

fn start_probe_exchange(client: &mut Client, loopback: &Loopback) -> u64 {
  let url =
    Url::parse(&format!("https://127.0.0.1:{}/", loopback.address.port()))
      .unwrap();

  client
    .start_request(
      &url,
      RequestOptions::<String, String> {
        method: HttpMethod::Get,
        headers: None,
        body: None,
      },
    )
    .unwrap()
}

fn wait_for_signal<T>(
  client: &mut Client,
  receiver: &std::sync::mpsc::Receiver<T>,
) -> T {
  let deadline = Instant::now() + VERIFICATION_DEADLINE;

  loop {
    client.service().unwrap();

    if let Ok(started) = receiver.try_recv() {
      return started;
    }

    assert!(
      Instant::now() < deadline,
      "the loopback peer did not reach the expected state"
    );
    client.wait(VERIFICATION_POLL).unwrap();
  }
}

#[test]
fn a_post_cancelled_during_stream_preparation_stays_unsent() {
  let loopback = serve_loopback(1 << 20);
  let mut client = build_trusting_client(&loopback);
  request_address(&mut client, loopback.address, "/").unwrap();
  let url = Url::parse(&format!("https://{}/guard", loopback.address)).unwrap();
  for allowed_checks in [0, 1] {
    let exchange = client
      .start_request(
        &url,
        RequestOptions::<String, String>::new(HttpMethod::Post),
      )
      .unwrap();
    let mut checks = 0;
    client
      .service_with_request_guard(|id| {
        assert_eq!(id, exchange);
        checks += 1;
        checks <= allowed_checks
      })
      .unwrap();
    assert_eq!(checks, allowed_checks + 1);
    assert!(matches!(
      client.take_outcome(exchange),
      Some(Err(RequestFailure::Unprocessed(_)))
    ));
  }
  request_address(&mut client, loopback.address, "/after").unwrap();
  assert_eq!(count_answers(&loopback, "/guard"), 0);
}

#[test]
fn an_expired_post_stays_unsent_on_a_ready_connection() {
  let loopback = serve_loopback(1 << 20);
  let mut client = build_trusting_client(&loopback);
  request_address(&mut client, loopback.address, "/").unwrap();
  let url =
    Url::parse(&format!("https://{}/expired", loopback.address)).unwrap();
  let exchange = client
    .start_request(
      &url,
      RequestOptions::<String, String>::new(HttpMethod::Post),
    )
    .unwrap();
  let result =
    futures::executor::block_on(client.wait_outcome(exchange, Instant::now()));
  assert!(matches!(
    result.unwrap_err().downcast_ref::<RequestFailure>(),
    Some(RequestFailure::Unprocessed(_))
  ));
  request_address(&mut client, loopback.address, "/after").unwrap();
  assert_eq!(count_answers(&loopback, "/expired"), 0);
}

#[test]
fn a_resumed_connection_drains_the_server_flight_after_delayed_verification() {
  let loopback = serve_loopback_with_early_data();
  let (sender, receiver) = std::sync::mpsc::channel();
  let options = ClientProtocolOptions {
    certificate_verifier_scope: Some("resumed-loopback"),
    asynchronous_certificate_verifier: Some(Arc::new(
      move |_, verification| {
        sender.send(verification).unwrap();
      },
    )),
    ..Default::default()
  };
  let mut first = Client::new(Some(options.clone())).unwrap();
  let exchange = start_probe_exchange(&mut first, &loopback);
  wait_for_signal(&mut first, &receiver).complete(true);
  assert_eq!(drive_exchange(&mut first, exchange), Some(200));
  let session = first.take_received_sessions().pop().unwrap();

  let mut resumed = Client::new(Some(options)).unwrap();
  resumed.set_resumption(Some(session), None);
  let exchange = start_probe_exchange(&mut resumed, &loopback);
  let verification = wait_for_signal(&mut resumed, &receiver);
  for _ in 0..PENDING_ROUNDS {
    resumed.service().unwrap();
    resumed.wait(VERIFICATION_POLL).unwrap();
  }
  assert!(resumed.take_outcome(exchange).is_none());
  let index = resumed.state.borrow().current_connection_index.unwrap();
  verification.complete(true);
  resumed.endpoint.resume_verified_handshakes();
  assert!(
    resumed
      .endpoint
      .conn_get_mut(index)
      .unwrap()
      .is_established()
  );
  assert_eq!(drive_exchange(&mut resumed, exchange), Some(200));
  assert!(resumed.check_resumed());
}

#[test]
fn an_asynchronous_certificate_verifier_holds_the_handshake_until_its_answer_arrives()
 {
  let loopback = serve_loopback(1 << 20);
  let mut outcomes = Vec::new();

  for is_accepted in [true, false] {
    let (sender, receiver) =
      std::sync::mpsc::channel::<(usize, crate::CertificateVerification)>();
    let mut client = build_asynchronous_client(Arc::new(
      move |chain: Vec<Vec<u8>>, verification| {
        sender.send((chain.len(), verification)).unwrap();
      },
    ));
    let exchange_id = start_probe_exchange(&mut client, &loopback);
    let (chain_length, verification) = wait_for_signal(&mut client, &receiver);

    for _ in 0..PENDING_ROUNDS {
      client.service().unwrap();
      client.wait(VERIFICATION_POLL).unwrap();
    }

    let is_held = client.take_outcome(exchange_id).is_none()
      && receiver.try_recv().is_err();
    let completion =
      std::thread::spawn(move || verification.complete(is_accepted));

    completion.join().unwrap();
    outcomes.push((
      chain_length > 0,
      is_held,
      drive_exchange(&mut client, exchange_id),
    ));
  }

  assert_eq!(
    outcomes,
    [(true, true, Some(200)), (true, true, None)],
    "ProofVerifierChromium answers QUIC_PENDING and TlsClientHandshaker answers ssl_verify_retry, so the handshake waits without blocking the connection thread, the verification starts once, and the answer completed on another thread resumes the handshake that it then accepts or refuses"
  );
}

#[test]
fn a_verification_dropped_without_an_answer_refuses_the_handshake_and_wakes_the_client()
 {
  let loopback = serve_loopback(1 << 20);
  let (sender, receiver) =
    std::sync::mpsc::channel::<crate::CertificateVerification>();
  let mut client = build_asynchronous_client(Arc::new(
    move |_chain: Vec<Vec<u8>>, verification| {
      sender.send(verification).unwrap();
    },
  ));
  let exchange_id = start_probe_exchange(&mut client, &loopback);
  let verification = wait_for_signal(&mut client, &receiver);

  std::thread::spawn(move || drop(verification))
    .join()
    .unwrap();
  client.wait(VERIFICATION_DEADLINE).unwrap();

  let is_woken = client
    .events
    .iter()
    .any(|event| event.token() == WAKER_TOKEN);

  assert_eq!(
    (is_woken, drive_exchange(&mut client, exchange_id)),
    (true, None),
    "a verification that goes away without an answer, as the task of one that panicked does, refuses the handshake and wakes the connection, so the handshake never waits for an answer that cannot come"
  );
}

#[test]
fn a_verifier_that_panics_in_the_callback_refuses_the_handshake_without_unwinding_into_boringssl()
 {
  let loopback = serve_loopback(1 << 20);
  let immediate: CertificateVerifier =
    Arc::new(|_chain: &[&[u8]]| -> bool { panic!("the verifier failed") });
  let asynchronous: AsynchronousCertificateVerifier = Arc::new(
    |_chain: Vec<Vec<u8>>, _verification: crate::CertificateVerification| {
      panic!("the verifier failed")
    },
  );
  let clients = [
    Client::new(Some(ClientProtocolOptions {
      certificate_verifier: Some(immediate),
      ..Default::default()
    }))
    .unwrap(),
    build_asynchronous_client(asynchronous),
  ];
  let statuses = clients
    .into_iter()
    .map(|mut client| {
      let exchange_id = start_probe_exchange(&mut client, &loopback);

      drive_exchange(&mut client, exchange_id)
    })
    .collect::<Vec<_>>();

  assert_eq!(
    statuses,
    [None, None],
    "a panic inside the custom verify callback is caught at the boundary and refuses the certificate with an internal_error alert, so it never unwinds through BoringSSL"
  );
}

#[test]
fn a_certificate_a_given_root_signs_is_accepted() {
  let loopback = serve_loopback(1 << 20);
  let mut client = Client::new(Some(ClientProtocolOptions {
    root_certificates: Some(
      loopback.roots.path().to_string_lossy().into_owned(),
    ),
    ..Default::default()
  }))
  .unwrap();
  let response = request_loopback(&mut client, &loopback, "/", None).unwrap();

  assert_eq!(
    (response.status, response.body.as_slice()),
    (200, b"0".as_slice()),
    "a root the caller names is trusted beside the roots of the system"
  );
}

#[test]
fn a_certificate_a_root_of_a_given_pem_bundle_signs_is_accepted() {
  let loopback = serve_loopback(1 << 20);
  let mut client = Client::new(Some(ClientProtocolOptions {
    root_certificates_pem: Some(std::fs::read(loopback.roots.path()).unwrap()),
    ..Default::default()
  }))
  .unwrap();
  let response = request_loopback(&mut client, &loopback, "/", None).unwrap();

  assert_eq!(
    (response.status, response.body.as_slice()),
    (200, b"0".as_slice()),
    "a root the caller hands over as PEM is trusted beside the roots of the system"
  );
}

#[test]
fn a_pem_bundle_with_a_certificate_that_does_not_parse_is_refused() {
  let outcome = Client::new(Some(ClientProtocolOptions {
    root_certificates_pem: Some(
      b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
        .to_vec(),
    ),
    ..Default::default()
  }));

  assert!(
    outcome.is_err(),
    "a bundle whose certificate does not parse fails the client instead of trusting fewer roots than the caller named"
  );
}

#[test]
fn a_client_requesting_trust_anchors_talks_to_a_server_that_ignores_them() {
  let loopback = serve_loopback(1 << 20);
  let mut client = Client::new(Some(ClientProtocolOptions {
    root_certificates: Some(
      loopback.roots.path().to_string_lossy().into_owned(),
    ),
    requested_trust_anchors: Some(vec![5, 0x82, 0xdf, 0x13, 0x02, 0x01]),
    ..Default::default()
  }))
  .unwrap();
  let response = request_loopback(&mut client, &loopback, "/", None).unwrap();

  assert_eq!(
    (response.status, response.body.as_slice()),
    (200, b"0".as_slice()),
    "the trust anchors a client requests only let a server pick a chain, and a server that knows none of them answers with its usual one"
  );
}

#[test]
fn a_trust_anchor_list_with_an_empty_identifier_is_refused() {
  let outcome = Client::new(Some(ClientProtocolOptions {
    requested_trust_anchors: Some(vec![0]),
    ..Default::default()
  }));

  assert!(
    outcome.is_err(),
    "a trust anchor list BoringSSL cannot put on the wire fails the client"
  );
}

fn create_ech_config_list(public_name: &str) -> Vec<u8> {
  let public_name = std::ffi::CString::new(public_name).unwrap();
  let mut config = std::ptr::null_mut();
  let mut config_length = 0;
  let result = unsafe {
    let key = boring_sys_vendit::EVP_HPKE_KEY_new();
    assert!(!key.is_null());
    let is_generated = boring_sys_vendit::EVP_HPKE_KEY_generate(
      key,
      boring_sys_vendit::EVP_hpke_x25519_hkdf_sha256(),
    ) == 1;
    let is_encoded = is_generated
      && boring_sys_vendit::SSL_marshal_ech_config(
        &mut config,
        &mut config_length,
        1,
        key,
        public_name.as_ptr(),
        0,
      ) == 1;
    boring_sys_vendit::EVP_HPKE_KEY_free(key);
    let bytes =
      (is_encoded && !config.is_null() && config_length <= u16::MAX as usize)
        .then(|| std::slice::from_raw_parts(config, config_length).to_vec());
    boring_sys_vendit::OPENSSL_free(config.cast());
    bytes
  };
  let encoded = result.unwrap();
  let mut list = u16::try_from(encoded.len()).unwrap().to_be_bytes().to_vec();
  list.extend(encoded);
  list
}

#[test]
fn an_ech_config_list_goes_into_the_client_hello_and_a_malformed_one_fails_the_connection()
 {
  let loopback = serve_loopback(1 << 20);
  let outcomes = [
    None,
    Some(create_ech_config_list("public.example")),
    Some(vec![0, 1, 0]),
  ]
  .map(|ech_config_list| {
    let mut client = Client::new(Some(ClientProtocolOptions {
      root_certificates: Some(
        loopback.roots.path().to_string_lossy().into_owned(),
      ),
      ech_config_list,
      ..Default::default()
    }))
    .unwrap();

    request_loopback(&mut client, &loopback, "/", None).is_ok()
  });

  assert_eq!(
    outcomes,
    [true, false, false],
    "a server without the ECH key answers the outer ClientHello, which BoringSSL rejects as ECH not negotiated, and a list SSL_set1_ech_config_list refuses fails the connection"
  );
}

#[test]
fn an_early_hints_head_comes_apart_from_the_final_head_without_other_interim_heads_or_trailers()
 {
  let loopback = serve_loopback(1 << 20);
  let mut client = build_trusting_client(&loopback);
  let url = Url::parse(&format!(
    "https://127.0.0.1:{}/informational",
    loopback.address.port()
  ))
  .unwrap();
  let exchange_id = client
    .start_request(&url, RequestOptions::<String, String>::default())
    .unwrap();
  let read_header = |headers: &Value, name: &str| {
    headers
      .get(name)
      .and_then(Value::as_str)
      .map(str::to_string)
  };
  let mut early_hints = Vec::new();
  let mut heads = Vec::new();
  let deadline = Instant::now() + VERIFICATION_DEADLINE;
  let outcome = loop {
    assert!(Instant::now() < deadline);
    client.service().unwrap();
    early_hints.extend(
      client
        .take_early_hints(exchange_id)
        .into_iter()
        .map(|head| (head.status, read_header(&head.headers, "alt-svc"))),
    );
    heads.extend(client.take_response_head(exchange_id).map(|head| {
      (
        head.status,
        read_header(&head.headers, "x-final"),
        read_header(&head.headers, "x-trailer"),
      )
    }));

    if let Some(outcome) = client.take_outcome(exchange_id) {
      break outcome;
    }

    client.wait(Duration::from_millis(100)).unwrap();
  };
  let response = outcome.unwrap();

  assert_eq!(
    (
      early_hints,
      heads,
      response.status,
      read_header(&response.headers, "alt-svc"),
      read_header(&response.headers, "x-trailer"),
      response.body,
    ),
    (
      vec![(EARLY_HINTS_STATUS, Some("h3=\":443\"".to_string()))],
      vec![(200, Some("yes".to_string()), None)],
      200,
      None,
      None,
      b"body".to_vec(),
    ),
    "QuicChromiumClientStream::OnInitialHeadersComplete hands a 103 over as early hints and skips any other informational head, the first final head is the response once only, and OnTrailingHeadersComplete keeps trailers out of it"
  );
}

#[test]
fn a_stream_the_peer_resets_is_a_failure_of_the_request() {
  let loopback = serve_loopback(1 << 20);
  let cancelled = read_failure(request_loopback(
    &mut build_trusting_client(&loopback),
    &loopback,
    "/reset",
    None,
  ));
  let rejected = read_failure(request_loopback(
    &mut build_trusting_client(&loopback),
    &loopback,
    "/rejected",
    None,
  ));

  assert!(
    matches!(cancelled, Some(RequestFailure::Failed(_)))
      && matches!(rejected, Some(RequestFailure::Rejected(_))),
    "a stream that is reset before its response arrived carries no answer, and only a reset with H3_REQUEST_REJECTED tells that the server did not process it, so only that one may be sent again elsewhere, and it is told apart from a request a GOAWAY left unprocessed; got {cancelled:?} and {rejected:?}"
  );
}

#[test]
fn a_stream_the_peer_resets_after_its_response_began_interrupts_the_response() {
  let (release, wait) = futures::channel::oneshot::channel();
  let loopback = serve(1 << 20, move |endpoint| async move {
    let incoming = endpoint.accept().await.unwrap().await.unwrap();
    let mut server = h3::server::Connection::<_, Bytes>::new(
      h3_quinn::Connection::new(incoming),
    )
    .await
    .unwrap();
    let resolver = server.accept().await.unwrap().unwrap();
    let (_, mut stream) = resolver.resolve_request().await.unwrap();
    stream.send_response(http::Response::new(())).await.unwrap();
    stream
      .send_data(Bytes::from_static(b"partial"))
      .await
      .unwrap();
    if wait.await.is_ok() {
      stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
    }
    std::future::pending::<()>().await;
  });
  let mut client = build_trusting_client(&loopback);
  let url = Url::parse(&format!("https://{}/", loopback.address)).unwrap();
  let id = client
    .start_request(&url, RequestOptions::<String, String>::default())
    .unwrap();
  let deadline = Instant::now() + VERIFICATION_DEADLINE;
  let mut release = Some(release);
  loop {
    assert!(Instant::now() < deadline);
    client.service().unwrap();
    if client.take_response_head(id).is_some() {
      release.take().unwrap().send(()).unwrap();
    }
    if let Some(result) = client.take_outcome(id) {
      assert!(release.is_none());
      assert!(matches!(result, Err(RequestFailure::Interrupted(_))));
      break;
    }
    client.wait(Duration::from_millis(20)).unwrap();
  }
}

#[test]
fn a_server_that_goes_away_finishes_the_requests_below_its_limit() {
  let loopback =
    serve_loopback_departing(1 << 20, Departure::GoesAwayAfterAccepting);
  let mut client = build_trusting_client(&loopback);
  let finished = request_loopback(&mut client, &loopback, "/", None)
    .map(|response| response.status)
    .ok();
  let first = client.state.borrow().current_connection_index.unwrap();
  let next = request_loopback(&mut client, &loopback, "/", None)
    .map(|response| response.status)
    .ok();
  assert_ne!(client.state.borrow().current_connection_index, Some(first));

  assert_eq!(
    (finished, next),
    (Some(200), Some(200)),
    "a GOAWAY names the first request the server will not process, so a request below it is answered as usual and the next request goes out on a new connection"
  );
}

#[test]
fn a_connection_after_an_answered_one_carries_the_round_trip_time_it_measured()
{
  let loopback = serve_loopback(1 << 20);
  let mut client = build_trusting_client(&loopback);
  let first_contact = client.compose_connection_config().is_some();
  let status = request_loopback(&mut client, &loopback, "/", None)
    .map(|response| response.status)
    .ok();
  let measured = client.state.borrow().last_smoothed_rtt_microseconds;
  let sent = client
    .compose_connection_config()
    .and_then(|config| config.local_transport_params.google_initial_rtt);

  assert_eq!(
    (first_contact, status, measured.is_some(), sent),
    (false, Some(200), true, measured),
    "Chrome sends the initial RTT parameter only toward a server whose smoothed round-trip time it kept from an earlier connection, so a first connection goes without it and the next one carries the time the last one measured"
  );
}

#[test]
fn a_connection_the_server_closed_while_idle_is_replaced_before_a_request() {
  let loopback =
    serve_loopback_departing(1 << 20, Departure::ClosesAfterAnswering);
  let mut client = build_trusting_client(&loopback);
  let first = request_loopback(&mut client, &loopback, "/", None)
    .map(|response| response.status)
    .ok();

  let url = Url::parse(&format!("https://{}/", loopback.address)).unwrap();
  let deadline = Instant::now() + VERIFICATION_DEADLINE;
  loop {
    assert!(Instant::now() < deadline);
    client.wait(VERIFICATION_POLL).unwrap();
    let Some(identifier) = client
      .start_request_on_existing(&url, RequestOptions::new(HttpMethod::Get))
      .unwrap()
    else {
      break;
    };
    client.cancel_request(identifier);
  }
  assert!(client.check_idle());
  assert!(!client.check_usable());

  let second = request_loopback(&mut client, &loopback, "/", None)
    .map(|response| response.status)
    .map_err(|error| error.to_string());

  assert_eq!(
    (first, second),
    (Some(200), Ok(200)),
    "the packets a kept connection received while it was idle are read before the next request, so a connection the server closed meanwhile is replaced instead of carrying the request into a close"
  );
}

#[test]
fn a_response_body_past_the_limit_stops_the_request() {
  let loopback = serve_loopback(1 << 20);
  let mut client = Client::new(Some(ClientProtocolOptions {
    root_certificates: Some(
      loopback.roots.path().to_string_lossy().into_owned(),
    ),
    response_body_limit: Some(16 * 1024),
    ..Default::default()
  }))
  .unwrap();
  let outcome =
    read_failure(request_loopback(&mut client, &loopback, "/large", None));

  assert_eq!(
    outcome,
    Some(RequestFailure::Oversized(16 * 1024)),
    "a response body is read only up to the limit its caller can deliver; read whole first, an endless or huge body holds memory the caller refuses afterwards"
  );
}

#[test]
fn a_rejected_upload_keeps_the_read_side_until_the_reset() {
  for should_stop_first in [true, false] {
    let (release, wait) = futures::channel::oneshot::channel();
    let loopback = serve(16 * 1024, move |endpoint| async move {
      let incoming = endpoint.accept().await.unwrap().await.unwrap();
      let mut server = h3::server::Connection::<_, Bytes>::new(
        h3_quinn::Connection::new(incoming),
      )
      .await
      .unwrap();
      let resolver = server.accept().await.unwrap().unwrap();
      let (_, mut stream) = resolver.resolve_request().await.unwrap();
      let code = h3::error::Code::H3_REQUEST_REJECTED;
      if should_stop_first {
        stream.stop_sending(code);
        let _ = wait.await;
      }
      stream.stop_stream(code);
      if !should_stop_first {
        stream.stop_sending(code);
      }
      std::future::pending::<()>().await;
    });
    let mut client = build_trusting_client(&loopback);
    let url = Url::parse(&format!("https://{}/", loopback.address)).unwrap();
    let exchange_id = client
      .start_request(
        &url,
        RequestOptions::<String, String> {
          method: HttpMethod::Post,
          headers: None,
          body: Some(vec![0; 200_000]),
        },
      )
      .unwrap();
    let deadline = Instant::now() + VERIFICATION_DEADLINE;
    let mut release = Some(release);
    loop {
      assert!(Instant::now() < deadline);
      client.service().unwrap();
      if let Some(outcome) = client.take_outcome(exchange_id) {
        assert!(matches!(outcome, Err(RequestFailure::Rejected(_))));
        break;
      }
      let state = client.state.borrow();
      let exchange = &state.exchanges[&exchange_id];
      if should_stop_first
        && exchange.is_request_sent
        && exchange.pending_body.is_none()
        && let Some(sender) = release.take()
      {
        assert!(exchange.stream_id.is_some());
        sender.send(()).unwrap();
      }
      drop(state);
      client.wait(Duration::from_millis(1)).unwrap();
    }
    assert_eq!(release.is_none(), should_stop_first);
  }
}

#[cfg(feature = "qlog")]
#[test]
fn replacement_log_reports_connection_state_and_frame_lengths() {
  let loopback = serve_loopback(1 << 20);
  let mut client = build_trusting_client(&loopback);
  request_loopback(&mut client, &loopback, "/", None).unwrap();
  let index = client.state.borrow().current_connection_index.unwrap();
  let connection = client.endpoint.conn_get_mut(index).unwrap();
  let source_length = connection.scid().unwrap().len() as u64;
  let destination_length = connection.dcid().unwrap().len() as u64;
  connection
    .set_qlog(Box::new(std::io::sink()), String::new(), String::new())
    .unwrap();
  let writer = crate::qlog::tests::TestWriter::default();
  let records = writer.0.clone();
  connection
    .set_qlog(Box::new(writer), String::new(), String::new())
    .unwrap();

  request_loopback(&mut client, &loopback, "/", None).unwrap();
  client
    .endpoint
    .conn_get_mut(index)
    .unwrap()
    .finish_qlog()
    .unwrap();
  let bytes = records.lock().unwrap();
  let mut has_peer_parameters = false;
  let mut has_initial_metrics = false;
  let mut has_sent = false;
  let mut has_received = false;
  for record in bytes.split(|byte| *byte == 0x1e).skip(1) {
    let event: serde_json::Value = serde_json::from_slice(record).unwrap();
    let packet = &event["data"];
    if !has_sent && !has_received {
      has_peer_parameters |=
        event["name"] == "quic:parameters_set" && packet["owner"] == "remote";
      has_initial_metrics |= event["name"] == "recovery:metrics_updated"
        && packet["congestion_window"].is_number()
        && packet["bytes_in_flight"].is_number();
    }
    if packet["header"]["packet_type"] != "1RTT" {
      continue;
    }
    let identifier_length = match event["name"].as_str() {
      Some("quic:packet_sent") => {
        has_sent = true;
        destination_length
      }
      Some("quic:packet_received") => {
        has_received = true;
        source_length
      }
      _ => continue,
    };
    let length = packet["raw"]["length"].as_u64().unwrap();
    let payload = packet["raw"]["payload_length"].as_u64().unwrap();
    let overhead = 1 + identifier_length + 16;
    assert!((overhead + 1..=overhead + 4).contains(&(length - payload)));
  }
  assert!(has_sent && has_received);
  assert!(has_peer_parameters && has_initial_metrics);
}

#[test]
fn early_response_stops_pending_upload() {
  let (loopback, headers) = serve_interrupted_request(true);
  let mut client = build_trusting_client(&loopback);
  let response = request_loopback(
    &mut client,
    &loopback,
    "/finish-early",
    Some(vec![0; 200_000]),
  )
  .unwrap();
  assert_eq!(response.status, 413);
  assert_eq!(headers.try_recv().unwrap(), 0);
  let connection = client.state.borrow().current_connection_index.unwrap();
  let next = request_loopback(&mut client, &loopback, "/", None).unwrap();
  assert_eq!(next.status, 200);
  assert_eq!(
    client.state.borrow().current_connection_index,
    Some(connection)
  );
}

#[test]
fn empty_data_does_not_hide_the_following_frame() {
  let loopback = serve_loopback(1 << 20);
  let mut client = build_trusting_client(&loopback);
  let response =
    request_loopback(&mut client, &loopback, "/empty-data", None).unwrap();

  assert_eq!(response.body.as_slice(), b"0");
}

#[test]
fn pending_request_releases_exchange_on_drop() {
  let loopback = serve_loopback(1 << 20);
  let mut client = build_trusting_client(&loopback);
  let uri = Url::parse(&format!("https://{}/", loopback.address)).unwrap();
  client.open(&uri, loopback.address).unwrap();
  let options: RequestOptions<String, String> =
    RequestOptions::new(HttpMethod::Get);
  let mut pending = Box::pin(client.request(&uri, options));
  let mut context = std::task::Context::from_waker(std::task::Waker::noop());
  assert!(
    std::future::Future::poll(pending.as_mut(), &mut context).is_pending()
  );
  drop(pending);
  assert!(client.check_idle());
}

#[test]
fn loopback_request() {
  futures::executor::block_on(async {
    let loopback = serve_loopback(1 << 20);
    let mut client = build_trusting_client(&loopback);
    let request_options: RequestOptions<String, String> = RequestOptions {
      method: HttpMethod::Get,
      headers: None,
      body: None,
    };
    let response = client
      .request(
        &Url::parse(&format!("https://{}/", loopback.address)).unwrap(),
        request_options,
      )
      .await
      .unwrap();

    assert!(response.status == 200);
  });
}

#[test]
fn loopback_request_with_headers() {
  futures::executor::block_on(async {
    let loopback = serve_loopback(1 << 20);
    let mut client = build_trusting_client(&loopback);
    let request_options = RequestOptions {
      method: HttpMethod::Get,
      headers: Some(vec![
        ("accept", "*/*"),
        ("accept-encoding", "gzip, deflate, br, zstd"),
        ("accept-language", "ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7"),
        ("cache-control", "no-cache"),
        ("pragma", "no-cache"),
        ("priority", "u=0, i"),
        (
          "sec-ch-ua",
          "\"Google Chrome\";v=\"141\", \"Not?A_Brand\";v=\"8\", \"Chromium\";v=\"141\"",
        ),
        ("sec-ch-ua-arch", "\"x86\""),
        ("sec-ch-ua-bitness", "\"64\""),
        ("sec-ch-ua-full-version", "\"141.0.7390.108\""),
        (
          "sec-ch-ua-full-version-list",
          "Google Chrome;v=\"141.0.7390.108\", Not?A_Brand;v=\"8.0.0.0\", Chromium;v=\"141.0.7390.108\"",
        ),
        ("sec-ch-ua-mobile", "?0"),
        ("sec-ch-ua-model", "\"\""),
        ("sec-ch-ua-platform", "\"Windows\""),
        ("sec-ch-ua-platform-version", "\"19.0.0\""),
        ("sec-fetch-dest", "document"),
        ("sec-fetch-mode", "navigate"),
        ("sec-fetch-site", "same-origin"),
        ("sec-fetch-user", "?1"),
        ("upgrade-insecure-requests", "1"),
        (
          "user-agent",
          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36",
        ),
      ]),
      body: None,
    };

    let response = client
      .request(
        &Url::parse(&format!("https://{}/", loopback.address)).unwrap(),
        request_options,
      )
      .await
      .unwrap();

    assert!(response.status == 200);
  });
}

#[test]
fn partial_request_headers_refresh_the_progress_clock() {
  let loopback = serve_loopback(1024);
  let mut client = build_trusting_client(&loopback);
  let path = "x".repeat(8192);
  let uri =
    Url::parse(&format!("https://{}/{path}", loopback.address)).unwrap();
  let id = client
    .start_request(
      &uri,
      RequestOptions::<String, String> {
        method: HttpMethod::Get,
        headers: None,
        body: None,
      },
    )
    .unwrap();
  let deadline = Instant::now() + VERIFICATION_DEADLINE;
  let mut previous = 0;
  let mut updates = 0;
  loop {
    assert!(Instant::now() < deadline);
    let start = Instant::now();
    client.service().unwrap();
    if let Some(outcome) = client.take_outcome(id) {
      assert_eq!(outcome.unwrap().status, 200);
      break;
    }
    {
      let state = client.state.borrow();
      let exchange = &state.exchanges[&id];
      if let (Some(http3), Some(stream)) = (&state.http3, exchange.stream_id) {
        let sent = http3.read_partial_header_bytes(stream);
        if sent > previous {
          assert!(exchange.last_progress >= start);
          assert!(!exchange.is_request_sent);
          previous = sent;
          updates += 1;
        }
      }
    }
    client.wait(VERIFICATION_POLL).unwrap();
  }
  assert!(updates >= 2);
}

#[test]
fn request_headers_cross_multiple_flow_control_windows() {
  let loopback = serve_loopback(1024);
  let mut client = build_trusting_client(&loopback);
  let path = format!("/{}", "x".repeat(8192));

  for body in [None, Some(vec![1, 2, 3])] {
    let length = body.as_ref().map_or(0, Vec::len);
    let response =
      request_loopback(&mut client, &loopback, &path, body).unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(response.body.as_slice(), length.to_string().as_bytes());
  }
}

#[test]
fn a_body_larger_than_the_window_of_its_stream_arrives_whole() {
  let loopback = serve_loopback(16 * 1024);
  let mut client = build_trusting_client(&loopback);
  let body = vec![b'a'; 200_000];
  let response =
    request_loopback(&mut client, &loopback, "/", Some(body)).unwrap();

  assert_eq!(
    (
      response.status,
      String::from_utf8_lossy(&response.body).into_owned()
    ),
    (200, "200000".to_string()),
    "a request body is written as far as the flow control credit of its stream reaches, and the rest follows as the peer grants more; left where the first write stopped, the stream never ends and the server waits for a body its content length announced"
  );
}

#[test]
fn a_certificate_no_trusted_root_signs_is_refused() {
  let loopback = serve_loopback(1 << 20);
  let mut client = Client::new(None).unwrap();
  let outcome = request_loopback(&mut client, &loopback, "/", None);

  assert!(
    outcome.is_err(),
    "a server whose certificate no trusted root signs is not talked to; a handshake that goes on past a failed verification hands the request, its session headers included, to whoever answers on the address, got {:?}",
    outcome.map(|response| response.status)
  );
}
