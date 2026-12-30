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

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::VecDeque;
use std::convert::TryFrom;
use std::sync::Arc;

use bytes::Bytes;
use bytes::BytesMut;
use log::*;
use rand::RngCore;

use super::frame;
use super::qpack;
use super::stream;
use crate::codec;
use crate::codec::Encoder;
use crate::connection::Connection;
use crate::connection::stream::StreamIdHashMap;
use crate::h3::Header;
use crate::h3::Http3Config;
use crate::h3::Http3Error;
use crate::h3::Http3Event;
use crate::h3::Http3Handler;
use crate::h3::NameValue;
use crate::h3::Result;
use stream::BlockedHead;
use stream::Http3Stream;
use stream::Http3StreamState;
use stream::Http3StreamType;

// RFC9218 4.1. Urgency
// The urgency (u) parameter value is Integer (see Section 3.3.1 of [STRUCTURED-FIELDS]),
// between 0 and 7 inclusive, in descending order of priority. The default is 3.
const PRIORITY_URGENCY_LOWER_BOUND: u8 = 0;
const PRIORITY_URGENCY_UPPER_BOUND: u8 = 7;
const PRIORITY_URGENCY_DEFAULT: u8 = 3;
// RFC9218 4.2. Incremental
// The incremental (i) parameter value is Boolean (see Section 3.3.6 of [STRUCTURED-FIELDS]).
// It indicates if an HTTP response can be processed incrementally, i.e., provide some meaningful
// output as chunks of the response arrive.
// The default value of the incremental parameter is false (0).
const PRIORITY_INCREMENTAL_DEFAULT: bool = false;
// Map HTTP/3 urgency to QUIC urgency in a linear way with this offset, i.e., 1 maps to 125.
const PRIORITY_URGENCY_OFFSET: u8 = 124;

const GREASE_FRAME_PAYLOAD_LENGTH_LIMIT: u32 = 4;

const STREAM_READ_BUFFER_SIZE: usize = 4096;

/// The fields of a connection that Chrome refuses in a head.
const CONNECTION_HEADER_NAMES: [&[u8]; 4] = [
    b"connection",
    b"keep-alive",
    b"proxy-connection",
    b"transfer-encoding",
];

const INITIAL_UNI_STREAM_ID_CLIENT: u64 = 0x2;

/// An HTTP/3 connection.
pub struct Http3Connection {
    /// Collection of streams that are organized and accessed by stream ID.
    streams: StreamIdHashMap<Http3Stream>,

    /// Finished streams that need to be notified to the application.
    finished_streams: VecDeque<u64>,

    /// The local settings for the connection.
    local_settings: Http3Settings,
    /// The peer settings for the connection.
    peer_settings: Http3Settings,

    /// QPACK encoder.
    qpack_encoder: qpack::QpackEncoder,
    /// QPACK decoder.
    qpack_decoder: qpack::QpackDecoder,

    blocked_field_sections: BTreeMap<u64, (u64, Vec<u8>)>,

    /// The streams for local QPACK.
    local_qpack_encoder_stream: Option<QpackSendStream>,
    local_qpack_decoder_stream: Option<QpackSendStream>,
    /// The streams for peer QPACK.
    peer_qpack_streams: QpackStreams,

    /// The next stream ID to be used for a request(bididirectional) stream.
    next_request_stream_id: u64,
    /// The next stream ID to be used for a unidirectional stream.
    next_uni_stream_id: u64,

    /// The control stream ID initiated by the local endpoint.
    local_control_stream_id: Option<u64>,
    /// The control stream ID initiated by the peer.
    peer_control_stream_id: Option<u64>,

    /// The ID of the GOAWAY frame sent by the local endpoint.
    local_goaway_id: Option<u64>,
    /// The ID of the GOAWAY frame received from the peer.
    peer_goaway_id: Option<u64>,

    /// Used to communicate with the application code.
    handler: Option<Arc<dyn Http3Handler>>,

    /// Unique trace id for deubg logging
    trace_id: String,
}

impl Http3Connection {
    /// Create a new HTTP/3 connection with the given configuration and role.
    fn new(config: &Http3Config) -> Result<Http3Connection> {
        let initial_uni_stream_id = INITIAL_UNI_STREAM_ID_CLIENT;

        Ok(Http3Connection {
            streams: Default::default(),

            finished_streams: VecDeque::new(),

            local_settings: Http3Settings {
                max_field_section_size: config.max_field_section_size,
                qpack_max_table_capacity: config.qpack_max_table_capacity,
                qpack_blocked_streams: config.qpack_blocked_streams,
                connect_protocol_enabled: None,
                is_datagram_enabled: config.is_datagram_enabled,
                is_grease_enabled: config.is_grease_enabled,
                raw: Default::default(),
            },

            peer_settings: Http3Settings::default(),

            qpack_encoder: qpack::QpackEncoder::new(),
            qpack_decoder: qpack::QpackDecoder::with_maximum_capacity(
                config.qpack_max_table_capacity.unwrap_or_default(),
            ),

            blocked_field_sections: BTreeMap::new(),

            local_qpack_encoder_stream: None,
            local_qpack_decoder_stream: None,

            peer_qpack_streams: QpackStreams {
                encoder_stream_id: None,
                decoder_stream_id: None,
            },

            next_request_stream_id: 0,
            next_uni_stream_id: initial_uni_stream_id,

            local_control_stream_id: None,
            peer_control_stream_id: None,

            local_goaway_id: None,
            peer_goaway_id: None,

            handler: None,

            trace_id: String::new(),
        })
    }

    /// Create a new HTTP/3 connection with the given QUIC transport connection and HTTP/3
    /// configuration, and initiate all HTTP/3 critical streams, including the control stream
    /// and QPACK encoder/decoder streams.
    pub fn new_with_quic_conn(
        conn: &mut Connection,
        config: &Http3Config,
    ) -> Result<Http3Connection> {
        // As a client, HTTP/3 connection can be created only when the QUIC connection is
        // established or in early data.
        #[allow(clippy::nonminimal_bool)]
        if !(conn.is_established() || conn.is_in_early_data()) {
            error!(
                "{:?} Client must not create an HTTP/3 connection if the QUIC connection has not
                been established or is in early data, is_established {}, is_in_early_data {}",
                conn.trace_id(),
                conn.is_established(),
                conn.is_in_early_data()
            );
            return Err(Http3Error::InternalError);
        }

        // Create an HTTP/3 connection with the QUIC transport connection.
        let mut http3_conn = Http3Connection::new(config)?;

        // Set trace id for debug logging
        http3_conn.trace_id = conn.trace_id().to_string();

        // Initiate all HTTP/3 critical streams, including the control stream and QPACK encoder/decoder streams.
        http3_conn.open_critical_streams(conn)?;

        if let Some(settings) = conn.early_data_settings() {
            http3_conn.apply_peer_settings(Http3Settings::from_peer(settings.to_vec()))?;
        }

        Ok(http3_conn)
    }

    /// Update next request stream ID.
    fn update_next_request_stream_id(&mut self) -> Result<()> {
        if self.next_request_stream_id >= 1 << 62 {
            return Err(Http3Error::IdError);
        }

        self.next_request_stream_id += 4;
        Ok(())
    }

    /// Update next uni stream ID.
    fn update_next_uni_stream_id(&mut self) -> Result<()> {
        if self.next_uni_stream_id >= 1 << 62 {
            return Err(Http3Error::IdError);
        }

        self.next_uni_stream_id += 4;
        Ok(())
    }

    /// Set handler for HTTP/3 connection events.
    pub fn set_events_handler(&mut self, handler: Arc<dyn Http3Handler>) {
        self.handler = Some(handler);
    }

    /// Create a new HTTP/3 request stream.
    pub fn stream_new(&mut self, conn: &mut Connection) -> Result<u64> {
        self.stream_new_with_priority(conn, &Http3Priority::default())
    }

    /// Create a new HTTP/3 request stream with the given priority.
    pub fn stream_new_with_priority(
        &mut self,
        conn: &mut Connection,
        priority: &Http3Priority,
    ) -> Result<u64> {
        // Endpoint MUST NOT initiate new requests on the connection after receipt of
        // a GOAWAY frame from the peer.
        if self.peer_goaway_id.is_some() {
            return Err(Http3Error::IdError);
        }

        // Get the next available stream ID for new request.
        let stream_id = self.next_request_stream_id;

        // Create a new QUIC transport stream.
        conn.stream_new(stream_id, priority.map_to_quic(), priority.incremental)?;

        // Create a new HTTP/3 request stream and insert it into streams map.
        let mut stream = Http3Stream::new(stream_id);
        stream.mark_priority_initialized();
        self.streams.insert(stream_id, stream);

        // We only update next_request_stream_id when the new stream has been
        // created, to avoid skipping stream IDs.
        self.update_next_request_stream_id()?;

        trace!("{} create new stream {}", self.trace_id, stream_id);
        Ok(stream_id)
    }

    /// Close the given HTTP/3 stream.
    pub fn stream_close(&mut self, conn: &mut Connection, stream_id: u64) -> Result<()> {
        self.stream_close_with_error(conn, stream_id, 0)
    }

    pub fn stream_cancel(&mut self, conn: &mut Connection, stream_id: u64) -> Result<()> {
        self.stream_close_with_error(conn, stream_id, Http3Error::RequestCancelled.to_wire())
    }

    fn stream_close_with_error(
        &mut self,
        conn: &mut Connection,
        stream_id: u64,
        error_code: u64,
    ) -> Result<()> {
        if !stream_id.is_multiple_of(4) {
            // Only support closing request stream.
            return Err(Http3Error::InternalError);
        }

        if !self.streams.contains_key(&stream_id) {
            return Ok(());
        }

        let is_fin_received = conn.stream_fin_received(stream_id);
        let _ = conn.stream_shutdown(stream_id, crate::Shutdown::Read, error_code);
        let _ = conn.stream_shutdown(stream_id, crate::Shutdown::Write, error_code);
        self.stream_destroy(stream_id);

        if is_fin_received {
            return Ok(());
        }

        self.cancel_field_section(conn, stream_id)
    }

    /// Destroy the given stream.
    pub fn stream_destroy(&mut self, stream_id: u64) {
        trace!("{} destroy stream {}", self.trace_id, stream_id);
        if let Some(section) = self
            .streams
            .remove(&stream_id)
            .and_then(|mut stream| stream.take_blocked_head())
            .and_then(|head| head.unsent_section)
        {
            self.qpack_encoder.cancel_section(stream_id, &section);
        }
        self.blocked_field_sections.remove(&stream_id);
    }

    /// Set priority for an HTTP/3 stream.
    pub fn stream_set_priority(
        &mut self,
        conn: &mut Connection,
        stream_id: u64,
        priority: &Http3Priority,
    ) -> Result<()> {
        if !self.streams.contains_key(&stream_id) {
            // Stream doesn't exist, ignore the prioritization.
            return Ok(());
        }

        let urgency = priority.map_to_quic();
        conn.stream_set_priority(stream_id, urgency, priority.incremental)?;

        Ok(())
    }

    /// Encode HTTP/3 header fields into a field section with QPACK.
    fn encode_header_fields<T: NameValue>(
        &mut self,
        stream_id: u64,
        headers: &[T],
    ) -> Result<Bytes> {
        // RFC 9114 lets a server name the largest section it takes, Chrome sends larger ones too.
        // https://quiche.googlesource.com/quiche/+/ac027f3065b8dcdf268386040785a5dc759f79a9/quiche/quic/core/http/quic_spdy_session.cc
        match self.qpack_encoder.encode(stream_id, headers) {
            Ok(header_block) => Ok(Bytes::from(header_block)),
            Err(_) => Err(Http3Error::InternalError),
        }
    }

    /// Write HTTP/3 header block to quic stream buffer.
    fn send_header_block(
        &mut self,
        conn: &mut Connection,
        stream_id: u64,
        header_block: Bytes,
        fin: bool,
    ) -> Result<()> {
        // HEADER_FRAME_TYPE(1Bytes) + header_block_len(1~8Bytes) <= 9Bytes.
        let mut frame = BytesMut::zeroed(10);
        let mut b = frame.as_mut();
        let mut frame_header_len = b.write_varint(frame::HEADERS_FRAME_TYPE)?;
        frame_header_len += b.write_varint(header_block.len() as u64)?;

        frame.truncate(frame_header_len);
        frame.extend_from_slice(&header_block);

        self.send_head(
            conn,
            stream_id,
            BlockedHead {
                unsent_section: Some(header_block),
                frame: frame.freeze(),
                fin,
            },
        )
    }

    /// Write what is left of a HEADERS frame, as far as flow control allows, and buffer the rest.
    fn send_head(
        &mut self,
        conn: &mut Connection,
        stream_id: u64,
        head: BlockedHead,
    ) -> Result<()> {
        let BlockedHead {
            unsent_section,
            frame,
            fin,
        } = head;
        let written = match conn.stream_write(stream_id, frame.clone(), fin) {
            Ok(written) => written,
            Err(crate::Error::Done) => 0,

            Err(e) => {
                if let Some(section) = unsent_section {
                    self.qpack_encoder.cancel_section(stream_id, &section);
                }

                if conn.stream_finished(stream_id) {
                    self.stream_destroy(stream_id);
                }

                return Err(e.into());
            }
        };

        trace!(
            "{:?} stream {} send frame HEADERS written {} of {} fin {}",
            conn.trace_id(),
            stream_id,
            written,
            frame.len(),
            fin
        );

        if written < frame.len() {
            if let Some(stream) = self.streams.get_mut(&stream_id) {
                stream.set_blocked_head(BlockedHead {
                    unsent_section: unsent_section.filter(|_| written == 0),
                    frame: frame.slice(written..),
                    fin,
                });
            }

            // The upper application learns that the stream is blocked by flow control and waits
            // for it to become writable.
            return Err(Http3Error::StreamBlocked);
        }

        if let Some(stream) = self.streams.get_mut(&stream_id) {
            // Mark stream has been initialized locally.
            stream.mark_local_initialized();

            if fin {
                stream.mark_write_finished();
            }
        }

        // All sending data has been written to quic stream buffer and all incoming data has been read,
        // so we can remove the stream from streams map immediately.
        if fin && conn.stream_finished(stream_id) {
            self.stream_destroy(stream_id);
        }

        Ok(())
    }

    /// Write HTTP/3 headers to quic stream buffer.
    pub fn send_headers<T: NameValue>(
        &mut self,
        conn: &mut Connection,
        stream_id: u64,
        headers: &[T],
        fin: bool,
    ) -> Result<()> {
        if !stream_id.is_multiple_of(4) || !self.streams.contains_key(&stream_id) {
            return Err(Http3Error::FrameUnexpected);
        }

        let stream = self.streams.get_mut(&stream_id).unwrap();
        if !stream.priority_initialized() {
            let priority = Http3Priority::default();
            conn.stream_set_priority(stream_id, priority.map_to_quic(), priority.incremental)?;
            stream.mark_priority_initialized();
        }

        let encoder_stream_buffered = self.local_qpack_encoder_stream.as_ref().and_then(|stream| {
            conn.stream_buffered_len(stream.stream_id)
                .ok()
                .map(|buffered| buffered + stream.unsent.len() as u64)
        });
        self.qpack_encoder
            .update_encoder_stream_buffered(encoder_stream_buffered);

        let header_block = self.encode_header_fields(stream_id, headers)?;
        if let Err(e) = self.flush_qpack_encoder_instructions(conn) {
            self.qpack_encoder.cancel_section(stream_id, &header_block);
            return Err(e);
        }
        self.send_header_block(conn, stream_id, header_block, fin)
    }

    /// Write request or response body into quic transport stream's send buffer.
    pub fn send_body(
        &mut self,
        conn: &mut Connection,
        stream_id: u64,
        mut body: Bytes,
        mut fin: bool,
    ) -> Result<usize> {
        // Only support sending body on request stream.
        if !stream_id.is_multiple_of(4) {
            return Err(Http3Error::FrameUnexpected);
        }

        // If stream doesn't exist, return `Http3Error::FrameUnexpected`.
        let stream = self
            .streams
            .get_mut(&stream_id)
            .ok_or(Http3Error::FrameUnexpected)?;

        if let Some(mut head) = stream.take_blocked_head() {
            // We should update fin flag if the application send empty body with fin.
            head.fin |= fin && body.is_empty();
            self.send_head(conn, stream_id, head)?;

            // Here we return `Http3Error::NoError` to the upper application,
            // so that the upper application can know that the header_block has
            // been sent successfully, and then the upper application can choose
            // to send body or do other appropriate actions.
            return Err(Http3Error::NoError);
        }

        // Stream may be removed while send header_block.
        if !self
            .streams
            .get(&stream_id)
            .ok_or(Http3Error::FrameUnexpected)?
            .local_initialized()
        {
            // Stream header has not been sent yet, should not send body now.
            return Err(Http3Error::FrameUnexpected);
        }

        // Do nothing if the body is empty and the fin flag is false.
        if body.is_empty() && !fin {
            return Err(Http3Error::Done);
        }

        let send_capacity = match conn.stream_capacity(stream_id) {
            Ok(v) => v,
            Err(e) => {
                let _ = conn.stream_want_write(stream_id, false);

                if conn.stream_finished(stream_id) {
                    self.stream_destroy(stream_id);
                } else if let Some(stream) = self.streams.get_mut(&stream_id) {
                    stream.mark_write_finished();
                }

                return Err(e.into());
            }
        };

        // Here, 1 == codec::encode_varint_len(DATA_FRAME_TYPE).
        let overhead = 1 + codec::encode_varint_len(body.len() as u64);

        // If there is not enough capacity, update writable threshold by `stream_writable`.
        if send_capacity < overhead {
            let _ = conn.stream_writable(stream_id, overhead + 1);

            // Register want write event to quic transport.
            let _ = conn.stream_want_write(stream_id, true);
            return Err(Http3Error::Done);
        }

        // Restrict the frame payload length to the stream's capacity.
        let body_len = body.len();
        let frame_len = std::cmp::min(body_len, send_capacity - overhead);

        // If we can not write all data to quic stream buffer, truncate the body to the stream's capacity,
        // and set the fin flag to false.
        if frame_len < body_len {
            body.truncate(frame_len);
            fin = false;
        }

        // Do nothing if the body is empty and the fin flag is false.
        if body.is_empty() && !fin {
            return Err(Http3Error::Done);
        }

        // DATA_FRAME_TYPE(1Bytes) + data_payload_len(1~8Bytes) <= 9Bytes.
        let mut bytes = BytesMut::zeroed(10);
        let mut b = bytes.as_mut();

        // Write the DATA frame header.
        let mut len = b.write_varint(frame::DATA_FRAME_TYPE)?;
        len += b.write_varint(frame_len as u64)?;
        bytes.truncate(len);
        conn.stream_write(stream_id, bytes.freeze(), false)?;
        // Write the DATA frame payload.
        let written = conn.stream_write(stream_id, body, fin)?;

        trace!(
            "{:?} stream {} send DATA frame written {} body_len {} fin {}",
            conn.trace_id(),
            stream_id,
            written,
            body_len,
            fin
        );

        if written < body_len {
            // After writing partial data, we may not require as much `overhead` capacity
            // and need to update the write threshold, try to notify remote endpoint that
            // the stream is blocked by flow control.
            // Here, 2 == codec::encode_varint_len(DATA_FRAME_TYPE) + 1, where 1 means at
            // least 1 byte of data can be written.
            let write_thresh = 2 + codec::encode_varint_len((body_len - written) as u64);
            let _ = conn.stream_writable(stream_id, write_thresh);

            // Register want write event to quic transport.
            let _ = conn.stream_want_write(stream_id, true);
        } else if fin {
            if conn.stream_finished(stream_id) {
                self.stream_destroy(stream_id);
            } else if let Some(stream) = self.streams.get_mut(&stream_id) {
                // If all data with fin flag has been written to quic stream buffer,
                // but the stream is not completed, mark it as write finished.
                stream.mark_write_finished();
            }
        }

        // Return the number of bytes written to the stream, the frame header is not included.
        Ok(written)
    }

    /// Read request or response body into the given buffer from quic transport stream.
    pub fn recv_body(
        &mut self,
        conn: &mut Connection,
        stream_id: u64,
        out: &mut [u8],
    ) -> Result<usize> {
        let mut total_read = 0;

        // Attempt to read all buffered data in the QUIC transport stream buffer, even if it spans
        // across multiple HTTP/3 DATA frames.
        while total_read < out.len() {
            let stream = self.streams.get_mut(&stream_id).ok_or(Http3Error::Done)?;

            if stream.state() != Http3StreamState::Data {
                break;
            }

            let (read, fin) = match stream.read_data_from_quic(conn, &mut out[total_read..]) {
                Ok(v) => v,
                Err(Http3Error::Done) => break,
                Err(e) => return Err(e),
            };

            total_read += read;

            // No more data can be read.
            if read == 0 || fin {
                break;
            }

            // Try to process incoming data from the quic stream.
            match self.process_readable_request_stream(conn, stream_id, false) {
                // DATA event must not be triggered when not polling.
                Ok(_) => unreachable!(),
                Err(Http3Error::Done) => (),
                Err(e) => return Err(e),
            };

            // The stream's final size is known and we have read all data from transport.
            if conn.stream_finished(stream_id) {
                break;
            }
        }

        // All incoming data has been read by application, and the stream's final size is known,
        // mark the stream as finished.
        if conn.stream_finished(stream_id) {
            self.finish_stream(conn, stream_id);
        }

        if total_read == 0 {
            return Err(Http3Error::Done);
        }

        Ok(total_read)
    }

    /// Send PRIORITY_UPDATE on the control stream with specified request stream ID and priority.
    ///
    /// If the underlying QUIC stream doesn't have enough capacity for the operation to complete,
    /// return [`Http3Error::StreamBlocked`] error. The application should retry the operation once
    /// the stream is reported as writable again.
    pub fn send_priority_update_for_request(
        &mut self,
        conn: &mut Connection,
        stream_id: u64,
        priority: &Http3Priority,
    ) -> Result<()> {
        // The PRIORITY_UPDATE frame MUST be sent on the client control stream.
        if self.local_control_stream_id.is_none() {
            return Err(Http3Error::FrameUnexpected);
        }

        // The stream has been closed, we should not send PRIORITY_UPDATE frame for it.
        if conn.get_streams().is_closed(stream_id) {
            return Err(Http3Error::FrameUnexpected);
        }

        // RFC9218 7.2. HTTP/3 PRIORITY_UPDATE Frame
        // The request-stream variant of PRIORITY_UPDATE (type=0xF0700) MUST reference
        // a request stream. If a server receives a PRIORITY_UPDATE (type=0xF0700) for
        // a stream ID that is not a request stream, this MUST be treated as a connection
        // error of type H3_ID_ERROR. The stream ID MUST be within the client-initiated
        // bidirectional stream limit. If a server receives a PRIORITY_UPDATE (type=0xF0700)
        // with a stream ID that is beyond the stream limits, this SHOULD be treated as
        // a connection error of type H3_ID_ERROR.
        if !stream_id.is_multiple_of(4)
            || stream_id / 4 >= conn.get_streams().peer_max_streams(true)
        {
            return Err(Http3Error::IdError);
        }

        let urgency = priority.subject_to_bound();
        let priority_field_value = [
            (urgency != PRIORITY_URGENCY_DEFAULT).then(|| format!("u={urgency}")),
            priority.incremental.then(|| String::from("i")),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(", ")
        .into_bytes();
        let frame_payload_len = codec::encode_varint_len(stream_id) + priority_field_value.len();

        // Here, 4 == codec::encode_varint_len(frame::PRIORITY_UPDATE_FRAME_REQUEST_TYPE)
        let overhead = 4
            + codec::encode_varint_len(stream_id)
            + codec::encode_varint_len(frame_payload_len as u64);

        let local_control_stream_id = self.local_control_stream_id.unwrap();

        // Make sure the control stream has enough capacity.
        match conn.stream_writable(
            local_control_stream_id,
            overhead + priority_field_value.len(),
        ) {
            Ok(true) => (),
            Ok(false) => {
                // Register want write event to quic transport.
                let _ = conn.stream_want_write(local_control_stream_id, true);
                return Err(Http3Error::StreamBlocked);
            }
            Err(e) => {
                return Err(e.into());
            }
        }

        trace!(
            "{:?} send frame PRIORITY_UPDATE for request {} with priority_field_value {:?}",
            conn.trace_id(),
            stream_id,
            priority_field_value,
        );

        let mut bytes = BytesMut::zeroed(overhead + priority_field_value.len());
        let frame = frame::Http3Frame::PriorityUpdateRequest {
            prioritized_element_id: stream_id,
            priority_field_value,
        };

        let frame_len = frame.encode(bytes.as_mut())?;
        bytes.truncate(frame_len);
        conn.stream_write(local_control_stream_id, bytes.freeze(), false)?;

        Ok(())
    }

    /// Send GOAWAY frame with the given stream ID to close the connection gracefully.
    pub fn send_goaway(&mut self, conn: &mut Connection, id: u64) -> Result<()> {
        if let Some(prev_goaway_id) = self.local_goaway_id {
            // An endpoint MAY send multiple GOAWAY frames indicating different identifiers,
            // but the identifier in each frame MUST NOT be greater than the identifier in
            // any previous frame, since clients might already have retried unprocessed requests
            // on another HTTP connection.
            if id > prev_goaway_id {
                return Err(Http3Error::IdError);
            }
        }

        // The GOAWAY frame is always sent on the control stream.
        // If the control stream is not available, return an error.
        if let Some(stream_id) = self.local_control_stream_id {
            // GOAWAY_FRAME_TYPE(1Bytes) + goaway_id encoded len(1Bytes) + goaway_id(1~8Bytes) <= 10Bytes.
            let mut bytes = BytesMut::zeroed(10);

            let frame = frame::Http3Frame::GoAway { id };
            let frame_len = frame.encode(bytes.as_mut())?;

            let stream_cap = conn.stream_capacity(stream_id)?;
            if stream_cap < frame_len {
                // Register want write event to quic transport.
                let _ = conn.stream_want_write(stream_id, true);
                return Err(Http3Error::StreamBlocked);
            }

            trace!("{:?} send GOAWAY frame {:?}", conn.trace_id(), frame);

            bytes.truncate(frame_len);
            conn.stream_write(stream_id, bytes.freeze(), false)?;

            self.local_goaway_id = Some(id);
            Ok(())
        } else {
            Err(Http3Error::InternalError)
        }
    }

    /// Return the raw settings received from the peer.
    pub fn peer_raw_settings(&self) -> Option<&[(u64, u64)]> {
        self.peer_settings.raw.as_deref()
    }

    /// Get the default priority for the given unidirectional stream type.
    fn uni_stream_default_priority(stream_type: u64) -> (u8, bool) {
        match stream_type {
            // Control and QPACK streams are critical to the operation of HTTP/3,
            // so they are given the highest priority for scheduling.
            stream::HTTP3_CONTROL_STREAM_TYPE
            | stream::QPACK_ENCODER_STREAM_TYPE
            | stream::QPACK_DECODER_STREAM_TYPE => (0, false),

            // Other streams are scheduled with the lowest priority.
            // Note that we only support control and QPACK encoder/decoder streams for now.
            _ => (255, false),
        }
    }

    fn create_uni_stream(&mut self, conn: &mut Connection, stream_type: u64) -> Result<u64> {
        let stream_id = self.next_uni_stream_id;

        let (urgency, incremental) = Self::uni_stream_default_priority(stream_type);

        // Note that `StreamLimitError` will be returned if the HTTP/3 critical
        // stream cannot be created due to the concurrency control limit.
        conn.stream_new(stream_id, urgency, incremental)?;

        self.update_next_uni_stream_id()?;

        Ok(stream_id)
    }

    /// Open a new unidirectional stream.
    fn open_uni_stream(&mut self, conn: &mut Connection, stream_type: u64) -> Result<u64> {
        let stream_id = self.create_uni_stream(conn, stream_type)?;

        // Uni stream_type encoded len(1~8Bytes).
        let mut bytes = BytesMut::zeroed(8);
        let mut b = bytes.as_mut();

        // Write the stream type to the quic stream send buffer.
        let len = b.write_varint(stream_type)?;
        bytes.truncate(len);
        conn.stream_write(stream_id, bytes.freeze(), false)?;

        Ok(stream_id)
    }

    /// Open QPACK encoder stream.
    fn open_qpack_encoder_stream(&mut self, conn: &mut Connection) -> Result<()> {
        let stream_id = self.create_uni_stream(conn, stream::QPACK_ENCODER_STREAM_TYPE)?;

        // Record the stream ID of the local QPACK encoder stream.
        self.local_qpack_encoder_stream = Some(QpackSendStream::new(
            stream_id,
            stream::QPACK_ENCODER_STREAM_TYPE,
        ));

        Ok(())
    }

    /// Open QPACK decoder stream.
    fn open_qpack_decoder_stream(&mut self, conn: &mut Connection) -> Result<()> {
        let stream_id = self.create_uni_stream(conn, stream::QPACK_DECODER_STREAM_TYPE)?;

        // Record the stream ID of the local QPACK decoder stream.
        self.local_qpack_decoder_stream = Some(QpackSendStream::new(
            stream_id,
            stream::QPACK_DECODER_STREAM_TYPE,
        ));

        Ok(())
    }

    /// Send SETTINGS frame to peer.
    fn send_settings_frame(&mut self, conn: &mut Connection, stream_id: u64) -> Result<()> {
        let mut random = rand::rng();
        let mut raw = Vec::new();

        if self.local_settings.is_datagram_enabled {
            raw.push((frame::SETTINGS_H3_DATAGRAM, 1));
        }

        if self.local_settings.is_grease_enabled {
            raw.push((
                frame::generate_reserved_identifier(random.next_u32()),
                u64::from(random.next_u32()),
            ));
        }

        let frame = frame::Http3Frame::Settings {
            max_field_section_size: self.local_settings.max_field_section_size,
            qpack_max_table_capacity: self.local_settings.qpack_max_table_capacity,
            qpack_blocked_streams: self.local_settings.qpack_blocked_streams,
            connect_protocol_enabled: self.local_settings.connect_protocol_enabled,
            raw: Some(raw),
        };

        let mut bytes = BytesMut::zeroed(128);
        let mut frame_len = frame.encode(bytes.as_mut())?;

        if self.local_settings.is_grease_enabled {
            let seed = random.next_u32();
            let mut payload = vec![0; (seed % GREASE_FRAME_PAYLOAD_LENGTH_LIMIT) as usize];
            random.fill_bytes(&mut payload);
            frame_len += frame::Http3Frame::encode_reserved_frame(
                frame::generate_reserved_identifier(seed),
                &payload,
                &mut bytes[frame_len..],
            )?;
        }

        bytes.truncate(frame_len);
        // RFC9114: Because the contents of the control stream are used to manage the behavior of other streams,
        // endpoints SHOULD provide enough flow-control credit to keep the peer's control stream from becoming blocked.
        conn.stream_write(stream_id, bytes.freeze(), false)?;

        trace!(
            "{:?} send SETTINGS frame on stream {} len {}",
            conn.trace_id(),
            stream_id,
            frame_len
        );

        Ok(())
    }

    /// Open control stream and send SETTINGS frame based on the HTTP/3 configuration.
    fn open_control_stream(&mut self, conn: &mut Connection) -> Result<()> {
        let stream_id = match self.open_uni_stream(conn, stream::HTTP3_CONTROL_STREAM_TYPE) {
            Ok(v) => v,
            Err(e) => {
                error!("{:?} open control stream failed: {:?}", conn.trace_id(), e);

                if e == Http3Error::Done {
                    return Err(Http3Error::InternalError);
                }

                return Err(e);
            }
        };

        // Record the stream ID of the local control stream.
        self.local_control_stream_id = Some(stream_id);

        // Send SETTINGS frame to peer.
        self.send_settings_frame(conn, stream_id)?;

        Ok(())
    }

    /// Open critical streams, including control, QPACK encoder and decoder streams.
    fn open_critical_streams(&mut self, conn: &mut Connection) -> Result<()> {
        // RFC9114 6.2. Unidirectional Streams
        // Each endpoint needs to create at least one unidirectional stream for the HTTP control stream.
        // QPACK requires two additional unidirectional streams, and other extensions might require
        // further streams. Therefore, the transport parameters sent by both clients and servers MUST
        // allow the peer to create at least three unidirectional streams. These transport parameters
        // SHOULD also provide at least 1,024 bytes of flow-control credit to each unidirectional stream.
        match self.open_control_stream(conn) {
            Ok(_) => (),

            Err(e) => {
                conn.close(true, e.to_wire(), b"open control stream failed")?;
                return Err(e);
            }
        };

        self.open_qpack_decoder_stream(conn).ok();
        self.open_qpack_encoder_stream(conn).ok();

        Ok(())
    }

    /// Register control stream.
    fn register_control_stream(&mut self, conn: &mut Connection, stream_id: u64) -> Result<()> {
        // Only one control stream is allowed.
        if self.peer_control_stream_id.is_some() {
            error!(
                "{:?} received multiple control stream {}",
                conn.trace_id(),
                stream_id
            );

            // RFC9114 6.2.1 Control Streams
            // Only one control stream per peer is permitted; receipt of a
            // second stream claiming to be a control stream MUST be treated
            // as a connection error of type H3_STREAM_CREATION_ERROR.
            conn.close(
                true,
                Http3Error::StreamCreationError.to_wire(),
                b"multiple control streams received",
            )?;
            return Err(Http3Error::StreamCreationError);
        }

        trace!(
            "{:?} open peer's control stream {}",
            conn.trace_id(),
            stream_id
        );

        self.peer_control_stream_id = Some(stream_id);
        Ok(())
    }

    /// Register QPACK encoder stream.
    fn register_qpack_encoder_stream(
        &mut self,
        conn: &mut Connection,
        stream_id: u64,
    ) -> Result<()> {
        // Only one QPACK encoder stream is allowed.
        if self.peer_qpack_streams.encoder_stream_id.is_some() {
            error!(
                "{:?} received multiple QPACK encoder stream {}",
                conn.trace_id(),
                stream_id
            );

            // RFC9204 4.2. Encoder and Decoder Streams
            // Each endpoint MUST initiate, at most, one encoder stream and,
            // at most, one decoder stream. Receipt of a second instance of
            // either stream type MUST be treated as a connection error of
            // type H3_STREAM_CREATION_ERROR.
            conn.close(
                true,
                Http3Error::StreamCreationError.to_wire(),
                b"multiple QPACK encoder streams received",
            )?;
            return Err(Http3Error::StreamCreationError);
        }

        trace!(
            "{:?} open peer's QPACK encoder stream {}",
            conn.trace_id(),
            stream_id
        );

        self.peer_qpack_streams.encoder_stream_id = Some(stream_id);
        Ok(())
    }

    /// Register QPACK decoder stream.
    fn register_qpack_decoder_stream(
        &mut self,
        conn: &mut Connection,
        stream_id: u64,
    ) -> Result<()> {
        // Only one QPACK decoder stream is allowed.
        if self.peer_qpack_streams.decoder_stream_id.is_some() {
            error!(
                "{:?} received multiple QPACK decoder stream {}",
                conn.trace_id(),
                stream_id
            );

            // RFC9204 4.2. Encoder and Decoder Streams
            // Each endpoint MUST initiate, at most, one encoder stream and,
            // at most, one decoder stream. Receipt of a second instance of
            // either stream type MUST be treated as a connection error of
            // type H3_STREAM_CREATION_ERROR.
            conn.close(
                true,
                Http3Error::StreamCreationError.to_wire(),
                b"multiple QPACK decoder streams received",
            )?;
            return Err(Http3Error::StreamCreationError);
        }

        trace!(
            "{:?} open peer's QPACK decoder stream {}",
            conn.trace_id(),
            stream_id
        );

        self.peer_qpack_streams.decoder_stream_id = Some(stream_id);
        Ok(())
    }

    /// Register critical stream, maybe control, QPACK encoder or decoder stream.
    fn register_critical_stream(
        &mut self,
        conn: &mut Connection,
        stream_type: Http3StreamType,
        stream_id: u64,
    ) -> Result<()> {
        match stream_type {
            Http3StreamType::Control => {
                self.register_control_stream(conn, stream_id)?;
            }
            Http3StreamType::QpackEncoder => {
                self.register_qpack_encoder_stream(conn, stream_id)?;
            }
            Http3StreamType::QpackDecoder => {
                self.register_qpack_decoder_stream(conn, stream_id)?;
            }
            _ => unreachable!(),
        }

        Ok(())
    }

    fn fail_field_section(
        &mut self,
        conn: &mut Connection,
        stream_id: u64,
        error: Http3Error,
    ) -> Result<(u64, Http3Event)> {
        error!(
            "{:?} stream {} qpack decode error: {:?}",
            conn.trace_id(),
            stream_id,
            error
        );

        conn.close(true, error.to_wire(), b"qpack decompression failed")?;
        Err(error)
    }

    fn refuse_field_section(
        &mut self,
        conn: &mut Connection,
        stream_id: u64,
        error: Http3Error,
    ) -> Result<(u64, Http3Event)> {
        let error_code = error.to_wire();

        self.flush_qpack_decoder_instructions(conn)?;
        self.stream_close_with_error(conn, stream_id, error_code)?;

        Ok((stream_id, Http3Event::Reset(error_code)))
    }

    fn flush_qpack_stream(conn: &mut Connection, stream: &mut QpackSendStream) -> Result<()> {
        if stream.unsent.is_empty() {
            return Ok(());
        }

        let written = match conn.stream_write(
            stream.stream_id,
            Bytes::copy_from_slice(&stream.unsent),
            false,
        ) {
            Ok(written) => written,
            Err(crate::Error::Done) => 0,
            Err(e) => return Err(e.into()),
        };
        stream.unsent.drain(..written);

        let _ = conn.stream_want_write(stream.stream_id, !stream.unsent.is_empty());

        Ok(())
    }

    fn write_qpack_instructions(
        conn: &mut Connection,
        stream: Option<&mut QpackSendStream>,
        instructions: Vec<u8>,
    ) -> Result<()> {
        let Some(stream) = stream else {
            return Ok(());
        };

        if !instructions.is_empty() && !stream.is_type_written {
            let mut stream_type = [0; 8];
            let length = (&mut stream_type[..]).write_varint(stream.stream_type)?;
            stream.unsent.extend_from_slice(&stream_type[..length]);
            stream.is_type_written = true;
        }
        stream.unsent.extend_from_slice(&instructions);

        Self::flush_qpack_stream(conn, stream)
    }

    pub fn flush_qpack_streams(&mut self, conn: &mut Connection) -> Result<()> {
        for stream in [
            self.local_qpack_encoder_stream.as_mut(),
            self.local_qpack_decoder_stream.as_mut(),
        ]
        .into_iter()
        .flatten()
        {
            Self::flush_qpack_stream(conn, stream)?;
        }

        Ok(())
    }

    fn flush_qpack_encoder_instructions(&mut self, conn: &mut Connection) -> Result<()> {
        let instructions = self.qpack_encoder.take_instructions();

        Self::write_qpack_instructions(conn, self.local_qpack_encoder_stream.as_mut(), instructions)
    }

    fn flush_qpack_decoder_instructions(&mut self, conn: &mut Connection) -> Result<()> {
        let instructions = self.qpack_decoder.take_instructions();

        Self::write_qpack_instructions(conn, self.local_qpack_decoder_stream.as_mut(), instructions)
    }

    fn decode_field_section(
        &mut self,
        conn: &mut Connection,
        stream_id: u64,
        required_insert_count: u64,
        field_section: &[u8],
    ) -> Result<(u64, Http3Event)> {
        // RFC9114: The default value of max_field_section_size is unlimited.
        let max_field_section_size = self
            .local_settings
            .max_field_section_size
            .unwrap_or(u64::MAX);

        let (headers, is_within_limit) = match self
            .qpack_decoder
            .decode(field_section, max_field_section_size)
            .and_then(|section| {
                self.qpack_decoder
                    .finish_section(stream_id, required_insert_count)?;
                Ok(section)
            }) {
            Ok(section) => section,
            Err(e) => return self.fail_field_section(conn, stream_id, e),
        };
        let stream = self.streams.get_mut(&stream_id).ok_or(Http3Error::Done)?;

        // Chrome closes the connection over malformed trailers, and resets only the stream of a
        // malformed head.
        // https://quiche.googlesource.com/quiche/+/ac027f3065b8dcdf268386040785a5dc759f79a9/quiche/quic/core/http/quic_spdy_stream.cc
        if stream.is_trailer_next() {
            if !check_trailers(&headers) {
                conn.close(
                    false,
                    crate::Error::InternalError.to_wire(),
                    b"malformed trailers",
                )?;
                return Err(Http3Error::MessageError);
            }

            stream.mark_head_read();
        } else if is_within_limit {
            match read_head_status(&headers) {
                None => {
                    return self.refuse_field_section(
                        conn,
                        stream_id,
                        Http3Error::GeneralProtocolError,
                    );
                }
                Some(100..200) => (),
                Some(_) => stream.mark_head_read(),
            }
        }

        if !is_within_limit {
            return self.refuse_field_section(conn, stream_id, Http3Error::ExcessiveLoad);
        }

        self.flush_qpack_decoder_instructions(conn)?;

        let headers_event = Http3Event::Headers {
            headers,
            fin: conn.stream_finished(stream_id),
        };

        Ok((stream_id, headers_event))
    }

    /// Receive an HTTP/3 HEADERS frame from the peer.
    fn on_headers_frame_received(
        &mut self,
        conn: &mut Connection,
        stream_id: u64,
        field_section: Vec<u8>,
    ) -> Result<(u64, Http3Event)> {
        let (required_insert_count, _, prefix_length) =
            match self.qpack_decoder.decode_prefix(&field_section) {
                Ok(prefix) => prefix,
                Err(e) => return self.fail_field_section(conn, stream_id, e),
            };

        if required_insert_count <= self.qpack_decoder.inserted_count() {
            return self.decode_field_section(
                conn,
                stream_id,
                required_insert_count,
                &field_section,
            );
        }

        let blocked_streams_limit = self
            .local_settings
            .qpack_blocked_streams
            .unwrap_or_default();

        // Chrome buffers no more of a blocked section than a decoded one may hold.
        // https://quiche.googlesource.com/quiche/+/ac027f3065b8dcdf268386040785a5dc759f79a9/quiche/quic/core/qpack/qpack_progressive_decoder.cc
        let buffered_length = (field_section.len() - prefix_length) as u64;

        if self.blocked_field_sections.len() as u64 >= blocked_streams_limit
            || self
                .local_settings
                .max_field_section_size
                .is_some_and(|limit| buffered_length > limit)
        {
            return self.fail_field_section(conn, stream_id, Http3Error::QpackDecompressionFailed);
        }

        self.blocked_field_sections
            .insert(stream_id, (required_insert_count, field_section));

        Err(Http3Error::Done)
    }

    fn process_unblocked_field_section(
        &mut self,
        conn: &mut Connection,
    ) -> Result<(u64, Http3Event)> {
        let inserted_count = self.qpack_decoder.inserted_count();
        let Some(stream_id) = self
            .blocked_field_sections
            .iter()
            .find(|(_, (required_insert_count, _))| *required_insert_count <= inserted_count)
            .map(|(stream_id, _)| *stream_id)
        else {
            return Err(Http3Error::Done);
        };
        let Some((required_insert_count, field_section)) =
            self.blocked_field_sections.remove(&stream_id)
        else {
            return Err(Http3Error::Done);
        };
        let event =
            self.decode_field_section(conn, stream_id, required_insert_count, &field_section)?;

        if conn.stream_finished(stream_id) {
            self.finish_stream(conn, stream_id);
        }

        Ok(event)
    }

    fn cancel_field_section(&mut self, conn: &mut Connection, stream_id: u64) -> Result<()> {
        self.blocked_field_sections.remove(&stream_id);
        self.qpack_decoder.cancel_stream(stream_id)?;
        self.flush_qpack_decoder_instructions(conn)
    }

    /// Receive an HTTP/3 DATA frame from the peer.
    fn on_data_frame_received(
        &mut self,
        _conn: &mut Connection,
        _stream_id: u64,
    ) -> Result<(u64, Http3Event)> {
        // Do nothing. The Data event is processed separately.
        Err(Http3Error::Done)
    }

    /// Receive an HTTP/3 GOAWAY frame from the peer.
    fn on_goaway_frame_received(
        &mut self,
        conn: &mut Connection,
        stream_id: u64,
        id: u64,
    ) -> Result<(u64, Http3Event)> {
        // RFC9114 7.2.6. GOAWAY
        // In the server-to-client direction, it carries a QUIC stream ID for a client-initiated
        // bidirectional stream encoded as a variable-length integer. A client MUST treat receipt
        // of a GOAWAY frame containing a stream ID of any other type as a connection error of
        // type H3_ID_ERROR.
        if !id.is_multiple_of(4) {
            conn.close(
                true,
                Http3Error::IdError.to_wire(),
                b"client received GOAWAY on non-request stream",
            )?;

            return Err(Http3Error::IdError);
        }

        // RFC9114 5.2 Connection Shutdown
        // An endpoint MAY send multiple GOAWAY frames indicating different identifiers,
        // but the identifier in each frame MUST NOT be greater than the identifier in any
        // previous frame, since clients might already have retried unprocessed requests on
        // another HTTP connection. Receiving a GOAWAY containing a larger identifier than
        // previously received MUST be treated as a connection error of type H3_ID_ERROR.
        if let Some(prev_id) = self.peer_goaway_id
            && id > prev_id
        {
            error!(
                "{:?} recv GOAWAY on stream {} carries a larger ID {} than previously received {}",
                conn.trace_id(),
                stream_id,
                id,
                prev_id
            );

            conn.close(
                true,
                Http3Error::IdError.to_wire(),
                b"GOAWAY carries a larger ID than previously received",
            )?;
            return Err(Http3Error::IdError);
        }

        self.peer_goaway_id = Some(id);
        conn.mark_peer_going_away();
        Ok((id, Http3Event::GoAway))
    }

    /// Receive an HTTP/3 PRIORITY_UPDATE frame for request stream from the peer.
    fn on_priority_update_request_frame_received(
        &mut self,
        conn: &mut Connection,
        priority_field_value: &[u8],
    ) -> Result<(u64, Http3Event)> {
        // RFC 9218 forbids the frame to a server, Chrome only wants to be able to read it.
        // https://quiche.googlesource.com/quiche/+/ac027f3065b8dcdf268386040785a5dc759f79a9/quiche/quic/core/http/quic_receive_control_stream.cc
        if sfv::Parser::new(priority_field_value)
            .parse::<sfv::Dictionary>()
            .is_err()
        {
            conn.close(
                true,
                Http3Error::GeneralProtocolError.to_wire(),
                b"invalid PRIORITY_UPDATE",
            )?;

            return Err(Http3Error::GeneralProtocolError);
        }

        Err(Http3Error::Done)
    }

    /// Receive an HTTP/3 SETTINGS frame from the peer.
    fn on_settings_frame_received(
        &mut self,
        conn: &mut Connection,
        raw: Vec<(u64, u64)>,
    ) -> Result<()> {
        let settings = Http3Settings::from_peer(raw.clone());
        let used = &self.peer_settings;
        let is_rejected = conn.check_early_data_rejected();

        // Chrome refuses a server that takes back a setting early data was sent with. The fault
        // is the server's only if it accepted the early data.
        // https://quiche.googlesource.com/quiche/+/ac027f3065b8dcdf268386040785a5dc759f79a9/quiche/quic/core/http/quic_spdy_client_session_base.cc
        // https://quiche.googlesource.com/quiche/+/ac027f3065b8dcdf268386040785a5dc759f79a9/quiche/quic/core/http/quic_spdy_session.cc
        let check_taken_back = |used: Option<u64>, received: Option<u64>, default: u64| {
            used.is_some_and(|used| {
                used != default && received.map_or(!is_rejected, |value| value < used)
            })
        };
        let is_taken_back = check_taken_back(
            used.max_field_section_size,
            settings.max_field_section_size,
            u64::MAX,
        ) || check_taken_back(
            used.qpack_blocked_streams,
            settings.qpack_blocked_streams,
            0,
        ) || check_taken_back(
            used.qpack_max_table_capacity,
            settings.qpack_max_table_capacity,
            0,
        );
        // The capacity of the QPACK table is the only one that may not grow either.
        let is_capacity_raised = used.qpack_max_table_capacity.is_some_and(|used| used != 0)
            && settings.qpack_max_table_capacity > used.qpack_max_table_capacity;

        if is_taken_back || is_capacity_raised {
            conn.close(
                !is_rejected,
                match is_rejected {
                    true => crate::Error::InternalError.to_wire(),
                    false => Http3Error::SettingsError.to_wire(),
                },
                b"settings of early data changed",
            )?;

            return Err(Http3Error::SettingsError);
        }

        conn.set_peer_settings(raw);
        self.apply_peer_settings(settings)
    }

    fn apply_peer_settings(&mut self, settings: Http3Settings) -> Result<()> {
        if let Some(maximum_capacity) = settings.qpack_max_table_capacity {
            self.qpack_encoder.update_capacity(
                maximum_capacity,
                self.local_settings
                    .qpack_max_table_capacity
                    .unwrap_or_default(),
            )?;
        }

        if let Some(maximum_blocked_streams) = settings.qpack_blocked_streams {
            self.qpack_encoder
                .update_blocked_streams(maximum_blocked_streams);
        }

        self.peer_settings = settings;

        Ok(())
    }

    /// Process an HTTP/3 frame received from the peer.
    fn process_frame(
        &mut self,
        conn: &mut Connection,
        stream_id: u64,
        frame: frame::Http3Frame,
        payload_len: u64,
    ) -> Result<(u64, Http3Event)> {
        trace!(
            "{:?} stream {} recv frame {:?}, payload_len={}",
            conn.trace_id(),
            stream_id,
            frame,
            payload_len
        );

        match frame {
            frame::Http3Frame::Settings { raw, .. } => {
                self.on_settings_frame_received(conn, raw.unwrap_or_default())?;
            }

            frame::Http3Frame::Headers { field_section } => {
                return self.on_headers_frame_received(conn, stream_id, field_section);
            }

            frame::Http3Frame::Data { .. } => {
                return self.on_data_frame_received(conn, stream_id);
            }

            frame::Http3Frame::GoAway { id } => {
                return self.on_goaway_frame_received(conn, stream_id, id);
            }

            frame::Http3Frame::PriorityUpdateRequest {
                priority_field_value,
                ..
            } => {
                return self.on_priority_update_request_frame_received(conn, &priority_field_value);
            }

            frame::Http3Frame::Unknown { .. } => (),
        }

        Err(Http3Error::Done)
    }

    /// Process readable QPACK encoder/decoder stream.
    fn process_readable_qpack_stream(
        &mut self,
        conn: &mut Connection,
        stream_id: u64,
    ) -> Result<(u64, Http3Event)> {
        let is_encoder_stream = self.peer_qpack_streams.encoder_stream_id == Some(stream_id);
        let mut buffer = [0; STREAM_READ_BUFFER_SIZE];

        loop {
            let (read, _) = conn.stream_read(stream_id, &mut buffer)?;

            let (processed, reason): (Result<()>, &[u8]) = match is_encoder_stream {
                true => (
                    self.qpack_decoder.process(&buffer[..read]),
                    b"qpack encoder stream error",
                ),
                false => (
                    self.qpack_encoder.process(&buffer[..read]),
                    b"qpack decoder stream error",
                ),
            };

            if let Err(e) = processed {
                conn.close(true, e.to_wire(), reason)?;
                return Err(e);
            }
        }
    }

    /// Process readable HTTP/3 control stream.
    fn process_readable_control_stream(
        &mut self,
        conn: &mut Connection,
        stream_id: u64,
    ) -> Result<(u64, Http3Event)> {
        // Here we get a new reference to the stream for each iteration, to solve the problem of
        // borrowing `self` for the entire duration of the loop, because we'll need to borrow it
        // again in inner block.
        while let Some(stream) = self.streams.get_mut(&stream_id) {
            match stream.state() {
                Http3StreamState::FrameType => {
                    stream.parse_frame_type(conn)?;
                }

                Http3StreamState::FramePayloadLen => {
                    stream.parse_frame_payload_length(conn)?;
                }

                Http3StreamState::FramePayload => {
                    let (frame, payload_len) = stream.parse_frame_payload(conn)?;
                    match self.process_frame(conn, stream_id, frame, payload_len) {
                        Ok(ev) => return Ok(ev),
                        // Done means that the frame has been processed, but there may be more data in the stream to process.
                        Err(Http3Error::Done) => (),
                        Err(e) => return Err(e),
                    };
                }

                Http3StreamState::Skip => {
                    stream.read_data_from_quic(conn, &mut [0; STREAM_READ_BUFFER_SIZE])?;
                }

                _ => unreachable!(),
            }
        }

        Err(Http3Error::Done)
    }

    /// Process a new unidirectional stream.
    fn process_new_uni_stream(
        &mut self,
        conn: &mut Connection,
        stream_id: u64,
        stream_type: Http3StreamType,
    ) -> Result<()> {
        match stream_type {
            Http3StreamType::Control
            | Http3StreamType::QpackEncoder
            | Http3StreamType::QpackDecoder => {
                // Register critical stream to HTTP/3 connection.
                self.register_critical_stream(conn, stream_type, stream_id)?;
            }

            Http3StreamType::Unknown(type_id) => {
                debug!(
                    "{:?} received unknown type {} stream {}",
                    conn.trace_id(),
                    type_id,
                    stream_id
                );
                // Unknown stream types, ignore it and shutdown the stream in the outer logic.
            }

            // Request stream always a bididirectional stream, so it won't reach here.
            Http3StreamType::Request => unreachable!(),
        }

        Ok(())
    }

    /// Process readable unidirectional stream, maybe control or QPACK encoder/decoder stream.
    fn process_readable_uni_stream(
        &mut self,
        conn: &mut Connection,
        stream_id: u64,
    ) -> Result<(u64, Http3Event)> {
        let stream = match self.streams.get_mut(&stream_id) {
            Some(stream) => stream,
            None => return Err(Http3Error::Done),
        };

        // Stream's type still unknown, try to parse it first.
        if stream.state() == Http3StreamState::StreamType {
            let is_ended = conn.stream_fin_behind_start(stream_id);
            let stream_type = stream.parse_uni_stream_type(conn)?;
            self.process_new_uni_stream(conn, stream_id, stream_type)?;

            if is_ended && !matches!(stream_type, Http3StreamType::Unknown(_)) {
                return self.fail_critical_stream(conn, stream_id, false);
            }
        }

        let stream = self.streams.get(&stream_id).unwrap();
        match stream.stream_type().unwrap() {
            Http3StreamType::Control => {
                return self.process_readable_control_stream(conn, stream_id);
            }

            Http3StreamType::QpackEncoder | Http3StreamType::QpackDecoder => {
                return self.process_readable_qpack_stream(conn, stream_id);
            }

            Http3StreamType::Unknown(_) => {
                conn.stream_shutdown(
                    stream_id,
                    crate::Shutdown::Read,
                    Http3Error::StreamCreationError.to_wire(),
                )?;
            }

            Http3StreamType::Request => unreachable!(),
        }

        Err(Http3Error::Done)
    }

    /// Process a readable HTTP/3 request stream, which is alaways a bididirectional stream.
    ///
    /// Note that the polling parameter indicates whether the current API is called via poll.
    /// If it is not called via poll, i.e. called via recv_body, do not trigger any events.
    fn process_readable_request_stream(
        &mut self,
        conn: &mut Connection,
        stream_id: u64,
        polling: bool,
    ) -> Result<(u64, Http3Event)> {
        // Here we get a new reference to the stream for each iteration, to solve the problem of
        // borrowing `self` for the entire duration of the loop, because we'll need to borrow it
        // again in inner block.
        while let Some(stream) = self.streams.get_mut(&stream_id) {
            if self.blocked_field_sections.contains_key(&stream_id) {
                if conn.stream_reset_received(stream_id) {
                    conn.stream_read(stream_id, &mut [])?;
                }

                break;
            }

            match stream.state() {
                Http3StreamState::FrameType => {
                    stream.parse_frame_type(conn)?;
                }

                Http3StreamState::FramePayloadLen => {
                    stream.parse_frame_payload_length(conn)?;
                }

                Http3StreamState::FramePayload => {
                    // Only trigger events when polling is true.
                    if !polling {
                        break;
                    }

                    let (frame, payload_len) = stream.parse_frame_payload(conn)?;
                    match self.process_frame(conn, stream_id, frame, payload_len) {
                        Ok(ev) => return Ok(ev),
                        // Done means that the frame has been processed, but there
                        // may still be more data in the stream to process.
                        Err(Http3Error::Done) => {
                            // If the stream is finished, return early to avoid
                            // attempting to read again on a finished stream.
                            if conn.stream_finished(stream_id) {
                                break;
                            }
                        }
                        Err(e) => return Err(e),
                    };
                }

                Http3StreamState::Data => {
                    if conn.stream_finished(stream_id) && conn.stream_readable(stream_id) {
                        conn.stream_read(stream_id, &mut [])?;
                    }

                    // Only trigger Data event when polling is true and the Data event
                    // has not been triggered in current poll.
                    if !polling || !stream.trigger_data_event() {
                        break;
                    }
                    return Ok((stream_id, Http3Event::Data));
                }

                Http3StreamState::Skip => {
                    // Only trigger events when polling is true.
                    if !polling {
                        break;
                    }

                    stream.read_data_from_quic(conn, &mut [0; STREAM_READ_BUFFER_SIZE])?;

                    // Chrome reads a head of any length to its end before it refuses it.
                    if stream.is_head_skipped() {
                        self.qpack_decoder.finish_section(stream_id, 0)?;
                        return self.refuse_field_section(
                            conn,
                            stream_id,
                            Http3Error::ExcessiveLoad,
                        );
                    }

                    if conn.stream_finished(stream_id) {
                        break;
                    }
                }

                Http3StreamState::ReadFinished => break,

                _ => unreachable!(),
            }
        }

        Err(Http3Error::Done)
    }

    /// Process a readable HTTP/3 stream.
    ///
    /// Note that the polling parameter indicates whether the current API is called via poll.
    /// If it is not called via poll, i.e. called via recv_body, do not trigger any events.
    fn process_readable_stream(
        &mut self,
        conn: &mut Connection,
        stream_id: u64,
        polling: bool,
    ) -> Result<(u64, Http3Event)> {
        // If the stream doesn't exist, create it. The transport lets no bidirectional stream of
        // the server through to here.
        self.streams
            .entry(stream_id)
            .or_insert_with(|| Http3Stream::new(stream_id));

        match crate::stream::is_bidi(stream_id) {
            false => self.process_readable_uni_stream(conn, stream_id),
            true => self.process_readable_request_stream(conn, stream_id, polling),
        }
    }

    /// Mark a request stream as finished, and add it to the list of finished streams.
    fn finish_stream(&mut self, conn: &Connection, stream_id: u64) {
        trace!("{:?} stream {} finished", conn.trace_id(), stream_id);
        self.process_finished_stream(stream_id);

        // If the HTTP/3 stream has been finished for both reading and writing, we can remove it immediately.
        if let Some(stream) = self.streams.get_mut(&stream_id)
            && stream.write_finished()
        {
            trace!("{:?} stream {} completed", conn.trace_id(), stream_id);
            self.stream_destroy(stream_id);
        }
    }

    fn process_finished_stream(&mut self, stream_id: u64) {
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            if stream.state() == Http3StreamState::ReadFinished {
                return;
            }

            if stream.stream_type() == Some(Http3StreamType::Request) {
                stream.mark_read_finished();
                self.finished_streams.push_back(stream_id);
            }
        }
    }

    /// Check if the critical stream is in an open state.
    fn check_critical_stream_state(&mut self, conn: &mut Connection, stream_id: u64) -> Result<()> {
        // Critical streams MUST NOT be closed.
        //
        // RFC9114 6.2.1. Control Streams
        // If either control stream is closed at any point, this MUST be treated as a connection error of type H3_CLOSED_CRITICAL_STREAM.
        //
        // RFC9204 4.2. Encoder and Decoder Streams
        // The sender MUST NOT close either of these streams, and the receiver MUST NOT request that the sender close either of these streams.
        // Closure of either unidirectional stream type MUST be treated as a connection error of type H3_CLOSED_CRITICAL_STREAM.
        //
        // Chrome sends that code for a reset only. A FIN is PROTOCOL_VIOLATION to it, or nothing
        // when the FIN was there before Chrome knew the type of the stream.
        // https://quiche.googlesource.com/quiche/+/ac027f3065b8dcdf268386040785a5dc759f79a9/quiche/quic/core/quic_stream.cc
        let is_reset = conn.stream_reset_received(stream_id);

        if is_reset || conn.stream_fin_behind_start(stream_id) {
            self.fail_critical_stream(conn, stream_id, is_reset)?;
        }

        Ok(())
    }

    fn fail_critical_stream(
        &mut self,
        conn: &mut Connection,
        stream_id: u64,
        is_reset: bool,
    ) -> Result<(u64, Http3Event)> {
        error!("{:?} critical stream {} closed", conn.trace_id(), stream_id);

        conn.close(
            is_reset,
            match is_reset {
                true => Http3Error::ClosedCriticalStream.to_wire(),
                false => crate::Error::ProtocolViolation.to_wire(),
            },
            b"closed critical stream",
        )?;

        Err(Http3Error::ClosedCriticalStream)
    }

    /// Process critical stream, maybe control, QPACK encoder or decoder stream.
    fn process_critical_stream(
        &mut self,
        conn: &mut Connection,
        stream_id: u64,
    ) -> Result<(u64, Http3Event)> {
        self.check_critical_stream_state(conn, stream_id)?;

        if !conn.stream_readable(stream_id) {
            return Err(Http3Error::Done);
        }

        match self.process_readable_uni_stream(conn, stream_id) {
            Ok(ev) => return Ok(ev),
            Err(Http3Error::Done) => (),
            Err(e) => return Err(e),
        };

        self.check_critical_stream_state(conn, stream_id)?;

        Err(Http3Error::Done)
    }

    /// Process known critical streams, including HTTP/3 control, QPACK encoder/decoder streams.
    fn process_critical_streams(&mut self, conn: &mut Connection) -> Result<(u64, Http3Event)> {
        // Note that HTTP/3 control stream should be processed first.
        for &stream_id in &[
            self.peer_control_stream_id,
            self.peer_qpack_streams.encoder_stream_id,
            self.peer_qpack_streams.decoder_stream_id,
        ] {
            if let Some(s) = stream_id {
                match self.process_critical_stream(conn, s) {
                    Ok(ev) => return Ok(ev),
                    // Everything is fine, continue.
                    Err(Http3Error::Done) => (),
                    Err(e) => return Err(e),
                }
            }
        }

        Err(Http3Error::Done)
    }

    // Process all readable HTTP/3 streams.
    fn process_readable_streams(&mut self, conn: &mut Connection) -> Result<(u64, Http3Event)> {
        for stream_id in conn.stream_readable_iter() {
            trace!("{:?} stream {} readable", conn.trace_id(), stream_id);

            let ev = match self.process_readable_stream(conn, stream_id, true) {
                Ok(v) => Some(v),
                // May have received an empty FIN.
                Err(Http3Error::Done) => None,
                // A stream the server gave up before its type arrived is of no concern to anyone.
                Err(Http3Error::TransportError(crate::Error::StreamReset(_)))
                    if !crate::stream::is_bidi(stream_id) =>
                {
                    None
                }
                // If the stream was reset, return a Reset event early, to avoid return a Finished event later.
                Err(Http3Error::TransportError(crate::Error::StreamReset(e))) => {
                    // Chrome cancels the field section only of a stream whose end it has not seen.
                    // https://quiche.googlesource.com/quiche/+/ac027f3065b8dcdf268386040785a5dc759f79a9/quiche/quic/core/http/quic_spdy_stream.cc
                    if conn.stream_fin_received(stream_id) {
                        self.blocked_field_sections.remove(&stream_id);
                    } else {
                        self.cancel_field_section(conn, stream_id)?;
                    }
                    return Ok((stream_id, Http3Event::Reset(e)));
                }
                Err(e) => return Err(e),
            };

            if conn.stream_finished(stream_id)
                && !self.blocked_field_sections.contains_key(&stream_id)
            {
                self.finish_stream(conn, stream_id);
            }

            if let Some(ev) = ev {
                return Ok(ev);
            }
        }

        Err(Http3Error::Done)
    }

    /// Process HTTP/3 streams data and trigger events.
    ///
    /// On success, it returns a stream ID and an Http3Event, or Http3Error::Done when there
    /// are no events need to be report. On error, it returns an Http3Error.
    ///
    /// Note that all HTTP/3 events are edge-triggered, which means that applications will
    /// not receive the same event twice unless the event is re-armed.
    ///
    /// QUIC connection will be closed with the appropriate error code if an error occurs
    /// while processing HTTP/3 streams data.
    pub fn poll(&mut self, conn: &mut Connection) -> Result<(u64, Http3Event)> {
        // The underlying quic transport connection has been in a broken state, return early.
        if conn.local_error().is_some() {
            return Err(Http3Error::Done);
        }

        self.flush_qpack_streams(conn)?;

        // Process finished HTTP/3 streams.
        if let Some(stream_id) = self.finished_streams.pop_front() {
            return Ok((stream_id, Http3Event::Finished));
        }

        // Process known critical streams, including HTTP/3 control, QPACK encoder/decoder streams.
        match self.process_critical_streams(conn) {
            Ok(ev) => return Ok(ev),
            // Everything is fine, continue.
            Err(Http3Error::Done) => (),
            Err(e) => return Err(e),
        }

        match self.process_unblocked_field_section(conn) {
            Ok(ev) => return Ok(ev),
            Err(Http3Error::Done) => (),
            Err(e) => return Err(e),
        }

        // Process all readable HTTP/3 streams.
        match self.process_readable_streams(conn) {
            Ok(ev) => return Ok(ev),
            // Everything is fine, continue.
            Err(Http3Error::Done) => (),
            Err(e) => return Err(e),
        }

        match self.process_unblocked_field_section(conn) {
            Ok(ev) => return Ok(ev),
            Err(Http3Error::Done) => (),
            Err(e) => return Err(e),
        }

        // Note that when receiving empty stream frames with the fin flag set,
        // we would not get an event from process_readable_streams, but it may
        // finished, we should return a `Finished` event.
        if let Some(stream_id) = self.finished_streams.pop_front() {
            return Ok((stream_id, Http3Event::Finished));
        }

        Err(Http3Error::Done)
    }

    /// Process internal events of all HTTP/3 streams on the connection.
    pub fn process_streams(&mut self, conn: &mut Connection) -> Result<()> {
        trace!("{:?} process streams", conn.trace_id());

        // Handler is not set, return early.
        if self.handler.is_none() {
            return Ok(());
        }

        // Note that we can not save handler before poll, otherwise the handler will be borrowed twice.
        loop {
            match self.poll(conn) {
                Ok((stream_id, Http3Event::Headers { headers, fin })) => {
                    self.handler
                        .as_ref()
                        .unwrap()
                        .on_stream_headers(stream_id, &mut Http3Event::Headers { headers, fin });
                }

                Ok((stream_id, Http3Event::Data)) => {
                    self.handler.as_ref().unwrap().on_stream_data(stream_id);
                }

                Ok((stream_id, Http3Event::Finished)) => {
                    self.handler.as_ref().unwrap().on_stream_finished(stream_id);
                }

                Ok((stream_id, Http3Event::Reset(e))) => {
                    self.handler.as_ref().unwrap().on_stream_reset(stream_id, e);
                }

                Ok((stream_id, Http3Event::GoAway)) => {
                    self.handler.as_ref().unwrap().on_conn_goaway(stream_id);
                }

                Err(Http3Error::Done) => {
                    break;
                }

                Err(e) => {
                    error!("{:?} process HTTP/3 streams error {:?}", conn.trace_id(), e);
                    return Err(e);
                }
            }
        }

        Ok(())
    }
}

/// Read the status of a head, unless it is one that Chrome refuses.
// https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.104/net/quic/quic_chromium_client_stream.cc
// https://quiche.googlesource.com/quiche/+/ac027f3065b8dcdf268386040785a5dc759f79a9/quiche/quic/core/http/quic_spdy_stream.cc
// https://quiche.googlesource.com/quiche/+/ac027f3065b8dcdf268386040785a5dc759f79a9/quiche/quic/core/http/spdy_utils.cc
pub(crate) fn read_head_status(headers: &[Header]) -> Option<u16> {
    let read_values = |name: &'static [u8]| {
        headers
            .iter()
            .filter(move |header| header.name() == name)
            .map(|header| header.value())
    };
    let are_fields_valid = headers.iter().all(|header| {
        let name = header.name();
        let letters = name.strip_prefix(b":").unwrap_or(name);

        !name.is_empty()
            && letters.iter().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || b"!#$%&'*+-.^_`|~".contains(byte)
            })
            && !CONNECTION_HEADER_NAMES.contains(&name)
            && !header.value().iter().any(|byte| b"\0\r\n".contains(byte))
    });
    let content_lengths: Option<BTreeSet<u64>> = read_values(b"content-length")
        .map(|value| {
            std::str::from_utf8(value)
                .ok()
                .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))?
                .parse()
                .ok()
        })
        .collect();
    let is_length_valid = content_lengths.is_some_and(|lengths| lengths.len() <= 1);
    let mut statuses = read_values(b":status");

    match (statuses.next()?, statuses.next()) {
        (b"101", _) => None,
        (status @ [b'1'..=b'5', b'0'..=b'9', b'0'..=b'9'], None)
            if are_fields_valid && is_length_valid =>
        {
            std::str::from_utf8(status).ok()?.parse().ok()
        }
        _ => None,
    }
}

fn check_trailers(headers: &[Header]) -> bool {
    headers.iter().all(|header| {
        header.name().first().is_some_and(|first| *first != b':')
            && !header.name().iter().any(u8::is_ascii_uppercase)
    })
}

/// An HTTP/3 settings.
#[derive(Default)]
struct Http3Settings {
    pub max_field_section_size: Option<u64>,
    pub qpack_max_table_capacity: Option<u64>,
    pub qpack_blocked_streams: Option<u64>,
    pub connect_protocol_enabled: Option<u64>,
    pub is_datagram_enabled: bool,
    pub is_grease_enabled: bool,
    pub raw: Option<Vec<(u64, u64)>>,
}

impl Http3Settings {
    fn from_peer(raw: Vec<(u64, u64)>) -> Self {
        let read = |setting: u64| {
            raw.iter()
                .find(|(id, _)| *id == setting)
                .map(|(_, value)| *value)
        };

        Http3Settings {
            max_field_section_size: read(frame::SETTINGS_MAX_FIELD_SECTION_SIZE),
            qpack_max_table_capacity: read(frame::SETTINGS_QPACK_MAX_TABLE_CAPACITY),
            qpack_blocked_streams: read(frame::SETTINGS_QPACK_BLOCKED_STREAMS),
            connect_protocol_enabled: read(frame::SETTINGS_ENABLE_CONNECT_PROTOCOL),
            raw: Some(raw),
            ..Default::default()
        }
    }
}

/// An endpoint's QPACK streams.
struct QpackStreams {
    pub encoder_stream_id: Option<u64>,
    pub decoder_stream_id: Option<u64>,
}

struct QpackSendStream {
    stream_id: u64,
    stream_type: u64,
    is_type_written: bool,
    unsent: Vec<u8>,
}

impl QpackSendStream {
    fn new(stream_id: u64, stream_type: u64) -> QpackSendStream {
        QpackSendStream {
            stream_id,
            stream_type,
            is_type_written: false,
            unsent: Vec::new(),
        }
    }
}

/// An extensible HTTP/3 Priority Parameters
#[derive(Debug, PartialEq, Eq)]
pub struct Http3Priority {
    pub urgency: u8,
    pub incremental: bool,
}

impl Default for Http3Priority {
    /// Create a new Http3Priority with default urgency and incremental.
    fn default() -> Self {
        Http3Priority {
            urgency: PRIORITY_URGENCY_DEFAULT,
            incremental: PRIORITY_INCREMENTAL_DEFAULT,
        }
    }
}

impl Http3Priority {
    /// Create a new Http3Priority with the given urgency and incremental.
    pub const fn new(urgency: u8, incremental: bool) -> Self {
        Http3Priority {
            urgency,
            incremental,
        }
    }

    /// HTTP/3 priority urgency subject to protocol bound.
    fn subject_to_bound(&self) -> u8 {
        self.urgency
            .clamp(PRIORITY_URGENCY_LOWER_BOUND, PRIORITY_URGENCY_UPPER_BOUND)
    }

    /// Map HTTP/3 urgency to QUIC urgency.
    fn map_to_quic(&self) -> u8 {
        self.subject_to_bound() + PRIORITY_URGENCY_OFFSET
    }
}

impl TryFrom<&[u8]> for Http3Priority {
    type Error = crate::h3::Http3Error;

    /// Try to parse an Priority field value, which was encoded as a Dictionary.
    fn try_from(value: &[u8]) -> std::result::Result<Self, Self::Error> {
        let dict = match sfv::Parser::new(value).parse::<sfv::Dictionary>() {
            Ok(v) => v,
            Err(_) => return Err(Http3Error::Done),
        };

        let urgency = match dict.get("u") {
            Some(sfv::ListEntry::Item(item)) => match item.bare_item.as_integer() {
                Some(v) => {
                    if (PRIORITY_URGENCY_LOWER_BOUND as i64..=PRIORITY_URGENCY_UPPER_BOUND as i64)
                        .contains(&v.into())
                    {
                        Into::<i64>::into(v) as u8
                    } else {
                        PRIORITY_URGENCY_UPPER_BOUND
                    }
                }

                None => return Err(Http3Error::Done),
            },

            // Priority urgency must be an Integer, but not a List.
            Some(sfv::ListEntry::InnerList(_)) => return Err(Http3Error::Done),

            // Priority urgency parameter not found, use default value.
            None => PRIORITY_URGENCY_DEFAULT,
        };

        let incremental = match dict.get("i") {
            // Priority incremental must be a Boolean.
            Some(sfv::ListEntry::Item(item)) => {
                item.bare_item.as_boolean().ok_or(Http3Error::Done)?
            }

            // Priority incremental must be an Boolean, but not a List.
            Some(sfv::ListEntry::InnerList(_)) => return Err(Http3Error::Done),

            // Priority incremental parameter not found, use default value.
            None => PRIORITY_INCREMENTAL_DEFAULT,
        };

        Ok(Http3Priority::new(urgency, incremental))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::tests::create_established_client;
    use crate::connection::tests::read_close;
    use crate::connection::tests::receive_data_frame;
    use crate::frame::Frame;
    use crate::h3::Header;
    use crate::h3::frame::*;

    const REQUEST: u64 = 0;
    const SERVER_CONTROL: u64 = 3;
    const SERVER_STREAM: u64 = 7;
    const BODY: &[u8] = b"answer";
    const SETTINGS: [u8; 2] = [SETTINGS_FRAME_TYPE as u8, 0];
    const PRIORITY_UPDATE_FRAME_PUSH_TYPE: u64 = 0xf0701;
    const UNKNOWN_FRAME_TYPE: u64 = 0x21;
    const LONGEST_FIELD_SECTION: u64 = 16 * 1024 * 1024;
    const FIELD_SECTION_LIMIT: u64 = 1024;

    fn start_request() -> (Connection, Http3Connection) {
        let mut client = create_established_client();
        let mut config = Http3Config::new().unwrap();
        config.set_qpack_max_table_capacity(4096);
        config.set_qpack_blocked_streams(1);
        config.set_max_field_section_size(FIELD_SECTION_LIMIT);
        let mut http3 = Http3Connection::new_with_quic_conn(&mut client, &config).unwrap();
        let headers = [Header::new(b":method", b"GET")];

        assert_eq!(http3.stream_new(&mut client).unwrap(), REQUEST);
        http3
            .send_headers(&mut client, REQUEST, &headers, true)
            .unwrap();

        (client, http3)
    }

    fn receive(client: &mut Connection, stream_id: u64, offset: u64, data: &[u8], fin: bool) {
        receive_data_frame(
            client,
            Frame::Stream {
                stream_id,
                offset,
                length: data.len(),
                fin,
                data: data.to_vec().into(),
            },
        );
    }

    fn receive_reset(client: &mut Connection, stream_id: u64, final_size: u64) {
        receive_data_frame(
            client,
            Frame::ResetStream {
                stream_id,
                error_code: 0,
                final_size,
            },
        );
    }

    fn poll_all(
        client: &mut Connection,
        http3: &mut Http3Connection,
    ) -> (Vec<Http3Event>, Vec<u8>) {
        let mut events = Vec::new();
        let mut body = Vec::new();

        while let Ok((stream_id, event)) = http3.poll(client) {
            if event == Http3Event::Data {
                let mut buffer = [0; 64];
                while let Ok(read) = http3.recv_body(client, stream_id, &mut buffer) {
                    body.extend_from_slice(&buffer[..read]);
                }
            }
            events.push(event);
        }

        (events, body)
    }

    fn encode_frame(frame_type: u64, payload: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; payload.len() + 16];
        let length = Http3Frame::encode_reserved_frame(frame_type, payload, &mut bytes).unwrap();
        bytes.truncate(length);

        bytes
    }

    fn announce_frame(frame_type: u64, length: u64) -> Vec<u8> {
        let mut bytes = vec![0; 16];
        let mut unwritten = &mut bytes[..];
        unwritten.write_varint(frame_type).unwrap();
        unwritten.write_varint(length).unwrap();
        let written = 16 - unwritten.len();
        bytes.truncate(written);

        bytes
    }

    fn encode_fields(fields: &[(&str, &str)]) -> Vec<u8> {
        let mut section = vec![0; 2];

        for (name, value) in fields {
            match name.len() {
                length @ 0..7 => section.push(0x20 | length as u8),
                length => section.extend([0x27, length as u8 - 7]),
            }
            section.extend(name.as_bytes());
            section.push(value.len() as u8);
            section.extend(value.as_bytes());
        }

        encode_frame(HEADERS_FRAME_TYPE, &section)
    }

    fn encode_answer() -> Vec<u8> {
        [
            encode_fields(&[(":status", "200")]),
            encode_frame(DATA_FRAME_TYPE, BODY),
        ]
        .concat()
    }

    fn receive_control(client: &mut Connection, http3: &mut Http3Connection, frames: &[u8]) {
        let data = [&[stream::HTTP3_CONTROL_STREAM_TYPE as u8], frames].concat();

        receive(client, SERVER_CONTROL, 0, &data, false);
        poll_all(client, http3);
    }

    #[test]
    fn a_frame_chrome_refuses_closes_the_connection_with_the_code_chrome_sends() {
        let after_settings = |frame: Vec<u8>| [SETTINGS.to_vec(), frame].concat();
        let answer = encode_answer();

        let behind_answer = |frame: Vec<u8>| [encode_answer(), frame].concat();
        let trailers = encode_fields(&[("a", "b")]);
        // Fields of 42 bytes each, one more than fit into the limit.
        let section_above_limit = [&[0; 2][..], &[0xd1; FIELD_SECTION_LIMIT as usize / 42 + 1]];

        for (name, control, request, close) in [
            (
                "DATA as the first control frame",
                encode_frame(DATA_FRAME_TYPE, BODY),
                vec![],
                (true, 0x105),
            ),
            (
                "a frame of HTTP/2 as the first control frame",
                encode_frame(0x6, BODY),
                vec![],
                (true, 0x105),
            ),
            (
                "CANCEL_PUSH as the first control frame",
                encode_frame(CANCEL_PUSH_FRAME_TYPE, &[0]),
                vec![],
                (true, 0x106),
            ),
            (
                "PUSH_PROMISE on the control stream",
                after_settings(encode_frame(PUSH_PROMISE_FRAME_TYPE, &[0])),
                vec![],
                (true, 0x106),
            ),
            (
                "MAX_PUSH_ID that is too long",
                after_settings(encode_frame(MAX_PUSH_ID_FRAME_TYPE, &[0; 9])),
                vec![],
                (true, 0x107),
            ),
            (
                "MAX_PUSH_ID with bytes behind its number",
                after_settings(encode_frame(MAX_PUSH_ID_FRAME_TYPE, &[0; 2])),
                vec![],
                (true, 0x106),
            ),
            (
                "SETTINGS cut inside a value",
                encode_frame(SETTINGS_FRAME_TYPE, &[0x01, 0x40]),
                vec![],
                (true, 0x106),
            ),
            (
                "SETTINGS above one mebibyte",
                announce_frame(SETTINGS_FRAME_TYPE, 1024 * 1024 + 1),
                vec![],
                (true, 0x107),
            ),
            (
                "PRIORITY_UPDATE that cannot be read",
                after_settings(encode_frame(
                    PRIORITY_UPDATE_FRAME_REQUEST_TYPE,
                    b"\x00u=\x7f",
                )),
                vec![],
                (true, 0x101),
            ),
            (
                "PUSH_PROMISE on a request stream",
                SETTINGS.to_vec(),
                encode_frame(PUSH_PROMISE_FRAME_TYPE, &[0]),
                (true, 0x106),
            ),
            (
                "CANCEL_PUSH on a request stream",
                SETTINGS.to_vec(),
                [answer.clone(), encode_frame(CANCEL_PUSH_FRAME_TYPE, &[0])].concat(),
                (true, 0x106),
            ),
            (
                "CANCEL_PUSH behind SETTINGS",
                after_settings(encode_frame(CANCEL_PUSH_FRAME_TYPE, &[0])),
                vec![],
                (true, 0x106),
            ),
            (
                "a frame of HTTP/2 behind SETTINGS",
                after_settings(encode_frame(0x2, BODY)),
                vec![],
                (true, 0x105),
            ),
            (
                "a frame of HTTP/2 behind the answer",
                SETTINGS.to_vec(),
                behind_answer(encode_frame(0x8, BODY)),
                (true, 0x105),
            ),
            (
                "GOAWAY that is too long",
                after_settings(encode_frame(GOAWAY_FRAME_TYPE, &[0; 9])),
                vec![],
                (true, 0x107),
            ),
            (
                "GOAWAY with bytes behind its number",
                after_settings(encode_frame(GOAWAY_FRAME_TYPE, &[0; 2])),
                vec![],
                (true, 0x106),
            ),
            (
                "GOAWAY that is too long as the first control frame",
                encode_frame(GOAWAY_FRAME_TYPE, &[0; 9]),
                vec![],
                (true, 0x107),
            ),
            (
                "GOAWAY that is too long on a request stream",
                SETTINGS.to_vec(),
                encode_frame(GOAWAY_FRAME_TYPE, &[0; 9]),
                (true, 0x107),
            ),
            (
                "GOAWAY with bytes behind its number on a request stream",
                SETTINGS.to_vec(),
                encode_frame(GOAWAY_FRAME_TYPE, &[0; 2]),
                (true, 0x106),
            ),
            (
                "ORIGIN that is cut short",
                after_settings(encode_frame(ORIGIN_FRAME_TYPE, &[0, 1])),
                vec![],
                (true, 0x106),
            ),
            (
                "ACCEPT_CH that is cut short",
                after_settings(encode_frame(ACCEPT_CH_FRAME_TYPE, &[1])),
                vec![],
                (true, 0x106),
            ),
            (
                "ORIGIN above one mebibyte",
                after_settings(announce_frame(ORIGIN_FRAME_TYPE, 1024 * 1024 + 1)),
                vec![],
                (true, 0x107),
            ),
            (
                "ORIGIN on a request stream",
                SETTINGS.to_vec(),
                encode_frame(ORIGIN_FRAME_TYPE, &[]),
                (true, 0x105),
            ),
            (
                "ACCEPT_CH on a request stream",
                SETTINGS.to_vec(),
                encode_frame(ACCEPT_CH_FRAME_TYPE, &[]),
                (true, 0x105),
            ),
            (
                "a setting that comes twice",
                encode_frame(SETTINGS_FRAME_TYPE, &[0x21, 0, 0x21, 0]),
                vec![],
                (true, 0x109),
            ),
            (
                "datagrams set to two",
                encode_frame(SETTINGS_FRAME_TYPE, &[0x33, 2]),
                vec![],
                (true, 0x109),
            ),
            (
                "DATA behind nothing but an informational head",
                SETTINGS.to_vec(),
                [
                    encode_fields(&[(":status", "103")]),
                    encode_frame(DATA_FRAME_TYPE, BODY),
                ]
                .concat(),
                (true, 0x105),
            ),
            (
                "DATA behind the trailers",
                SETTINGS.to_vec(),
                behind_answer([trailers.clone(), encode_frame(DATA_FRAME_TYPE, BODY)].concat()),
                (true, 0x105),
            ),
            (
                "HEADERS behind the trailers",
                SETTINGS.to_vec(),
                behind_answer(trailers.repeat(2)),
                (true, 0x105),
            ),
            (
                "trailers with a pseudo header",
                SETTINGS.to_vec(),
                behind_answer(encode_fields(&[(":status", "200")])),
                (false, 0x1),
            ),
            (
                "trailers with a capital letter",
                SETTINGS.to_vec(),
                behind_answer(encode_fields(&[("A", "b")])),
                (false, 0x1),
            ),
            (
                "a broken field behind the limit of a section",
                SETTINGS.to_vec(),
                encode_frame(
                    HEADERS_FRAME_TYPE,
                    &[&section_above_limit.concat()[..], &[0xff]].concat(),
                ),
                (true, 0x200),
            ),
            (
                "a blocked section that is longer than the limit",
                SETTINGS.to_vec(),
                encode_frame(
                    HEADERS_FRAME_TYPE,
                    &[&[2, 0][..], &[0xd1; FIELD_SECTION_LIMIT as usize + 1]].concat(),
                ),
                (true, 0x200),
            ),
        ] {
            let (mut client, mut http3) = start_request();

            receive_control(&mut client, &mut http3, &control);
            receive(&mut client, REQUEST, 0, &request, false);
            poll_all(&mut client, &mut http3);

            assert_eq!(read_close(&client), Some(close), "{name}");
        }
    }

    #[test]
    fn frames_chrome_passes_over_leave_the_answer_whole() {
        let after_settings = |frame: Vec<u8>| [SETTINGS.to_vec(), frame].concat();
        let answer = encode_answer();
        let unknown_settings: Vec<u8> = (0..200).flat_map(|id| [0x7f, id, 0]).collect();

        for (name, control, request) in [
            (
                "the reserved setting 0x00",
                encode_frame(SETTINGS_FRAME_TYPE, &[0, 1]),
                answer.clone(),
            ),
            (
                "SETTINGS above 256 bytes",
                encode_frame(SETTINGS_FRAME_TYPE, &unknown_settings),
                answer.clone(),
            ),
            (
                "PRIORITY_UPDATE for a request",
                after_settings(encode_frame(
                    PRIORITY_UPDATE_FRAME_REQUEST_TYPE,
                    b"\x00u=3, i",
                )),
                answer.clone(),
            ),
            (
                "PRIORITY_UPDATE for a push",
                after_settings(encode_frame(PRIORITY_UPDATE_FRAME_PUSH_TYPE, b"\x00u=3")),
                answer.clone(),
            ),
            (
                "ORIGIN and ACCEPT_CH behind SETTINGS",
                after_settings(
                    [ORIGIN_FRAME_TYPE, ACCEPT_CH_FRAME_TYPE]
                        .map(|frame_type| encode_frame(frame_type, &[]))
                        .concat(),
                ),
                answer.clone(),
            ),
            (
                "an unknown frame behind the trailers",
                SETTINGS.to_vec(),
                [
                    answer.clone(),
                    encode_fields(&[("a b", "c\n")]),
                    encode_frame(UNKNOWN_FRAME_TYPE, BODY),
                ]
                .concat(),
            ),
            (
                "a head with fields that only look wrong",
                SETTINGS.to_vec(),
                [
                    encode_fields(&[
                        ("host", "\x01"),
                        ("content-length", "7"),
                        (":status", "200"),
                        (":unknown", ""),
                        ("content-length", "07"),
                    ]),
                    encode_frame(DATA_FRAME_TYPE, BODY),
                ]
                .concat(),
            ),
            (
                "PRIORITY_UPDATE for a push before the answer",
                SETTINGS.to_vec(),
                [
                    encode_frame(PRIORITY_UPDATE_FRAME_PUSH_TYPE, b""),
                    answer.clone(),
                ]
                .concat(),
            ),
        ] {
            let (mut client, mut http3) = start_request();

            receive_control(&mut client, &mut http3, &control);
            receive(&mut client, REQUEST, 0, &request, true);
            let (events, body) = poll_all(&mut client, &mut http3);

            assert_eq!(
                (
                    read_close(&client),
                    events.last(),
                    String::from_utf8_lossy(&body)
                ),
                (
                    None,
                    Some(&Http3Event::Finished),
                    String::from_utf8_lossy(BODY)
                ),
                "{name}"
            );
        }
    }

    #[test]
    fn a_head_chrome_refuses_resets_its_stream_alone() {
        let with_status = |field| vec![(":status", "200"), field];

        for (name, fields) in [
            ("no status", vec![("a", "b")]),
            ("a status that is no number", vec![(":status", "abc")]),
            ("a status of four digits", vec![(":status", "0200")]),
            ("a status above 599", vec![(":status", "600")]),
            ("two statuses", with_status((":status", "200"))),
            ("the status 101", vec![(":status", "101")]),
            ("a name without a letter", with_status(("", "b"))),
            ("a name with a capital letter", with_status(("Ab", ""))),
            ("a name with a space", with_status(("a b", ""))),
            ("a value with a line feed", with_status(("a", "\n"))),
            ("a field of the connection", with_status(("connection", ""))),
            (
                "a length that is no number",
                with_status(("content-length", "+6")),
            ),
            (
                "two lengths",
                vec![
                    (":status", "200"),
                    ("content-length", "6"),
                    ("content-length", "7"),
                ],
            ),
            (
                "an informational head with a space in a name",
                vec![(":status", "103"), ("a b", "")],
            ),
        ] {
            for is_end in [false, true] {
                let (mut client, mut http3) = start_request();

                receive(&mut client, REQUEST, 0, &encode_fields(&fields), is_end);
                let (events, _) = poll_all(&mut client, &mut http3);

                assert_eq!(
                    (events, read_close(&client)),
                    (vec![Http3Event::Reset(0x101)], None),
                    "{name}, at the end of the stream {is_end}"
                );
            }
        }
    }

    #[test]
    fn a_bidirectional_stream_of_the_server_is_passed_over_only_behind_its_goaway() {
        const SERVER_BIDIRECTIONAL: u64 = 1;
        let goaway = encode_frame(GOAWAY_FRAME_TYPE, &[4]);

        for (control, close) in [
            (SETTINGS.to_vec(), Some((false, 0xa))),
            ([&SETTINGS[..], &goaway].concat(), None),
        ] {
            let (mut client, mut http3) = start_request();

            receive_control(&mut client, &mut http3, &control);
            receive(&mut client, SERVER_BIDIRECTIONAL, 0, BODY, false);
            poll_all(&mut client, &mut http3);

            assert_eq!(read_close(&client), close);
        }
    }

    #[test]
    fn a_body_behind_a_head_that_waits_for_the_dynamic_table_arrives_whole() {
        let (mut client, mut http3) = start_request();
        let answer = [
            encode_frame(HEADERS_FRAME_TYPE, &[2, 0, 0x80]),
            encode_frame(DATA_FRAME_TYPE, BODY),
        ]
        .concat();
        // The type of the encoder stream, a capacity of 4096 and an insert of `:status: 200`.
        let inserts = [&[2, 0x3f, 0xe1, 0x1f, 0xd8, 3][..], b"200"].concat();

        receive(&mut client, REQUEST, 0, &answer, true);
        assert_eq!(poll_all(&mut client, &mut http3), (vec![], vec![]));
        receive(&mut client, SERVER_STREAM, 0, &inserts, false);
        let (events, body) = poll_all(&mut client, &mut http3);

        assert_eq!(
            (events.last(), &body[..], read_close(&client)),
            (Some(&Http3Event::Finished), BODY, None)
        );
    }

    #[test]
    fn an_unknown_frame_of_any_length_is_passed_over_as_it_arrives() {
        let (mut client, mut http3) = start_request();
        let unknown = [
            announce_frame(UNKNOWN_FRAME_TYPE, LONGEST_FIELD_SECTION + 1),
            vec![0; 8192],
        ]
        .concat();

        receive_control(&mut client, &mut http3, &[&SETTINGS[..], &unknown].concat());
        receive(&mut client, REQUEST, 0, &unknown, false);
        let (events, _) = poll_all(&mut client, &mut http3);

        assert_eq!((events, read_close(&client)), (vec![], None));
    }

    #[test]
    fn a_head_longer_than_any_buffer_resets_its_stream_at_its_end_and_keeps_the_connection() {
        let (mut client, mut http3) = start_request();
        let start = announce_frame(HEADERS_FRAME_TYPE, LONGEST_FIELD_SECTION + 1);
        let section = [&[0; 2][..], &vec![0xd1; LONGEST_FIELD_SECTION as usize - 1]].concat();
        let mut offset = 0;
        let mut ends = vec![];

        for chunk in [&start, &section]
            .into_iter()
            .flat_map(|part| part.chunks(1 << 16))
        {
            ends.extend(poll_all(&mut client, &mut http3).0);
            receive(&mut client, REQUEST, offset, chunk, false);
            offset += chunk.len() as u64;
        }

        assert_eq!(ends, vec![], "Chrome reads a head to its end first");
        assert_eq!(
            (poll_all(&mut client, &mut http3).0, read_close(&client)),
            (vec![Http3Event::Reset(0x107)], None)
        );
    }

    #[test]
    fn a_critical_stream_that_ends_closes_the_connection_with_the_code_of_its_end() {
        for stream_type in [
            stream::HTTP3_CONTROL_STREAM_TYPE,
            stream::QPACK_ENCODER_STREAM_TYPE,
            stream::QPACK_DECODER_STREAM_TYPE,
        ] {
            let content = match stream_type {
                stream::HTTP3_CONTROL_STREAM_TYPE => [&[0], &SETTINGS[..]].concat(),
                _ => vec![stream_type as u8],
            };
            let length = content.len() as u64;
            let start = || {
                let (mut client, mut http3) = start_request();
                receive(&mut client, SERVER_CONTROL, 0, &content, false);
                poll_all(&mut client, &mut http3);

                (client, http3)
            };

            let (mut ended, mut http3) = start();
            receive(&mut ended, SERVER_CONTROL, length, &[], true);
            poll_all(&mut ended, &mut http3);

            let (mut reset, mut http3) = start();
            receive_reset(&mut reset, SERVER_CONTROL, length);
            poll_all(&mut reset, &mut http3);

            let (mut ended_with_type, mut http3) = start_request();
            receive(&mut ended_with_type, SERVER_CONTROL, 0, &content, true);
            poll_all(&mut ended_with_type, &mut http3);

            let (mut ended_behind_type, mut http3) = start_request();
            receive(&mut ended_behind_type, SERVER_CONTROL, 0, &content, false);
            receive(&mut ended_behind_type, SERVER_CONTROL, length, &[], true);
            poll_all(&mut ended_behind_type, &mut http3);

            assert_eq!(
                [&ended, &reset, &ended_with_type, &ended_behind_type].map(read_close),
                [
                    Some((false, 0xa)),
                    Some((true, 0x104)),
                    None,
                    Some((false, 0xa))
                ],
                "stream type {stream_type:#x}"
            );
        }
    }

    #[test]
    fn only_a_request_stream_reset_before_its_end_cancels_its_field_section() {
        let answer = encode_answer();
        let end = answer.len() as u64;

        for (name, stream_id, frames, is_cancelled) in [
            ("a request before its end", REQUEST, vec![], true),
            (
                "a request behind its end",
                REQUEST,
                vec![(end - 1, true)],
                false,
            ),
            ("a stream without a type", SERVER_STREAM, vec![], false),
        ] {
            let (mut client, mut http3) = start_request();
            let decoder_stream = http3.local_qpack_decoder_stream.as_ref().unwrap().stream_id;
            let capacity = client.stream_capacity(decoder_stream).unwrap();

            for (offset, fin) in frames {
                receive(
                    &mut client,
                    stream_id,
                    offset,
                    &answer[offset as usize..],
                    fin,
                );
            }
            receive_reset(&mut client, stream_id, end);
            let (events, _) = poll_all(&mut client, &mut http3);

            assert_eq!(
                (
                    client.stream_capacity(decoder_stream).unwrap() < capacity,
                    events.len(),
                    read_close(&client)
                ),
                (is_cancelled, usize::from(stream_id == REQUEST), None),
                "{name}"
            );
        }
    }
}
