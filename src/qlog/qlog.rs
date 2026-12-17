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

//! An implementation of the qlog main logging schema, QUIC event definitions
//! and HTTP/3 and QPACK event definitions.

pub use crate::constants::qlog::*;
use std::time::Instant;

use serde::Deserialize;
use serde::Serialize;

use self::events::Event;
use self::events::EventData;
use self::events::EventImportance;
use crate::Error;
use crate::Result;

/// A qlog file using the QlogFileSeq schema can be serialized to a streamable
/// JSON format called JSON Text Sequences (JSON-SEQ) ([RFC7464])
/// See draft-ietf-quic-qlog-main-schema-07
#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct QlogFileSeq {
  /// The qlog_format field MUST have the value "JSON-SEQ".
  pub qlog_format: String,

  /// The qlog_version field MUST have the value "0.4".
  pub qlog_version: String,

  /// The title field provide additional free-text information about the file.
  pub title: Option<String>,

  /// The description field provide additional free-text information about
  /// the file.
  pub description: Option<String>,

  /// The trace field contains a singular trace metadata. All qlog events in
  /// the file are related to this trace.
  pub trace: TraceSeq,
}

#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct TraceSeq {
  pub title: Option<String>,
  pub description: Option<String>,
  pub common_fields: Option<CommonFields>,
  pub configuration: Option<Configuration>,
  pub vantage_point: VantagePoint,
}

impl TraceSeq {
  pub fn new(
    title: Option<String>,
    description: Option<String>,
    common_fields: Option<CommonFields>,
    vantage_point: VantagePoint,
  ) -> Self {
    TraceSeq {
      title,
      description,
      common_fields,
      configuration: None,
      vantage_point,
    }
  }
}

/// Describes the vantage point from which the trace originates.
#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct VantagePoint {
  /// Name of the vantage point.
  pub name: Option<String>,

  /// Type of vantage point may be Client/Server/Network/Unknown.
  pub r#type: VantagePointType,

  /// The flow field is only required if the type is "network". It is used to
  /// disambiguate events like "packet sent" and "packet received".
  pub flow: Option<VantagePointType>,
}

impl VantagePoint {
  /// Return a Server or Client VantagePoint
  pub fn new(name: Option<String>) -> VantagePoint {
    Self {
      name,
      r#type: VantagePointType::Client,
      flow: None,
    }
  }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum VantagePointType {
  /// Endpoint which initiates the connection
  Client,

  /// Endpoint which accepts the connection
  Server,

  /// Observer in between client and server
  Network,

  Unknown,
}

/// The configuration field can be viewed as a generic metadata field that tools
/// can fill with their own fields, based on per-tool logic.
#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct Configuration {
  /// The time_offset field indicates by how many milliseconds the starting
  /// time of the current trace should be offset. This is useful when
  /// comparing logs taken from various systems, where clocks might not be
  /// perfectly synchronous.
  pub time_offset: Option<f64>,

  /// The original_uris field is used when merging multiple individual qlog
  /// files or other source files
  pub original_uris: Option<Vec<String>>,
}

impl Default for Configuration {
  fn default() -> Self {
    Configuration {
      time_offset: Some(0.0),
      original_uris: None,
    }
  }
}

/// qlog uses the "common_fields" list to indicate fields that are shared
/// by all events in this component trace.
#[serde_with::skip_serializing_none]
#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Debug)]
pub struct CommonFields {
  /// The employed format is indicated in the "time_format" field, which
  /// allows one of three values: "absolute", "delta" or "relative"
  pub time_format: Option<String>,

  /// The "reference_time" value is typically the first absolute timestamp.
  pub reference_time: Option<f64>,

  /// The "protocol_type" array field indicates to which protocols (or
  /// protocol "stacks") this event belongs. This allows a single qlog file
  /// to aggregate traces of different protocols.
  pub protocol_type: Option<Vec<String>>,

  /// A server implementation might choose to log events for all incoming
  /// connections in a single large (streamed) qlog file. As such, we need
  /// a method for splitting up events belonging to separate logical entities.
  /// The simplest way to perform this splitting is by associating a "group
  /// identifier" to each event that indicates to which conceptual "group"
  ///  each event belongs.
  pub group_id: Option<String>,
}

/// Qlog writer using the QlogFileSeq schema
pub struct QlogWriter {
  /// The top-level element in this schema that defines only a small set of
  /// "header" fields and an array of component traces.
  qlog: QlogFileSeq,

  /// Events below this level will not be written out.
  level: EventImportance,

  /// The underlying writer for qlog streaming
  writer: Box<dyn std::io::Write + Send + Sync>,
  record_buffer: Vec<u8>,
  output_error: Option<Error>,

  /// Whether the top-level element (QlogFileSeq) has been written
  is_ready: bool,

  /// The created time for the QlogWriter
  start_time: std::time::Instant,
}

impl Drop for QlogWriter {
  fn drop(&mut self) {
    if self.is_ready
      && let Err(error) = self.flush()
    {
      log::warn!("qlog flush failed: {error}");
    }
  }
}

impl QlogWriter {
  pub(crate) fn check_ready(&self) -> bool {
    self.is_ready
  }

  fn remember_error(&mut self, error: &Error) {
    self.output_error.get_or_insert_with(|| error.clone());
    self.is_ready = false;
    self.record_buffer = Vec::new();
  }

  pub fn finish(mut self) -> Result<()> {
    let result = self.flush();
    self.is_ready = false;
    result
  }

  pub fn new(
    title: Option<String>,
    description: Option<String>,
    trace: TraceSeq,
    level: EventImportance,
    writer: Box<dyn std::io::Write + Send + Sync>,
    start_time: std::time::Instant,
  ) -> Self {
    let qlog = QlogFileSeq {
      qlog_format: JSON_SEQ_FORMAT.to_string(),
      qlog_version: QLOG_VERSION.to_string(),
      title,
      description,
      trace,
    };

    QlogWriter {
      qlog,
      level,
      writer,
      record_buffer: Vec::new(),
      output_error: None,
      is_ready: false,
      start_time,
    }
  }

  fn write_record(
    writer: &mut dyn std::io::Write,
    buffer: &mut Vec<u8>,
    value: &impl Serialize,
  ) -> Result<()> {
    buffer.clear();
    buffer.extend_from_slice(JSON_SEQ_RS);
    serde_json::to_writer(&mut *buffer, value)
      .map_err(|error| Error::IoError(error.to_string()))?;
    buffer.push(b'\n');
    writer.write_all(buffer)?;
    Ok(())
  }

  /// Start qlog serialization and write the QlogFileSeq.
  pub fn start(&mut self) -> Result<()> {
    if let Some(error) = &self.output_error {
      return Err(error.clone());
    }
    if self.is_ready {
      return Err(Error::Done);
    }

    Self::write_record(
      self.writer.as_mut(),
      &mut self.record_buffer,
      &self.qlog,
    )
    .inspect_err(|error| self.remember_error(error))?;
    self.is_ready = true;
    Ok(())
  }

  /// Flush qlog serialization data.
  pub fn flush(&mut self) -> Result<()> {
    if let Some(error) = &self.output_error {
      return Err(error.clone());
    }
    if !self.is_ready {
      return Err(Error::InvalidState("expect ready state".into()));
    }

    self
      .writer
      .as_mut()
      .flush()
      .map_err(Error::from)
      .inspect_err(|error| self.remember_error(error))
  }

  /// Write an event in JSON-SEQ format.
  pub fn add_event(&mut self, event: Event) -> Result<()> {
    self.check(event.importance())?;

    Self::write_record(self.writer.as_mut(), &mut self.record_buffer, &event)
      .inspect_err(|error| self.remember_error(error))
  }

  pub(crate) fn record(&mut self, time: Instant, data: EventData) {
    if !self.is_ready {
      return;
    }
    if let Err(error) = self.add_event_data(time, data)
      && !matches!(error, Error::Done)
    {
      log::warn!("qlog output failed: {error}");
    }
  }
  /// Write an event in JSON-SEQ format.
  pub fn add_event_data(
    &mut self,
    time: Instant,
    event_data: EventData,
  ) -> Result<()> {
    let event = Event::new(self.relative_time(time), event_data);
    self.add_event(event)
  }

  /// Return whether the event should be written
  fn check(&self, ei: EventImportance) -> Result<()> {
    if let Some(error) = &self.output_error {
      return Err(error.clone());
    }
    if !self.is_ready {
      return Err(Error::InvalidState("not ready".into()));
    }
    if !ei.check_contained_in(&self.level) {
      return Err(Error::Done);
    }
    Ok(())
  }

  /// Return the relative time for the writer.
  pub fn relative_time(&self, time: Instant) -> f64 {
    time
      .saturating_duration_since(self.start_time)
      .as_secs_f64()
      * 1000.0
  }
}

#[cfg(test)]
pub(crate) mod tests {
  use super::*;
  use crate::qlog::events::ConnectionState;
  use crate::qlog::events::EventData;

  use crate::qlog::events::QuicFrame;

  #[derive(Default, Clone)]
  pub(crate) struct TestWriter(
    pub(crate) std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
  );
  impl std::io::Write for TestWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
      assert!(bytes.starts_with(JSON_SEQ_RS));
      assert!(bytes.ends_with(b"\n"));
      self.0.lock().unwrap().write(bytes)
    }
    fn flush(&mut self) -> std::io::Result<()> {
      Ok(())
    }
  }
  pub fn new_test_trace_seq() -> TraceSeq {
    TraceSeq::new(
      Some("qlog trace".to_string()),
      Some("qlog trace description".to_string()),
      None,
      VantagePoint {
        name: None,
        r#type: VantagePointType::Server,
        flow: None,
      },
    )
  }

  #[test]
  fn output_error_is_not_a_filtered_event() {
    let mut writer = QlogWriter::new(
      None,
      None,
      new_test_trace_seq(),
      EventImportance::Base,
      Box::new(std::io::Cursor::new([0u8; 2])),
      Instant::now(),
    );
    assert!(matches!(writer.start(), Err(Error::IoError(_))));
  }
  #[test]
  fn first_output_failure_survives_flush_and_finish() -> Result<()> {
    struct FailingWriter {
      writes: usize,
      should_fail_flush: bool,
    }

    impl std::io::Write for FailingWriter {
      fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.writes += 1;
        assert!(self.writes <= 2);
        if self.writes == 2 && !self.should_fail_flush {
          return Err(std::io::Error::other("event failed"));
        }
        Ok(bytes.len())
      }

      fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::Error::other("flush failed"))
      }
    }

    for should_fail_flush in [false, true] {
      let mut writer = QlogWriter::new(
        None,
        None,
        new_test_trace_seq(),
        EventImportance::Base,
        Box::new(FailingWriter {
          writes: 0,
          should_fail_flush,
        }),
        Instant::now(),
      );
      writer.start()?;
      let event = || EventData::ConnectivityConnectionStateUpdated {
        old: None,
        new: ConnectionState::HandshakeCompleted,
      };
      writer.record(Instant::now(), event());
      assert_eq!(writer.check_ready(), should_fail_flush);
      let message = if should_fail_flush {
        "flush failed"
      } else {
        "event failed"
      };
      let error = Error::IoError(message.into());
      assert_eq!(writer.flush(), Err(error.clone()));
      assert!(!writer.check_ready());
      assert_eq!(writer.record_buffer.capacity(), 0);
      writer.record(Instant::now(), event());
      assert_eq!(writer.start(), Err(error.clone()));
      assert_eq!(writer.finish(), Err(error));
    }
    Ok(())
  }

  #[test]
  fn qlog_writer_operations() -> Result<()> {
    let writer = TestWriter::default();
    let bytes = writer.0.clone();
    let mut qlog_writer = QlogWriter::new(
      Some("title".to_string()),
      Some("description".to_string()),
      new_test_trace_seq(),
      EventImportance::Base,
      Box::new(writer),
      std::time::Instant::now(),
    );

    // Add an event before the QlogWriter is started
    let event1 = Event::new(
      0.0,
      EventData::ConnectivityConnectionStateUpdated {
        old: None,
        new: ConnectionState::HandshakeCompleted,
      },
    );
    assert!(qlog_writer.add_event(event1.clone()).is_err());

    // Start the QlogWriter
    qlog_writer.start()?;
    assert_eq!(qlog_writer.start(), Err(Error::Done));

    // Add an Event
    qlog_writer.add_event(event1)?;

    // Add an Event with lower importance
    let event2 = EventData::RecoveryMarkedForRetransmit {
      frames: vec![QuicFrame::Ping],
    };
    assert_eq!(
      qlog_writer.add_event_data(Instant::now(), event2),
      Err(Error::Done)
    );

    // Add an EventData
    let event3 = Event::new(
      0.0,
      EventData::ConnectivityConnectionStateUpdated {
        old: None,
        new: ConnectionState::HandshakeConfirmed,
      },
    );
    qlog_writer.add_event(event3)?;

    // Flush the QlogWriter
    qlog_writer.flush()?;

    // Check written logs
    let bytes = bytes.lock().unwrap();
    let log = std::str::from_utf8(&bytes).unwrap();

    assert_eq!(
      log,
      format!(
        "\u{1e}{}\n\u{1e}{}\n\u{1e}{}\n",
        r#"{"qlog_format":"JSON-SEQ","qlog_version":"0.4","title":"title","description":"description","trace":{"title":"qlog trace","description":"qlog trace description","vantage_point":{"type":"server"}}}"#,
        r#"{"time":0.0,"name":"connectivity:connection_state_updated","data":{"new":"handshake_completed"}}"#,
        r#"{"time":0.0,"name":"connectivity:connection_state_updated","data":{"new":"handshake_confirmed"}}"#,
      )
    );

    Ok(())
  }
}

pub mod events;
