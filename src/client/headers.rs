use std::collections::{BTreeMap, btree_map::Entry};

use serde_json::Value;
use url::Url;

use super::RequestOptions;
use crate::constants::client::{
  CONTENT_LENGTH_HEADER_NAME, PRIORITY_HEADER_NAME,
};
use crate::h3::{Header, NameValue, connection::Http3Priority};

pub(super) fn read_request_priority<N, V>(
  request: &RequestOptions<N, V>,
) -> Option<Http3Priority>
where
  N: AsRef<str>,
  V: AsRef<str>,
{
  request
    .headers
    .as_ref()?
    .iter()
    .find(|(name, _)| name.as_ref().eq_ignore_ascii_case(PRIORITY_HEADER_NAME))
    .and_then(|(_, value)| {
      Http3Priority::try_from(value.as_ref().as_bytes()).ok()
    })
    .filter(|priority| *priority != Http3Priority::default())
}

pub(super) fn build_headers<N, V>(
  uri: &Url,
  request: &RequestOptions<N, V>,
) -> Vec<Header>
where
  N: AsRef<str>,
  V: AsRef<str>,
{
  let host_string = match uri.host_str() {
    Some(host_value) => host_value.to_string(),
    None => String::new(),
  };

  let authority = if let Some(port_value) = uri.port() {
    format!("{}:{}", host_string, port_value)
  } else {
    host_string
  };

  let mut header_list = vec![
    Header::new(b":method", request.method.as_str().as_bytes()),
    Header::new(b":authority", authority.as_bytes()),
    Header::new(b":scheme", uri.scheme().as_bytes()),
    Header::new(
      b":path",
      uri[url::Position::BeforePath..url::Position::AfterQuery].as_bytes(),
    ),
  ];
  let mut has_content_length = false;

  if let Some(custom_headers) = &request.headers {
    for (header_name, header_value) in custom_headers {
      has_content_length |= header_name
        .as_ref()
        .eq_ignore_ascii_case(CONTENT_LENGTH_HEADER_NAME);
      header_list.push(Header::new(
        header_name.as_ref().as_bytes(),
        header_value.as_ref().as_bytes(),
      ));
    }
  }

  if let Some(payload_bytes) =
    request.body.as_ref().filter(|_| !has_content_length)
  {
    header_list.push(Header::new(
      CONTENT_LENGTH_HEADER_NAME.as_bytes(),
      payload_bytes.len().to_string().as_bytes(),
    ));
  }

  header_list
}

pub(super) fn read_content_length(bytes: &[u8]) -> Option<u64> {
  if !bytes.iter().all(u8::is_ascii_digit) {
    return None;
  }
  std::str::from_utf8(bytes).ok()?.parse().ok()
}

fn check_token(value: &str) -> bool {
  !value.is_empty()
    && value.bytes().all(|byte| {
      byte.is_ascii_alphanumeric()
        || b"!#$%&'*+-.^_|~".contains(&byte)
        || byte == 96
    })
}

fn check_field_value(value: &[u8]) -> bool {
  !matches!(value.first(), Some(b' ' | b'\t'))
    && !matches!(value.last(), Some(b' ' | b'\t'))
    && value
      .iter()
      .all(|&byte| byte == 9 || (byte >= 32 && byte != 127))
}

pub fn check_response_field(header: &Header) -> bool {
  check_response_field_bytes(header)
    && std::str::from_utf8(header.value()).is_ok()
}

pub(super) fn check_response_field_bytes(header: &Header) -> bool {
  let Ok(name) = std::str::from_utf8(header.name()) else {
    return false;
  };
  check_token(name)
    && !name.bytes().any(|byte| byte.is_ascii_uppercase())
    && !matches!(
      name,
      "connection"
        | "proxy-connection"
        | "keep-alive"
        | "transfer-encoding"
        | "upgrade"
        | "te"
    )
    && check_field_value(header.value())
}

fn check_host(uri: &Url, value: &str) -> bool {
  let host = &uri[url::Position::BeforeHost..url::Position::AfterPort];
  if value.eq_ignore_ascii_case(host) {
    return true;
  }
  if uri.port().is_some() {
    return false;
  }
  let Some((name, port)) = value.rsplit_once(':') else {
    return false;
  };
  name.eq_ignore_ascii_case(host)
    && !port.is_empty()
    && port.bytes().all(|byte| byte.is_ascii_digit())
    && port
      .parse::<u16>()
      .is_ok_and(|number| Some(number) == uri.port_or_known_default())
}

pub(super) fn check_request<N: AsRef<str>, V: AsRef<str>>(
  uri: &Url,
  request: &RequestOptions<N, V>,
) -> bool {
  if !check_token(request.method.as_str())
    || request.method.as_str() == "CONNECT"
  {
    return false;
  }
  let is_trace = request.method.as_str() == "TRACE";
  if is_trace && request.body.is_some() {
    return false;
  }
  let mut has_length = false;
  let mut has_host = false;
  for (name, value) in request.headers.as_deref().unwrap_or_default() {
    let name = name.as_ref().to_ascii_lowercase();
    let value = value.as_ref();
    if !check_token(&name) || !check_field_value(value.as_bytes()) {
      return false;
    }
    match name.as_str() {
      "authorization"
      | "proxy-authorization"
      | "cookie"
      | "cookie2"
      | "x-api-key"
      | "content-length"
        if is_trace =>
      {
        return false;
      }
      "connection" | "proxy-connection" | "keep-alive"
      | "transfer-encoding" | "upgrade" => {
        return false;
      }
      "host" if has_host || !check_host(uri, value) => {
        return false;
      }
      "host" => has_host = true,
      "te" if !value.eq_ignore_ascii_case("trailers") => return false,
      CONTENT_LENGTH_HEADER_NAME => {
        if has_length
          || read_content_length(value.as_bytes())
            != Some(request.body.as_ref().map_or(0, Vec::len) as u64)
        {
          return false;
        }
        has_length = true;
      }
      _ => {}
    }
  }
  true
}

pub(super) fn read_status(headers: &[Header]) -> Option<u16> {
  let (status, fields) = headers.split_first()?;
  if status.name() != b":status"
    || fields.iter().any(|field| field.name().starts_with(b":"))
    || status.value().len() != 3
  {
    return None;
  }
  let value = u16::try_from(read_content_length(status.value())?).ok()?;
  ((100..=599).contains(&value) && value != 101).then_some(value)
}

pub(super) fn build_response_headers(headers: &[Header]) -> Value {
  let mut header_map: BTreeMap<String, Value> = BTreeMap::new();

  for header in headers {
    let name = String::from_utf8_lossy(header.name()).into_owned();
    let value =
      Value::String(String::from_utf8_lossy(header.value()).into_owned());

    match header_map.entry(name) {
      Entry::Vacant(entry) => {
        entry.insert(value);
      }
      Entry::Occupied(mut entry) => match entry.get_mut() {
        Value::Array(values) => values.push(value),
        previous => *previous = Value::Array(vec![previous.take(), value]),
      },
    }
  }

  Value::Object(header_map.into_iter().collect())
}

pub(super) fn status_text(code: u16) -> &'static str {
  match code {
    200 => "OK",
    201 => "Created",
    202 => "Accepted",
    203 => "Non-Authoritative Information",
    204 => "No Content",
    205 => "Reset Content",
    206 => "Partial Content",
    207 => "Multi-Status",
    208 => "Already Reported",
    226 => "IM Used",
    300 => "Multiple Choices",
    301 => "Moved Permanently",
    302 => "Found",
    303 => "See Other",
    304 => "Not Modified",
    305 => "Use Proxy",
    307 => "Temporary Redirect",
    308 => "Permanent Redirect",
    400 => "Bad Request",
    401 => "Unauthorized",
    402 => "Payment Required",
    403 => "Forbidden",
    404 => "Not Found",
    405 => "Method Not Allowed",
    406 => "Not Acceptable",
    407 => "Proxy Authentication Required",
    408 => "Request Timeout",
    409 => "Conflict",
    410 => "Gone",
    411 => "Length Required",
    412 => "Precondition Failed",
    413 => "Content Too Large",
    414 => "URI Too Long",
    415 => "Unsupported Media Type",
    416 => "Range Not Satisfiable",
    417 => "Expectation Failed",
    421 => "Misdirected Request",
    422 => "Unprocessable Content",
    423 => "Locked",
    424 => "Failed Dependency",
    425 => "Too Early",
    426 => "Upgrade Required",
    428 => "Precondition Required",
    429 => "Too Many Requests",
    431 => "Request Header Fields Too Large",
    451 => "Unavailable For Legal Reasons",
    500 => "Internal Server Error",
    501 => "Not Implemented",
    502 => "Bad Gateway",
    503 => "Service Unavailable",
    504 => "Gateway Timeout",
    505 => "HTTP Version Not Supported",
    506 => "Variant Also Negotiates",
    507 => "Insufficient Storage",
    508 => "Loop Detected",
    510 => "Not Extended",
    511 => "Network Authentication Required",
    _ => "",
  }
}
