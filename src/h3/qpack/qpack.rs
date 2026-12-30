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

//! HTTP/3 header compression (QPACK).

use std::borrow::Cow;
use std::cmp;
use std::collections::BTreeMap;
use std::collections::VecDeque;
use std::mem;

use log::trace;

use crate::h3::Header;
use crate::h3::Http3Error;
use crate::h3::NameValue;
use crate::h3::Result;
use crate::h3::qpack::prefix_int::*;
use crate::h3::qpack::static_table::*;

/// An indexed field line representation starts with the '1' 1-bit pattern,
/// followed by the 'T' bit, indicating whether the reference is into the
/// static or dynamic table.
///   0   1   2   3   4   5   6   7
/// +---+---+---+---+---+---+---+---+
/// | 1 | T |      Index (6+)       |
/// +---+---+-----------------------+
const INDEXED: u8 = 0b1000_0000;

/// An indexed field line with post-Base index representation starts with
/// the '0001' 4-bit pattern.
///   0   1   2   3   4   5   6   7
/// +---+---+---+---+---+---+---+---+
/// | 0 | 0 | 0 | 1 |  Index (4+)   |
/// +---+---+---+---+---------------+
const INDEXED_WITH_POST_BASE: u8 = 0b0001_0000;

/// A literal field line with name reference representation starts with
/// the '01' 2-bit pattern.
///   0   1   2   3   4   5   6   7
/// +---+---+---+---+---+---+---+---+
/// | 0 | 1 | N | T |Name Index (4+)|
/// +---+---+---+---+---------------+
/// | H |     Value Length (7+)     |
/// +---+---------------------------+
/// |  Value String (Length bytes)  |
/// +-------------------------------+
const LITERAL_WITH_NAME_REF: u8 = 0b0100_0000;

/// The literal field line with literal name representation starts with
/// the '001' 3-bit pattern.
///   0   1   2   3   4   5   6   7
/// +---+---+---+---+---+---+---+---+
/// | 0 | 0 | 1 | N | H |NameLen(3+)|
/// +---+---+---+---+---+-----------+
/// |  Name String (Length bytes)   |
/// +---+---------------------------+
/// | H |     Value Length (7+)     |
/// +---+---------------------------+
/// |  Value String (Length bytes)  |
/// +-------------------------------+
const LITERAL: u8 = 0b0010_0000;

const ENTRY_OVERHEAD: u64 = 32;

const STRING_LITERAL_LENGTH_LIMIT: u64 = 1024 * 1024;

const INSERT_WITH_NAME_REFERENCE: u8 = 0b1000_0000;

const INSERT_WITH_STATIC_NAME_REFERENCE: u8 = 0b0100_0000;

const INSERT_WITH_LITERAL_NAME: u8 = 0b0100_0000;

const SET_DYNAMIC_TABLE_CAPACITY: u8 = 0b0010_0000;

const SECTION_ACKNOWLEDGMENT: u8 = 0b1000_0000;

const STREAM_CANCELLATION: u8 = 0b0100_0000;

const INSERT_COUNT_INCREMENT: u8 = 0b0000_0000;

const LONGEST_INSTRUCTION_INTEGER: usize = 11;

const INDEXED_STATIC: u8 = 0b0100_0000;

const LITERAL_WITH_NAME_REF_STATIC: u8 = 0b0001_0000;

const DUPLICATE: u8 = 0b0000_0000;

const DRAINING_FRACTION_DENOMINATOR: u64 = 4;

const ENCODER_STREAM_BUFFER_LIMIT: u64 = 64 * 1024;

const COOKIE_NAME: &[u8] = b"cookie";

const COOKIE_SEPARATOR: u8 = b';';

const COOKIE_SEPARATOR_SPACE: u8 = b' ';

/// Each representation corresponds to a single field line. It reference the
/// static table or the dynamic table in a particular state, but do not modify
/// that state.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Representation {
    /// An indexed field line representation identifies an entry in the static
    /// table or an entry in the dynamic table with an absolute index less than
    /// the value of the Base
    Indexed,

    /// An indexed field line with post-Base index representation identifies an
    /// entry in the dynamic table with an absolute index greater than or equal
    /// to the value of the Base.
    IndexedWithPostBase,

    /// A literal field line with name reference representation encodes a field
    /// line where the field name matches the field name of an entry in the
    /// static table or the field name of an entry in the dynamic table with an
    /// absolute index less than the value of the Base.
    LiteralWithNameRef,

    /// A literal field line with post-Base name reference representation encodes
    /// a field line where the field name matches the field name of a dynamic
    /// table entry with an absolute index greater than or equal to the value of
    /// the Base.
    LiteralWithPostBase,

    /// The literal field line with literal name representation encodes a field
    /// name and a field value as string literals.
    Literal,
}

impl Representation {
    pub fn from(b: u8) -> Representation {
        if b & INDEXED == INDEXED {
            return Representation::Indexed;
        }
        if b & LITERAL_WITH_NAME_REF == LITERAL_WITH_NAME_REF {
            return Representation::LiteralWithNameRef;
        }
        if b & LITERAL == LITERAL {
            return Representation::Literal;
        }
        if b & INDEXED_WITH_POST_BASE == INDEXED_WITH_POST_BASE {
            return Representation::IndexedWithPostBase;
        }
        Representation::LiteralWithPostBase
    }
}

enum EncoderInstruction {
    SetDynamicTableCapacity(u64),
    InsertWithStaticNameReference { name_index: u64, value: Vec<u8> },
    InsertWithDynamicNameReference { relative_index: u64, value: Vec<u8> },
    InsertWithLiteralName { name: Vec<u8>, value: Vec<u8> },
    Duplicate(u64),
}

enum DecoderInstruction {
    SectionAcknowledgment(u64),
    StreamCancellation(u64),
    InsertCountIncrement(u64),
}

enum FieldLine {
    Indexed {
        is_static: bool,
        index: u64,
    },
    LiteralWithNameReference {
        is_static: bool,
        index: u64,
        value: Vec<u8>,
    },
    Literal {
        name: Vec<u8>,
        value: Vec<u8>,
    },
}

struct SectionEncoding {
    smallest_non_evictable_index: u64,
    draining_index: u64,
    is_blocking_allowed: bool,
    referenced_range: Option<(u64, u64)>,
}

impl SectionEncoding {
    fn read_required_insert_count(&self) -> u64 {
        self.referenced_range.map_or(0, |(_, largest)| largest + 1)
    }

    fn update_reference(&mut self, index: u64) {
        self.smallest_non_evictable_index = cmp::min(self.smallest_non_evictable_index, index);
        self.referenced_range = Some(match self.referenced_range {
            Some((smallest, largest)) => (cmp::min(smallest, index), cmp::max(largest, index)),
            None => (index, index),
        });
    }
}

fn compute_entry_size<T: NameValue>(field: &T) -> u64 {
    (field.name().len() + field.value().len()) as u64 + ENTRY_OVERHEAD
}

fn write_integer(value: u64, pattern: u8, prefix: usize, out: &mut Vec<u8>) -> Result<()> {
    let mut integer = [0u8; LONGEST_INSTRUCTION_INTEGER];
    let length = encode_int(value, pattern, prefix, &mut integer)?;

    out.extend_from_slice(&integer[..length]);

    Ok(())
}

/// Encode a string in huffman encoding or literal.
fn write_string(value: &[u8], pattern: u8, prefix: usize, out: &mut Vec<u8>) -> Result<()> {
    let huffman_length = huffman::encode_output_length(value, false);

    if huffman_length >= value.len() {
        write_integer(value.len() as u64, pattern, prefix, out)?;
        out.extend_from_slice(value);

        return Ok(());
    }

    write_integer(huffman_length as u64, pattern | (1 << prefix), prefix, out)?;
    let start = out.len();
    out.resize(start + huffman_length, 0);
    huffman::encode(value, &mut out[start..], false)?;

    Ok(())
}

fn try_decode_str(buf: &[u8], n: usize) -> Result<Option<(Vec<u8>, usize)>> {
    let Some((length, offset)) = try_decode_int(buf, n)? else {
        return Ok(None);
    };

    if length > STRING_LITERAL_LENGTH_LIMIT {
        return Err(Http3Error::QpackDecompressionFailed);
    }

    let end = offset + length as usize;
    let Some(literal) = buf.get(offset..end) else {
        return Ok(None);
    };
    let is_huffman_encoded = buf[0] & (1 << n) != 0;
    let value = match is_huffman_encoded {
        true => huffman::decode(literal)?,
        false => literal.to_vec(),
    };

    Ok(Some((value, end)))
}

fn try_decode_encoder_instruction(buf: &[u8]) -> Result<Option<(EncoderInstruction, usize)>> {
    let Some(&first) = buf.first() else {
        return Ok(None);
    };

    if first & INSERT_WITH_NAME_REFERENCE != 0 {
        let Some((name_index, name_length)) = try_decode_int(buf, 6)? else {
            return Ok(None);
        };
        let Some((value, value_length)) = try_decode_str(&buf[name_length..], 7)? else {
            return Ok(None);
        };
        let instruction = match first & INSERT_WITH_STATIC_NAME_REFERENCE != 0 {
            true => EncoderInstruction::InsertWithStaticNameReference { name_index, value },
            false => EncoderInstruction::InsertWithDynamicNameReference {
                relative_index: name_index,
                value,
            },
        };

        return Ok(Some((instruction, name_length + value_length)));
    }

    if first & INSERT_WITH_LITERAL_NAME != 0 {
        let Some((name, name_length)) = try_decode_str(buf, 5)? else {
            return Ok(None);
        };
        let Some((value, value_length)) = try_decode_str(&buf[name_length..], 7)? else {
            return Ok(None);
        };

        return Ok(Some((
            EncoderInstruction::InsertWithLiteralName { name, value },
            name_length + value_length,
        )));
    }

    let Some((value, length)) = try_decode_int(buf, 5)? else {
        return Ok(None);
    };
    let instruction = match first & SET_DYNAMIC_TABLE_CAPACITY != 0 {
        true => EncoderInstruction::SetDynamicTableCapacity(value),
        false => EncoderInstruction::Duplicate(value),
    };

    Ok(Some((instruction, length)))
}

fn try_decode_decoder_instruction(buf: &[u8]) -> Result<Option<(DecoderInstruction, usize)>> {
    let Some(&first) = buf.first() else {
        return Ok(None);
    };

    if first & SECTION_ACKNOWLEDGMENT != 0 {
        return Ok(try_decode_int(buf, 7)?.map(|(stream_id, length)| {
            (DecoderInstruction::SectionAcknowledgment(stream_id), length)
        }));
    }

    let Some((value, length)) = try_decode_int(buf, 6)? else {
        return Ok(None);
    };
    let instruction = match first & STREAM_CANCELLATION != 0 {
        true => DecoderInstruction::StreamCancellation(value),
        false => DecoderInstruction::InsertCountIncrement(value),
    };

    Ok(Some((instruction, length)))
}

fn split_field_value<'a>(name: &[u8], value: &'a [u8]) -> Vec<&'a [u8]> {
    if name != COOKIE_NAME {
        return vec![value];
    }

    let mut fragments = Vec::new();
    let mut start = 0;
    while let Some(position) = value[start..]
        .iter()
        .position(|byte| *byte == COOKIE_SEPARATOR)
    {
        fragments.push(&value[start..start + position]);
        start += position + 1;
        if value.get(start) == Some(&COOKIE_SEPARATOR_SPACE) {
            start += 1;
        }
    }
    fragments.push(&value[start..]);

    fragments
}

fn write_field_line(field_line: FieldLine, base: u64, out: &mut Vec<u8>) -> Result<()> {
    match field_line {
        // Encode as statically indexed.
        FieldLine::Indexed {
            is_static: true,
            index,
        } => write_integer(index, INDEXED | INDEXED_STATIC, 6, out),

        FieldLine::Indexed {
            is_static: false,
            index,
        } => write_integer(base - index - 1, INDEXED, 6, out),

        FieldLine::LiteralWithNameReference {
            is_static,
            index,
            value,
        } => {
            match is_static {
                // Encode value as literal with static name reference.
                true => write_integer(
                    index,
                    LITERAL_WITH_NAME_REF | LITERAL_WITH_NAME_REF_STATIC,
                    4,
                    out,
                )?,
                false => write_integer(base - index - 1, LITERAL_WITH_NAME_REF, 4, out)?,
            }

            write_string(&value, 0, 7, out)
        }

        // Encode as fully literal.
        FieldLine::Literal { name, value } => {
            write_string(&name, LITERAL, 3, out)?;
            write_string(&value, 0, 7, out)
        }
    }
}

#[derive(Default)]
struct DynamicTable {
    entries: VecDeque<Header>,
    size: u64,
    capacity: u64,
    inserted_count: u64,
}

impl DynamicTable {
    fn read_evicted_count(&self) -> u64 {
        self.inserted_count - self.entries.len() as u64
    }

    fn read(&self, absolute_index: u64) -> Option<&Header> {
        let position = absolute_index.checked_sub(self.read_evicted_count())?;

        self.entries.get(usize::try_from(position).ok()?)
    }

    fn read_relative(&self, relative_index: u64) -> Option<&Header> {
        let absolute_index = self
            .inserted_count
            .checked_sub(relative_index.checked_add(1)?)?;

        self.read(absolute_index)
    }

    fn read_latest_index(&self, predicate: impl Fn(&Header) -> bool) -> Option<u64> {
        let position = self.entries.iter().rposition(predicate)?;

        Some(self.read_evicted_count() + position as u64)
    }

    fn read_insert_limit(&self, index: u64) -> u64 {
        if index > self.inserted_count {
            return self.capacity;
        }

        let evictable_count = index.saturating_sub(self.read_evicted_count());

        self.entries
            .iter()
            .take(usize::try_from(evictable_count).unwrap_or(usize::MAX))
            .fold(self.capacity - self.size, |limit, entry| {
                limit + compute_entry_size(entry)
            })
    }

    fn read_draining_index(&self) -> u64 {
        let required_space = self.capacity / DRAINING_FRACTION_DENOMINATOR;
        let mut available_space = self.capacity - self.size;
        let mut index = self.read_evicted_count();

        for entry in &self.entries {
            if available_space >= required_space {
                return index;
            }

            available_space += compute_entry_size(entry);
            index += 1;
        }

        index
    }

    fn create(&mut self, header: Header) -> Result<u64> {
        let size = compute_entry_size(&header);

        if size > self.capacity {
            return Err(Http3Error::QpackEncoderStreamError);
        }

        self.delete_until_fitting(size);
        self.size += size;
        self.entries.push_back(header);
        self.inserted_count += 1;

        Ok(self.inserted_count - 1)
    }

    fn update_capacity(&mut self, capacity: u64) {
        self.capacity = capacity;
        self.delete_until_fitting(0);
    }

    fn delete_until_fitting(&mut self, size: u64) {
        while self.size + size > self.capacity {
            let Some(evicted) = self.entries.pop_front() else {
                return;
            };

            self.size -= compute_entry_size(&evicted);
        }
    }
}

/// A QPACK encoder.
#[derive(Default)]
pub struct QpackEncoder {
    table: DynamicTable,
    maximum_capacity: u64,
    maximum_blocked_streams: u64,
    known_received_count: u64,
    sections: BTreeMap<u64, VecDeque<(u64, u64)>>,
    is_encoder_stream_writable: bool,
    decoder_instructions: Vec<u8>,
    encoder_instructions: Vec<u8>,
}

impl QpackEncoder {
    pub fn new() -> QpackEncoder {
        QpackEncoder::default()
    }

    fn read_smallest_blocking_index(&self) -> u64 {
        self.sections
            .values()
            .flatten()
            .map(|(smallest_index, _)| *smallest_index)
            .min()
            .unwrap_or(u64::MAX)
    }

    fn check_stream_blocked(&self, stream_id: u64) -> bool {
        self.sections.get(&stream_id).is_some_and(|sections| {
            sections.iter().any(|(_, required_insert_count)| {
                *required_insert_count > self.known_received_count
            })
        })
    }

    fn check_blocking_allowed(&self, stream_id: u64) -> bool {
        let blocked_stream_count = self
            .sections
            .keys()
            .filter(|blocked_stream_id| self.check_stream_blocked(**blocked_stream_id))
            .count() as u64;

        blocked_stream_count < self.maximum_blocked_streams || self.check_stream_blocked(stream_id)
    }

    fn encode_required_insert_count(&self, required_insert_count: u64) -> Result<u64> {
        if required_insert_count == 0 {
            return Ok(0);
        }

        let full_range = 2 * (self.maximum_capacity / ENTRY_OVERHEAD);
        let wrapped_insert_count = required_insert_count
            .checked_rem(full_range)
            .ok_or(Http3Error::InternalError)?;

        Ok(wrapped_insert_count + 1)
    }

    fn create_entry(
        &mut self,
        name: &[u8],
        value: &[u8],
        encoding: &mut SectionEncoding,
    ) -> Result<FieldLine> {
        let index = self.table.create(Header(name.to_vec(), value.to_vec()))?;
        encoding.update_reference(index);

        Ok(FieldLine::Indexed {
            is_static: false,
            index,
        })
    }

    fn create_insert_with_name_reference(
        &mut self,
        is_static: bool,
        index: u64,
        value: &[u8],
    ) -> Result<()> {
        let pattern = match is_static {
            true => INSERT_WITH_NAME_REFERENCE | INSERT_WITH_STATIC_NAME_REFERENCE,
            false => INSERT_WITH_NAME_REFERENCE,
        };

        write_integer(index, pattern, 6, &mut self.encoder_instructions)?;
        write_string(value, 0, 7, &mut self.encoder_instructions)
    }

    fn encode_field_line(
        &mut self,
        name: &[u8],
        value: &[u8],
        encoding: &mut SectionEncoding,
    ) -> Result<FieldLine> {
        let static_match = encode_static(&(name, value));
        if let Some((index, true)) = static_match {
            return Ok(FieldLine::Indexed {
                is_static: true,
                index,
            });
        }

        let size = compute_entry_size(&(name, value));
        let name_match = match static_match {
            Some((index, _)) => Some((true, index)),
            None => self
                .table
                .read_latest_index(|entry| entry.name() == name)
                .map(|index| (false, index)),
        };

        if let Some(index) = self
            .table
            .read_latest_index(|entry| entry.name() == name && entry.value() == value)
        {
            if index >= encoding.draining_index {
                if encoding.is_blocking_allowed || index < self.known_received_count {
                    encoding.update_reference(index);

                    return Ok(FieldLine::Indexed {
                        is_static: false,
                        index,
                    });
                }
            } else if self.is_encoder_stream_writable
                && encoding.is_blocking_allowed
                && size
                    <= self
                        .table
                        .read_insert_limit(cmp::min(encoding.smallest_non_evictable_index, index))
            {
                write_integer(
                    self.table.inserted_count - index - 1,
                    DUPLICATE,
                    5,
                    &mut self.encoder_instructions,
                )?;
                encoding.smallest_non_evictable_index =
                    cmp::min(encoding.smallest_non_evictable_index, index);

                return self.create_entry(name, value, encoding);
            }

            if name_match.is_none_or(|matched| matched == (false, index)) {
                return Ok(FieldLine::Literal {
                    name: name.to_vec(),
                    value: value.to_vec(),
                });
            }
        }

        let Some((is_static, index)) = name_match else {
            if self.is_encoder_stream_writable
                && encoding.is_blocking_allowed
                && size
                    <= self
                        .table
                        .read_insert_limit(encoding.smallest_non_evictable_index)
            {
                write_string(
                    name,
                    INSERT_WITH_LITERAL_NAME,
                    5,
                    &mut self.encoder_instructions,
                )?;
                write_string(value, 0, 7, &mut self.encoder_instructions)?;

                return self.create_entry(name, value, encoding);
            }

            return Ok(FieldLine::Literal {
                name: name.to_vec(),
                value: value.to_vec(),
            });
        };

        if is_static {
            if self.is_encoder_stream_writable
                && encoding.is_blocking_allowed
                && size
                    <= self
                        .table
                        .read_insert_limit(encoding.smallest_non_evictable_index)
            {
                self.create_insert_with_name_reference(true, index, value)?;

                return self.create_entry(name, value, encoding);
            }

            return Ok(FieldLine::LiteralWithNameReference {
                is_static: true,
                index,
                value: value.to_vec(),
            });
        }

        if self.is_encoder_stream_writable
            && encoding.is_blocking_allowed
            && size
                <= self
                    .table
                    .read_insert_limit(cmp::min(encoding.smallest_non_evictable_index, index))
        {
            self.create_insert_with_name_reference(
                false,
                self.table.inserted_count - index - 1,
                value,
            )?;
            encoding.smallest_non_evictable_index =
                cmp::min(encoding.smallest_non_evictable_index, index);

            return self.create_entry(name, value, encoding);
        }

        if (encoding.is_blocking_allowed || index < self.known_received_count)
            && index >= encoding.draining_index
        {
            encoding.update_reference(index);

            return Ok(FieldLine::LiteralWithNameReference {
                is_static: false,
                index,
                value: value.to_vec(),
            });
        }

        Ok(FieldLine::Literal {
            name: name.to_vec(),
            value: value.to_vec(),
        })
    }

    /// Encode a list of headers into a QPACK field section.
    pub fn encode<T: NameValue>(&mut self, stream_id: u64, headers: &[T]) -> Result<Vec<u8>> {
        let mut encoding = SectionEncoding {
            smallest_non_evictable_index: cmp::min(
                self.read_smallest_blocking_index(),
                self.known_received_count,
            ),
            draining_index: self.table.read_draining_index(),
            is_blocking_allowed: self.check_blocking_allowed(stream_id),
            referenced_range: None,
        };

        let mut field_lines = Vec::with_capacity(headers.len());
        for header in headers {
            let name = header.name().to_ascii_lowercase();
            for value in split_field_value(&name, header.value()) {
                field_lines.push(self.encode_field_line(&name, value, &mut encoding)?);
            }
        }

        let required_insert_count = encoding.read_required_insert_count();
        let mut out = Vec::new();
        // Required Insert Count.
        write_integer(
            self.encode_required_insert_count(required_insert_count)?,
            0,
            8,
            &mut out,
        )?;
        // Base.
        write_integer(0, 0, 7, &mut out)?;
        for field_line in field_lines {
            write_field_line(field_line, required_insert_count, &mut out)?;
        }

        if let Some((smallest_index, _)) = encoding.referenced_range {
            self.sections
                .entry(stream_id)
                .or_default()
                .push_back((smallest_index, required_insert_count));
        }

        trace!(
            "QpackEncoder stream={} required_insert_count={} length={}",
            stream_id,
            required_insert_count,
            out.len()
        );

        Ok(out)
    }

    pub fn update_capacity(&mut self, maximum_capacity: u64, capacity_limit: u64) -> Result<()> {
        let capacity = cmp::min(maximum_capacity, capacity_limit);

        self.maximum_capacity = maximum_capacity;
        self.table.update_capacity(capacity);

        write_integer(
            capacity,
            SET_DYNAMIC_TABLE_CAPACITY,
            5,
            &mut self.encoder_instructions,
        )
    }

    pub fn update_blocked_streams(&mut self, maximum_blocked_streams: u64) {
        self.maximum_blocked_streams = maximum_blocked_streams;
    }

    pub fn update_encoder_stream_buffered(&mut self, buffered: Option<u64>) {
        self.is_encoder_stream_writable = buffered.is_some_and(|buffered| {
            buffered + self.encoder_instructions.len() as u64 <= ENCODER_STREAM_BUFFER_LIMIT
        });
    }

    pub fn cancel_section(&mut self, stream_id: u64, field_section: &[u8]) {
        if field_section.first().is_none_or(|prefix| *prefix == 0) {
            return;
        }

        if let Some(sections) = self.sections.get_mut(&stream_id) {
            sections.pop_back();

            if sections.is_empty() {
                self.sections.remove(&stream_id);
            }
        }
    }

    fn apply_decoder_instruction(&mut self, instruction: DecoderInstruction) -> Result<()> {
        match instruction {
            DecoderInstruction::SectionAcknowledgment(stream_id) => {
                let sections = self
                    .sections
                    .get_mut(&stream_id)
                    .ok_or(Http3Error::QpackDecoderStreamError)?;
                let (_, required_insert_count) = sections
                    .pop_front()
                    .ok_or(Http3Error::QpackDecoderStreamError)?;

                if sections.is_empty() {
                    self.sections.remove(&stream_id);
                }

                self.known_received_count =
                    cmp::max(self.known_received_count, required_insert_count);
            }

            DecoderInstruction::StreamCancellation(stream_id) => {
                self.sections.remove(&stream_id);
            }

            DecoderInstruction::InsertCountIncrement(increment) => {
                let known_received_count = self
                    .known_received_count
                    .checked_add(increment)
                    .filter(|count| increment > 0 && *count <= self.table.inserted_count)
                    .ok_or(Http3Error::QpackDecoderStreamError)?;

                self.known_received_count = known_received_count;
            }
        }

        Ok(())
    }

    pub fn process(&mut self, buf: &[u8]) -> Result<()> {
        let mut instructions = mem::take(&mut self.decoder_instructions);
        instructions.extend_from_slice(buf);

        let mut offset = 0;
        while let Some((instruction, length)) =
            try_decode_decoder_instruction(&instructions[offset..])
                .map_err(|_| Http3Error::QpackDecoderStreamError)?
        {
            self.apply_decoder_instruction(instruction)?;
            offset += length;
        }

        instructions.drain(..offset);
        self.decoder_instructions = instructions;

        Ok(())
    }

    pub fn take_instructions(&mut self) -> Vec<u8> {
        mem::take(&mut self.encoder_instructions)
    }
}

/// A QPACK decoder.
#[derive(Default)]
pub struct QpackDecoder {
    table: DynamicTable,
    maximum_capacity: u64,
    known_received_count: u64,
    encoder_instructions: Vec<u8>,
    decoder_instructions: Vec<u8>,
}

impl QpackDecoder {
    #[cfg(test)]
    pub fn new() -> QpackDecoder {
        QpackDecoder::default()
    }

    pub fn with_maximum_capacity(maximum_capacity: u64) -> QpackDecoder {
        QpackDecoder {
            maximum_capacity,
            ..QpackDecoder::default()
        }
    }

    pub fn inserted_count(&self) -> u64 {
        self.table.inserted_count
    }

    fn decode_required_insert_count(&self, buf: &[u8]) -> Result<(u64, usize)> {
        let (encoded_insert_count, off) = decode_int(buf, 8)?;

        if encoded_insert_count == 0 {
            return Ok((0, off));
        }

        let maximum_entries = self.maximum_capacity / ENTRY_OVERHEAD;
        let full_range = 2 * maximum_entries;

        if encoded_insert_count > full_range {
            return Err(Http3Error::QpackDecompressionFailed);
        }

        let maximum_value = self.table.inserted_count + maximum_entries;
        let maximum_wrapped = maximum_value / full_range * full_range;
        let required_insert_count = match maximum_wrapped + encoded_insert_count - 1 {
            count if count <= maximum_value => count,
            count if count <= full_range => {
                return Err(Http3Error::QpackDecompressionFailed);
            }
            count => count - full_range,
        };

        if required_insert_count == 0 {
            return Err(Http3Error::QpackDecompressionFailed);
        }

        Ok((required_insert_count, off))
    }

    /// Decode the prefix of a field section to its required insert count, its base and the
    /// length of the prefix.
    pub fn decode_prefix(&self, buf: &[u8]) -> Result<(u64, u64, usize)> {
        let (required_insert_count, count_length) = self.decode_required_insert_count(buf)?;
        let buf = &buf[count_length..];
        let is_base_negative = buf.first().is_some_and(|first| first & 0x80 != 0);
        let (delta_base, base_length) = decode_int(buf, 7)?;
        let base = match is_base_negative {
            true => required_insert_count.checked_sub(delta_base.saturating_add(1)),
            false => required_insert_count.checked_add(delta_base),
        }
        .ok_or(Http3Error::QpackDecompressionFailed)?;

        Ok((required_insert_count, base, count_length + base_length))
    }

    /// Decode a QPACK header block into a list of headers, and whether they stay within the
    /// given size. Behind the size nothing is kept, but the block is still read to its end, as
    /// Chrome closes the connection over an error there too.
    // https://quiche.googlesource.com/quiche/+/ac027f3065b8dcdf268386040785a5dc759f79a9/quiche/quic/core/qpack/qpack_decoded_headers_accumulator.cc
    pub fn decode(&mut self, mut buf: &[u8], max_size: u64) -> Result<(Vec<Header>, bool)> {
        let mut out = Vec::new();
        let mut left = Some(max_size);

        let (req_insert_count, base, off) = self.decode_prefix(buf)?;
        buf = &buf[off..];
        if req_insert_count > self.table.inserted_count {
            return Err(Http3Error::QpackDecompressionFailed);
        }
        trace!(
            "QpackDecoder Header count={} base={}",
            req_insert_count, base
        );

        let mut used_insert_count = 0;
        let mut read_entry = |absolute_index: Option<u64>| {
            let index = absolute_index
                .filter(|index| *index < req_insert_count)
                .ok_or(Http3Error::QpackDecompressionFailed)?;
            used_insert_count = cmp::max(used_insert_count, index + 1);

            self.table
                .read(index)
                .ok_or(Http3Error::QpackDecompressionFailed)
        };

        while !buf.is_empty() {
            let first = buf[0];
            let (name, value): (Cow<[u8]>, Cow<[u8]>) = match Representation::from(first) {
                Representation::Indexed => {
                    const STATIC: u8 = 0x40;
                    let static_idx = first & STATIC == STATIC;
                    let (index, off) = decode_int(buf, 6)?;
                    buf = &buf[off..];

                    trace!("QpackDecoder Indexed index={} static={}", index, static_idx);
                    match static_idx {
                        true => {
                            let (name, value) = decode_static(index)?;
                            (name.into(), value.into())
                        }
                        false => {
                            let entry = read_entry(
                                index
                                    .checked_add(1)
                                    .and_then(|offset| base.checked_sub(offset)),
                            )?;
                            (entry.name().into(), entry.value().into())
                        }
                    }
                }

                Representation::IndexedWithPostBase => {
                    let (index, off) = decode_int(buf, 4)?;
                    buf = &buf[off..];
                    trace!("QpackDecoder Indexed With Post Base index={}", index);

                    let entry = read_entry(base.checked_add(index))?;
                    (entry.name().into(), entry.value().into())
                }

                Representation::LiteralWithNameRef => {
                    const STATIC: u8 = 0x10;
                    let static_idx = first & STATIC == STATIC;
                    let (name_idx, off) = decode_int(buf, 4)?;
                    buf = &buf[off..];
                    let (value, off) = self.decode_str(buf)?;
                    buf = &buf[off..];
                    trace!(
                        "QpackDecoder Literal With Name refer name_idx={} static={} value={:?}",
                        name_idx, static_idx, value
                    );

                    let name = match static_idx {
                        true => decode_static(name_idx)?.0,
                        false => read_entry(
                            name_idx
                                .checked_add(1)
                                .and_then(|offset| base.checked_sub(offset)),
                        )?
                        .name(),
                    };

                    (name.into(), value.into())
                }

                Representation::LiteralWithPostBase => {
                    let (name_idx, off) = decode_int(buf, 3)?;
                    buf = &buf[off..];
                    let (value, off) = self.decode_str(buf)?;
                    buf = &buf[off..];
                    trace!(
                        "QpackDecoder Literal With Post Base name_idx={} value={:?}",
                        name_idx, value
                    );

                    let entry = read_entry(base.checked_add(name_idx))?;
                    (entry.name().into(), value.into())
                }

                Representation::Literal => {
                    let (name, off) =
                        try_decode_str(buf, 3)?.ok_or(Http3Error::QpackDecompressionFailed)?;
                    buf = &buf[off..];
                    let (value, off) = self.decode_str(buf)?;
                    buf = &buf[off..];
                    trace!("QpackDecoder Literal name={:?} value={:?}", name, value);

                    (name.into(), value.into())
                }
            };

            if let Some(size) = left {
                left = size.checked_sub(compute_entry_size(&(name.as_ref(), value.as_ref())));
                out.push(Header(name.into_owned(), value.into_owned()));
            }
        }

        // RFC 9204 leaves a larger count than needed to the decoder, Chrome refuses it.
        // https://quiche.googlesource.com/quiche/+/ac027f3065b8dcdf268386040785a5dc759f79a9/quiche/quic/core/qpack/qpack_progressive_decoder.cc
        if used_insert_count != req_insert_count {
            return Err(Http3Error::QpackDecompressionFailed);
        }

        Ok((out, left.is_some()))
    }

    /// Decode a string in huffman encoding or literal.
    fn decode_str(&self, buf: &[u8]) -> Result<(Vec<u8>, usize)> {
        try_decode_str(buf, 7)?.ok_or(Http3Error::QpackDecompressionFailed)
    }

    fn apply_encoder_instruction(&mut self, instruction: EncoderInstruction) -> Result<()> {
        let header = match instruction {
            EncoderInstruction::SetDynamicTableCapacity(capacity) => {
                if capacity > self.maximum_capacity {
                    return Err(Http3Error::QpackEncoderStreamError);
                }

                self.table.update_capacity(capacity);

                return Ok(());
            }

            EncoderInstruction::InsertWithStaticNameReference { name_index, value } => {
                Header(decode_static(name_index)?.0.to_vec(), value)
            }

            EncoderInstruction::InsertWithDynamicNameReference {
                relative_index,
                value,
            } => {
                let name = self
                    .table
                    .read_relative(relative_index)
                    .ok_or(Http3Error::QpackEncoderStreamError)?
                    .0
                    .clone();

                Header(name, value)
            }

            EncoderInstruction::InsertWithLiteralName { name, value } => Header(name, value),

            EncoderInstruction::Duplicate(relative_index) => self
                .table
                .read_relative(relative_index)
                .cloned()
                .ok_or(Http3Error::QpackEncoderStreamError)?,
        };

        self.table.create(header)?;

        Ok(())
    }

    /// Process control instructions from the encoder.
    pub fn process(&mut self, buf: &[u8]) -> Result<()> {
        let mut instructions = mem::take(&mut self.encoder_instructions);
        instructions.extend_from_slice(buf);

        let mut offset = 0;
        while let Some((instruction, length)) =
            try_decode_encoder_instruction(&instructions[offset..])
                .map_err(|_| Http3Error::QpackEncoderStreamError)?
        {
            self.apply_encoder_instruction(instruction)
                .map_err(|_| Http3Error::QpackEncoderStreamError)?;
            offset += length;
        }

        instructions.drain(..offset);
        self.encoder_instructions = instructions;

        Ok(())
    }

    pub fn finish_section(&mut self, stream_id: u64, required_insert_count: u64) -> Result<()> {
        if required_insert_count > 0 {
            write_integer(
                stream_id,
                SECTION_ACKNOWLEDGMENT,
                7,
                &mut self.decoder_instructions,
            )?;
            self.known_received_count = self.known_received_count.max(required_insert_count);
        }

        if self.known_received_count < self.table.inserted_count {
            write_integer(
                self.table.inserted_count - self.known_received_count,
                INSERT_COUNT_INCREMENT,
                6,
                &mut self.decoder_instructions,
            )?;
            self.known_received_count = self.table.inserted_count;
        }

        Ok(())
    }

    pub fn cancel_stream(&mut self, stream_id: u64) -> Result<()> {
        if self.maximum_capacity == 0 {
            return Ok(());
        }

        write_integer(
            stream_id,
            STREAM_CANCELLATION,
            6,
            &mut self.decoder_instructions,
        )
    }

    pub fn take_instructions(&mut self) -> Vec<u8> {
        mem::take(&mut self.decoder_instructions)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::h3;

    #[test]
    fn static_table() {
        let headers = vec![
            h3::Header::new(b":authority", b""),
            h3::Header::new(b":path", b"/"),
            h3::Header::new(b"age", b"0"),
            h3::Header::new(b"content-disposition", b""),
            h3::Header::new(b"content-length", b"0"),
            h3::Header::new(b"cookie", b""),
            h3::Header::new(b"date", b""),
            h3::Header::new(b"etag", b""),
            h3::Header::new(b"if-modified-since", b""),
            h3::Header::new(b"if-none-match", b""),
            h3::Header::new(b"last-modified", b""),
            h3::Header::new(b"link", b""),
            h3::Header::new(b"location", b""),
            h3::Header::new(b"referer", b""),
            h3::Header::new(b"set-cookie", b""),
            h3::Header::new(b":method", b"CONNECT"),
            h3::Header::new(b":method", b"DELETE"),
            h3::Header::new(b":method", b"GET"),
            h3::Header::new(b":method", b"HEAD"),
            h3::Header::new(b":method", b"OPTIONS"),
            h3::Header::new(b":method", b"POST"),
            h3::Header::new(b":method", b"PUT"),
            h3::Header::new(b":scheme", b"http"),
            h3::Header::new(b":scheme", b"https"),
            h3::Header::new(b":status", b"103"),
            h3::Header::new(b":status", b"200"),
            h3::Header::new(b":status", b"304"),
            h3::Header::new(b":status", b"404"),
            h3::Header::new(b":status", b"503"),
            h3::Header::new(b"accept", b"*/*"),
            h3::Header::new(b"accept", b"application/dns-message"),
            h3::Header::new(b"accept-encoding", b"gzip, deflate, br"),
            h3::Header::new(b"accept-ranges", b"bytes"),
            h3::Header::new(b"access-control-allow-headers", b"cache-control"),
            h3::Header::new(b"access-control-allow-headers", b"content-type"),
            h3::Header::new(b"access-control-allow-origin", b"*"),
            h3::Header::new(b"cache-control", b"max-age=0"),
            h3::Header::new(b"cache-control", b"max-age=2592000"),
            h3::Header::new(b"cache-control", b"max-age=604800"),
            h3::Header::new(b"cache-control", b"no-cache"),
            h3::Header::new(b"cache-control", b"no-store"),
            h3::Header::new(b"cache-control", b"public, max-age=31536000"),
            h3::Header::new(b"content-encoding", b"br"),
            h3::Header::new(b"content-encoding", b"gzip"),
            h3::Header::new(b"content-type", b"application/dns-message"),
            h3::Header::new(b"content-type", b"application/javascript"),
            h3::Header::new(b"content-type", b"application/json"),
            h3::Header::new(b"content-type", b"application/x-www-form-urlencoded"),
            h3::Header::new(b"content-type", b"image/gif"),
            h3::Header::new(b"content-type", b"image/jpeg"),
            h3::Header::new(b"content-type", b"image/png"),
            h3::Header::new(b"content-type", b"text/css"),
            h3::Header::new(b"content-type", b"text/html; charset=utf-8"),
            h3::Header::new(b"content-type", b"text/plain"),
            h3::Header::new(b"content-type", b"text/plain;charset=utf-8"),
            h3::Header::new(b"range", b"bytes=0-"),
            h3::Header::new(b"strict-transport-security", b"max-age=31536000"),
            h3::Header::new(
                b"strict-transport-security",
                b"max-age=31536000; includesubdomains",
            ),
            h3::Header::new(
                b"strict-transport-security",
                b"max-age=31536000; includesubdomains; preload",
            ),
            h3::Header::new(b"vary", b"accept-encoding"),
            h3::Header::new(b"vary", b"origin"),
            h3::Header::new(b"x-content-type-options", b"nosniff"),
            h3::Header::new(b"x-xss-protection", b"1; mode=block"),
            h3::Header::new(b":status", b"100"),
            h3::Header::new(b":status", b"204"),
            h3::Header::new(b":status", b"206"),
            h3::Header::new(b":status", b"302"),
            h3::Header::new(b":status", b"400"),
            h3::Header::new(b":status", b"403"),
            h3::Header::new(b":status", b"421"),
            h3::Header::new(b":status", b"425"),
            h3::Header::new(b":status", b"500"),
            h3::Header::new(b"accept-language", b""),
            h3::Header::new(b"access-control-allow-credentials", b"FALSE"),
            h3::Header::new(b"access-control-allow-credentials", b"TRUE"),
            h3::Header::new(b"access-control-allow-headers", b"*"),
            h3::Header::new(b"access-control-allow-methods", b"get"),
            h3::Header::new(b"access-control-allow-methods", b"get, post, options"),
            h3::Header::new(b"access-control-allow-methods", b"options"),
            h3::Header::new(b"access-control-expose-headers", b"content-length"),
            h3::Header::new(b"access-control-request-headers", b"content-type"),
            h3::Header::new(b"access-control-request-method", b"get"),
            h3::Header::new(b"access-control-request-method", b"post"),
            h3::Header::new(b"alt-svc", b"clear"),
            h3::Header::new(b"authorization", b""),
            h3::Header::new(
                b"content-security-policy",
                b"script-src 'none'; object-src 'none'; base-uri 'none'",
            ),
            h3::Header::new(b"early-data", b"1"),
            h3::Header::new(b"expect-ct", b""),
            h3::Header::new(b"forwarded", b""),
            h3::Header::new(b"if-range", b""),
            h3::Header::new(b"origin", b""),
            h3::Header::new(b"purpose", b"prefetch"),
            h3::Header::new(b"server", b""),
            h3::Header::new(b"timing-allow-origin", b"*"),
            h3::Header::new(b"upgrade-insecure-requests", b"1"),
            h3::Header::new(b"user-agent", b""),
            h3::Header::new(b"x-forwarded-for", b""),
            h3::Header::new(b"x-frame-options", b"deny"),
            h3::Header::new(b"x-frame-options", b"sameorigin"),
        ];

        let mut enc = QpackEncoder::new();
        let encoded = enc.encode(0, &headers).unwrap();
        assert_eq!(encoded.len(), 137);

        let mut dec = QpackDecoder::new();
        assert_eq!(dec.decode(&encoded, u64::MAX), Ok((headers, true)));
    }

    #[test]
    fn qpack_encode_and_decode() {
        let cases = [
            // Indexed
            (
                vec![h3::Header::new(b":status", b"200")],
                vec![0x00, 0x00, 0xd9],
            ),
            // Indexed name with literal value
            (
                vec![h3::Header::new(b":path", b"/index.html")],
                vec![
                    0x00, 0x00, 0x51, 0x88, 0x60, 0xd5, 0x48, 0x5f, 0x2b, 0xce, 0x9a, 0x68,
                ],
            ),
            // Literal name and value
            (
                vec![h3::Header::new(b"x-proto", b"QUIC")],
                vec![
                    0x00, 0x00, 0x2d, 0xf2, 0xb5, 0x76, 0x1d, 0x27, 0x04, 0x51, 0x55, 0x49, 0x43,
                ],
            ),
        ];

        let mut encoder = QpackEncoder::new();
        let mut decoder = QpackDecoder::new();

        for (headers, encoded) in cases {
            assert_eq!(encoder.encode(0, &headers), Ok(encoded.clone()));

            assert_eq!(decoder.decode(&encoded, 1024 * 16), Ok((headers, true)));
        }
    }

    #[test]
    fn qpack_encode_lower_case() {
        let headers_original = vec![
            crate::h3::Header::new(b":StatuS", b"200"),
            crate::h3::Header::new(b":PatH", b"/Index.html"),
            crate::h3::Header::new(b"X-Proto", b"QUIC"),
        ];
        let headers_expected = vec![
            crate::h3::Header::new(b":status", b"200"),
            crate::h3::Header::new(b":path", b"/Index.html"),
            crate::h3::Header::new(b"x-proto", b"QUIC"),
        ];

        let mut enc = QpackEncoder::new();
        let mut dec = QpackDecoder::new();

        let encoded = enc.encode(0, &headers_original).unwrap();
        let headers_out = dec.decode(&encoded, 1024 * 16).unwrap().0;
        assert_eq!(headers_expected, headers_out);
    }

    #[test]
    fn qpack_ascii_range() {
        let headers = vec![
            crate::h3::Header::new(b"location", b"^	$"),
            crate::h3::Header::new(b"~!@#$%^&*()_+", b"quic"),
            crate::h3::Header::new(b" ", b"hello"),
        ];

        let mut enc = QpackEncoder::new();
        let mut dec = QpackDecoder::new();

        let encoded = enc.encode(0, &headers).unwrap();
        let headers2 = dec.decode(&encoded, 1024 * 16).unwrap().0;
        assert_eq!(headers, headers2);
    }

    #[test]
    fn qpack_decode_dynamic_table_references() {
        let mut decoder = QpackDecoder::with_maximum_capacity(220);

        decoder
            .process(&[
                0x3f, 0xbd, 0x01, 0xc0, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70,
                0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0xc1, 0x0c, 0x2f, 0x73, 0x61, 0x6d, 0x70, 0x6c,
                0x65, 0x2f, 0x70, 0x61, 0x74, 0x68,
            ])
            .unwrap();

        let section = [0x03, 0x81, 0x10, 0x11];
        assert_eq!(decoder.decode_prefix(&section).unwrap().0, 2);
        assert_eq!(
            decoder.decode(&section, 1024 * 16),
            Ok((
                vec![
                    h3::Header::new(b":authority", b"www.example.com"),
                    h3::Header::new(b":path", b"/sample/path"),
                ],
                true
            ))
        );

        decoder.finish_section(4, 2).unwrap();
        assert_eq!(decoder.take_instructions(), vec![0x84]);

        decoder
            .process(&[
                0x4a, 0x63, 0x75, 0x73, 0x74, 0x6f, 0x6d, 0x2d, 0x6b, 0x65, 0x79, 0x0c, 0x63, 0x75,
                0x73, 0x74, 0x6f, 0x6d, 0x2d, 0x76, 0x61, 0x6c, 0x75, 0x65, 0x02,
            ])
            .unwrap();

        let section = [0x05, 0x00, 0x80, 0xc1, 0x81];
        assert_eq!(
            decoder.decode(&section, 1024 * 16),
            Ok((
                vec![
                    h3::Header::new(b":authority", b"www.example.com"),
                    h3::Header::new(b":path", b"/"),
                    h3::Header::new(b"custom-key", b"custom-value"),
                ],
                true
            ))
        );

        decoder.finish_section(8, 4).unwrap();
        decoder.cancel_stream(12).unwrap();
        assert_eq!(decoder.take_instructions(), vec![0x88, 0x4c]);
    }

    #[test]
    fn qpack_decode_literals_with_dynamic_name_references() {
        let mut decoder = QpackDecoder::with_maximum_capacity(220);

        decoder
            .process(&[
                0x3f, 0xbd, 0x01, 0x41, 0x61, 0x01, 0x62, 0x41, 0x63, 0x01, 0x64,
            ])
            .unwrap();

        let section = [0x03, 0x81, 0x00, 0x01, 0x78, 0x01, 0x01, 0x79];
        assert_eq!(
            decoder.decode(&section, 1024 * 16),
            Ok((
                vec![h3::Header::new(b"a", b"x"), h3::Header::new(b"c", b"y")],
                true
            ))
        );

        let section = [0x03, 0x00, 0x40, 0x01, 0x7a];
        assert_eq!(
            decoder.decode(&section, 1024 * 16),
            Ok((vec![h3::Header::new(b"c", b"z")], true))
        );

        decoder.finish_section(0, 2).unwrap();
        assert_eq!(decoder.take_instructions(), vec![0x80]);
    }

    #[test]
    fn qpack_decode_encoder_instructions_split_across_reads() {
        let instructions = [
            0x3f, 0xbd, 0x01, 0xc0, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70,
            0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d,
        ];
        let mut decoder = QpackDecoder::with_maximum_capacity(220);

        for byte in instructions {
            decoder.process(&[byte]).unwrap();
        }

        assert_eq!(decoder.inserted_count(), 1);
        assert_eq!(
            decoder.decode(&[0x02, 0x80, 0x10], 1024 * 16),
            Ok((
                vec![h3::Header::new(b":authority", b"www.example.com")],
                true
            ))
        );
    }

    #[test]
    fn qpack_decode_evicts_the_oldest_entries() {
        let mut decoder = QpackDecoder::with_maximum_capacity(100);

        decoder
            .process(&[
                0x3f, 0x45, 0x41, 0x61, 0x01, 0x62, 0x41, 0x63, 0x01, 0x64, 0x41, 0x65, 0x01, 0x66,
            ])
            .unwrap();

        assert_eq!(decoder.inserted_count(), 3);
        assert_eq!(
            decoder.decode(&[0x03, 0x00, 0x80], 1024 * 16),
            Ok((vec![h3::Header::new(b"c", b"d")], true))
        );
        assert_eq!(
            decoder.decode(&[0x02, 0x00, 0x80], 1024 * 16),
            Err(Http3Error::QpackDecompressionFailed)
        );
        assert_eq!(
            decoder.decode(&[0x04, 0x00, 0x81], 1024 * 16),
            Err(Http3Error::QpackDecompressionFailed),
            "Chrome refuses a section that needs fewer entries than it names"
        );
    }

    #[test]
    fn qpack_decode_reads_a_section_over_the_size_limit_to_its_end() {
        let mut decoder = QpackDecoder::new();

        assert_eq!(
            decoder.decode(&[0x00, 0x00, 0xd1], 42),
            Ok((vec![h3::Header::new(b":method", b"GET")], true))
        );
        assert_eq!(
            decoder.decode(&[0x00, 0x00, 0xd1, 0xd1], 41),
            Ok((vec![h3::Header::new(b":method", b"GET")], false))
        );
        assert_eq!(
            decoder.decode(&[0x00, 0x00, 0xd1, 0xff], 41),
            Err(Http3Error::QpackDecompressionFailed)
        );
    }

    #[test]
    fn qpack_decode_wrapped_required_insert_count() {
        let mut decoder = QpackDecoder::with_maximum_capacity(220);

        decoder.process(&[0x3f, 0xbd, 0x01]).unwrap();
        for _ in 0..20 {
            decoder.process(&[0x41, 0x61, 0x00]).unwrap();
        }

        assert_eq!(decoder.decode_prefix(&[0x09, 0x00]).unwrap().0, 20);
        assert_eq!(
            decoder.decode_prefix(&[0x0d, 0x00]),
            Err(Http3Error::QpackDecompressionFailed)
        );
    }

    #[test]
    fn qpack_decode_reports_a_section_ahead_of_the_table() {
        let mut decoder = QpackDecoder::with_maximum_capacity(220);
        let section = [0x03, 0x81, 0x10, 0x11];

        assert_eq!(decoder.decode_prefix(&section).unwrap().0, 2);
        assert_eq!(decoder.inserted_count(), 0);
        assert_eq!(
            decoder.decode(&section, 1024 * 16),
            Err(Http3Error::QpackDecompressionFailed)
        );
    }

    #[test]
    fn qpack_decode_rejects_invalid_encoder_instructions() {
        let mut decoder = QpackDecoder::with_maximum_capacity(220);
        assert_eq!(
            decoder.process(&[0x3f, 0xbe, 0x01]),
            Err(Http3Error::QpackEncoderStreamError)
        );

        let mut decoder = QpackDecoder::with_maximum_capacity(220);
        assert_eq!(
            decoder.process(&[0x3f, 0xbd, 0x01, 0x00]),
            Err(Http3Error::QpackEncoderStreamError)
        );

        let mut decoder = QpackDecoder::new();
        assert_eq!(
            decoder.process(&[0x41, 0x61, 0x00]),
            Err(Http3Error::QpackEncoderStreamError)
        );
        assert_eq!(
            decoder.decode_prefix(&[0x01, 0x00]),
            Err(Http3Error::QpackDecompressionFailed)
        );
    }

    #[test]
    fn qpack_decode_without_dynamic_table_sends_no_cancellation() {
        let mut decoder = QpackDecoder::new();

        decoder.cancel_stream(4).unwrap();
        decoder.finish_section(4, 0).unwrap();
        assert!(decoder.take_instructions().is_empty());
    }

    fn create_dynamic_encoder(capacity: u64, blocked_streams: u64) -> QpackEncoder {
        let mut encoder = QpackEncoder::new();
        encoder.update_capacity(capacity, capacity).unwrap();
        encoder.update_blocked_streams(blocked_streams);
        encoder.update_encoder_stream_buffered(Some(0));
        encoder
    }

    #[test]
    fn qpack_encode_inserts_fields_and_refers_to_them() {
        let mut encoder = create_dynamic_encoder(220, 1);
        let mut decoder = QpackDecoder::with_maximum_capacity(220);
        let headers = vec![
            h3::Header::new(b":authority", b"www.example.com"),
            h3::Header::new(b":path", b"/sample/path"),
        ];

        let section = encoder.encode(0, &headers).unwrap();
        let instructions = encoder.take_instructions();
        assert_eq!(section, vec![0x03, 0x00, 0x81, 0x80]);
        assert_eq!(instructions[..4], [0x3f, 0xbd, 0x01, 0xc0]);

        decoder.process(&instructions).unwrap();
        assert_eq!(
            decoder.decode(&section, 1024 * 16),
            Ok((headers.clone(), true))
        );

        decoder.finish_section(0, 2).unwrap();
        encoder.process(&decoder.take_instructions()).unwrap();
        assert_eq!(
            encoder.encode(4, &headers),
            Ok(vec![0x03, 0x00, 0x81, 0x80])
        );
        assert!(encoder.take_instructions().is_empty());
    }

    #[test]
    fn qpack_encode_inserts_a_new_value_under_a_dynamic_name() {
        let mut encoder = create_dynamic_encoder(220, 1);
        let mut decoder = QpackDecoder::with_maximum_capacity(220);

        let section = encoder
            .encode(0, &[h3::Header::new(b"custom-key", b"a")])
            .unwrap();
        decoder.process(&encoder.take_instructions()).unwrap();
        decoder.decode(&section, 1024 * 16).unwrap();
        decoder.finish_section(0, 1).unwrap();
        encoder.process(&decoder.take_instructions()).unwrap();

        let headers = vec![h3::Header::new(b"custom-key", b"b")];
        let section = encoder.encode(4, &headers).unwrap();
        let instructions = encoder.take_instructions();
        assert_eq!(section, vec![0x03, 0x00, 0x80]);
        assert_eq!(instructions, vec![0x80, 0x01, b'b']);

        decoder.process(&instructions).unwrap();
        assert_eq!(decoder.decode(&section, 1024 * 16), Ok((headers, true)));
    }

    #[test]
    fn qpack_encode_refers_only_to_acknowledged_entries_once_the_blocked_streams_run_out() {
        let mut encoder = create_dynamic_encoder(220, 1);
        let headers = vec![h3::Header::new(b"custom-key", b"custom-value")];

        assert_eq!(encoder.encode(0, &headers), Ok(vec![0x02, 0x00, 0x80]));
        assert_eq!(encoder.encode(4, &headers).unwrap()[..2], [0x00, 0x00]);

        encoder.process(&[0x01]).unwrap();
        assert_eq!(encoder.encode(8, &headers), Ok(vec![0x02, 0x00, 0x80]));
    }

    #[test]
    fn qpack_encode_keeps_a_referenced_name_until_its_insert_is_encoded() {
        let mut encoder = create_dynamic_encoder(100, 100);

        encoder
            .encode(0, &[h3::Header::new(b"custom-key", b"a")])
            .unwrap();
        encoder.process(&[0x80]).unwrap();
        encoder.take_instructions();

        encoder
            .encode(
                4,
                &[
                    h3::Header::new(b"custom-key", b"b"),
                    h3::Header::new(b"x-other", b"v"),
                ],
            )
            .unwrap();

        assert_eq!(encoder.take_instructions(), vec![0x80, 0x01, b'b']);
    }

    #[test]
    fn qpack_encode_inserts_nothing_while_the_encoder_stream_is_backed_up() {
        let mut encoder = create_dynamic_encoder(220, 100);
        encoder.take_instructions();
        let headers = vec![h3::Header::new(b"custom-key", b"custom-value")];

        encoder.update_encoder_stream_buffered(Some(ENCODER_STREAM_BUFFER_LIMIT + 1));
        assert_eq!(encoder.encode(0, &headers).unwrap()[..2], [0x00, 0x00]);

        encoder.update_encoder_stream_buffered(None);
        assert_eq!(encoder.encode(4, &headers).unwrap()[..2], [0x00, 0x00]);
        assert!(encoder.take_instructions().is_empty());

        encoder.update_encoder_stream_buffered(Some(ENCODER_STREAM_BUFFER_LIMIT));
        assert_eq!(encoder.encode(8, &headers), Ok(vec![0x02, 0x00, 0x80]));
    }

    #[test]
    fn qpack_encode_releases_the_section_of_an_unsent_field_section() {
        let mut encoder = create_dynamic_encoder(220, 1);
        let headers = vec![h3::Header::new(b"custom-key", b"custom-value")];

        let sent = encoder.encode(0, &headers).unwrap();
        let unsent = encoder
            .encode(0, &[h3::Header::new(b":path", b"/")])
            .unwrap();
        encoder.cancel_section(0, &unsent);
        assert_eq!(encoder.encode(4, &headers).unwrap()[..2], [0x00, 0x00]);

        encoder.cancel_section(0, &sent);
        assert_eq!(encoder.encode(8, &headers), Ok(vec![0x02, 0x00, 0x80]));
    }

    #[test]
    fn qpack_encode_releases_a_cancelled_stream() {
        let mut encoder = create_dynamic_encoder(220, 1);
        let headers = vec![h3::Header::new(b"custom-key", b"custom-value")];

        encoder.encode(0, &headers).unwrap();
        encoder.process(&[0x40]).unwrap();

        assert_eq!(encoder.encode(4, &headers), Ok(vec![0x02, 0x00, 0x80]));
    }

    #[test]
    fn qpack_encode_keeps_an_entry_the_decoder_has_not_acknowledged() {
        let mut encoder = create_dynamic_encoder(64, 100);

        encoder.encode(0, &[h3::Header::new(b"a", b"x")]).unwrap();
        encoder.process(&[0x40]).unwrap();
        encoder.take_instructions();

        assert_eq!(
            encoder.encode(4, &[h3::Header::new(b"b", b"x")]),
            Ok(vec![0x00, 0x00, 0x21, b'b', 0x01, b'x'])
        );
        assert!(encoder.take_instructions().is_empty());
    }

    #[test]
    fn qpack_encode_without_blocked_streams_inserts_nothing() {
        let mut encoder = create_dynamic_encoder(220, 0);

        let section = encoder
            .encode(0, &[h3::Header::new(b":path", b"/sample/path")])
            .unwrap();

        assert_eq!(section[..3], [0x00, 0x00, 0x51]);
        assert_eq!(encoder.take_instructions(), vec![0x3f, 0xbd, 0x01]);
    }

    #[test]
    fn qpack_encode_duplicates_a_draining_entry() {
        let mut encoder = create_dynamic_encoder(200, 100);
        let mut decoder = QpackDecoder::with_maximum_capacity(200);
        let headers = vec![
            h3::Header::new(b"a", b"b"),
            h3::Header::new(b"c", &[b'd'; 93]),
        ];

        let section = encoder.encode(0, &headers).unwrap();
        decoder.process(&encoder.take_instructions()).unwrap();
        decoder.decode(&section, 1024 * 16).unwrap();
        encoder.process(&[0x80]).unwrap();

        let headers = vec![h3::Header::new(b"a", b"b")];
        let section = encoder.encode(4, &headers).unwrap();
        let instructions = encoder.take_instructions();
        assert_eq!(section, vec![0x04, 0x00, 0x80]);
        assert_eq!(instructions, vec![0x01]);

        decoder.process(&instructions).unwrap();
        assert_eq!(decoder.decode(&section, 1024 * 16), Ok((headers, true)));
    }

    #[test]
    fn qpack_encode_writes_a_draining_entry_that_cannot_be_duplicated_as_a_literal() {
        let mut encoder = create_dynamic_encoder(200, 100);
        let headers = vec![
            h3::Header::new(b"a", b"b"),
            h3::Header::new(b"c", &[b'd'; 100]),
        ];

        encoder.encode(0, &headers).unwrap();
        encoder.process(&[0x80]).unwrap();
        encoder.take_instructions();

        assert_eq!(
            encoder.encode(4, &[h3::Header::new(b"a", b"b")]),
            Ok(vec![0x00, 0x00, 0x21, b'a', 0x01, b'b'])
        );
        assert!(encoder.take_instructions().is_empty());
    }

    #[test]
    fn qpack_encode_wraps_the_required_insert_count() {
        let mut encoder = create_dynamic_encoder(64, 100);
        let mut decoder = QpackDecoder::with_maximum_capacity(64);

        for (stream_id, name, encoded_insert_count) in
            [(0, b"a", 2), (4, b"b", 3), (8, b"c", 4), (12, b"d", 1)]
        {
            let headers = vec![h3::Header::new(name, b"x")];
            let section = encoder.encode(stream_id, &headers).unwrap();
            assert_eq!(section[0], encoded_insert_count);

            decoder.process(&encoder.take_instructions()).unwrap();
            let required_insert_count = decoder.decode_prefix(&section).unwrap().0;
            assert_eq!(decoder.decode(&section, 1024 * 16), Ok((headers, true)));
            decoder
                .finish_section(stream_id, required_insert_count)
                .unwrap();
            encoder.process(&decoder.take_instructions()).unwrap();
        }
    }

    #[test]
    fn qpack_encode_splits_a_cookie_into_fields() {
        let mut encoder = QpackEncoder::new();
        let mut decoder = QpackDecoder::new();

        let section = encoder
            .encode(0, &[h3::Header::new(b"Cookie", b"a=1; b=2;c=3; ")])
            .unwrap();

        assert_eq!(
            decoder.decode(&section, 1024 * 16).unwrap().0,
            vec![
                h3::Header::new(b"cookie", b"a=1"),
                h3::Header::new(b"cookie", b"b=2"),
                h3::Header::new(b"cookie", b"c=3"),
                h3::Header::new(b"cookie", b""),
            ]
        );
    }

    #[test]
    fn qpack_encode_rejects_invalid_decoder_instructions() {
        for instruction in [0x80, 0x00, 0x01] {
            let mut encoder = create_dynamic_encoder(220, 1);
            assert_eq!(
                encoder.process(&[instruction]),
                Err(Http3Error::QpackDecoderStreamError)
            );
        }
    }

    #[test]
    fn qpack_decode_empty_buffer() {
        let buf = vec![];
        let mut dec = QpackDecoder::new();
        assert!(dec.decode(&buf, 1024 * 16).is_err());
    }
}

mod huffman;
mod prefix_int;
mod static_table;
