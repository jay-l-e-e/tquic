use std::cmp;

use rand::RngCore;

use crate::frame;
use crate::frame::Frame;

const ADDED_CRYPTO_FRAMES_MINIMUM: u64 = 2;
const ADDED_CRYPTO_FRAMES_MAXIMUM: u64 = 10;
const ADDED_PING_FRAMES_MINIMUM: u64 = 2;
const ADDED_PING_FRAMES_MAXIMUM: u64 = 10;
const FIRST_FRAME_LENGTH_MINIMUM: u64 = 55;
const FIRST_FRAME_LENGTH_RANDOM: u64 = 32;

fn read_crypto_range(frames: &[Frame]) -> Option<(u64, u64)> {
    frames
        .iter()
        .filter_map(|frame| match frame {
            Frame::Crypto { offset, length, .. } => Some((*offset, *offset + *length as u64)),
            _ => None,
        })
        .reduce(|(start, end), (offset, limit)| (cmp::min(start, offset), cmp::max(end, limit)))
}

fn read_random_below(random: &mut impl RngCore, limit: u64) -> u64 {
    random.next_u64() % limit
}

pub(crate) fn split_first_flight(
    length: u64,
    available: u64,
    capacity: u64,
    random: &mut impl RngCore,
) -> Option<(u64, u64)> {
    let overhead = frame::crypto_header_wire_len(length.checked_sub(1)?, length) as u64;
    let first_packet_capacity = available.checked_sub(2 * overhead)?;
    let other_packet_capacity = capacity.checked_sub(overhead)?;
    if length <= first_packet_capacity {
        return None;
    }
    let occupied = other_packet_capacity.checked_sub(first_packet_capacity)?;
    let packet_count = (length + occupied).div_ceil(other_packet_capacity);
    let data_in_other_packets = (length + occupied).div_ceil(packet_count);
    let data_in_first_packet = data_in_other_packets.checked_sub(occupied)?;
    let first_frame_length =
        FIRST_FRAME_LENGTH_MINIMUM + read_random_below(random, FIRST_FRAME_LENGTH_RANDOM);
    if length <= first_frame_length || data_in_first_packet <= first_frame_length {
        return None;
    }
    Some((
        first_frame_length,
        data_in_first_packet - first_frame_length,
    ))
}

fn split_crypto_frames(frames: &mut Vec<Frame>, padding: &mut usize, random: &mut impl RngCore) {
    let Some((start, end)) = read_crypto_range(frames) else {
        return;
    };
    let largest_overhead = frame::crypto_header_wire_len(end, end - start);
    let count = ADDED_CRYPTO_FRAMES_MINIMUM
        + read_random_below(
            random,
            ADDED_CRYPTO_FRAMES_MAXIMUM + 1 - ADDED_CRYPTO_FRAMES_MINIMUM,
        );
    for _ in 0..count {
        if *padding < largest_overhead {
            break;
        }
        let index = read_random_below(random, frames.len() as u64) as usize;
        let Frame::Crypto {
            offset,
            length,
            data,
        } = &mut frames[index]
        else {
            continue;
        };
        if *length <= 1 {
            continue;
        }
        let old_overhead = frame::crypto_header_wire_len(*offset, *length as u64);
        let kept_length = 1 + read_random_below(random, *length as u64 - 1) as usize;
        let moved_offset = *offset + kept_length as u64;
        let moved_length = *length - kept_length;
        let moved = Frame::Crypto {
            offset: moved_offset,
            length: moved_length,
            data: data.split_off(kept_length),
        };
        *length = kept_length;
        let kept_overhead = frame::crypto_header_wire_len(*offset, kept_length as u64);
        let moved_overhead = frame::crypto_header_wire_len(moved_offset, moved_length as u64);
        *padding = *padding + old_overhead - kept_overhead - moved_overhead;
        frames.push(moved);
    }
}

fn add_ping_frames(frames: &mut Vec<Frame>, padding: &mut usize, random: &mut impl RngCore) {
    if *padding == 0 {
        return;
    }
    let count = cmp::min(
        ADDED_PING_FRAMES_MINIMUM
            + read_random_below(
                random,
                ADDED_PING_FRAMES_MAXIMUM + 1 - ADDED_PING_FRAMES_MINIMUM,
            ),
        *padding as u64,
    );
    for _ in 0..count {
        frames.push(Frame::Ping { pmtu_probe: None });
    }
    *padding -= count as usize;
}

fn spread_padding(frames: Vec<Frame>, mut padding: usize, random: &mut impl RngCore) -> Vec<Frame> {
    let mut spread = Vec::with_capacity(2 * frames.len() + 1);
    for frame in frames {
        let length = read_random_below(random, padding as u64 + 1) as usize;
        if length > 0 {
            spread.push(Frame::Paddings { len: length });
            padding -= length;
        }
        spread.push(frame);
    }
    if padding > 0 {
        spread.push(Frame::Paddings { len: padding });
    }
    spread
}

fn reorder_frames(frames: &mut [Frame], random: &mut impl RngCore) {
    for index in (1..frames.len()).rev() {
        let other = read_random_below(random, index as u64 + 1) as usize;
        frames.swap(index, other);
    }
}

pub(crate) fn protect(
    mut frames: Vec<Frame>,
    mut padding: usize,
    random: &mut impl RngCore,
) -> Vec<Frame> {
    split_crypto_frames(&mut frames, &mut padding, random);
    add_ping_frames(&mut frames, &mut padding, random);
    let mut frames = spread_padding(frames, padding, random);
    reorder_frames(&mut frames, random);
    frames
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    use super::*;

    fn create_crypto_frame(offset: u64, length: usize) -> Frame {
        Frame::Crypto {
            offset,
            length,
            data: Bytes::from_iter((0..length).map(|index| (offset as usize + index) as u8)),
        }
    }

    fn compute_wire_length(frames: &[Frame]) -> usize {
        frames.iter().map(Frame::wire_len).sum()
    }

    fn list_crypto_bytes(frames: &[Frame]) -> Vec<(u64, u8)> {
        let mut bytes: Vec<(u64, u8)> = frames
            .iter()
            .filter_map(|frame| match frame {
                Frame::Crypto { offset, data, .. } => Some(
                    data.iter()
                        .enumerate()
                        .map(|(index, byte)| (offset + index as u64, *byte))
                        .collect::<Vec<_>>(),
                ),
                _ => None,
            })
            .flatten()
            .collect();
        bytes.sort();
        bytes
    }

    #[test]
    fn a_client_hello_longer_than_a_packet_leaves_its_head_and_tail_for_the_first_packet() {
        let mut random = StdRng::seed_from_u64(1);
        let (first_length, last_length) =
            split_first_flight(2300, 1170, 1170, &mut random).unwrap();
        assert!(
            (FIRST_FRAME_LENGTH_MINIMUM..FIRST_FRAME_LENGTH_MINIMUM + FIRST_FRAME_LENGTH_RANDOM)
                .contains(&first_length)
        );
        assert_eq!(first_length + last_length, 1148);
    }

    #[test]
    fn a_client_hello_that_fits_a_packet_is_not_split() {
        let mut random = StdRng::seed_from_u64(1);
        assert_eq!(split_first_flight(1000, 1170, 1170, &mut random), None);
    }

    #[test]
    fn a_protected_packet_keeps_its_size_and_its_crypto_data() {
        for seed in 0..64 {
            let mut random = StdRng::seed_from_u64(seed);
            let frames = vec![create_crypto_frame(0, 70), create_crypto_frame(1300, 900)];
            let length = compute_wire_length(&frames) + 120;
            let crypto_bytes = list_crypto_bytes(&frames);

            let protected = protect(frames, 120, &mut random);
            let pings = protected
                .iter()
                .filter(|frame| matches!(frame, Frame::Ping { .. }))
                .count();
            let crypto_frames = protected
                .iter()
                .filter(|frame| matches!(frame, Frame::Crypto { .. }))
                .count();

            assert_eq!(compute_wire_length(&protected), length);
            assert_eq!(list_crypto_bytes(&protected), crypto_bytes);
            assert!((2..=10).contains(&pings));
            assert!((2..=12).contains(&crypto_frames));
        }
    }

    #[test]
    fn a_packet_with_padding_too_small_for_a_crypto_frame_is_only_reordered() {
        let mut random = StdRng::seed_from_u64(7);
        let frames = vec![create_crypto_frame(0, 70), create_crypto_frame(1300, 900)];
        let length = compute_wire_length(&frames) + 3;

        let protected = protect(frames, 3, &mut random);

        assert_eq!(compute_wire_length(&protected), length);
        assert_eq!(
            protected
                .iter()
                .filter(|frame| matches!(frame, Frame::Crypto { .. }))
                .count(),
            2
        );
    }
}
