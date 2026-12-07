use std::iter::repeat_n;
use std::ops::Range;

use xxhash_rust::xxh3::Xxh3;

pub(crate) const MISSING: u8 = 1;
const MAX_WIDTH: u8 = 64;
const PAIR_WIDTH: u8 = 28;
const WORD_WIDTH: u8 = 57;
const WINDOW: usize = 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DateLookup {
    Dated(i64),
    Refused,
    Undated,
}

impl From<Option<i64>> for DateLookup {
    fn from(date: Option<i64>) -> Self {
        date.map_or(Self::Undated, Self::Dated)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Block {
    pub base: u64,
    pub checksum: u64,
    pub flags: u8,
    pub width: u8,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Frame {
    pub base: u64,
    pub flags: u8,
    pub width: u8,
}

impl Block {
    pub(crate) const fn frame(&self) -> Frame {
        Frame {
            base: self.base,
            flags: self.flags,
            width: self.width,
        }
    }
}

impl Frame {
    fn checksum(&self, payload: &[u8]) -> u64 {
        let mut hasher = Xxh3::new();
        hasher.update(&self.base.to_le_bytes());
        hasher.update(&[self.width, self.flags]);
        hasher.update(payload);
        hasher.digest()
    }

    #[inline]
    fn code(&self, payload: &[u8], index: usize) -> Option<u64> {
        let bit = index.checked_mul(usize::from(self.width))?;
        read_code(payload, bit, self.width)
    }

    #[inline]
    fn code_pair(&self, payload: &[u8], index: usize) -> Option<(u64, u64)> {
        let width = usize::from(self.width);
        let bit = index.checked_mul(width)?;
        let next = bit.checked_add(width)?;
        if self.width > MAX_WIDTH || next.checked_add(width)?.div_ceil(8) > payload.len() {
            return None;
        }
        load_pair(payload, bit, self.width).or_else(|| {
            Some((
                read_code(payload, bit, self.width)?,
                read_code(payload, next, self.width)?,
            ))
        })
    }

    pub(crate) fn date(&self, payload: &[u8], index: usize) -> DateLookup {
        if self.flags & !MISSING != 0 || (self.flags == MISSING && self.width == 0) {
            return DateLookup::Refused;
        }
        let Some(raw) = self.code(payload, index) else {
            return DateLookup::Refused;
        };
        if self.flags == MISSING && raw == mask(self.width) {
            return DateLookup::Undated;
        }
        signed_of(self.base)
            .checked_add_unsigned(raw)
            .map_or(DateLookup::Refused, DateLookup::Dated)
    }

    #[inline]
    pub(crate) fn start(&self, payload: &[u8], index: usize) -> Option<u64> {
        if self.flags != 0 {
            return None;
        }
        self.base.checked_add(self.code(payload, index)?)
    }

    #[inline]
    pub(crate) fn start_at(&self, window: &[u8], index: usize) -> Option<u64> {
        if self.flags != 0 || self.width > WORD_WIDTH {
            return None;
        }
        let (byte, shift) = split_bit(index.checked_mul(usize::from(self.width))?)?;
        let word = window.get(byte..)?.first_chunk::<8>()?;
        let code = u64::from_le_bytes(*word).checked_shr(shift)? & mask(self.width);
        self.base.checked_add(code)
    }

    #[inline]
    pub(crate) fn start_pair(&self, payload: &[u8], index: usize) -> Option<(u64, u64)> {
        if self.flags != 0 {
            return None;
        }
        let (first, second) = self.code_pair(payload, index)?;
        Some((
            self.base.checked_add(first)?,
            self.base.checked_add(second)?,
        ))
    }

    #[inline]
    pub(crate) fn start_pair_at(&self, window: &[u8], index: usize) -> Option<(u64, u64)> {
        if self.flags != 0 || self.width > WORD_WIDTH {
            return None;
        }
        let bit = index.checked_mul(usize::from(self.width))?;
        let (first, second) = load_pair(window, bit, self.width)?;
        Some((
            self.base.checked_add(first)?,
            self.base.checked_add(second)?,
        ))
    }
}

#[inline]
fn load_pair(window: &[u8], bit: usize, width: u8) -> Option<(u64, u64)> {
    let (byte, shift) = split_bit(bit)?;
    let chunk = window.get(byte..)?.first_chunk::<16>()?;
    let (first, second) = adjacent(chunk, shift, width)?;
    let low = mask(width);
    Some((first & low, second & low))
}

#[inline]
fn adjacent(chunk: &[u8; 16], shift: u32, width: u8) -> Option<(u64, u64)> {
    if width <= PAIR_WIDTH {
        let word = u64::from_le_bytes(*chunk.first_chunk::<8>()?).checked_shr(shift)?;
        return Some((word, word.checked_shr(u32::from(width))?));
    }
    if shift.checked_add(u32::from(width).checked_mul(2)?)? > u128::BITS {
        return None;
    }
    let wide = u128::from_le_bytes(*chunk).checked_shr(shift)?;
    Some((
        low_word(wide),
        low_word(wide.checked_shr(u32::from(width))?),
    ))
}

const fn low_word(value: u128) -> u64 {
    let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = value.to_le_bytes();
    u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7])
}

fn bit_width(range: u64) -> u8 {
    let bits = u64::BITS.saturating_sub(range.leading_zeros());
    let Ok(width) = u8::try_from(bits) else {
        return MAX_WIDTH;
    };
    width
}

fn mask(width: u8) -> u64 {
    u64::MAX
        .checked_shr(u32::from(MAX_WIDTH.saturating_sub(width)))
        .unwrap_or(0)
}

pub(crate) fn payload_len(count: usize, width: u8) -> Option<usize> {
    if width > MAX_WIDTH {
        return None;
    }
    let bits = count.checked_mul(usize::from(width))?;
    Some(bits.div_ceil(8))
}

fn split_bit(bit: usize) -> Option<(usize, u32)> {
    let byte = bit.checked_div(8)?;
    let Ok(shift) = u32::try_from(bit.checked_rem(8)?) else {
        return None;
    };
    Some((byte, shift))
}

fn put(buf: &mut [u8], field: Range<usize>, code: u64) -> Option<()> {
    if field.end.div_ceil(8) > buf.len() {
        return None;
    }
    let Ok(width) = u8::try_from(field.len()) else {
        return None;
    };
    let (byte, shift) = split_bit(field.start)?;
    let spread = u128::from(code & mask(width)).checked_shl(shift)?;
    let dst = buf.get_mut(byte..)?;
    for (out, bits) in dst.iter_mut().zip(spread.to_le_bytes()) {
        *out |= bits;
    }
    Some(())
}

#[inline]
fn read_code(payload: &[u8], bit: usize, width: u8) -> Option<u64> {
    if width > MAX_WIDTH {
        return None;
    }
    let end = bit.checked_add(usize::from(width))?;
    if end.div_ceil(8) > payload.len() {
        return None;
    }
    if width == 0 {
        return Some(0);
    }
    let (byte, shift) = split_bit(bit)?;
    let rest = payload.get(byte..)?;
    let wide = rest
        .first_chunk::<16>()
        .map_or_else(|| padded(rest), |chunk| u128::from_le_bytes(*chunk));
    Some(low_word(wide.checked_shr(shift)?) & mask(width))
}

fn padded(bytes: &[u8]) -> u128 {
    let mut window = [0_u8; 16];
    for (dst, src) in window.iter_mut().zip(bytes.iter().take(WINDOW)) {
        *dst = *src;
    }
    u128::from_le_bytes(window)
}

fn pack(codes: impl ExactSizeIterator<Item = u64>, width: u8) -> Vec<u8> {
    let Some(len) = payload_len(codes.len(), width) else {
        return Vec::new();
    };
    let mut buf: Vec<u8> = repeat_n(0_u8, len).collect();
    let step = usize::from(width);
    let packed = codes.enumerate().try_for_each(|(index, code)| {
        let bit = index.checked_mul(step)?;
        put(&mut buf, bit..bit.checked_add(step)?, code)
    });
    if packed.is_none() {
        buf.clear();
    }
    buf
}

fn seal(frame: Frame, codes: impl ExactSizeIterator<Item = u64>, out: &mut Vec<u8>) -> Block {
    let payload = pack(codes, frame.width);
    out.extend_from_slice(&payload);
    Block {
        base: frame.base,
        checksum: frame.checksum(&payload),
        flags: frame.flags,
        width: frame.width,
    }
}

pub(crate) fn encode_starts(values: &[u64], out: &mut Vec<u8>) -> Block {
    let base = values.iter().copied().min().unwrap_or(0);
    let top = values.iter().copied().max().unwrap_or(0);
    let width = bit_width(top.saturating_sub(base));
    let codes = values.iter().map(|value| value.saturating_sub(base));
    seal(
        Frame {
            base,
            flags: 0,
            width,
        },
        codes,
        out,
    )
}

const fn bits_of(value: i64) -> u64 {
    u64::from_le_bytes(value.to_le_bytes())
}

const fn signed_of(bits: u64) -> i64 {
    i64::from_le_bytes(bits.to_le_bytes())
}

fn dated_span(values: &[Option<i64>]) -> Option<(i64, i64)> {
    let mut present = values.iter().copied().flatten();
    let first = present.next()?;
    Some(present.fold((first, first), |(low, high), value| {
        (low.min(value), high.max(value))
    }))
}

fn date_layout(values: &[Option<i64>]) -> Option<Frame> {
    let (min, max) = dated_span(values).unwrap_or((0, 0));
    let range = max.abs_diff(min);
    if !values.contains(&None) {
        return Some(Frame {
            base: bits_of(min),
            flags: 0,
            width: bit_width(range),
        });
    }
    // The all-ones code of a width-w block is 2^w - 1, so it sits above every real delta (at most
    // `range`) once w holds `range + 1`.
    let width = range.checked_add(1).map(bit_width)?;
    Some(Frame {
        base: bits_of(min),
        flags: MISSING,
        width,
    })
}

pub(crate) fn encode_dates(values: &[Option<i64>], out: &mut Vec<u8>) -> Option<Block> {
    let layout = date_layout(values)?;
    let origin = signed_of(layout.base);
    let sentinel = if layout.flags & MISSING != 0 {
        mask(layout.width)
    } else {
        0
    };
    let codes = values
        .iter()
        .map(|value| value.map_or(sentinel, |date| date.abs_diff(origin)));
    Some(seal(layout, codes, out))
}

pub(crate) fn verify(block: &Block, payload: &[u8]) -> bool {
    block.frame().checksum(payload) == block.checksum
}

#[cfg(test)]
pub(crate) fn start(block: &Block, payload: &[u8], index: usize) -> Option<u64> {
    block.frame().start(payload, index)
}

#[cfg(test)]
pub(crate) fn date(block: &Block, payload: &[u8], index: usize) -> DateLookup {
    block.frame().date(payload, index)
}

pub(crate) fn starts(frame: &Frame, payload: &[u8], into: &mut [u64]) -> Option<()> {
    if frame.flags != 0 || payload_len(into.len(), frame.width)? > payload.len() {
        return None;
    }
    if frame.width > WORD_WIDTH {
        return wide_starts(frame, payload, into);
    }
    let step = usize::from(frame.width);
    let low = mask(frame.width);
    let mut bit = 0_usize;
    for slot in into.iter_mut() {
        let (byte, shift) = split_bit(bit)?;
        let code = match payload.get(byte..).and_then(<[u8]>::first_chunk::<8>) {
            Some(word) => u64::from_le_bytes(*word).checked_shr(shift)? & low,
            None => read_code(payload, bit, frame.width)?,
        };
        *slot = frame.base.checked_add(code)?;
        bit = bit.checked_add(step)?;
    }
    Some(())
}

#[cold]
fn wide_starts(frame: &Frame, payload: &[u8], into: &mut [u64]) -> Option<()> {
    let step = usize::from(frame.width);
    let mut bit = 0_usize;
    for slot in into.iter_mut() {
        *slot = frame
            .base
            .checked_add(read_code(payload, bit, frame.width)?)?;
        bit = bit.checked_add(step)?;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::prelude::*;
    use xxhash_rust::xxh3::xxh3_64;

    use super::*;

    const BLOCK: usize = 256;

    struct Decoded<T> {
        block: Block,
        payload: Vec<u8>,
        values: Vec<Option<T>>,
    }

    fn decode_starts(values: &[u64]) -> Decoded<u64> {
        let mut payload = Vec::new();
        let block = encode_starts(values, &mut payload);
        let read = (0..values.len())
            .map(|index| start(&block, &payload, index))
            .collect();
        Decoded {
            block,
            payload,
            values: read,
        }
    }

    fn decode_dates(values: &[Option<i64>]) -> Decoded<Option<i64>> {
        let mut payload = Vec::new();
        let block = encode_dates(values, &mut payload)
            .expect("the block's present dates leave a code free for a missing date");
        let read = (0..values.len())
            .map(|index| match date(&block, &payload, index) {
                DateLookup::Refused => None,
                DateLookup::Undated => Some(None),
                DateLookup::Dated(date) => Some(Some(date)),
            })
            .collect();
        Decoded {
            block,
            payload,
            values: read,
        }
    }

    fn some<T>(values: &[T]) -> Vec<Option<T>>
    where
        T: Copy,
    {
        values.iter().copied().map(Some).collect()
    }

    fn sorted(mut values: Vec<u64>) -> Vec<u64> {
        values.sort_unstable();
        values
    }

    fn touched(block: &Block, index: usize) -> Range<usize> {
        let width = usize::from(block.width);
        let first = index.saturating_mul(width);
        first.checked_div(8).unwrap()..first.saturating_add(width).div_ceil(8)
    }

    #[test]
    fn a_missing_date_in_a_full_range_block_is_refused() {
        let mut payload = Vec::new();
        let block = encode_dates(&[None, Some(i64::MIN), Some(i64::MAX)], &mut payload);
        assert!(
            block.is_none(),
            "no code is left to mark the missing date beside a full-range span"
        );
        assert!(payload.is_empty(), "a refused block appends nothing");
    }

    #[test]
    fn spans_under_two_to_the_22_use_at_most_22_bits() {
        let values: Vec<u64> = (0..256_u64)
            .map(|index| index.saturating_mul(0x4000))
            .collect();
        let decoded = decode_starts(&values);
        assert!(
            decoded.block.width <= 22,
            "the width is the bits of the range"
        );
        assert_eq!(decoded.payload.len(), 704, "22 bits times 256 values");
        assert_eq!(decoded.values, some(&values), "every start comes back");
    }

    #[test]
    fn equal_values_have_an_empty_payload() {
        let starts = decode_starts(&[9_u64; 40]);
        assert_eq!(
            (starts.block.width, starts.payload.len()),
            (0, 0),
            "no bits are needed"
        );
        assert_eq!(starts.values, some(&[9_u64; 40]), "equal values read back");
        let dates = decode_dates(&[Some(0); 5]);
        assert_eq!(
            (dates.block.width, dates.payload.len()),
            (0, 0),
            "all-epoch dates are equal values"
        );
        assert_eq!(
            dates.values,
            some(&[Some(0); 5]),
            "all-epoch dates read back"
        );
    }

    #[test]
    fn missing_dates_use_the_sentinel_and_keep_the_width_small() {
        let values = [None, Some(1_700_000_000), None, Some(1_700_000_300), None];
        let decoded = decode_dates(&values);
        assert_eq!(
            decoded.block.flags, MISSING,
            "a missing date takes the sentinel"
        );
        assert_eq!(
            decoded.block.width, 9,
            "a span of 300 needs 301 codes, one more than the span, and that fits in nine bits"
        );
        assert_eq!(
            decoded.values,
            some(&values),
            "missing dates come back missing"
        );
    }

    #[test]
    fn a_missing_date_beside_a_full_width_span_uses_the_sentinel_at_width_64() {
        let values = [Some(i64::MIN), Some(-1), None];
        let decoded = decode_dates(&values);
        assert_eq!(
            decoded.block.flags, MISSING,
            "a missing date takes the sentinel"
        );
        assert_eq!(
            decoded.block.width, 64,
            "a span of 2^63 - 1 needs 2^63 codes, which takes 64 bits"
        );
        assert!(
            verify(&decoded.block, &decoded.payload),
            "the checksum matches the width-64 payload"
        );
        assert_eq!(
            decoded.values,
            some(&values),
            "all three dates come back, the missing one included"
        );
    }

    #[test]
    fn an_empty_output_decodes_to_nothing_from_any_payload() {
        let decoded = decode_starts(&[10, 300, 70_000]);
        let mut none: [u64; 0] = [];
        assert_eq!(
            starts(&decoded.block.frame(), &[], &mut none),
            Some(()),
            "zero codes need zero bytes, so an empty output is accepted and written to nowhere"
        );
    }

    #[test]
    fn a_one_pass_decode_refuses_a_payload_short_of_its_count() {
        let values = [10, 300, 70_000];
        let decoded = decode_starts(&values);
        let mut all = vec![0; 3];
        assert_eq!(
            starts(&decoded.block.frame(), &decoded.payload[..1], &mut all),
            None,
            "three 17-bit codes need seven bytes"
        );
    }

    #[test]
    fn dates_without_a_missing_one_need_no_sentinel() {
        let values = [Some(-5), Some(0), Some(7)];
        let decoded = decode_dates(&values);
        assert_eq!(decoded.block.flags, 0, "no date is missing");
        assert_eq!(decoded.values, some(&values), "dates come back");
    }

    #[test]
    fn a_block_mixing_missing_epoch_and_other_dates_keeps_each_apart() {
        let values = [
            None,
            Some(0),
            Some(-86_400),
            None,
            Some(1_704_110_460),
            Some(0),
        ];
        let decoded = decode_dates(&values);
        assert_eq!(
            decoded.block.flags, MISSING,
            "a missing date takes the sentinel"
        );
        assert_eq!(
            decoded.values,
            some(&values),
            "a real epoch date reads back as Some(0), apart from a missing one"
        );
    }

    #[test]
    fn a_block_of_only_missing_dates_reads_back_missing() {
        let values = [None; 4];
        let decoded = decode_dates(&values);
        assert_eq!(
            decoded.block.flags, MISSING,
            "every date takes the sentinel"
        );
        assert_eq!(
            decoded.values,
            some(&values),
            "every date reads back missing"
        );
    }

    #[test]
    fn extremes_roundtrip() {
        let starts = decode_starts(&[0, u64::MAX]);
        assert_eq!(
            starts.values,
            some(&[0, u64::MAX]),
            "a 64-bit span survives"
        );
        let values = [Some(i64::MIN), Some(0), Some(i64::MAX)];
        let dates = decode_dates(&values);
        assert_eq!(dates.values, some(&values), "the full i64 range survives");
    }

    #[test]
    fn corrupt_entries_and_short_payloads_return_none() {
        let mut payload = Vec::new();
        let block = encode_starts(&[3, 90, 500], &mut payload);
        let wide = Block { width: 65, ..block };
        assert_eq!(start(&wide, &payload, 0), None, "width above 64");
        let flagged = Block { flags: 2, ..block };
        assert_eq!(start(&flagged, &payload, 0), None, "unknown flag");
        assert_eq!(
            date(&flagged, &payload, 0),
            DateLookup::Refused,
            "unknown flag on dates"
        );
    }

    #[test]
    fn short_payloads_and_bad_indexes_return_none() {
        let mut payload = Vec::new();
        let block = encode_starts(&[3, 90, 500], &mut payload);
        assert_eq!(start(&block, &payload[..1], 2), None, "short payload");
        assert_eq!(start(&block, &payload, usize::MAX), None, "index overflow");
        assert_eq!(
            start(&block, &payload, 1000),
            None,
            "index past the payload"
        );
        assert_eq!(payload_len(1, 65), None, "payload_len refuses width 65");
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn starts_roundtrip_for_any_block(values in vec(any::<u64>(), 0..=BLOCK)) {
            let ordered = sorted(values);
            let decoded = decode_starts(&ordered);
            prop_assert_eq!(decoded.values, some(&ordered), "decoding returns the encoded starts");
            prop_assert!(verify(&decoded.block, &decoded.payload), "a fresh block verifies");
        }

        #[test]
        fn narrow_starts_roundtrip(base in any::<u32>(), gaps in vec(0_u64..5000, 0..=BLOCK)) {
            let mut total = u64::from(base);
            let values: Vec<u64> = gaps
                .iter()
                .map(|gap| {
                    total = total.saturating_add(*gap);
                    total
                })
                .collect();
            let decoded = decode_starts(&values);
            prop_assert_eq!(decoded.values, some(&values), "decoding returns the encoded starts");
        }

        #[test]
        #[expect(
            clippy::disallowed_types,
            reason = "tests: proptest's prop_oneof! wraps strategies in Arc"
        )]
        fn dates_roundtrip_for_any_block(
            values in vec(
                prop_oneof![
                    Just(None),
                    Just(Some(0_i64)),
                    any::<i64>().prop_map(Some),
                    (1_i64..100_000).prop_map(Some),
                    (-500_i64..500).prop_map(Some),
                ],
                0..=BLOCK,
            )
        ) {
            let full_span = dated_span(&values)
                .is_some_and(|(low, high)| high.abs_diff(low) == u64::MAX);
            if values.contains(&None) && full_span {
                prop_assert!(
                    encode_dates(&values, &mut Vec::new()).is_none(),
                    "a missing date in a full-range block is refused"
                );
                return Ok(());
            }
            let decoded = decode_dates(&values);
            prop_assert_eq!(decoded.values, some(&values), "decoding returns the encoded dates");
            prop_assert!(verify(&decoded.block, &decoded.payload), "a fresh block verifies");
        }

        #[test]
        fn a_one_pass_decode_matches_every_single_read(values in vec(any::<u64>(), 0..=BLOCK)) {
            let ordered = sorted(values);
            let decoded = decode_starts(&ordered);
            let mut all = vec![7; ordered.len()];
            let outcome = starts(&decoded.block.frame(), &decoded.payload, &mut all);
            prop_assert_eq!(outcome, Some(()), "a sound block decodes");
            prop_assert_eq!(
                all.into_iter().map(Some).collect::<Vec<_>>(),
                decoded.values,
                "the one-pass decode replaces the vector with what start reads per index"
            );
        }

        #[test]
        fn a_pair_read_matches_two_single_reads(
            values in vec(any::<u64>(), 2..=BLOCK),
            pick in any::<usize>(),
        ) {
            let ordered = sorted(values);
            let decoded = decode_starts(&ordered);
            let index = pick.checked_rem(ordered.len().saturating_sub(1)).unwrap();
            let frame = decoded.block.frame();
            prop_assert_eq!(
                frame.start_pair(&decoded.payload, index),
                Some((ordered[index], ordered[index.saturating_add(1)])),
                "one load answers both neighbours, at every width and near the payload end"
            );
        }

        #[test]
        fn a_lookup_reads_only_its_own_bytes(
            values in vec(0_u64..0x0100_0000_0000, 1..=BLOCK),
            pick in any::<usize>(),
        ) {
            let ordered = sorted(values);
            let decoded = decode_starts(&ordered);
            let index = pick.checked_rem(ordered.len()).unwrap();
            let range = touched(&decoded.block, index);
            let mut garbled = vec![0xA5_u8; decoded.payload.len()];
            garbled[range.clone()].copy_from_slice(&decoded.payload[range]);
            prop_assert_eq!(
                start(&decoded.block, &garbled, index),
                Some(ordered[index]),
                "bytes outside the value's bit range are never consulted"
            );
        }

        #[test]
        fn any_flipped_payload_bit_is_caught(
            values in vec(any::<u64>(), 1..=BLOCK), pick in any::<usize>(), bit in 0_u32..8
        ) {
            let decoded = decode_starts(&sorted(values));
            let mut bytes = decoded.payload;
            if let Some(at) = pick.checked_rem(bytes.len()) {
                bytes[at] ^= 1_u8.rotate_left(bit);
                prop_assert!(!verify(&decoded.block, &bytes), "a flipped payload bit is caught");
            }
        }

        #[test]
        fn any_flipped_entry_bit_is_caught(
            values in vec(any::<u64>(), 1..=BLOCK), wide in 0_u32..64, bit in 0_u32..8
        ) {
            let decoded = decode_starts(&sorted(values));
            let block = decoded.block;
            let flipped = [
                Block { base: block.base ^ 1_u64.rotate_left(wide), ..block },
                Block { checksum: block.checksum ^ 1_u64.rotate_left(wide), ..block },
                Block { flags: block.flags ^ 1_u8.rotate_left(bit), ..block },
                Block { width: block.width ^ 1_u8.rotate_left(bit), ..block },
            ];
            for entry in flipped {
                prop_assert!(!verify(&entry, &decoded.payload), "a flipped entry bit is caught");
            }
        }
    }

    #[test]
    fn the_streamed_checksum_equals_the_one_shot_digest() {
        let payload = [3_u8, 1, 4, 1, 5, 9, 2, 6];
        let mut bytes = 0x0123_4567_89AB_CDEF_u64.to_le_bytes().to_vec();
        bytes.extend_from_slice(&[7, 1]);
        bytes.extend_from_slice(&payload);
        assert_eq!(
            Frame {
                base: 0x0123_4567_89AB_CDEF,
                flags: 1,
                width: 7,
            }
            .checksum(&payload),
            xxh3_64(&bytes),
            "a sidecar sealed with the one-shot digest still verifies"
        );
    }
}
