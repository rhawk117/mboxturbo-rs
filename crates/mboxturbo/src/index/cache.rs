use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};

use super::codec;

#[derive(Debug, Clone, Copy)]
pub(super) struct Parsed {
    frame: codec::Frame,
    payload: usize,
}

impl Parsed {
    pub(super) const fn frame(&self) -> &codec::Frame {
        &self.frame
    }

    pub(super) const fn new((block, payload): (codec::Block, Range<usize>)) -> Self {
        Self {
            frame: block.frame(),
            payload: payload.start,
        }
    }

    #[inline]
    pub(super) fn payload<'bytes>(&self, bytes: &'bytes [u8], len: usize) -> Option<&'bytes [u8]> {
        bytes.get(self.payload..self.payload.checked_add(len)?)
    }

    #[inline]
    pub(super) fn start(&self, bytes: &[u8], index: usize) -> Option<u64> {
        self.frame.start_at(bytes.get(self.payload..)?, index)
    }

    #[inline]
    pub(super) fn start_pair(&self, bytes: &[u8], index: usize) -> Option<(u64, u64)> {
        self.frame.start_pair_at(bytes.get(self.payload..)?, index)
    }
}

#[derive(Debug)]
pub(super) struct Cell {
    base: AtomicU64,
    word: AtomicU64,
}

impl Cell {
    const FILLED: u64 = 1 << 63;
    const FLAGS_AT: u32 = Self::START_BITS + Self::WIDTH_BITS;
    const START_BITS: u32 = 48;
    const START_MASK: u64 = (1 << Self::START_BITS) - 1;
    const WIDTH_BITS: u32 = 7;
    const WIDTH_MASK: u64 = (1 << Self::WIDTH_BITS) - 1;

    pub(super) const fn empty() -> Self {
        Self {
            base: AtomicU64::new(0),
            word: AtomicU64::new(0),
        }
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn is_filled(&self) -> bool {
        self.word.load(Ordering::Relaxed) & Self::FILLED != 0
    }

    #[inline]
    pub(super) fn load(&self) -> Option<Parsed> {
        let word = self.word.load(Ordering::Acquire);
        if word & Self::FILLED == 0 {
            return None;
        }
        let base = self.base.load(Ordering::Relaxed);
        let raw_flags = u8::try_from(word.checked_shr(Self::FLAGS_AT)? & 0xFF);
        let raw_width = u8::try_from(word.checked_shr(Self::START_BITS)? & Self::WIDTH_MASK);
        let raw_start = usize::try_from(word & Self::START_MASK);
        let (Ok(flags), Ok(width), Ok(payload)) = (raw_flags, raw_width, raw_start) else {
            return None;
        };
        Some(Parsed {
            frame: codec::Frame { base, flags, width },
            payload,
        })
    }

    pub(super) fn store(&self, parsed: Parsed) -> Option<()> {
        let start = u64::try_from(parsed.payload)
            .map_or(None, |start| (start <= Self::START_MASK).then_some(start))?;
        let width =
            Some(u64::from(parsed.frame.width)).filter(|width| *width <= Self::WIDTH_MASK)?;
        let flags = u64::from(parsed.frame.flags).checked_shl(Self::FLAGS_AT)?;
        let word = Self::FILLED | flags | width.checked_shl(Self::START_BITS)? | start;
        self.base.store(parsed.frame.base, Ordering::Relaxed);
        self.word.store(word, Ordering::Release);
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::codec;
    use super::{Cell, Parsed};

    #[test]
    fn a_cached_entry_costs_at_most_sixteen_bytes_per_block() {
        assert!(
            size_of::<Cell>() <= 16,
            "the open path adds one cell per block and section beside the mapping"
        );
    }

    #[test]
    fn a_cell_round_trips_the_largest_entry() {
        let cell = Cell::empty();
        assert!(cell.load().is_none(), "an empty cell loads nothing");
        let largest = (1_usize << 48_u32) - 1;
        let parsed = Parsed {
            frame: codec::Frame {
                base: u64::MAX,
                flags: 0xFF,
                width: 64,
            },
            payload: largest,
        };
        assert!(cell.store(parsed).is_some(), "the largest start fits");
        let loaded = cell.load().expect("a filled cell loads");
        assert_eq!(
            (
                loaded.frame.base,
                loaded.frame.flags,
                loaded.frame.width,
                loaded.payload
            ),
            (u64::MAX, 0xFF, 64, largest)
        );
        assert!(cell.is_filled(), "a stored cell counts as filled");
    }

    #[test]
    fn a_cell_refuses_a_payload_start_of_two_to_the_forty_eighth() {
        let cell = Cell::empty();
        let parsed = Parsed {
            frame: codec::Frame {
                base: 0,
                flags: 0,
                width: 0,
            },
            payload: 1_usize << 48_u32,
        };
        assert!(cell.store(parsed).is_none(), "the start does not fit");
        assert!(!cell.is_filled(), "a refused store leaves the cell empty");
    }

    #[test]
    fn a_cell_refuses_a_width_above_127() {
        let cell = Cell::empty();
        let parsed = Parsed {
            frame: codec::Frame {
                base: 0,
                flags: 0,
                width: 128,
            },
            payload: 8,
        };
        assert!(cell.store(parsed).is_none(), "the width does not fit");
        assert!(!cell.is_filled(), "a refused store leaves the cell empty");
        assert!(cell.load().is_none(), "a refused store loads nothing");
    }
}
