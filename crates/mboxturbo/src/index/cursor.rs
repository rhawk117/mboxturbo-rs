use std::mem;
use std::ops::Range;

use super::MessageIndexView;
use crate::width::narrow;

#[derive(Debug, Default)]
struct Slot {
    block: Option<usize>,
    bounds: Vec<u64>,
    first: usize,
}

impl Slot {
    #[inline]
    fn span(&self, position: usize) -> Option<Range<usize>> {
        let within = position.checked_sub(self.first)?;
        let &[start, end] = self.bounds.get(within..)?.first_chunk::<2>()?;
        Some(narrow(start)?..narrow(end)?)
    }
}

#[derive(Debug)]
pub(crate) struct Cursor<'index> {
    slots: (Slot, Slot),
    view: MessageIndexView<'index>,
}

impl<'index> Cursor<'index> {
    #[inline]
    fn cached(&mut self, position: usize) -> Option<Range<usize>> {
        if self.view.index.replacement.get().is_some() {
            return None;
        }
        self.slots
            .0
            .span(position)
            .or_else(|| self.refill(position))
    }

    pub(super) const fn new(view: MessageIndexView<'index>) -> Self {
        Self {
            slots: (
                Slot {
                    block: None,
                    bounds: Vec::new(),
                    first: 0,
                },
                Slot {
                    block: None,
                    bounds: Vec::new(),
                    first: 0,
                },
            ),
            view,
        }
    }

    #[inline(never)]
    fn refill(&mut self, position: usize) -> Option<Range<usize>> {
        let (block, within) = self.view.index.layout.place(position)?;
        if self.slots.0.block != Some(block) {
            mem::swap(&mut self.slots.0, &mut self.slots.1);
        }
        if self.slots.0.block != Some(block) {
            let slot = &mut self.slots.0;
            slot.block = None;
            slot.bounds.clear();
            slot.first = position.checked_sub(within)?;
            if self
                .view
                .index
                .decode(block, &mut slot.bounds, self.view.file.len())
                .is_none()
            {
                slot.bounds.clear();
                return None;
            }
            slot.block = Some(block);
        }
        self.slots.0.span(position)
    }

    #[inline]
    pub(crate) fn span(&mut self, position: usize) -> Option<Range<usize>> {
        self.cached(position)
            .or_else(|| self.view.checked_span(position))
    }
}
