//! Selecting scattered positions builds ranges one batch at a time, so the memory a selection
//! costs follows the batch size and not the number of positions (OWN-08).

#[cfg(test)]
mod plan_allocation {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::fmt::Write as _;
    use std::fs;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use mboxturbo::{Column, Mailbox, MboxTurboError, OwnedRecordBatchReader, Pipeline, Selection};
    use tempfile::TempDir;

    const MESSAGES: usize = 2_000_000;
    const BATCH_SIZE: usize = 1_000;
    const BOUND_BATCHES: usize = 4;
    const BASELINE_BATCHES: usize = 100;
    const RANGE_BYTES: usize = 16;

    static CURRENT: AtomicUsize = AtomicUsize::new(0);
    static PEAK: AtomicUsize = AtomicUsize::new(0);

    #[global_allocator]
    static ALLOCATOR: Counting = Counting;

    #[derive(Debug)]
    struct Counting;

    #[expect(
        unsafe_code,
        reason = "a counting allocator must implement the unsafe GlobalAlloc trait"
    )]
    // SAFETY: every method forwards to `System` with the caller's own arguments and only adds
    // bookkeeping on atomics, so `System`'s contract carries over unchanged.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // SAFETY: the caller upholds `GlobalAlloc::alloc` for `layout`, for `System`.
            let ptr = unsafe { System.alloc(layout) };
            if !ptr.is_null() {
                grow(layout.size());
            }
            ptr
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            // SAFETY: the caller upholds `GlobalAlloc::alloc_zeroed` for `layout`, for `System`.
            let ptr = unsafe { System.alloc_zeroed(layout) };
            if !ptr.is_null() {
                grow(layout.size());
            }
            ptr
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            let _previous = CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
            // SAFETY: `ptr` and `layout` match the caller's allocation.
            unsafe { System.dealloc(ptr, layout) }
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            // SAFETY: `ptr` and `layout` come from the caller's matching allocation through this
            // allocator, and `new_size` is the caller's own.
            let moved = unsafe { System.realloc(ptr, layout, new_size) };
            if !moved.is_null() {
                let _previous = CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
                grow(new_size);
            }
            moved
        }
    }

    fn grow(bytes: usize) {
        let now = CURRENT
            .fetch_add(bytes, Ordering::Relaxed)
            .saturating_add(bytes);
        let _previous = PEAK.fetch_max(now, Ordering::Relaxed);
    }

    fn minimal_mailbox(directory: &TempDir) -> Arc<Mailbox> {
        let mut text = String::with_capacity(MESSAGES.saturating_mul(7));
        for _ in 0..MESSAGES {
            writeln!(text, "From a").expect("writing to a String cannot fail");
        }
        let path = directory.path().join("minimal.mbox");
        fs::write(&path, text).expect("fixture mbox is written");
        Arc::new(open_mailbox(&path).expect("fixture mbox opens"))
    }

    fn peak_of_first_batch(mailbox: &Arc<Mailbox>, positions: Vec<usize>) -> (usize, usize) {
        let pipeline = Arc::new(Pipeline::new(vec![Column::Position], BATCH_SIZE));
        let selected = positions.len();
        let baseline = CURRENT.load(Ordering::Relaxed);
        PEAK.store(baseline, Ordering::Relaxed);
        let mut reader = OwnedRecordBatchReader::new(
            Arc::clone(&pipeline),
            Arc::clone(mailbox),
            Selection::Positions(positions),
        )
        .expect("every position is inside the mailbox");
        let first = reader
            .next()
            .expect("the selection has a first batch")
            .expect("the first batch extracts");
        let peak = PEAK.load(Ordering::Relaxed).saturating_sub(baseline);
        assert_eq!(reader.total(), selected, "every other message is selected");
        (peak, first.num_rows())
    }

    #[test]
    fn selecting_scattered_positions_allocates_per_batch_not_per_position() {
        let directory = TempDir::new().expect("temp dir is created");
        let mailbox = minimal_mailbox(&directory);
        let positions: Vec<usize> = (0..MESSAGES).step_by(2).collect();
        let selected = positions.len();
        let window = rayon::current_num_threads().saturating_mul(2);
        assert!(
            BASELINE_BATCHES > window,
            "the {BASELINE_BATCHES}-batch baseline must exceed the {window}-batch window"
        );
        let baseline_positions: Vec<usize> = (0..BATCH_SIZE.saturating_mul(BASELINE_BATCHES))
            .step_by(2)
            .collect();
        let (baseline, _rows) = peak_of_first_batch(&mailbox, baseline_positions);
        let (peak, rows) = peak_of_first_batch(&mailbox, positions);
        // The baseline fills the in-flight window, so the difference isolates allocation that
        // grows with the selection.
        let growth = peak.saturating_sub(baseline);
        let bound = BOUND_BATCHES
            .saturating_mul(BATCH_SIZE)
            .saturating_mul(RANGE_BYTES);
        assert_eq!(rows, BATCH_SIZE, "a batch holds batch_size rows");
        assert!(
            growth <= bound,
            "peak {peak} bytes exceeds the {BASELINE_BATCHES}-batch baseline {baseline} by \
             {growth} bytes, over {bound} bytes ({BOUND_BATCHES} batches of ranges): it must \
             follow the batch size, not the {selected} positions"
        );
    }

    #[expect(
        unsafe_code,
        reason = "each test owns its temporary mbox and never writes it while the mailbox lives"
    )]
    #[expect(
        clippy::result_large_err,
        reason = "the helper forwards the open error unchanged so tests can match its variants"
    )]
    fn open_mailbox(path: impl AsRef<Path>) -> Result<Mailbox, MboxTurboError> {
        // SAFETY: the test's temporary mbox is not written or truncated while the mailbox lives.
        unsafe { Mailbox::open(path) }
    }
}
