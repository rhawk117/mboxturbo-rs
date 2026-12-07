//! Selecting scattered positions builds ranges one batch at a time, so the memory a selection
//! costs follows the batch size and not the number of positions (OWN-08).

#[cfg(test)]
mod plan_allocation {
    #[expect(
        clippy::too_many_arguments,
        reason = "the GlobalAlloc realloc shim that #[global_allocator] generates has the \
                  trait-mandated four-parameter signature (self, ptr, layout, new_size); the lint \
                  fires at the macro call site, so the expectation cannot sit on the static"
    )]
    mod counting {
        use std::alloc::{GlobalAlloc, Layout, System};
        use std::cell::Cell;

        thread_local! {
            pub(super) static CURRENT: Cell<usize> = const { Cell::new(0) };
            pub(super) static PEAK: Cell<usize> = const { Cell::new(0) };
        }

        #[global_allocator]
        static ALLOCATOR: Counting = Counting;

        #[derive(Debug)]
        struct Counting;

        #[expect(
            unsafe_code,
            reason = "a counting allocator must implement the unsafe GlobalAlloc trait"
        )]
        // SAFETY: every method forwards to `System` with the caller's own arguments and only adds
        // bookkeeping on const-initialised thread-local `Cell`s, which never allocate or touch the
        // memory the caller handed over, so `System`'s contract carries over unchanged.
        unsafe impl GlobalAlloc for Counting {
            unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
                // SAFETY: the caller upholds `GlobalAlloc::alloc` for `layout`, for `System`.
                let ptr = unsafe { System.alloc(layout) };
                tracked(ptr, layout.size())
            }

            unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
                // SAFETY: the caller upholds `GlobalAlloc::alloc_zeroed` for
                // `System`.
                let ptr = unsafe { System.alloc_zeroed(layout) };
                tracked(ptr, layout.size())
            }

            unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
                // A block allocated on a pool thread and freed on the measuring thread lowers this
                // thread's count (saturating at zero). That cannot hide a selection-sized
                // allocation made on the caller: it is allocated and still live
                // here when the peak is read.
                shrink(layout.size());
                // SAFETY: `ptr` and `layout` match the caller's allocation.
                unsafe { System.dealloc(ptr, layout) }
            }

            unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
                // SAFETY: `ptr` and `layout` come from the caller's matching allocation through
                // this allocator, and `new_size` is the caller's own.
                let moved = unsafe { System.realloc(ptr, layout, new_size) };
                // Cross-thread frees lower the count as in `dealloc`.
                shrink_if_moved(moved, layout.size());
                tracked(moved, new_size)
            }
        }

        fn tracked(ptr: *mut u8, bytes: usize) -> *mut u8 {
            if !ptr.is_null() {
                grow(bytes);
            }
            ptr
        }

        fn shrink_if_moved(moved: *mut u8, bytes: usize) {
            if !moved.is_null() {
                shrink(bytes);
            }
        }

        fn grow(bytes: usize) {
            let _unreachable_in_teardown = CURRENT.try_with(|current| {
                let now = current.get().saturating_add(bytes);
                current.set(now);
                PEAK.with(|peak| peak.set(peak.get().max(now)));
            });
        }

        fn shrink(bytes: usize) {
            let _unreachable_in_teardown =
                CURRENT.try_with(|current| current.set(current.get().saturating_sub(bytes)));
        }
    }

    use std::fmt::Write as _;
    use std::fs;
    use std::path::Path;
    use std::sync::Arc;

    use mboxturbo::{Column, Mailbox, MboxTurboError, OwnedRecordBatchReader, Pipeline, Selection};
    use tempfile::TempDir;

    use self::counting::{CURRENT, PEAK};

    const MESSAGES: usize = 2_000_000;
    const BATCH_SIZE: usize = 1_000;
    const WINDOW_SLACK_BATCHES: usize = 8;
    const RANGE_BYTES: usize = 16;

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
        let baseline = CURRENT.get();
        PEAK.set(baseline);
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
        let peak = PEAK.get().saturating_sub(baseline);
        assert_eq!(reader.total(), selected, "every other message is selected");
        (peak, first.num_rows())
    }

    #[test]
    fn selecting_scattered_positions_allocates_per_batch_not_per_position() {
        let directory = TempDir::new().expect("temp dir is created");
        let mailbox = minimal_mailbox(&directory);
        let positions: Vec<usize> = (0..MESSAGES).step_by(2).collect();
        let selected = positions.len();
        // Only the calling thread is counted: plan construction and range taking run here and are
        // deterministic, while batch extraction runs on pool threads whose timing is not. The
        // reader takes `current_num_threads() * 2` batches of ranges ahead (`fill` in
        // owned_reader.rs), so the bound follows that window; the slack covers the reader's fixed
        // overhead (about 60 KB, under 4 batches).
        let window = rayon::current_num_threads().saturating_mul(2);
        let bound_batches = window.saturating_add(WINDOW_SLACK_BATCHES);
        let bound = bound_batches
            .saturating_mul(BATCH_SIZE)
            .saturating_mul(RANGE_BYTES);
        let (peak, rows) = peak_of_first_batch(&mailbox, positions);
        assert_eq!(rows, BATCH_SIZE, "a batch holds batch_size rows");
        assert!(
            peak <= bound,
            "peak {peak} bytes on the calling thread exceeds {bound} bytes ({bound_batches} \
             batches of ranges): it must follow the in-flight window, not the {selected} positions"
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
