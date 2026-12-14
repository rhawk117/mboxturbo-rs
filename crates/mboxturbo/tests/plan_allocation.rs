//! Selecting scattered positions builds ranges one batch at a time, so the memory a selection
//! costs follows the batch size and not the number of positions (OWN-08). Borrowed export
//! schedules its ranges the same way, so its temporary memory follows the in-flight window at
//! every pool size, not the selection size.
#![expect(
    clippy::disallowed_types,
    reason = "tests: fixtures hand Arc handles to the owned reader and build Arrow schemas"
)]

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
        use std::sync::atomic::{AtomicIsize, Ordering};

        thread_local! {
            pub(super) static CURRENT: Cell<usize> = const { Cell::new(0) };
            pub(super) static PEAK: Cell<usize> = const { Cell::new(0) };
            static ENROLLED: Cell<Option<&'static Meter>> = const { Cell::new(None) };
        }

        #[global_allocator]
        static ALLOCATOR: Counting = Counting;

        #[derive(Debug)]
        struct Counting;

        // Counts every thread enrolled in it, because a run plans on the caller but spawns its
        // jobs on pool workers, and a caller inside `install` may run stolen jobs itself. A block
        // freed on an enrolled thread lowers the count wherever it was allocated, so the count
        // is signed: input built before the run and dropped during it takes the count below its
        // start, never above.
        #[derive(Debug, Default)]
        pub(super) struct Meter {
            current: AtomicIsize,
            peak: AtomicIsize,
        }

        impl Meter {
            fn add(&self, delta: isize) {
                let now = self
                    .current
                    .fetch_add(delta, Ordering::SeqCst)
                    .saturating_add(delta);
                let _previous = self.peak.fetch_max(now, Ordering::SeqCst);
            }

            pub(super) fn enrol(&'static self) {
                ENROLLED.set(Some(self));
            }

            pub(super) fn peak_above(&self, baseline: isize) -> usize {
                self.peak
                    .load(Ordering::SeqCst)
                    .saturating_sub(baseline)
                    .max(0)
                    .unsigned_abs()
            }

            pub(super) fn restart(&self) -> isize {
                let now = self.current.load(Ordering::SeqCst);
                self.peak.store(now, Ordering::SeqCst);
                now
            }
        }

        #[expect(
            unsafe_code,
            reason = "a counting allocator must implement the unsafe GlobalAlloc trait"
        )]
        // SAFETY: every method forwards to `System` with the caller's own arguments and only adds
        // bookkeeping on const-initialised thread-local `Cell`s and the atomics of a `Meter`,
        // which never allocate or touch the memory the caller handed over, so `System`'s
        // contract carries over unchanged.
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
            metered(bytes.cast_signed());
        }

        fn metered(delta: isize) {
            #[expect(
                clippy::disallowed_methods,
                reason = "a tearing-down thread has no meter left to charge"
            )]
            let enrolled = ENROLLED.try_with(Cell::get).ok().flatten();
            if let Some(meter) = enrolled {
                meter.add(delta);
            }
        }

        fn shrink(bytes: usize) {
            let _unreachable_in_teardown =
                CURRENT.try_with(|current| current.set(current.get().saturating_sub(bytes)));
            metered(0_isize.saturating_sub(bytes.cast_signed()));
        }
    }

    use std::fmt::Write as _;
    use std::path::Path;
    use std::sync::Arc;
    use std::{fs, io};

    use mboxturbo::{
        Column, CsvExporter, Destination, Export, FormulaEscaping, Mailbox, MboxTurboError,
        OwnedRecordBatchReader, Pipeline, Selection,
    };
    use rayon::{ThreadPool, ThreadPoolBuilder};
    use tempfile::TempDir;

    use self::counting::{CURRENT, Meter, PEAK};

    const MESSAGES: usize = 2_000_000;
    const BATCH_SIZE: usize = 1_000;
    const WINDOW_SLACK_BATCHES: usize = 8;
    const RANGE_BYTES: usize = 16;
    // 76 base64 characters a line decode to 57 bytes.
    const LARGE_PART_LINES: usize = 55_000;
    const LARGE_PART_DECODED: usize = LARGE_PART_LINES * 57;
    // A third of one decoded part: far above the column overhead, far below a decode.
    const LAZY_PEAK_LIMIT: usize = 1 << 20;
    const THREAD_COUNTS: [usize; 2] = [1, 4];
    // The smaller is twice the largest window (4 threads, 8 batches of 1000), the larger 50 times.
    const EXPORT_SIZES: [usize; 2] = [16_000, 400_000];
    // A batch job holds its ranges (16 bytes a row), its position column (8), and the CSV text
    // the exporter encodes for it (up to 16 with the Vec's doubling).
    const EXPORT_BUDGET: Budget = Budget {
        chunk: BATCH_SIZE,
        per_range: 40,
        slack: 256 * 1024,
    };

    // What a run may hold beyond its input and output: `2 * threads` chunks in flight, each of
    // `chunk` ranges at `per_range` bytes, plus `slack` for the fixed overhead of one run (the
    // prefetch peek of one more chunk, the scope's jobs and channels, the exporter's header).
    #[derive(Debug, Clone, Copy)]
    struct Budget {
        chunk: usize,
        per_range: usize,
        slack: usize,
    }

    impl Budget {
        fn bytes(self, threads: usize) -> usize {
            threads
                .saturating_mul(2)
                .saturating_mul(self.chunk)
                .saturating_mul(self.per_range)
                .saturating_add(self.slack)
        }
    }

    #[derive(Debug, Clone, Copy)]
    struct Sample {
        peak: usize,
        selected: usize,
        threads: usize,
    }

    impl Sample {
        fn assert_within(self) {
            let Self {
                peak,
                selected,
                threads,
            } = self;
            let bound = EXPORT_BUDGET.bytes(threads);
            assert!(
                peak <= bound,
                "exporting of {selected} positions on {threads} threads peaked at {peak} temporary \
                 bytes, over the {bound} bytes the in-flight window allows: temporary memory must \
                 follow the window, not the selection"
            );
        }
    }

    // A pool whose every worker is enrolled in its own meter, so the caller's part of a run
    // (planning, range taking, delivery) and the jobs it spawns are counted together, whichever
    // worker runs them, and allocations by other tests' threads are not.
    struct MeteredPool {
        meter: &'static Meter,
        pool: ThreadPool,
    }

    impl MeteredPool {
        fn new(threads: usize) -> Self {
            #[expect(
                clippy::disallowed_methods,
                reason = "the start handler needs a 'static meter; the test process ends soon"
            )]
            let meter: &'static Meter = Box::leak(Box::default());
            let pool = ThreadPoolBuilder::new()
                .num_threads(threads)
                .start_handler(move |_index| meter.enrol())
                .build()
                .expect("the metered test pool builds");
            Self { meter, pool }
        }

        // Runs `work` inside the pool and returns its result with the peak of temporary bytes
        // during it. Anything `work` captures is built before the baseline is read, and the
        // peak is read before the result is dropped.
        fn peak_of<Out, Work>(&self, work: Work) -> (Out, usize)
        where
            Out: Send,
            Work: FnOnce() -> Out + Send,
        {
            let baseline = self.meter.restart();
            let out = self.pool.install(work);
            (out, self.meter.peak_above(baseline))
        }
    }

    // Every pool size paired with every selection size, as (threads, selected).
    fn cases() -> impl Iterator<Item = (usize, usize)> {
        THREAD_COUNTS.into_iter().flat_map(|threads| {
            EXPORT_SIZES
                .into_iter()
                .map(move |selected| (threads, selected))
        })
    }

    fn scattered(selected: usize) -> Vec<usize> {
        (0..MESSAGES).step_by(2).take(selected).collect()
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
        let baseline = CURRENT.get();
        PEAK.set(baseline);
        let mut reader = OwnedRecordBatchReader::new(
            Arc::clone(mailbox),
            Arc::clone(&pipeline),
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

    #[test]
    fn exporting_scattered_positions_allocates_per_batch_not_per_position() {
        let directory = TempDir::new().expect("temp dir is created");
        let mailbox = minimal_mailbox(&directory);
        let pipeline = Pipeline::new(vec![Column::Position], BATCH_SIZE);
        for (threads, selected) in cases() {
            let metered = MeteredPool::new(threads);
            // The CSV goes to a sink that keeps nothing, so the peak holds no output; the
            // selection and the export are input, built before the baseline.
            let destination = Destination::Stream(Box::new(io::sink()));
            let export = Export::new(&mailbox, &pipeline, destination)
                .selection(Selection::Positions(scattered(selected)));
            let (summary, peak) = metered.peak_of(|| {
                export
                    .commit(&mut CsvExporter::new(FormulaEscaping::Off))
                    .expect("the export to a sink succeeds")
            });
            assert_eq!(
                summary.messages,
                u64::try_from(selected).expect("the selection size fits in u64"),
                "every selected message is written"
            );
            let sample = Sample {
                peak,
                selected,
                threads,
            };
            sample.assert_within();
        }
    }

    // Two parts of about 3 MB decoded each, one attachment and one inline image.
    fn large_parts_mailbox(directory: &TempDir) -> Arc<Mailbox> {
        let line = "QUFB".repeat(19);
        let mut body =
            String::with_capacity(LARGE_PART_LINES.saturating_mul(line.len().saturating_add(1)));
        for _ in 0..LARGE_PART_LINES {
            writeln!(body, "{line}").expect("writing to a String cannot fail");
        }
        let text = format!(
            "From a@example.com Mon Jan  1 00:00:00 2024\n\
             Content-Type: multipart/mixed; boundary=\"B\"\n\n\
             --B\nContent-Type: application/pdf\nContent-Transfer-Encoding: base64\n\
             Content-Disposition: attachment; filename=\"a.pdf\"\n\n{body}\
             --B\nContent-Type: image/png\nContent-ID: <pic@example.com>\n\
             Content-Transfer-Encoding: base64\n\
             Content-Disposition: inline; filename=\"p.png\"\n\n{body}--B--\n"
        );
        let path = directory.path().join("large-parts.mbox");
        fs::write(&path, text).expect("fixture mbox is written");
        Arc::new(open_mailbox(&path).expect("fixture mbox opens"))
    }

    fn peak_of_extracting(
        metered: &MeteredPool,
        mailbox: &Arc<Mailbox>,
        columns: Vec<Column>,
    ) -> usize {
        let pipeline = Arc::new(Pipeline::new(columns, BATCH_SIZE));
        let shared = Arc::clone(mailbox);
        let (rows, peak) = metered.peak_of(move || {
            let mut reader =
                OwnedRecordBatchReader::new(shared, pipeline, Selection::Positions(vec![0]))
                    .expect("position 0 is inside the mailbox");
            reader
                .next()
                .expect("the selection has a first batch")
                .expect("the first batch extracts")
                .num_rows()
        });
        assert_eq!(rows, 1, "the fixture holds one message");
        peak
    }

    #[test]
    fn part_name_and_type_columns_do_not_decode_part_bytes() {
        let directory = TempDir::new().expect("temp dir is created");
        let mailbox = large_parts_mailbox(&directory);
        let metered = MeteredPool::new(1);
        let decoded = peak_of_extracting(
            &metered,
            &mailbox,
            vec![Column::Attachments, Column::InlineParts],
        );
        assert!(
            decoded >= LARGE_PART_DECODED,
            "the whole-part columns peaked at {decoded} bytes, under the {LARGE_PART_DECODED} \
             decoded bytes of one part: the meter must see a decode for this test to mean anything"
        );
        let lazy = peak_of_extracting(
            &metered,
            &mailbox,
            vec![
                Column::AttachmentNames,
                Column::AttachmentTypes,
                Column::InlinePartNames,
                Column::InlinePartTypes,
            ],
        );
        assert!(
            lazy < LAZY_PEAK_LIMIT,
            "the name and type columns peaked at {lazy} bytes, near the {LARGE_PART_DECODED} \
             decoded bytes of one part: they must not decode part bytes (plan invariant I6)"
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
