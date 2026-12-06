use std::ops::Range;

use memmap2::Mmap;

#[cfg(unix)]
#[expect(
    clippy::disallowed_methods,
    reason = "read-ahead is advisory, so a refused request only costs speed and the later reads \
              of the mapping are unaffected"
)]
pub(crate) fn read_ahead(map: &Mmap, span: Range<usize>) {
    map.advise_range(memmap2::Advice::WillNeed, span.start, span.len())
        .unwrap_or_default();
}

#[cfg(not(unix))]
pub(crate) const fn read_ahead(_map: &Mmap, _span: Range<usize>) {}

#[cfg(unix)]
#[expect(
    clippy::disallowed_methods,
    reason = "the advice is advisory, so a refused request only costs speed and the later reads \
              of the mapping are unaffected"
)]
pub(crate) fn sequential(map: &Mmap) {
    map.advise(memmap2::Advice::Sequential).unwrap_or_default();
}

#[cfg(not(unix))]
pub(crate) const fn sequential(_map: &Mmap) {}

#[cfg(unix)]
#[expect(
    clippy::disallowed_methods,
    reason = "the advice is advisory, so a refused request only costs speed and the later reads \
              of the mapping are unaffected"
)]
pub(crate) fn normal(map: &Mmap) {
    map.advise(memmap2::Advice::Normal).unwrap_or_default();
}

#[cfg(not(unix))]
pub(crate) const fn normal(_map: &Mmap) {}
