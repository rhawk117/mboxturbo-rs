const _: () = assert!(usize::BITS <= u64::BITS, "byte offsets are stored as u64");

#[expect(
    clippy::disallowed_methods,
    reason = "the const assert on usize::BITS <= u64::BITS makes this conversion infallible"
)]
pub(crate) fn widen(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

#[expect(
    clippy::disallowed_methods,
    reason = "None is the answer: callers map it to Corruption::MailboxTooLarge or \
              Corruption::Bounds, it is not swallowed"
)]
pub(crate) fn narrow(value: u64) -> Option<usize> {
    usize::try_from(value).ok()
}
