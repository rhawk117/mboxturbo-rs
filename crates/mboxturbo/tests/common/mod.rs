//! Deterministic synthetic mbox generator shared by the integration tests and the bench.
//!
//! Message sizes follow a log-normal with a median near 8 KB and a mean near 10 KB; about one
//! message in ten thousand is a 256 KB to 4 MB outlier and about one in a hundred has no `Date:`
//! header. Dates advance with jitter and are written in a handful of zone offsets.

#![expect(
    clippy::redundant_pub_crate,
    reason = "contradicts rustc's unreachable_pub, which is the lint this workspace keeps"
)]

mod synthetic;

pub(crate) use self::synthetic::*;
