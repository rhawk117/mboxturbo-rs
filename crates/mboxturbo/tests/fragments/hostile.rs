//! Hostile byte fragments shared by the integration tests.

#![expect(
    clippy::redundant_pub_crate,
    reason = "contradicts rustc's unreachable_pub, which is the lint this workspace keeps"
)]

use proptest::collection;
use proptest::prelude::*;

pub(crate) fn hostile_fragments() -> impl Strategy<Value = Vec<u8>> {
    let fragment = prop_oneof![
        Just(b"From a@example.com Mon Jan  1 00:00:00 2024\n".to_vec()),
        Just(b"Received:\n\t".to_vec()),
        Just(b"Received: from x;\n\t".to_vec()),
        Just(b"Received: from a by b; Mon, 1 Jan 2024 00:00:00 +0000\n".to_vec()),
        Just(b"Content-Type: message/rfc822\n".to_vec()),
        Just(b"Content-Type: multipart/mixed; boundary=\"B\"\n".to_vec()),
        Just(b"Content-Transfer-Encoding: base64\n".to_vec()),
        Just(b"Content-Disposition: attachment; filename=\"a.bin\"\n".to_vec()),
        Just(b"--B\n".to_vec()),
        Just(b"--B--\n".to_vec()),
        Just(b"Subject: =?utf-8?b?Y2Fmw6k=?=\n".to_vec()),
        Just(b"Date: Mon, 01 Jan 2024 12:00:00 +1400\n".to_vec()),
        Just(b"From: \"A\" <a@example.com>, group: b@x, c@y;\n".to_vec()),
        Just(b"X.Trace: route\n".to_vec()),
        Just(b"\n".to_vec()),
        Just(b"\t".to_vec()),
        Just(b"AAEC\n".to_vec()),
        collection::vec(any::<u8>(), 0..12),
    ];
    collection::vec(fragment, 0..32).prop_map(|parts| parts.concat())
}
