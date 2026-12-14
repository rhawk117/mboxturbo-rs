//! Hostile and malformed messages: every accessor must answer without panicking.
#![expect(
    clippy::disallowed_types,
    reason = "tests: proptest's prop_oneof! shares its alternatives through Arc"
)]

mod fragments;

#[cfg(test)]
mod hostile {
    use std::fs;
    use std::hint::black_box;
    use std::iter::successors;
    use std::ops::Range;
    use std::path::Path;

    use mboxturbo::{
        FileSpan, FromLine, HeaderBlock, Mailbox, MboxEntry, MboxMessage, MboxTurboError, MimePart,
        MimePartKind, MimeSection,
    };
    use proptest::collection;
    use proptest::prelude::*;
    use proptest::sample::Index;
    use proptest::strategy::ValueTree as _;
    use proptest::test_runner::TestRunner;
    use rayon::prelude::*;
    use tempfile::TempDir;

    use crate::fragments::hostile_fragments;

    const NESTED: &str = "From a Mon Jan  1 00:00:00 2024\n\
Content-Type: multipart/mixed; boundary=\"one\"\n\
\n\
--one\n\
Content-Type: text/plain\n\
\n\
one\n\
--one\n\
Content-Type: message/rfc822\n\
\n\
Subject: two\n\
Content-Type: multipart/mixed; boundary=\"two\"\n\
\n\
--two\n\
Content-Type: text/plain\n\
\n\
two one\n\
--two\n\
Content-Type: message/rfc822\n\
\n\
Subject: three\n\
Content-Type: multipart/alternative; boundary=\"alt\"\n\
\n\
--alt\n\
Content-Type: text/plain\n\
\n\
plain\n\
--alt\n\
Content-Type: text/html\n\
\n\
<p>html</p>\n\
--alt--\n\
--two--\n\
--one\n\
Content-Type: message/rfc822\n\
Content-Transfer-Encoding: base64\n\
\n\
U3ViamVjdDogZW5jb2RlZApjb250ZW50LXR5cGU6IG11bHRpcGFydC9taXhl\n\
ZDsgYm91bmRhcnk9IlgiCgotLVgKY29udGVudC10eXBlOiB0ZXh0L3BsYWlu\n\
CgplbmNvZGVkIG9uZQotLVgKY29udGVudC10eXBlOiB0ZXh0L3BsYWluCgpl\n\
bmNvZGVkIHR3bwotLVgtLQo=\n\
--one--\n";

    const NESTED_PARTS: usize = 13;
    const LINE_BREAK_OVERHANG: usize = 2;
    const NESTING_LIMIT: usize = 64;
    const MUTATED_SAMPLES: usize = 256;

    #[derive(Clone, Debug)]
    enum Mutation {
        Delete { at: Index, len: u8 },
        DeleteLine(Index),
        DuplicateLine(Index),
        Flip { at: Index, mask: u8 },
        Insert { at: Index, bytes: Vec<u8> },
        Truncate(Index),
    }

    struct Audit<'file> {
        file: &'file [u8],
        message: Range<usize>,
        problems: Vec<String>,
    }

    type RangePair = (Range<usize>, Range<usize>);

    type Property = fn(&MboxMessage<'_>, &[u8]) -> Vec<String>;

    impl<'file> Audit<'file> {
        fn block(&mut self, what: &str, block: &HeaderBlock<'_>) {
            self.check(what, block.span());
            let range = block.span().map(|span| span.range());
            for field in block.fields() {
                self.check("a header field", field.span());
                let inner = field.span().map(|span| span.range());
                self.field_problem(what, inner.zip(range.clone()));
            }
        }

        fn check(&mut self, what: &str, located: Option<FileSpan<'_>>) {
            let Some(span) = located else {
                return;
            };
            let range = span.range();
            if leaves(&range, &self.message, 0) {
                self.problems.push(format!(
                    "{what} {range:?} leaves its message {:?}",
                    self.message
                ));
            }
            if self.file.get(range.clone()) != Some(span.bytes()) {
                self.problems
                    .push(format!("{what} {range:?} holds bytes the file does not"));
            }
        }

        fn embedded(&mut self, part: &MimePart<'_>) {
            let Some(embedded) = part.embedded_message() else {
                return;
            };
            let line = embedded.from_line().and_then(|line| line.span());
            self.check("the from line of an embedded message", line);
            self.block("an embedded header block", &embedded.header_block());
        }

        fn field_contents(&mut self, message: &MboxMessage<'_>) {
            let parts: Vec<MimePart<'_>> = message.mime_parts().collect();
            if let Some(block) = message.header_block() {
                self.problems.extend(field_problems(message, &block));
            }
            let mut lines: Vec<FromLine<'_>> = message.from_line().into_iter().collect();
            for embedded in parts.iter().filter_map(MimePart::embedded_message) {
                lines.extend(embedded.from_line());
                read_fields(&embedded.header_block());
            }
            self.problems.extend(lines.iter().filter_map(line_problem));
        }

        fn field_problem(&mut self, what: &str, ranges: Option<RangePair>) {
            let leaving = ranges.filter(|(field_range, block_range)| {
                leaves(field_range, block_range, LINE_BREAK_OVERHANG)
            });
            if let Some((field_range, block_range)) = leaving {
                self.problems.push(format!(
                    "{what}: the field {field_range:?} leaves its block {block_range:?}"
                ));
            }
        }

        fn message(&mut self, message: &MboxMessage<'_>) {
            self.check("the message", Some(message.span()));
            let line = message.from_line().and_then(|line| line.span());
            self.check("the from line", line);
            if let Some(block) = message.header_block() {
                self.block("the header block", &block);
            }
            self.check("the body", message.body_span());
            for part in message.mime_parts() {
                self.part(&part);
            }
        }

        fn new(message: &MboxMessage<'_>, file: &'file [u8]) -> Self {
            Self {
                file,
                message: message.span().range(),
                problems: Vec::new(),
            }
        }

        fn part(&mut self, part: &MimePart<'_>) {
            let block = part.header_block();
            self.block("a part header block", &block);
            self.check("a part body", part.body_span());
            let header = block.span().map(|span| span.range());
            let body = part.body_span().map(|span| span.range());
            let overlap = header
                .zip(body)
                .filter(|(head, rest)| head.end > rest.start);
            if let Some((head, rest)) = overlap {
                self.problems
                    .push(format!("a part header {head:?} overlaps its body {rest:?}"));
            }
            self.embedded(part);
        }

        fn part_contents(&mut self, message: &MboxMessage<'_>) {
            let parts: Vec<MimePart<'_>> = message.mime_parts().collect();
            for part in &parts {
                self.problems.extend(part_problems(part));
            }
            self.problems.extend(listed_problem(message, &parts));
        }
    }

    fn open(contents: &[u8]) -> (TempDir, Mailbox) {
        let directory =
            tempfile::tempdir().expect("a temporary directory can be created for the fixture mbox");
        let path = directory.path().join("hostile.mbox");
        fs::write(&path, contents).expect("the hostile bytes are written to the fixture mbox");
        let mailbox = open_mailbox(&path)
            .expect("the hostile mbox opens, since malformed messages are not an open error");
        (directory, mailbox)
    }

    fn exercise(message: &MboxMessage<'_>) {
        let _envelope = black_box((message.subject(), message.message_id(), message.date()));
        let _headers = black_box((
            message.header("received"),
            message.header_values("x.trace").count(),
        ));
        let _addresses = black_box(
            message
                .from()
                .chain(message.to())
                .chain(message.cc())
                .count(),
        );
        let _bodies = black_box(message.text_bodies().chain(message.html_bodies()).count());
        for attachment in message.attachments() {
            let _attachment =
                black_box((attachment.data.len(), attachment.content_type().is_some()));
        }
        let _raw = black_box(message.raw());
    }

    fn only_message(mailbox: &Mailbox) -> MboxMessage<'_> {
        mailbox
            .message(0)
            .expect("the fixture mbox holds a message at position 0")
    }

    #[test]
    fn a_received_header_whose_folded_line_is_blank_still_parses() {
        for contents in [
            &b"From a\nSubject: s\nReceived:\n\t"[..],
            b"From a\nSubject: s\nReceived: from x;\n\t",
        ] {
            let (_directory, mailbox) = open(contents);
            let message = only_message(&mailbox);
            assert_eq!(
                message.subject(),
                Some("s"),
                "mail-parser 0.11.2 panicked here"
            );
            exercise(&message);
        }
    }

    #[test]
    fn a_nested_message_without_headers_is_one_attachment_holding_its_body() {
        let (_directory, mailbox) =
            open(b"From a\nContent-Type: message/rfc822\n\nno headers here\n");
        let message = only_message(&mailbox);
        exercise(&message);
        let attachments: Vec<Vec<u8>> = message
            .attachments()
            .map(|attachment| attachment.data.to_vec())
            .collect();
        assert_eq!(
            attachments,
            [b"no headers here
"
            .to_vec()],
            "the header-less nested message is one attachment holding its body bytes"
        );
    }

    #[test]
    fn zones_past_twelve_hours_keep_their_offset_and_instant() {
        let (_directory, mailbox) =
            open(b"From a\nDate: Mon, 01 Jan 2024 12:00:00 +1300 (NZDT)\nSubject: s\n\nbody\n");
        let message = only_message(&mailbox);
        assert_eq!(
            message
                .date()
                .map(|stamp| (stamp.unix_seconds, stamp.offset_minutes)),
            Some((1_704_063_600_i64, 780_i32)),
            "12:00 at +1300 is 23:00 UTC the day before"
        );
    }

    #[test]
    fn header_names_with_dots_are_found() {
        let (_directory, mailbox) = open(b"From a\nX.Trace: route\nSubject: s\n\nbody\n");
        let message = only_message(&mailbox);
        assert_eq!(
            message.header("x.trace").as_deref(),
            Some("route"),
            "a header name containing a dot is matched case-insensitively"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        #[test]
        fn every_accessor_answers_on_any_input(contents in hostile_fragments()) {
            let (_directory, mailbox) = open(&contents);
            for position in 0..mailbox.len() {
                let message = mailbox.message(position).expect("a position below len() is indexed");
                exercise(&message);
                let before = message.subject().map(str::to_owned);
                let parsed = message.parse();
                prop_assert_eq!(
                    message.subject(),
                    before.as_deref(),
                    "a full parse leaves the subject unchanged (parse() is true if a MIME part was \
                     found, false if none was found or a parser panic was contained: {})",
                    parsed
                );
            }
        }

        #[test]
        fn entries_made_in_parallel_flag_exactly_the_unparsed_positions(
            contents in hostile_fragments()
        ) {
            let (_directory, mailbox) = open(&contents);
            let entries: Vec<MboxEntry> = (0..mailbox.len())
                .into_par_iter()
                .map(|position| {
                    mailbox
                        .message(position)
                        .expect("a position below len() is indexed")
                        .to_entry()
                })
                .collect();
            let positions: Vec<usize> = entries.iter().map(MboxEntry::position).collect();
            prop_assert_eq!(
                positions,
                (0..mailbox.len()).collect::<Vec<_>>(),
                "entries come back in position order"
            );
            let unparsed: Vec<usize> = entries
                .iter()
                .filter(|entry| !entry.body().is_parsed())
                .map(MboxEntry::position)
                .collect();
            let failed: Vec<usize> = (0..mailbox.len())
                .filter(|&position| {
                    !mailbox
                        .message(position)
                        .expect("a position below len() is indexed")
                        .parse()
                })
                .collect();
            prop_assert_eq!(
                unparsed,
                failed,
                "the unparsed entries are exactly the messages whose parse is false"
            );
        }
    }

    #[test]
    fn a_bare_separator_line_makes_an_unparsed_entry() {
        let (_directory, mailbox) = open(b"From a\nSubject: s\n\nbody\nFrom b\n");
        let parsed: Vec<bool> = (0..mailbox.len())
            .map(|position| {
                mailbox
                    .message(position)
                    .expect("a position below len() is indexed")
                    .to_entry()
                    .body()
                    .is_parsed()
            })
            .collect();
        assert_eq!(
            parsed,
            [true, false],
            "a headed message parses and a bare separator line does not, so the flag is not vacuous"
        );
    }

    fn nested_mail(line_break: &str) -> Vec<u8> {
        NESTED.replace('\n', line_break).into_bytes()
    }

    fn line_around(mail: &[u8], at: Index) -> Range<usize> {
        let inside = at.index(mail.len());
        let start = mail[..inside]
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |found| found.saturating_add(1));
        let end = mail[inside..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(mail.len(), |found| {
                inside.saturating_add(found).saturating_add(1)
            });
        start..end
    }

    fn mutate(mail: &mut Vec<u8>, mutation: &Mutation) {
        if mail.is_empty() {
            return;
        }
        match mutation {
            Mutation::Flip { at, mask } => {
                let position = at.index(mail.len());
                mail[position] ^= (*mask).max(1);
            },
            Mutation::Delete { at, len } => {
                let start = at.index(mail.len());
                let end = start.saturating_add(usize::from(*len)).min(mail.len());
                drop(mail.drain(start..end));
            },
            Mutation::Insert { at, bytes } => {
                let start = at.index(mail.len().saturating_add(1));
                drop(mail.splice(start..start, bytes.iter().copied()));
            },
            Mutation::DuplicateLine(at) => {
                let line = line_around(mail, *at);
                let copy = mail[line.clone()].to_vec();
                drop(mail.splice(line.end..line.end, copy));
            },
            Mutation::DeleteLine(at) => {
                let line = line_around(mail, *at);
                drop(mail.drain(line));
            },
            Mutation::Truncate(at) => mail.truncate(at.index(mail.len())),
        }
    }

    fn mutation() -> impl Strategy<Value = Mutation> {
        let inserted = prop_oneof![
            Just(b"--one\n".to_vec()),
            Just(b"--two--\n".to_vec()),
            Just(b"Content-Type: message/rfc822\n".to_vec()),
            Just(b"Content-Transfer-Encoding: base64\n".to_vec()),
            Just(b">From x\n".to_vec()),
            Just(b"From b Mon Jan  1 00:00:00 2024\n".to_vec()),
            Just(b"\r\n".to_vec()),
            Just(b"\n".to_vec()),
            collection::vec(any::<u8>(), 1..8),
        ];
        prop_oneof![
            (any::<Index>(), any::<u8>()).prop_map(|(at, mask)| Mutation::Flip { at, mask }),
            (any::<Index>(), 1..64_u8).prop_map(|(at, len)| Mutation::Delete { at, len }),
            (any::<Index>(), inserted).prop_map(|(at, bytes)| Mutation::Insert { at, bytes }),
            any::<Index>().prop_map(Mutation::DuplicateLine),
            any::<Index>().prop_map(Mutation::DeleteLine),
            any::<Index>().prop_map(Mutation::Truncate),
        ]
    }

    fn mutated_mail() -> impl Strategy<Value = Vec<u8>> {
        let breaks = prop_oneof![Just("\n"), Just("\r\n")];
        (breaks, collection::vec(mutation(), 1..4)).prop_map(|(line_break, mutations)| {
            let mut mail = nested_mail(line_break);
            for mutation in &mutations {
                mutate(&mut mail, mutation);
            }
            mail
        })
    }

    fn leaves(inner: &Range<usize>, outer: &Range<usize>, slack: usize) -> bool {
        inner.start < outer.start || inner.end > outer.end.saturating_add(slack)
    }

    fn rfc822_levels(levels: usize) -> Vec<u8> {
        let mut mail = b"From a Mon Jan  1 00:00:00 2024\n".to_vec();
        for _level in 0..levels {
            mail.extend_from_slice(b"Content-Type: message/rfc822\n\n");
        }
        mail.extend_from_slice(b"Subject: deepest\n\nbody\n");
        mail
    }

    fn span_problems(message: &MboxMessage<'_>, file: &[u8]) -> Vec<String> {
        let mut audit = Audit::new(message, file);
        audit.message(message);
        audit.problems
    }

    fn part_content_problems(message: &MboxMessage<'_>, file: &[u8]) -> Vec<String> {
        let mut audit = Audit::new(message, file);
        audit.part_contents(message);
        audit.problems
    }

    fn field_content_problems(message: &MboxMessage<'_>, file: &[u8]) -> Vec<String> {
        let mut audit = Audit::new(message, file);
        audit.field_contents(message);
        audit.problems
    }

    fn read_fields(block: &HeaderBlock<'_>) {
        for field in block.fields() {
            let _field = black_box((field.name(), field.value()));
        }
    }

    fn inside_message(part: &MimePart<'_>) -> bool {
        successors(part.parent(), MimePart::parent)
            .any(|ancestor| ancestor.kind() == MimePartKind::Message)
    }

    fn part_problems(part: &MimePart<'_>) -> Vec<String> {
        let mut problems = Vec::new();
        let textual = matches!(part.kind(), MimePartKind::Text | MimePartKind::Html);
        if part.text().is_some() != textual {
            problems.push("text() is Some for exactly the text and HTML parts".to_owned());
        }
        let not_listed = part.is_attachment()
            || matches!(
                part.kind(),
                MimePartKind::Multipart | MimePartKind::Text | MimePartKind::Html
            );
        if part.in_inline_parts() && not_listed {
            problems.push("an inline part is an attachment, a multipart, text or HTML".to_owned());
        }
        let _views = black_box((
            part.data().len(),
            part.filename(),
            part.content_id(),
            part.disposition().is_some(),
            (part.media_type(), part.media_subtype()),
        ));
        problems
    }

    fn listed_problem(message: &MboxMessage<'_>, parts: &[MimePart<'_>]) -> Option<String> {
        let listed: Vec<_> = parts
            .iter()
            .filter(|part| part.is_attachment() && !inside_message(part))
            .map(|part| {
                let (data, name) = (part.data(), part.filename());
                (data, name, part.media_subtype(), part.media_type())
            })
            .collect();
        let attachments: Vec<_> = message
            .attachments()
            .map(|found| {
                (
                    found.data,
                    found.filename,
                    found.media_subtype,
                    found.media_type,
                )
            })
            .collect();
        (listed != attachments)
            .then(|| "the is_attachment parts differ from attachments()".to_owned())
    }

    fn field_problems(message: &MboxMessage<'_>, block: &HeaderBlock<'_>) -> Vec<String> {
        let mut problems = Vec::new();
        for field in block.fields() {
            let name = field.name();
            let found: Vec<_> = block.get_all(&name).map(|each| each.value()).collect();
            let wanted: Vec<_> = message.header_values(&name).collect();
            if found != wanted {
                problems.push(format!("get_all({name:?}) differs from header_values"));
            }
            if block.get(&name).map(|first| first.value()).as_ref() != found.first() {
                problems.push(format!("get({name:?}) is not the first of get_all"));
            }
        }
        problems
    }

    fn line_problem(line: &FromLine<'_>) -> Option<String> {
        let _sender = black_box(line.sender());
        let date = line.date()?;
        (date.is_empty() || date.trim_ascii() != date)
            .then(|| format!("the from line date {date:?} is empty or untrimmed"))
    }

    fn duplicate_problems(parts: &[MimePart<'_>]) -> Vec<String> {
        parts
            .iter()
            .enumerate()
            .filter(|(index, part)| parts[..*index].contains(part))
            .map(|(index, _)| format!("the part at walk position {index} appears twice"))
            .collect()
    }

    fn child_problem(
        parts: &[MimePart<'_>],
        parent: &MimePart<'_>,
        child: &MimePart<'_>,
    ) -> Option<String> {
        if child.parent().as_ref() != Some(parent) {
            return Some("a child names another part as its parent".to_owned());
        }
        (!parts.contains(child)).then(|| "a child is missing from the walk".to_owned())
    }

    fn family_problems(parts: &[MimePart<'_>]) -> Vec<String> {
        let root = parts.first().filter(|root| root.parent().is_some());
        let rootless = root.map(|_| "the root part has a parent".to_owned());
        let children = parts.iter().flat_map(|parent| {
            parent
                .children()
                .filter_map(|child| child_problem(parts, parent, &child))
        });
        rootless.into_iter().chain(children).collect()
    }

    fn section_problem(message: &MboxMessage<'_>, part: &MimePart<'_>) -> Option<String> {
        let rooted = part.kind() == MimePartKind::Multipart
            && part
                .parent()
                .is_none_or(|parent| parent.kind() == MimePartKind::Message);
        let Some(section) = part.section() else {
            return (!rooted).then(|| {
                "a part has no section number but is not a message root multipart".to_owned()
            });
        };
        if rooted {
            return Some(format!("the message root multipart has section {section}"));
        }
        if section.to_string().parse::<MimeSection>().as_ref() != Ok(&section) {
            return Some(format!("section {section} does not parse back"));
        }
        let found = message.mime_part(&section);
        (found.as_ref() != Some(part))
            .then(|| format!("section {section} does not find its part again"))
    }

    fn embedded_problem(parts: &[MimePart<'_>], part: &MimePart<'_>) -> Vec<String> {
        let embedded = part.embedded_message();
        let mut problems = Vec::new();
        if embedded.is_some() != (part.kind() == MimePartKind::Message) {
            problems.push("embedded_message() disagrees with kind()".to_owned());
        }
        for inner in embedded.into_iter().flat_map(|found| found.mime_parts()) {
            if !parts.contains(&inner) {
                problems.push("an embedded part is missing from the walk".to_owned());
            }
        }
        problems
    }

    fn tree_problems(message: &MboxMessage<'_>, _file: &[u8]) -> Vec<String> {
        let parts: Vec<MimePart<'_>> = message.mime_parts().collect();
        let mut problems = duplicate_problems(&parts);
        problems.extend(family_problems(&parts));
        for part in &parts {
            problems.extend(section_problem(message, part));
            problems.extend(embedded_problem(&parts, part));
        }
        problems
    }

    fn unparsed_problems(message: &MboxMessage<'_>, _file: &[u8]) -> Vec<String> {
        if message.parse() {
            return Vec::new();
        }
        let mut problems = Vec::new();
        if message.mime_parts().next().is_some() {
            problems.push("an unparsed message has parts".to_owned());
        }
        for text in ["1", "1.1", "2"] {
            let section: MimeSection = text.parse().expect("the section text is well formed");
            if message.mime_part(&section).is_some() {
                problems.push(format!("an unparsed message finds section {text}"));
            }
        }
        problems
    }

    fn hold(contents: &[u8], property: Property) -> Result<(), TestCaseError> {
        let (_directory, mailbox) = open(contents);
        for message in mailbox.messages() {
            let problems = property(&message, contents);
            prop_assert!(
                problems.is_empty(),
                "message {} breaks the contract: {:?}",
                message.position(),
                problems
            );
        }
        Ok(())
    }

    fn part_count(contents: &[u8]) -> usize {
        let (_directory, mailbox) = open(contents);
        mailbox
            .messages()
            .map(|message| message.mime_parts().count())
            .max()
            .unwrap_or(0)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        #[test]
        fn spans_stay_inside_their_message_on_arbitrary_mail(contents in hostile_fragments()) {
            hold(&contents, span_problems)?;
        }

        #[test]
        fn spans_stay_inside_their_message_on_mutated_mail(contents in mutated_mail()) {
            hold(&contents, span_problems)?;
        }

        #[test]
        fn the_part_contents_keep_their_contracts_on_arbitrary_mail(
            contents in hostile_fragments()
        ) {
            hold(&contents, part_content_problems)?;
        }

        #[test]
        fn the_part_contents_keep_their_contracts_on_mutated_mail(contents in mutated_mail()) {
            hold(&contents, part_content_problems)?;
        }

        #[test]
        fn the_header_fields_and_from_lines_keep_their_contracts_on_arbitrary_mail(
            contents in hostile_fragments()
        ) {
            hold(&contents, field_content_problems)?;
        }

        #[test]
        fn the_header_fields_and_from_lines_keep_their_contracts_on_mutated_mail(
            contents in mutated_mail()
        ) {
            hold(&contents, field_content_problems)?;
        }

        #[test]
        fn the_part_tree_is_consistent_on_arbitrary_mail(contents in hostile_fragments()) {
            hold(&contents, tree_problems)?;
        }

        #[test]
        fn the_part_tree_is_consistent_on_mutated_mail(contents in mutated_mail()) {
            hold(&contents, tree_problems)?;
        }

        #[test]
        fn an_unparsed_message_has_no_parts_on_arbitrary_mail(contents in hostile_fragments()) {
            hold(&contents, unparsed_problems)?;
        }

        #[test]
        fn an_unparsed_message_has_no_parts_on_mutated_mail(contents in mutated_mail()) {
            hold(&contents, unparsed_problems)?;
        }
    }

    #[test]
    fn the_unmutated_nested_mail_has_every_part_and_passes_every_audit() {
        for line_break in ["\n", "\r\n"] {
            let contents = nested_mail(line_break);
            assert_eq!(
                part_count(&contents),
                NESTED_PARTS,
                "the nested mail holds its parts with the line break {line_break:?}"
            );
            for property in [
                span_problems,
                part_content_problems,
                field_content_problems,
                tree_problems,
                unparsed_problems,
            ] {
                let (_directory, mailbox) = open(&contents);
                let problems = property(&only_message(&mailbox), &contents);
                assert!(
                    problems.is_empty(),
                    "the intact mail is clean: {problems:?}"
                );
            }
        }
    }

    #[test]
    fn the_span_audit_reports_a_file_that_differs_from_the_mailbox() {
        let contents = nested_mail("\n");
        let (_directory, mailbox) = open(&contents);
        let other = vec![b'x'; contents.len()];
        assert!(
            !span_problems(&only_message(&mailbox), &other).is_empty(),
            "the audit compares each span with the file bytes, so a different file is reported"
        );
    }

    #[test]
    fn most_mutated_mails_still_reach_a_deep_tree() {
        let mut runner = TestRunner::deterministic();
        let strategy = mutated_mail();
        let deep = (0..MUTATED_SAMPLES)
            .filter(|_| {
                let tree = strategy
                    .new_tree(&mut runner)
                    .expect("the strategy produces a mutated mail");
                part_count(&tree.current()) * 2 > NESTED_PARTS
            })
            .count();
        assert!(
            deep * 2 > MUTATED_SAMPLES,
            "{deep} of {MUTATED_SAMPLES} mutated mails kept more than half of the parts"
        );
    }

    #[test]
    fn a_bare_separator_line_has_no_parts_and_finds_no_section() {
        let (_directory, mailbox) = open(b"From a\nSubject: s\n\nbody\nFrom b\n");
        let bare = mailbox
            .message(1)
            .expect("the second message is the bare line");
        let first: MimeSection = "1".parse().expect("1 is a section");
        assert!(
            !bare.parse() && bare.mime_parts().next().is_none() && bare.mime_part(&first).is_none(),
            "a message the parser rejects has no parts and no section"
        );
        assert!(
            only_message(&mailbox).mime_part(&first).is_some(),
            "the headed message does have section 1, so the empty tree above is not vacuous"
        );
    }

    #[test]
    fn a_message_part_past_the_nesting_limit_reports_its_content_type_and_has_no_children() {
        let (_directory, mailbox) = open(&rfc822_levels(NESTING_LIMIT + 6));
        let message = only_message(&mailbox);
        let entered = message
            .mime_parts()
            .filter(|part| part.kind() == MimePartKind::Message)
            .count();
        let refused: Vec<MimePart<'_>> = message
            .mime_parts()
            .filter(|part| part.media_subtype() == Some("rfc822"))
            .filter(|part| part.kind() != MimePartKind::Message)
            .collect();
        assert_eq!(
            entered,
            NESTING_LIMIT - 1,
            "the outermost message and 63 embedded ones make the 64 levels the parser enters"
        );
        assert_eq!(
            refused.len(),
            1,
            "exactly the first rfc822 part past the limit is not entered"
        );
        assert_eq!(
            refused[0].kind(),
            MimePartKind::Binary,
            "a part the parser did not enter reports Binary, not Message"
        );
        assert!(
            refused[0].children().next().is_none() && refused[0].embedded_message().is_none(),
            "the part past the limit has no children and no embedded message"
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
