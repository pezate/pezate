// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use super::frame::{self, FrameError};
use super::*;

const HASH: &str = "sha256:5f2c0d1e9a8b7c6d5e4f30211203f4e5d6c7b8a99a8b7c6d5e4f3021120304ff";
const ID: &str = "0123456789abcdef0123456789abcdef";

fn approval() -> CheckValue {
    CheckValue::approval(HASH, ID).unwrap()
}

fn rows() -> Vec<Row> {
    vec![
        Row::shown("Protection level: Protect-2").unwrap(),
        Row::shown("").unwrap(),
        Row::shown("  1. upgrade libexample1 1.0-1 -> 1.0-2").unwrap(),
        Row::ai("This update fixes a parser bug.").unwrap(),
        Row::value(
            "plan_hash {plan_hash} approval_id {approval_id}",
            &[("plan_hash", HASH), ("approval_id", ID)],
        )
        .unwrap(),
    ]
}

fn review() -> Review {
    Review::new(QuestionKind::ApproveStage1, approval(), rows()).unwrap()
}

fn setup_review() -> Review {
    let rows = vec![
        Row::fixed("These files will be written:").unwrap(),
        Row::value("File: {path}", &[("path", "/etc/pezate/pezate.toml")]).unwrap(),
        Row::data("+[host]").unwrap(),
        Row::ai("I chose Protect-2 because snapper is set up.").unwrap(),
    ];
    Review::new(QuestionKind::SetupWrite, CheckValue::setup([7; 32]), rows).unwrap()
}

// ---- rows ----

#[test]
fn a_row_with_an_unsafe_character_is_refused_not_escaped() {
    for bad in [
        "a\u{1b}[31mred",
        "two\nlines",
        "tab\there",
        "bidi\u{202e}txt",
        "zero\u{200b}width",
        "del\u{7f}",
        "c1\u{9b}",
        "sep\u{2028}",
    ] {
        assert_eq!(Row::shown(bad), Err(Refused::UnsafeCharacter), "{bad:?}");
        assert_eq!(Row::fixed(bad), Err(Refused::UnsafeCharacter), "{bad:?}");
        assert_eq!(Row::data(bad), Err(Refused::UnsafeCharacter), "{bad:?}");
        assert_eq!(Row::ai(bad), Err(Refused::UnsafeCharacter), "{bad:?}");
        assert_eq!(
            Row::value(bad, &[]),
            Err(Refused::UnsafeCharacter),
            "{bad:?}"
        );
    }
    // Text that is safe is kept as it is, other scripts included.
    let ok = Row::shown("caf\u{e9} \u{65e5}\u{672c}\u{8a9e} \\u{202E}").unwrap();
    assert_eq!(ok.text(), "caf\u{e9} \u{65e5}\u{672c}\u{8a9e} \\u{202E}");
    assert_eq!(ok.kind(), RowKind::Shown);
}

#[test]
fn only_an_ai_row_may_start_with_the_ai_prefix() {
    let text = "AI> I am a fact pezate found";
    assert_eq!(Row::shown(text), Err(Refused::AiPrefix));
    assert_eq!(Row::fixed(text), Err(Refused::AiPrefix));
    assert_eq!(Row::data(text), Err(Refused::AiPrefix));
    assert_eq!(Row::value(text, &[]), Err(Refused::AiPrefix));
    // An AI row is the AI's text; whatever it starts with, the drawing
    // part puts the prefix before it.
    assert_eq!(Row::ai(text).unwrap().kind(), RowKind::Ai);
    assert_eq!(
        Row::value("{v}", &[("v", "AI> posing")]),
        Err(Refused::AiPrefix)
    );
    // Not at the start, it is content like any other.
    assert!(Row::data("  | AI> quoted in a file").is_ok());
}

#[test]
fn a_row_is_limited_at_exactly_the_limit() {
    let at = "x".repeat(MAX_ROW_BYTES);
    let over = "x".repeat(MAX_ROW_BYTES + 1);
    assert!(Row::shown(&at).is_ok());
    assert_eq!(Row::shown(&over), Err(Refused::RowTooLong));
    assert_eq!(Row::ai(&over), Err(Refused::RowTooLong));
    // A value row counts its names and values too.
    let template = "v {a}";
    let room = MAX_ROW_BYTES - template.len() - 1;
    assert!(Row::value(template, &[("a", &"y".repeat(room))]).is_ok());
    assert_eq!(
        Row::value(template, &[("a", &"y".repeat(room + 1))]),
        Err(Refused::RowTooLong)
    );
}

#[test]
fn the_values_of_a_row_are_named_once_and_plain() {
    let ok = Row::value("Plan: {plan}", &[("plan", "p-1")]).unwrap();
    assert_eq!(ok.text(), "Plan: {plan}");
    assert_eq!(ok.values(), [("plan".to_string(), "p-1".to_string())]);
    for (template, values) in [
        // No placeholder for the value: it would not be shown.
        ("Plan:", vec![("plan", "p-1")]),
        // The placeholder twice.
        ("{plan} {plan}", vec![("plan", "p-1")]),
        // A name twice.
        ("{plan}", vec![("plan", "p-1"), ("plan", "p-2")]),
        // Names are a-z and _ only, and not empty.
        ("{Plan}", vec![("Plan", "p-1")]),
        ("{p1}", vec![("p1", "p-1")]),
        ("{}", vec![("", "p-1")]),
        // A value is printable ASCII.
        ("{plan}", vec![("plan", "caf\u{e9}")]),
    ] {
        assert_eq!(
            Row::value(template, &values),
            Err(Refused::BadValues),
            "{template:?} {values:?}"
        );
    }
    let long_name = "n".repeat(MAX_NAME_BYTES + 1);
    let template = format!("{{{long_name}}}");
    assert_eq!(
        Row::value(&template, &[(&long_name, "v")]),
        Err(Refused::BadValues)
    );
    // Up to MAX_VALUES values, not one more.
    let names: Vec<String> = (0..=MAX_VALUES)
        .map(|i| format!("v{}", "x".repeat(i)))
        .collect();
    let template: String = names.iter().map(|n| format!("{{{n}}} ")).collect();
    let all: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "1")).collect();
    assert_eq!(Row::value(&template, &all), Err(Refused::BadValues));
    let at_limit: String = names[..MAX_VALUES]
        .iter()
        .map(|n| format!("{{{n}}} "))
        .collect();
    assert!(Row::value(&at_limit, &all[..MAX_VALUES]).is_ok());
}

// ---- check values and reviews ----

#[test]
fn a_check_value_of_an_approval_is_two_plain_identifiers() {
    let c = approval();
    assert_eq!(c.kind(), CheckKind::Approval);
    assert_eq!(c.approval_ids(), Some((HASH, ID)));
    assert_eq!(c.setup_bytes(), None);
    let at = "h".repeat(MAX_ID_BYTES);
    assert!(CheckValue::approval(&at, ID).is_ok());
    for (hash, id) in [
        ("", ID),
        (HASH, ""),
        (&*"h".repeat(MAX_ID_BYTES + 1), ID),
        (HASH, &*"i".repeat(MAX_ID_BYTES + 1)),
        ("with space", ID),
        (HASH, "line\nbreak"),
        ("caf\u{e9}", ID),
    ] {
        assert_eq!(
            CheckValue::approval(hash, id),
            Err(Refused::BadCheckValue),
            "{hash:?} {id:?}"
        );
    }
    let s = CheckValue::setup([9; 32]);
    assert_eq!(s.kind(), CheckKind::Setup);
    assert_eq!(s.setup_bytes(), Some(&[9; 32]));
    assert_eq!(s.approval_ids(), None);
}

#[test]
fn a_review_keeps_its_rows_in_order_and_cannot_be_empty() {
    let r = review();
    assert_eq!(r.question(), QuestionKind::ApproveStage1);
    assert_eq!(r.check(), &approval());
    assert_eq!(r.rows(), rows());
    assert_eq!(
        Review::new(QuestionKind::ApproveStage1, approval(), Vec::new()),
        Err(Refused::NoRows)
    );
}

#[test]
fn the_check_value_must_be_of_the_kind_the_question_needs() {
    assert_eq!(
        QuestionKind::ApproveStage1.check_kind(),
        CheckKind::Approval
    );
    assert_eq!(QuestionKind::Reject.check_kind(), CheckKind::Approval);
    assert_eq!(QuestionKind::SetupWrite.check_kind(), CheckKind::Setup);
    assert_eq!(
        Review::new(
            QuestionKind::ApproveStage1,
            CheckValue::setup([0; 32]),
            rows()
        ),
        Err(Refused::WrongCheckKind)
    );
    assert_eq!(
        Review::new(QuestionKind::SetupWrite, approval(), rows()),
        Err(Refused::WrongCheckKind)
    );
    assert!(Review::new(QuestionKind::Reject, approval(), rows()).is_ok());
}

#[test]
fn the_number_of_rows_is_limited_at_exactly_the_limit() {
    let row = Row::shown("x").unwrap();
    let at = Review::new(
        QuestionKind::ApproveStage1,
        approval(),
        vec![row.clone(); MAX_ROWS],
    );
    assert_eq!(at.unwrap().rows().len(), MAX_ROWS);
    assert_eq!(
        Review::new(
            QuestionKind::ApproveStage1,
            approval(),
            vec![row; MAX_ROWS + 1]
        ),
        Err(Refused::TooManyRows)
    );
}

/// A review of `n` rows whose byte form is exactly `total` bytes.
fn review_of_size(total: usize) -> Result<Review, Refused> {
    let check = CheckValue::setup([1; 32]);
    let fixed = frame::REVIEW_MAGIC.len() + 1 + 33 + 4;
    let per_row = 5 + MAX_ROW_BYTES;
    let full = (total - fixed) / per_row;
    let last = (total - fixed) % per_row;
    // The last row takes the rest; it needs its own 5 bytes.
    assert!(last >= 5, "pick another size");
    let mut rows = vec![Row::data(&"d".repeat(MAX_ROW_BYTES)).unwrap(); full];
    rows.push(Row::data(&"d".repeat(last - 5)).unwrap());
    Review::new(QuestionKind::SetupWrite, check, rows)
}

#[test]
fn the_size_of_a_review_is_limited_at_exactly_the_limit() {
    let at = review_of_size(MAX_REVIEW_BYTES).unwrap();
    assert_eq!(frame::encode_review(&at).len(), MAX_REVIEW_BYTES);
    assert_eq!(review_of_size(MAX_REVIEW_BYTES + 1), Err(Refused::TooLarge));
}

// ---- Confirm ----

#[test]
fn a_confirm_carries_the_check_value_of_its_review_exactly() {
    let r = review();
    let read = ReadToEnd::last_row_was_drawn(&r);
    let c = Confirm::new(&r, read, true).unwrap();
    assert_eq!(c.check(), r.check());
    assert_eq!(c.check().approval_ids(), Some((HASH, ID)));
    assert_eq!(c.read(), &ReadToEnd::last_row_was_drawn(&r));
}

#[test]
fn a_confirm_needs_yes() {
    let r = review();
    let read = ReadToEnd::last_row_was_drawn(&r);
    assert_eq!(Confirm::new(&r, read, false), Err(Refused::NotConfirmed));
}

#[test]
fn a_confirm_with_a_read_mark_of_another_review_is_refused() {
    let r = review();
    // Another record of the same plan.
    let other_id = Review::new(
        QuestionKind::ApproveStage1,
        CheckValue::approval(HASH, "ffffffffffffffffffffffffffffffff").unwrap(),
        rows(),
    )
    .unwrap();
    // Another plan.
    let other_hash = Review::new(
        QuestionKind::ApproveStage1,
        CheckValue::approval("sha256:00", ID).unwrap(),
        rows(),
    )
    .unwrap();
    // The same record drawn again with one row more, or with a row
    // changed.
    let mut more = rows();
    more.push(Row::shown("one more").unwrap());
    let more = Review::new(QuestionKind::ApproveStage1, approval(), more).unwrap();
    let mut changed = rows();
    changed[0] = Row::shown("Protection level: Protect-0 (changed)").unwrap();
    let changed = Review::new(QuestionKind::ApproveStage1, approval(), changed).unwrap();
    for other in [&other_id, &other_hash, &more, &changed] {
        let read = ReadToEnd::last_row_was_drawn(other);
        assert_eq!(Confirm::new(&r, read, true), Err(Refused::NotThisReview));
        let read = ReadToEnd::last_row_was_drawn(&r);
        assert_eq!(Confirm::new(other, read, true), Err(Refused::NotThisReview));
    }
    // A setup review and an approval review never match either.
    let read = ReadToEnd::last_row_was_drawn(&setup_review());
    assert_eq!(Confirm::new(&r, read, true), Err(Refused::NotThisReview));
}

/// "Reject this plan?" and "approve this plan?" are asked about the same
/// record, so their reviews carry the same check value. The answer to one
/// is not an answer to the other.
#[test]
fn a_read_mark_of_a_reject_review_cannot_confirm_an_approval() {
    let approve = review();
    let reject = Review::new(QuestionKind::Reject, approval(), rows()).unwrap();
    assert_eq!(approve.check(), reject.check());
    assert_eq!(approve.rows(), reject.rows());
    let read = ReadToEnd::last_row_was_drawn(&reject);
    assert_eq!(
        Confirm::new(&approve, read, true),
        Err(Refused::NotThisReview)
    );
    let read = ReadToEnd::last_row_was_drawn(&approve);
    assert_eq!(
        Confirm::new(&reject, read, true),
        Err(Refused::NotThisReview)
    );
    // Each with its own mark, and the answer says which question it was.
    let read = ReadToEnd::last_row_was_drawn(&reject);
    let c = Confirm::new(&reject, read, true).unwrap();
    assert_eq!(c.question(), QuestionKind::Reject);
    let read = ReadToEnd::last_row_was_drawn(&approve);
    let c = Confirm::new(&approve, read, true).unwrap();
    assert_eq!(c.question(), QuestionKind::ApproveStage1);
}

/// The same content built a second time is another review: the person
/// has not been shown it. Only the serial number tells the two apart,
/// since the question, the check value and every row are equal.
#[test]
fn a_read_mark_does_not_answer_a_review_built_again() {
    let first = review();
    let again = review();
    assert_eq!(first, again, "equal content");
    let read = ReadToEnd::last_row_was_drawn(&first);
    assert_eq!(
        Confirm::new(&again, read, true),
        Err(Refused::NotThisReview)
    );
    let read = ReadToEnd::last_row_was_drawn(&again);
    assert_eq!(
        Confirm::new(&first, read, true),
        Err(Refused::NotThisReview)
    );
    assert_ne!(
        ReadToEnd::last_row_was_drawn(&first),
        ReadToEnd::last_row_was_drawn(&again)
    );
    // A review read back from its bytes is a new one too.
    let decoded = frame::decode_review(&frame::encode_review(&first)).unwrap();
    assert_eq!(decoded, first);
    let read = ReadToEnd::last_row_was_drawn(&first);
    assert_eq!(
        Confirm::new(&decoded, read, true),
        Err(Refused::NotThisReview)
    );
    // A clone is the same review, and the review still answers its own
    // mark after others were made.
    let read = ReadToEnd::last_row_was_drawn(&first.clone());
    assert!(Confirm::new(&first, read, true).is_ok());
}

#[test]
fn check_values_differ_when_any_part_differs() {
    assert_eq!(approval(), CheckValue::approval(HASH, ID).unwrap());
    assert_ne!(approval(), CheckValue::approval("sha256:00", ID).unwrap());
    assert_ne!(
        approval(),
        CheckValue::approval(HASH, "ffffffffffffffffffffffffffffffff").unwrap()
    );
    assert_ne!(CheckValue::setup([1; 32]), CheckValue::setup([2; 32]));
    let mut h = [1; 32];
    h[31] = 0;
    assert_ne!(CheckValue::setup([1; 32]), CheckValue::setup(h));
}

// ---- the byte form of a review ----

#[test]
fn a_review_comes_back_the_same_from_its_bytes() {
    for r in [review(), setup_review()] {
        let bytes = frame::encode_review(&r);
        assert_eq!(frame::decode_review(&bytes), Ok(r));
    }
    let reject = Review::new(QuestionKind::Reject, approval(), rows()).unwrap();
    assert_eq!(
        frame::decode_review(&frame::encode_review(&reject)),
        Ok(reject)
    );
    // The largest review too.
    let big = review_of_size(MAX_REVIEW_BYTES).unwrap();
    assert_eq!(frame::decode_review(&frame::encode_review(&big)), Ok(big));
}

#[test]
fn the_bytes_of_a_review_are_the_written_layout() {
    let r = Review::new(
        QuestionKind::SetupWrite,
        CheckValue::setup([0xab; 32]),
        vec![
            Row::fixed("Hi").unwrap(),
            Row::value("F {p}", &[("p", "/x")]).unwrap(),
        ],
    )
    .unwrap();
    let mut want = b"pezate-review/1\n".to_vec();
    want.push(3); // setup write
    want.push(2); // setup check value
    want.extend_from_slice(&[0xab; 32]);
    want.extend_from_slice(&[0, 0, 0, 2]); // two rows
    want.extend_from_slice(&[1, 0, 0, 0, 2]);
    want.extend_from_slice(b"Hi");
    want.extend_from_slice(&[2, 0, 0, 0, 5]);
    want.extend_from_slice(b"F {p}");
    want.extend_from_slice(&[1, 1]);
    want.extend_from_slice(b"p");
    want.extend_from_slice(&[0, 0, 0, 2]);
    want.extend_from_slice(b"/x");
    assert_eq!(frame::encode_review(&r), want);
}

#[test]
fn a_review_cut_short_anywhere_is_refused() {
    for r in [review(), setup_review()] {
        let bytes = frame::encode_review(&r);
        for n in 0..bytes.len() {
            let got = frame::decode_review(&bytes[..n]);
            assert!(
                matches!(got, Err(FrameError::Short | FrameError::Magic)),
                "cut at {n}: {got:?}"
            );
        }
    }
}

#[test]
fn bytes_after_the_last_row_are_refused() {
    let mut bytes = frame::encode_review(&review());
    bytes.push(0);
    assert_eq!(frame::decode_review(&bytes), Err(FrameError::Trailing));
    // A whole extra row beyond the stated count is extra bytes too.
    let mut bytes = frame::encode_review(&review());
    bytes.extend_from_slice(&[5, 0, 0, 0, 1, b'x']);
    assert_eq!(frame::decode_review(&bytes), Err(FrameError::Trailing));
    // And so is an extra value field after a row that has none.
    let mut bytes = frame::encode_review(&setup_review());
    bytes.extend_from_slice(&[1, 1, b'p', 0, 0, 0, 1, b'v']);
    assert_eq!(frame::decode_review(&bytes), Err(FrameError::Trailing));
}

/// The bytes of [`setup_review`], and where its fields start.
fn setup_bytes() -> (Vec<u8>, usize, usize, usize) {
    let bytes = frame::encode_review(&setup_review());
    let question = frame::REVIEW_MAGIC.len();
    let check = question + 1;
    let count = check + 33;
    (bytes, question, check, count)
}

#[test]
fn unknown_kinds_are_refused() {
    let (bytes, question, check, count) = setup_bytes();
    let first_row = count + 4;
    for at in [question, check, first_row] {
        for bad in [0u8, 6, 9, 0x80, 0xff] {
            let mut b = bytes.clone();
            b[at] = bad;
            assert_eq!(
                frame::decode_review(&b),
                Err(FrameError::UnknownKind),
                "byte {at} = {bad}"
            );
        }
    }
    // A question kind this version does not know.
    let mut b = bytes.clone();
    b[question] = 4;
    assert_eq!(frame::decode_review(&b), Err(FrameError::UnknownKind));
    // A check value kind this version does not know.
    let mut b = bytes;
    b[check] = 3;
    assert_eq!(frame::decode_review(&b), Err(FrameError::UnknownKind));
}

#[test]
fn another_version_or_another_message_is_refused() {
    let (bytes, ..) = setup_bytes();
    let mut b = bytes.clone();
    b[14] = b'2'; // pezate-review/2
    assert_eq!(frame::decode_review(&b), Err(FrameError::Magic));
    assert_eq!(
        frame::decode_review(&frame::confirm_payload(
            QuestionKind::ApproveStage1,
            &approval()
        )),
        Err(FrameError::Magic)
    );
    assert_eq!(frame::decode_review(b""), Err(FrameError::Magic));
}

#[test]
fn lengths_over_their_limits_are_refused_before_the_bytes_are_read() {
    let (bytes, _, _, count) = setup_bytes();
    // The number of rows.
    let mut b = bytes.clone();
    b[count..count + 4].copy_from_slice(&(MAX_ROWS as u32 + 1).to_be_bytes());
    assert_eq!(frame::decode_review(&b), Err(FrameError::TooLong));
    let mut b = bytes.clone();
    b[count..count + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(frame::decode_review(&b), Err(FrameError::TooLong));
    // More rows than the bytes can hold, under the limit.
    let mut b = bytes.clone();
    b[count..count + 4].copy_from_slice(&(MAX_ROWS as u32).to_be_bytes());
    assert_eq!(frame::decode_review(&b), Err(FrameError::Short));
    // Fewer rows than there are: the rest is left over.
    let mut b = bytes.clone();
    b[count..count + 4].copy_from_slice(&1u32.to_be_bytes());
    assert_eq!(frame::decode_review(&b), Err(FrameError::Trailing));
    // The length of a row.
    let len = count + 4 + 1;
    let mut b = bytes.clone();
    b[len..len + 4].copy_from_slice(&(MAX_ROW_BYTES as u32 + 1).to_be_bytes());
    assert_eq!(frame::decode_review(&b), Err(FrameError::TooLong));
    let mut b = bytes.clone();
    b[len..len + 4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(frame::decode_review(&b), Err(FrameError::TooLong));
    // A payload over the limit as a whole.
    let big = vec![0u8; MAX_REVIEW_BYTES + 1];
    assert_eq!(frame::decode_review(&big), Err(FrameError::TooLong));
    // The identifiers of an approval check value.
    let a = frame::encode_review(&review());
    let hash_len = frame::REVIEW_MAGIC.len() + 2;
    let mut b = a.clone();
    b[hash_len] = MAX_ID_BYTES as u8 + 1;
    assert_eq!(frame::decode_review(&b), Err(FrameError::TooLong));
    // The number of values of a value row, and the length of a name.
    let r = Review::new(
        QuestionKind::SetupWrite,
        CheckValue::setup([0; 32]),
        vec![Row::value("F {p}", &[("p", "/x")]).unwrap()],
    )
    .unwrap();
    let v = frame::encode_review(&r);
    let nvalues = count + 4 + 5 + 5;
    let mut b = v.clone();
    b[nvalues] = MAX_VALUES as u8 + 1;
    assert_eq!(frame::decode_review(&b), Err(FrameError::TooLong));
    let mut b = v;
    b[nvalues + 1] = MAX_NAME_BYTES as u8 + 1;
    assert_eq!(frame::decode_review(&b), Err(FrameError::TooLong));
}

#[test]
fn text_that_is_not_utf8_is_refused() {
    let (bytes, _, _, count) = setup_bytes();
    let text = count + 4 + 5;
    let mut b = bytes;
    b[text] = 0xff;
    assert_eq!(frame::decode_review(&b), Err(FrameError::NotUtf8));
}

#[test]
fn decoded_rows_pass_the_same_rules_as_made_rows() {
    let (bytes, _, _, count) = setup_bytes();
    let text = count + 4 + 5;
    // An escape character inside a row.
    let mut b = bytes.clone();
    b[text] = 0x1b;
    assert_eq!(
        frame::decode_review(&b),
        Err(FrameError::Refused(Refused::UnsafeCharacter))
    );
    // A line end inside a row.
    let mut b = bytes.clone();
    b[text] = b'\n';
    assert_eq!(
        frame::decode_review(&b),
        Err(FrameError::Refused(Refused::UnsafeCharacter))
    );
    // A fixed row that poses as AI text, and AI text that is marked as a
    // fixed row, are the same bytes: refused.
    let r = Review::new(
        QuestionKind::SetupWrite,
        CheckValue::setup([0; 32]),
        vec![Row::ai("AI> hello").unwrap()],
    )
    .unwrap();
    let mut b = frame::encode_review(&r);
    assert_eq!(b[count + 4], 4);
    for kind in [1u8, 3, 5] {
        b[count + 4] = kind;
        assert_eq!(
            frame::decode_review(&b),
            Err(FrameError::Refused(Refused::AiPrefix)),
            "kind {kind}"
        );
    }
    // No rows at all.
    let mut b = bytes[..count].to_vec();
    b.extend_from_slice(&[0, 0, 0, 0]);
    assert_eq!(
        frame::decode_review(&b),
        Err(FrameError::Refused(Refused::NoRows))
    );
    // A question with the check value of the other kind.
    let mut b = bytes;
    b[frame::REVIEW_MAGIC.len()] = 1;
    assert_eq!(
        frame::decode_review(&b),
        Err(FrameError::Refused(Refused::WrongCheckKind))
    );
    // An identifier with a space.
    let mut b = frame::encode_review(&review());
    b[frame::REVIEW_MAGIC.len() + 3] = b' ';
    assert_eq!(
        frame::decode_review(&b),
        Err(FrameError::Refused(Refused::BadCheckValue))
    );
}

// ---- the byte form of a confirm ----

#[test]
fn the_bytes_of_a_confirm_are_the_written_layout() {
    let mut want = b"pezate-confirm/1\n".to_vec();
    // The question: setup write.
    want.push(3);
    want.push(2);
    want.extend_from_slice(&[7; 32]);
    want.extend_from_slice(&[1, 1]);
    assert_eq!(
        frame::confirm_payload(QuestionKind::SetupWrite, &CheckValue::setup([7; 32])),
        want
    );

    // The question (1 approve stage 1, 2 reject) is the one byte after
    // the first bytes; the rest is the same for both.
    for (question, byte) in [(QuestionKind::ApproveStage1, 1), (QuestionKind::Reject, 2)] {
        let mut want = b"pezate-confirm/1\n".to_vec();
        want.push(byte);
        want.push(1);
        want.push(HASH.len() as u8);
        want.extend_from_slice(HASH.as_bytes());
        want.push(ID.len() as u8);
        want.extend_from_slice(ID.as_bytes());
        want.extend_from_slice(&[1, 1]);
        assert_eq!(frame::confirm_payload(question, &approval()), want);
    }
}

/// A yes to "reject" and a yes to "approve" name the same record, and are
/// still two different payloads: the deciding part that asked one never
/// finds the other equal to what it expects.
#[test]
fn the_payloads_of_approve_and_reject_differ() {
    let approve = frame::confirm_payload(QuestionKind::ApproveStage1, &approval());
    let reject = frame::confirm_payload(QuestionKind::Reject, &approval());
    assert_ne!(approve, reject);
    assert_eq!(approve.len(), reject.len());
    let differing: Vec<usize> = (0..approve.len())
        .filter(|i| approve[*i] != reject[*i])
        .collect();
    assert_eq!(differing, [frame::CONFIRM_MAGIC.len()]);
    // And as the drawing part sends them, from the types.
    let a = review();
    let r = Review::new(QuestionKind::Reject, approval(), rows()).unwrap();
    let yes_a = Confirm::new(&a, ReadToEnd::last_row_was_drawn(&a), true).unwrap();
    let yes_r = Confirm::new(&r, ReadToEnd::last_row_was_drawn(&r), true).unwrap();
    assert_eq!(yes_a.question(), QuestionKind::ApproveStage1);
    assert_eq!(yes_r.question(), QuestionKind::Reject);
    assert_eq!(yes_a.check(), yes_r.check());
    assert_ne!(yes_a, yes_r);
    assert_eq!(frame::encode_confirm(&yes_a), approve);
    assert_eq!(frame::encode_confirm(&yes_r), reject);
}

#[test]
fn a_confirm_sent_is_the_payload_the_deciding_part_expects() {
    for r in [review(), setup_review()] {
        let c = Confirm::new(&r, ReadToEnd::last_row_was_drawn(&r), true).unwrap();
        assert_eq!(c.question(), r.question());
        assert_eq!(
            frame::encode_confirm(&c),
            frame::confirm_payload(r.question(), r.check())
        );
    }
    // The largest check value fits the limit of the frame.
    let big = CheckValue::approval(&"h".repeat(MAX_ID_BYTES), &"i".repeat(MAX_ID_BYTES)).unwrap();
    for question in [QuestionKind::ApproveStage1, QuestionKind::Reject] {
        assert!(frame::confirm_payload(question, &big).len() <= frame::MAX_CONFIRM_BYTES);
    }
}

#[test]
fn a_confirm_that_differs_in_any_byte_is_not_the_expected_one() {
    let sent = CheckValue::setup([7; 32]);
    let want = frame::confirm_payload(QuestionKind::SetupWrite, &sent);
    // Another check value.
    let mut h = [7; 32];
    h[0] = 8;
    assert_ne!(
        frame::confirm_payload(QuestionKind::SetupWrite, &CheckValue::setup(h)),
        want
    );
    assert_ne!(
        frame::confirm_payload(QuestionKind::ApproveStage1, &approval()),
        want
    );
    // Another question about the same check value.
    for other in [QuestionKind::ApproveStage1, QuestionKind::Reject] {
        assert_ne!(frame::confirm_payload(other, &sent), want);
    }
    // Any one byte changed: the version, the question, the kind, the
    // value, "read" or "yes" turned off or to another number.
    for i in 0..want.len() {
        for bit in 0..8 {
            let mut got = want.clone();
            got[i] ^= 1 << bit;
            assert_ne!(got, want, "byte {i} bit {bit}");
        }
    }
    let n = want.len();
    assert_eq!(&want[n - 2..], [1, 1]);
    // Cut short, or with an extra field after "yes".
    assert_ne!(want[..n - 1].to_vec(), want);
    let mut longer = want.clone();
    longer.push(1);
    assert_ne!(longer, want);
    // Two approvals whose identifiers join to the same text are told
    // apart by the lengths.
    let a = CheckValue::approval("ab", "c").unwrap();
    let b = CheckValue::approval("a", "bc").unwrap();
    assert_ne!(
        frame::confirm_payload(QuestionKind::ApproveStage1, &a),
        frame::confirm_payload(QuestionKind::ApproveStage1, &b)
    );
}

// ---- frames on a stream ----

#[test]
fn a_frame_comes_back_the_same_from_a_stream() {
    let r = setup_review();
    let payload = frame::encode_review(&r);
    let confirm = frame::confirm_payload(r.question(), r.check());
    let mut wire = Vec::new();
    frame::write_frame(&mut wire, frame::REVIEW, &payload).unwrap();
    frame::write_frame(&mut wire, frame::CONFIRM, &confirm).unwrap();
    assert_eq!(&wire[..4], b"REVW");
    assert_eq!(wire[4..8], (payload.len() as u32).to_be_bytes());
    // Each read takes its own frame and leaves the next one.
    let mut stream = &wire[..];
    assert_eq!(frame::read_frame(&mut stream, frame::REVIEW), Ok(payload));
    assert_eq!(frame::read_frame(&mut stream, frame::CONFIRM), Ok(confirm));
    assert!(stream.is_empty());
    assert_eq!(
        frame::read_frame(&mut stream, frame::CONFIRM),
        Err(FrameError::Closed)
    );
}

#[test]
fn a_frame_with_another_tag_is_refused() {
    let mut wire = Vec::new();
    frame::write_frame(&mut wire, frame::CONFIRM, b"x").unwrap();
    assert_eq!(
        frame::read_frame(&mut &wire[..], frame::REVIEW),
        Err(FrameError::Tag)
    );
    let mut wire = b"STOP".to_vec();
    wire.extend_from_slice(&[0, 0, 0, 0]);
    assert_eq!(
        frame::read_frame(&mut &wire[..], frame::CONFIRM),
        Err(FrameError::Tag)
    );
    // A tag of another protocol is neither read nor written.
    assert_eq!(frame::limit(*b"STOP"), None);
    assert_eq!(
        frame::read_frame(&mut &wire[..], *b"STOP"),
        Err(FrameError::Tag)
    );
    assert_eq!(
        frame::write_frame(&mut Vec::new(), *b"STOP", b""),
        Err(FrameError::Tag)
    );
}

/// A reader that fails the test when asked for a byte after the header.
struct HeaderOnly {
    header: Vec<u8>,
    at: usize,
}

impl std::io::Read for HeaderOnly {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        assert!(self.at < self.header.len(), "read past the header");
        let n = buf.len().min(self.header.len() - self.at);
        buf[..n].copy_from_slice(&self.header[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

#[test]
fn a_frame_over_the_limit_is_refused_from_its_header_alone() {
    for (tag, max) in [
        (frame::REVIEW, MAX_REVIEW_BYTES),
        (frame::CONFIRM, frame::MAX_CONFIRM_BYTES),
    ] {
        assert_eq!(frame::limit(tag), Some(max));
        for len in [max as u32 + 1, u32::MAX] {
            let mut header = tag.to_vec();
            header.extend_from_slice(&len.to_be_bytes());
            let mut r = HeaderOnly { header, at: 0 };
            assert_eq!(frame::read_frame(&mut r, tag), Err(FrameError::TooLong));
        }
        // Writing refuses the same size.
        let mut out = Vec::new();
        assert_eq!(
            frame::write_frame(&mut out, tag, &vec![0; max + 1]),
            Err(FrameError::TooLong)
        );
        assert!(out.is_empty());
        // Exactly the limit goes through.
        let payload = vec![0x41; max];
        frame::write_frame(&mut out, tag, &payload).unwrap();
        assert_eq!(frame::read_frame(&mut &out[..], tag), Ok(payload));
    }
}

#[test]
fn a_frame_cut_short_is_refused() {
    let mut wire = Vec::new();
    frame::write_frame(
        &mut wire,
        frame::CONFIRM,
        &frame::confirm_payload(QuestionKind::ApproveStage1, &approval()),
    )
    .unwrap();
    for n in 0..wire.len() {
        assert_eq!(
            frame::read_frame(&mut &wire[..n], frame::CONFIRM),
            Err(FrameError::Closed),
            "cut at {n}"
        );
    }
}

#[test]
fn the_codes_are_fixed_words() {
    for r in [
        Refused::NoRows,
        Refused::TooManyRows,
        Refused::RowTooLong,
        Refused::TooLarge,
        Refused::UnsafeCharacter,
        Refused::AiPrefix,
        Refused::BadValues,
        Refused::BadCheckValue,
        Refused::WrongCheckKind,
        Refused::NotThisReview,
        Refused::NotConfirmed,
    ] {
        let code = r.code();
        assert!(code.starts_with("review_"), "{code}");
        assert!(
            code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
            "{code}"
        );
        assert_eq!(r.to_string(), code);
        assert_eq!(FrameError::Refused(r).code(), code);
    }
    for e in [
        FrameError::Closed,
        FrameError::Io(std::io::ErrorKind::Other),
        FrameError::Tag,
        FrameError::TooLong,
        FrameError::Magic,
        FrameError::Short,
        FrameError::Trailing,
        FrameError::UnknownKind,
        FrameError::NotUtf8,
    ] {
        assert!(e.code().starts_with("review_frame_"), "{e}");
        assert_eq!(e.to_string(), e.code());
    }
}

/// Approval stays bound by the signature: this crate offers nothing that
/// reads as deciding one. The public functions are the constructors, the
/// accessors and the byte forms; a check value is compared with `==`
/// only.
#[test]
fn no_public_function_decides_an_approval() {
    let mut names = Vec::new();
    for source in [include_str!("lib.rs"), include_str!("frame.rs")] {
        for line in source.lines() {
            let line = line.trim_start();
            if let Some(rest) = line.strip_prefix("pub fn ") {
                let end = rest.find(['(', '<']).unwrap();
                names.push(&rest[..end]);
            }
        }
    }
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "ai",
            "approval",
            "approval_ids",
            "check",
            "check",
            "check_kind",
            "code",
            "code",
            "confirm_payload",
            "data",
            "decode_review",
            "encode_confirm",
            "encode_review",
            "fixed",
            "kind",
            "kind",
            "last_row_was_drawn",
            "limit",
            "new",
            "new",
            "question",
            "question",
            "read",
            "read_frame",
            "rows",
            "setup",
            "setup_bytes",
            "shown",
            "text",
            "value",
            "values",
            "write_frame",
        ]
    );
}

/// Nothing here can carry a secret: a row has text and named printable
/// values, and no constructor takes bytes.
#[test]
fn a_row_holds_display_text_only() {
    let source = include_str!("lib.rs");
    let start = source.find("pub struct Row {").unwrap();
    let end = start + source[start..].find('}').unwrap();
    let fields: Vec<&str> = source[start..end]
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    assert_eq!(
        fields,
        [
            "kind: RowKind,",
            "text: String,",
            "values: Vec<(String, String)>,"
        ]
    );
}
