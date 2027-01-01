// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Writing a hand-off out from the dashboard's Menu, with the scripted
//! terminal of the rollback's tests and a fake writing part: no socket,
//! no file. That the real writing part sends what `pezate hand-off`
//! sends and writes the same files is tested with the command (main.rs).

use super::*;
use crate::dashboard::write_out::{self as wo, Writer};
use crate::hand_off::{self as ho, Failed};

const PLAN: &str = "pp-20270101-070012-1a2b3c4d";

/// The fake writing part: every call is recorded.
struct FakeW {
    root: bool,
    /// The answers of the next `before` calls; `Ok` after them.
    before: Vec<Result<(), Failed>>,
    write: Result<String, Failed>,
    calls: Vec<String>,
}

impl FakeW {
    fn new() -> FakeW {
        FakeW {
            root: false,
            before: Vec::new(),
            write: Ok(format!(
                "Hand-off written\nWritten to: /home/u/out/{PLAN}\ncd '/home/u/out/{PLAN}'\n"
            )),
            calls: Vec::new(),
        }
    }

    fn writes(&self) -> usize {
        self.calls.iter().filter(|c| c.starts_with("write")).count()
    }
}

impl Writer for FakeW {
    fn as_root(&self) -> bool {
        self.root
    }
    fn before(&mut self, dest: &str, plan_id: &str) -> Result<(), Failed> {
        self.calls.push(format!("before {dest} {plan_id}"));
        if self.before.is_empty() {
            Ok(())
        } else {
            self.before.remove(0)
        }
    }
    fn write(&mut self, dest: &str, plan_id: &str) -> Result<String, Failed> {
        self.calls.push(format!("write {dest} {plan_id}"));
        self.write.clone()
    }
    fn hand_off_state(
        &mut self,
        _: &str,
    ) -> Result<Option<pezate_ipc::hand_off::HandOffState>, String> {
        panic!("not asked when writing out")
    }
}

/// `line` as the line form writes it: folded at its width.
fn folded(line: &str) -> String {
    pezate_i18n::wrap(line, pezate_i18n::WRAP_WIDTH, &[]).join("\n")
}

fn refused(code: &'static str) -> Failed {
    Failed::Refused(crate::Stop { code })
}

fn go(tty: &Tty, w: &mut FakeW, lang: Lang) {
    let term = Term::enter(tty.clone()).unwrap();
    let term = wo::write_out(term, w, PLAN, lang).unwrap();
    assert!(tty.0.borrow().raw);
    term.leave().unwrap();
}

const ASK: &str = "Write into which folder? Give the full path of a folder that exists, is yours, and only you can write to (empty = go back): ";
const CREATE: &str = "Create the folder above and write the files there? [y/N] ";

/// The way: what pezate does not do, the folder asked, its full path,
/// one yes, then the command's text under the fixed first line, and the
/// line to go back.
#[test]
fn a_yes_writes_once_and_shows_where() {
    let tty = Tty::new(script(vec![
        typed(b"/home/u/out\n"),
        typed(b"y\n"),
        typed(b"\n"),
    ]));
    let mut w = FakeW::new();
    go(&tty, &mut w, Lang::En);
    assert_eq!(
        w.calls,
        [
            format!("before /home/u/out {PLAN}"),
            format!("write /home/u/out {PLAN}")
        ]
    );
    let out = tty.out();
    let about = out.find("pezate does not run this plan").unwrap();
    let ask = out.find(ASK).unwrap();
    let path = out
        .find(&format!("go back):     /home/u/out/{PLAN}\n"))
        .unwrap();
    let create = out.find(CREATE).unwrap();
    let written = out.find(&folded(wo::WRITTEN)).unwrap();
    let text = out
        .find(&format!(
            "Written to: /home/u/out/{PLAN}\ncd '/home/u/out/{PLAN}'\n"
        ))
        .unwrap();
    let back = out
        .find("Press Enter to go back to the dashboard.\n")
        .unwrap();
    assert!(about < ask && ask < path && path < create, "{out}");
    assert!(create < written && written < text && text < back, "{out}");
    // A trailing slash is not doubled in the path shown.
    let tty = Tty::new(script(vec![typed(b"/home/u/out/\n"), typed(b"\n")]));
    let mut w = FakeW::new();
    go(&tty, &mut w, Lang::En);
    assert!(tty
        .out()
        .contains(&format!("go back):     /home/u/out/{PLAN}\n")));
    assert_eq!(w.writes(), 0);
}

/// Only `y` writes: `n`, Enter alone, anything else and the end of
/// input write nothing; an empty folder or the end of input goes back
/// before anything is checked.
#[test]
fn nothing_is_written_without_a_yes() {
    for answer in [&b"n\n"[..], b"\n", b"no\n", b"yy\n", b"Y es\n"] {
        let tty = Tty::new(script(vec![
            typed(b"/home/u/out\n"),
            typed(answer),
            typed(b"\n"),
        ]));
        let mut w = FakeW::new();
        go(&tty, &mut w, Lang::En);
        assert_eq!(w.writes(), 0, "{answer:?}");
        assert!(
            tty.out().contains(&format!("{CREATE}Not written.\n")),
            "{answer:?}"
        );
    }
    // The end of input at the question.
    let tty = Tty::new(script(vec![typed(b"/home/u/out\n")]));
    let mut w = FakeW::new();
    go(&tty, &mut w, Lang::En);
    assert_eq!(w.writes(), 0);
    // An empty folder, or the end of input: `Not written.`, then back,
    // nothing checked.
    for s in [script(vec![typed(b"\n"), typed(b"\n")]), script(vec![])] {
        let tty = Tty::new(s);
        let mut w = FakeW::new();
        go(&tty, &mut w, Lang::En);
        assert!(w.calls.is_empty(), "{:?}", w.calls);
        assert!(!tty.out().contains("[y/N]"));
        assert!(
            tty.out().contains("Not written.\nPress Enter to go back"),
            "{}",
            tty.out()
        );
    }
    let tty = Tty::new(script(vec![typed(b"\n"), typed(b"\n")]));
    go(&tty, &mut FakeW::new(), Lang::Ja);
    assert!(
        tty.out().contains(wo::t(Lang::Ja, wo::NOT_WRITTEN)),
        "{}",
        tty.out()
    );
    assert_ne!(wo::t(Lang::Ja, wo::NOT_WRITTEN), wo::NOT_WRITTEN);
    for yes in [&b"y\n"[..], b"Y\n", b"yes\n", b" y \n"] {
        let tty = Tty::new(script(vec![
            typed(b"/home/u/out\n"),
            typed(yes),
            typed(b"\n"),
        ]));
        let mut w = FakeW::new();
        go(&tty, &mut w, Lang::En);
        assert_eq!(w.writes(), 1, "{yes:?}");
    }
}

/// A yes typed before the question (with the folder, or before the
/// folder was asked) is dropped: nothing is written.
#[test]
fn a_yes_typed_ahead_writes_nothing() {
    for s in [
        script(vec![typed(b"/home/u/out\ny\n")]),
        script(vec![typed(b"/home/u/out\ny\n"), typed(b"\n")]),
        script(vec![key(b"y\n"), typed(b"/home/u/out\n")]),
    ] {
        let tty = Tty::new(s);
        let mut w = FakeW::new();
        go(&tty, &mut w, Lang::En);
        assert_eq!(w.writes(), 0, "{:?}", w.calls);
    }
}

/// A folder that is refused before anything is fetched is said with its
/// code, and the question comes again; so does a path that does not
/// start with `/`. Another refusal goes back.
#[test]
fn a_refused_folder_is_asked_again() {
    let tty = Tty::new(script(vec![
        typed(b"~/out\n"),
        typed(b"out\n"),
        typed(b"/tmp/a b\n"),
        typed(b"/home/u/out\n"),
        typed(b"/home/u/other\n"),
        typed(b"y\n"),
        typed(b"\n"),
    ]));
    let mut w = FakeW::new();
    w.before = vec![Err(refused(ho::DEST_UNSAFE)), Err(refused(ho::DEST_EXISTS))];
    go(&tty, &mut w, Lang::En);
    assert_eq!(
        w.calls,
        [
            format!("before /tmp/a b {PLAN}"),
            format!("before /home/u/out {PLAN}"),
            format!("before /home/u/other {PLAN}"),
            format!("write /home/u/other {PLAN}"),
        ]
    );
    let out = tty.out();
    assert_eq!(out.matches(ASK).count(), 5, "{out}");
    assert_eq!(
        out.matches("Give the full path, starting with /.\n")
            .count(),
        2,
        "{out}"
    );
    assert!(out.contains(&folded("This folder cannot be used. It must exist, belong to you, not be writable by others, and not be reached through a link. Use only letters, digits and . _ - / in the path. (hand_off_dest_unsafe)")), "{out}");
    assert!(out.contains(&folded("This plan was already written there. Nothing was replaced. Choose another folder, or remove the old one yourself. (hand_off_dest_exists)")), "{out}");
    // Too long for a path: refused as unsafe, asked again, not checked.
    let mut long = vec![b'/'; ho::MAX_DEST + 10];
    long.push(b'\n');
    let tty = Tty::new(script(vec![typed(&long), typed(b"\n")]));
    let mut w = FakeW::new();
    go(&tty, &mut w, Lang::En);
    assert!(w.calls.is_empty(), "{:?}", w.calls);
    assert!(tty.out().contains("(hand_off_dest_unsafe)\n"));
    // Another code of the checks: said, and back.
    let tty = Tty::new(script(vec![typed(b"/home/u/out\n"), typed(b"\n")]));
    let mut w = FakeW::new();
    w.before = vec![Err(refused("bad_plan_id"))];
    go(&tty, &mut w, Lang::En);
    let out = tty.out();
    assert!(
        out.contains(&folded(
            "Not written: pezate's own check of this plan failed (bad_plan_id)."
        )),
        "{out}"
    );
    assert_eq!(out.matches(ASK).count(), 1, "{out}");
    assert_eq!(w.writes(), 0);
}

/// Run as root: refused before the folder is asked, nothing checked or
/// written.
#[test]
fn root_is_refused_before_the_folder_is_asked() {
    let tty = Tty::new(script(vec![typed(b"/root/out\n"), typed(b"y\n")]));
    let mut w = FakeW::new();
    w.root = true;
    go(&tty, &mut w, Lang::En);
    assert!(w.calls.is_empty(), "{:?}", w.calls);
    let out = tty.out();
    assert!(
        out.contains(&format!(
            "{}\nPress Enter to go back to the dashboard.\n",
            folded(wo::AS_ROOT)
        )),
        "{out}"
    );
    assert!(!out.contains(ASK) && !out.contains("[y/N]"), "{out}");
}

/// The refusals of the export after the yes, each with its text and
/// code; an error of the fetch as it came.
#[test]
fn the_refusals_after_the_yes() {
    for (f, line) in [
        (refused(ho::WRITE_FAILED), "Writing failed part way. What was created has been removed. Check the free space, then try again. (hand_off_write_failed)"),
        (refused(ho::CONFIG_STALE), "The settings changed after this plan was prepared, so it cannot be written out. (hand_off_config_stale)"),
        (refused(ho::TEMPLATE_MISSING), "This version cannot write out one of the steps in this plan. (hand_off_template_missing)"),
        (refused(ho::DEST_EXISTS), "This plan was already written there. Nothing was replaced. Choose another folder, or remove the old one yourself. (hand_off_dest_exists)"),
        (refused(ho::MISMATCH), "Not written: pezate's own check of this plan failed (hand_off_mismatch)."),
        (Failed::Fetch("executor refused: not_found (refused by the executor)".into()), "executor refused: not_found (refused by the executor)"),
    ] {
        let tty = Tty::new(script(vec![typed(b"/home/u/out\n"), typed(b"y\n"), typed(b"\n")]));
        let mut w = FakeW::new();
        w.write = Err(f);
        go(&tty, &mut w, Lang::En);
        let out = tty.out();
        assert!(out.contains(&format!("{}\nPress Enter", folded(line))), "{out}");
        assert!(!out.contains("Written. Nothing was run."), "{out}");
    }
}

/// The texts, exact in English and Japanese.
#[test]
fn the_texts_of_the_write_out() {
    assert_eq!(wo::ABOUT, "pezate does not run this plan and makes no restore point for it. This writes its steps into a new folder, for you to read and run by hand.");
    assert_eq!(wo::WRITTEN, "Written. Nothing was run. Read run.sh and each step before you run them; pezate cannot undo what they do.");
    assert_eq!(
        wo::AS_ROOT,
        "Not available as root. Open the dashboard from your own account to write the files."
    );
    let ja = [
        (wo::ABOUT, "\u{3053}\u{306e}\u{8a08}\u{753b}\u{3092} pezate \u{306f}\u{5b9f}\u{884c}\u{305b}\u{305a}\u{3001}\u{5fa9}\u{5143}\u{70b9}\u{3082}\u{4f5c}\u{308a}\u{307e}\u{305b}\u{3093}\u{3002}\u{81ea}\u{5206}\u{3067}\u{8aad}\u{3093}\u{3067}\u{5b9f}\u{884c}\u{3059}\u{308b}\u{305f}\u{3081}\u{306b}\u{3001}\u{624b}\u{9806}\u{3092}\u{65b0}\u{3057}\u{3044}\u{30d5}\u{30a9}\u{30eb}\u{30c0}\u{306b}\u{66f8}\u{304d}\u{51fa}\u{3057}\u{307e}\u{3059}\u{3002}"),
        (wo::DEST_UNSAFE, "\u{3053}\u{306e}\u{30d5}\u{30a9}\u{30eb}\u{30c0}\u{306f}\u{4f7f}\u{3048}\u{307e}\u{305b}\u{3093}\u{3002}\u{3059}\u{3067}\u{306b}\u{3042}\u{308a}\u{3001}\u{3042}\u{306a}\u{305f}\u{306e}\u{3082}\u{306e}\u{3067}\u{3001}\u{307b}\u{304b}\u{306e}\u{4eba}\u{304c}\u{66f8}\u{3051}\u{305a}\u{3001}\u{9014}\u{4e2d}\u{306b}\u{30ea}\u{30f3}\u{30af}\u{304c}\u{7121}\u{3044}\u{3053}\u{3068}\u{304c}\u{8981}\u{308a}\u{307e}\u{3059}\u{3002}\u{30d1}\u{30b9}\u{306b}\u{4f7f}\u{3048}\u{308b}\u{306e}\u{306f}\u{82f1}\u{6570}\u{5b57}\u{3068} . _ - / \u{3060}\u{3051}\u{3067}\u{3059}\u{3002}"),
        (wo::DEST_EXISTS, "\u{305d}\u{3053}\u{306b}\u{306f}\u{3001}\u{3053}\u{306e}\u{8a08}\u{753b}\u{306e}\u{540d}\u{524d}\u{306e}\u{3082}\u{306e}\u{304c}\u{3059}\u{3067}\u{306b}\u{3042}\u{308a}\u{307e}\u{3059}\u{3002}\u{4e0a}\u{66f8}\u{304d}\u{306f}\u{3057}\u{3066}\u{3044}\u{307e}\u{305b}\u{3093}\u{3002}\u{5225}\u{306e}\u{30d5}\u{30a9}\u{30eb}\u{30c0}\u{3092}\u{9078}\u{3076}\u{304b}\u{3001}\u{53e4}\u{3044}\u{3082}\u{306e}\u{3092}\u{81ea}\u{5206}\u{3067}\u{6d88}\u{3057}\u{3066}\u{304f}\u{3060}\u{3055}\u{3044}\u{3002}"),
        (wo::AS_ROOT, "root \u{3067}\u{306f}\u{4f7f}\u{3048}\u{307e}\u{305b}\u{3093}\u{3002}\u{81ea}\u{5206}\u{306e}\u{30a2}\u{30ab}\u{30a6}\u{30f3}\u{30c8}\u{3067}\u{30c0}\u{30c3}\u{30b7}\u{30e5}\u{30dc}\u{30fc}\u{30c9}\u{3092}\u{958b}\u{3044}\u{3066}\u{304b}\u{3089}\u{66f8}\u{304d}\u{51fa}\u{3057}\u{3066}\u{304f}\u{3060}\u{3055}\u{3044}\u{3002}"),
        (wo::TEMPLATE_MISSING, "\u{3053}\u{306e}\u{8a08}\u{753b}\u{306b}\u{306f}\u{3001}\u{3053}\u{306e}\u{30d0}\u{30fc}\u{30b8}\u{30e7}\u{30f3}\u{3067}\u{306f}\u{66f8}\u{304d}\u{51fa}\u{305b}\u{306a}\u{3044}\u{30b9}\u{30c6}\u{30c3}\u{30d7}\u{304c}\u{3042}\u{308a}\u{307e}\u{3059}\u{3002}"),
        (wo::WRITTEN, "\u{66f8}\u{304d}\u{51fa}\u{3057}\u{307e}\u{3057}\u{305f}\u{3002}\u{307e}\u{3060}\u{4f55}\u{3082}\u{5b9f}\u{884c}\u{3057}\u{3066}\u{3044}\u{307e}\u{305b}\u{3093}\u{3002}\u{5b9f}\u{884c}\u{3059}\u{308b}\u{524d}\u{306b} run.sh \u{3068}\u{5404}\u{30b9}\u{30c6}\u{30c3}\u{30d7}\u{3092}\u{8aad}\u{3093}\u{3067}\u{304f}\u{3060}\u{3055}\u{3044}\u{3002}\u{5b9f}\u{884c}\u{3057}\u{305f}\u{7d50}\u{679c}\u{3092} pezate \u{306f}\u{5143}\u{306b}\u{623b}\u{305b}\u{307e}\u{305b}\u{3093}\u{3002}"),
    ];
    for (en, want) in ja {
        assert_eq!(wo::t(Lang::Ja, en), want, "{en}");
    }
    // The way in Japanese: the question and the refusal with its code.
    let tty = Tty::new(script(vec![
        typed(b"/home/u/out\n"),
        typed(b"/home/u/other\n"),
        typed(b"n\n"),
        typed(b"\n"),
    ]));
    let mut w = FakeW::new();
    w.before = vec![Err(refused(ho::DEST_EXISTS))];
    go(&tty, &mut w, Lang::Ja);
    let out = tty.out();
    assert!(out.contains("\u{4e0a}\u{306e}\u{30d5}\u{30a9}\u{30eb}\u{30c0}\u{3092}\u{4f5c}\u{308a}\u{3001}\u{305d}\u{3053}\u{306b}\u{66f8}\u{304d}\u{51fa}\u{3057}\u{307e}\u{3059}\u{304b}? [y/N] "), "{out}");
    assert!(out.contains("(hand_off_dest_exists)\n"), "{out}");
    assert!(out.contains("\u{3069}\u{306e}\u{30d5}\u{30a9}\u{30eb}\u{30c0}\u{306b}\u{66f8}\u{304d}\u{51fa}\u{3057}\u{307e}\u{3059}\u{304b}? "), "{out}");
    assert_eq!(w.writes(), 0);
}
