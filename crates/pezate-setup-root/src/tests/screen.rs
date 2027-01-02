// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Where the screen is kept and where it is cleared: the bytes of both
//! resets and where the launcher writes each.

use super::{os, Fake};
use crate::flow::{run, End};
use crate::{real, Screen};

// ------------------------------------------------------------ the bytes

#[test]
fn the_kept_screen_resets_everything_but_clears_nothing() {
    assert_eq!(
        crate::TERMINAL_RESTORE,
        b"\x1b7\x1b[?1049l\x1b7\x1b[?6l\x1b[r\x1b8\x0f\x1b(B\x1b[0m\x1b]104\x07\x1b]110\x07\x1b]111\x07\x1b[?7h\x1b[?25h"
    );
    let r = crate::TERMINAL_RESTORE;
    let has = |n: &[u8]| r.windows(n.len()).any(|w| w == n);
    let pos = |n: &[u8]| r.windows(n.len()).position(|w| w == n).unwrap();
    // The cursor is saved before the alternate screen is left: leaving
    // it restores the cursor as DECRC does (also on the normal screen on
    // xterm-like terminals), so it must restore the position of now.
    assert!(r.starts_with(b"\x1b7\x1b[?1049l"));
    // No clear and no move home of its own.
    assert!(!has(b"\x1b[2J") && !has(b"\x1b[H") && !has(b"\x1b[J") && !has(b"\x1bc"));
    // The cursor is saved before the two that move it home and put back
    // after them; the attributes and the character set are reset after
    // that (DECRC puts back the saved ones).
    assert!(pos(b"\x1b7") < pos(b"\x1b[?6l") && pos(b"\x1b[?6l") < pos(b"\x1b[r"));
    assert!(pos(b"\x1b[r") < pos(b"\x1b8"));
    assert!(pos(b"\x1b8") < pos(b"\x1b[0m") && pos(b"\x1b8") < pos(b"\x1b(B"));
    // Every reset of the clearing sequence but the clear is in it.
    for part in [
        &b"\x1b[?1049l"[..],
        b"\x0f",
        b"\x1b(B",
        b"\x1b[0m",
        b"\x1b]104\x07",
        b"\x1b]110\x07",
        b"\x1b]111\x07",
        b"\x1b[r",
        b"\x1b[?6l",
        b"\x1b[?7h",
        b"\x1b[?25h",
    ] {
        assert!(has(part), "{part:?}");
        assert!(
            crate::TERMINAL_RESET.windows(part.len()).any(|w| w == part),
            "{part:?}"
        );
    }
    assert_eq!(real::reset_bytes(Screen::Keep, Some(40)), r);
}

#[test]
fn the_clear_scrolls_the_screen_up_then_clears_it() {
    // Unknown size: the fixed sequence as before.
    assert_eq!(crate::terminal_clear(None), crate::TERMINAL_RESET);
    assert_eq!(crate::terminal_clear(Some(0)), crate::TERMINAL_RESET);
    assert_eq!(
        crate::terminal_clear(Some(crate::SCROLL_MAX + 1)),
        crate::TERMINAL_RESET
    );
    let head = &crate::TERMINAL_RESET[..crate::TERMINAL_RESET.len() - 7];
    let mut want = head.to_vec();
    want.extend_from_slice(b"\x1b[3;1H\n\n\n\x1b[H\x1b[2J");
    assert_eq!(crate::terminal_clear(Some(3)), want);
    let big = crate::terminal_clear(Some(50));
    assert!(big.ends_with(b"\x1b[H\x1b[2J"));
    assert_eq!(big.iter().filter(|b| **b == b'\n').count(), 50);
    assert!(big.starts_with(head));
    assert_eq!(real::reset_bytes(Screen::Clear, Some(3)), want);
    assert_eq!(
        real::reset_bytes(Screen::Clear, None),
        crate::TERMINAL_RESET
    );
}

// ---------------------------------------------- where the screen is cleared

fn restores(h: &Fake) -> Vec<&str> {
    h.log
        .iter()
        .map(String::as_str)
        .filter(|l| l.starts_with("restore"))
        .collect()
}

#[test]
fn the_screen_is_cleared_right_before_the_root_screen_only() {
    // With the key step: cleared after the bundle (the key step starts
    // on a clean screen), kept after each ssh-keygen, cleared again right
    // before the hand-off.
    let mut h = Fake::new();
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("handoff_failed"));
    assert_eq!(
        restores(&h),
        ["restore", "restore keep", "restore keep", "restore"]
    );
    let n = h.log.len();
    assert_eq!(h.log[n - 2..], ["restore", "hand_off"]);
    // Without a person to make a key for: cleared once, before the
    // hand-off, as before.
    let mut h = Fake::new();
    h.env.remove("SUDO_UID");
    h.env.remove("SUDO_GID");
    h.env.remove("SUDO_USER");
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("handoff_failed"));
    assert_eq!(restores(&h), ["restore"]);
    let n = h.log.len();
    assert_eq!(h.log[n - 2..], ["restore", "hand_off"]);
}

#[test]
fn a_terminal_that_cannot_be_cleared_before_the_root_screen_writes_nothing() {
    // The fake fails every restore; with the key step the first is the
    // clear before it, so the run never reaches the hand-off either way.
    let mut h = Fake::new();
    h.restore_ok = false;
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("terminal_unwritable")
    );
    assert!(!h.started("hand_off") && !h.started("key_child 1000 Create"));
}

#[test]
fn a_key_step_that_fails_clears_the_screen_before_the_last_lines() {
    let mut h = Fake::new();
    h.keygen = Err("approval_key_failed");
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("approval_key_failed")
    );
    // Cleared before the step, kept through it, cleared once it stopped
    // (the launcher's last lines follow on standard error).
    assert_eq!(restores(&h), ["restore", "restore keep", "restore"]);
    assert_eq!(h.log.last().unwrap(), "restore");
    assert_eq!(h.said.last().unwrap(), crate::approver::KEY_FAILED_LINE);
    // End of file at the pause: the same.
    let mut h = Fake::new();
    h.ready = false;
    assert_eq!(run(&mut h, &os(&["en"])), End::Stopped("cancelled".into()));
    assert_eq!(restores(&h), ["restore", "restore"]);
}

// ------------------------------------------- the bytes around the key step

/// The bytes the terminal gets from the end of the front to the
/// hand-off, for a new key, in `lang`: the clear, the heading, the
/// first paragraph and the two lines, each after an empty line, then an
/// empty line and the pause (with the newline the person's Enter
/// echoes), the first ssh-keygen, the kept reset, an empty line and the
/// line before -y, the second ssh-keygen, the kept reset, the clear
/// before the root screen.
fn key_step_bytes(lang: pezate_i18n::Lang) -> Vec<u8> {
    use crate::approver as a;
    // The Fake's terminal is 80 columns wide: the lines are wrapped at 72.
    let line = |l: &str| format!("{}\n", crate::texts::step_text(lang, l, Some(80))).into_bytes();
    let mut want = crate::terminal_clear(Some(5));
    want.extend(format!("{}\n", crate::texts::shown(lang, &a::key_step_heading())).into_bytes());
    want.push(b'\n');
    want.extend(line(a::KEY_STEP_HEADING));
    want.push(b'\n');
    want.extend(line(a::KEY_CREATE_LINE));
    want.push(b'\n');
    want.extend(line(a::KEY_PASSPHRASE_LINE));
    want.push(b'\n');
    want.extend(crate::texts::step_prompt(lang, a::KEY_READY_PROMPT, Some(80)).into_bytes());
    want.push(b'\n');
    want.extend_from_slice(b"<ssh-keygen Create>");
    want.extend_from_slice(crate::TERMINAL_RESTORE);
    want.push(b'\n');
    want.extend(line(a::KEY_RECHECK_LINE));
    want.extend_from_slice(b"<ssh-keygen Check>");
    want.extend_from_slice(crate::TERMINAL_RESTORE);
    want.extend(crate::terminal_clear(Some(5)));
    want.extend_from_slice(b"<hand-off>");
    want
}

#[test]
fn the_key_step_starts_on_a_clear_screen_and_each_prompt_on_its_own_line() {
    for (tag, lang) in [("en", pezate_i18n::Lang::En), ("ja", pezate_i18n::Lang::Ja)] {
        let mut h = Fake::new();
        assert_eq!(run(&mut h, &os(&[tag])), End::Refused("handoff_failed"));
        assert_eq!(
            String::from_utf8_lossy(&h.screen),
            String::from_utf8_lossy(&key_step_bytes(lang)),
            "{tag}"
        );
        // Every pezate line before an ssh-keygen run ends with a newline:
        // ssh-keygen's own questions start at column 0.
        for m in ["<ssh-keygen Create>", "<ssh-keygen Check>"] {
            let at = h
                .screen
                .windows(m.len())
                .position(|w| w == m.as_bytes())
                .unwrap();
            assert_eq!(h.screen[at - 1], b'\n', "{tag}");
        }
    }
    // In Japanese the heading and the pause are translated.
    let ja = key_step_bytes(pezate_i18n::Lang::Ja);
    let en = key_step_bytes(pezate_i18n::Lang::En);
    let has = |b: &[u8], s: &str| b.windows(s.len()).any(|w| w == s.as_bytes());
    assert!(has(
        &en,
        "== Approval key ==\n\npezate setup: approval key step\n\n"
    ));
    assert!(has(&ja, "== \u{627f}\u{8a8d}\u{306e}\u{9375} ==\n\n"));
    assert!(!has(&ja, crate::approver::STEP_KEY));
    assert!(!has(&ja, crate::approver::KEY_STEP_HEADING));
    assert!(!has(&ja, crate::approver::KEY_READY_PROMPT));
}

#[test]
fn the_key_step_heading_is_the_first_line_after_the_clear() {
    // Also when the step stops at once (the place cannot be used): the
    // heading, then the clear before the last lines; the reason is held
    // and printed after that clear.
    let mut h = Fake::new();
    h.key_states = [Ok(crate::approver::KeyState::Neither), Err(())].into();
    let _ = run(&mut h, &os(&["en"]));
    let mut want = crate::terminal_clear(Some(5));
    want.extend_from_slice(b"== Approval key ==\n\npezate setup: approval key step\n");
    want.extend(crate::terminal_clear(Some(5)));
    assert!(
        h.screen.starts_with(&want),
        "{:?}",
        String::from_utf8_lossy(&h.screen)
    );
    assert_eq!(h.reasons, [crate::approver::KEY_UNUSABLE_LINE]);
}

// ------------------------------------------------ the layout of the key step

/// What the person sees of `screen`: each clear as the line `<clear>`
/// (the screen is empty after it: the line feeds of
/// [`crate::terminal_clear`] only scroll the old lines into the
/// scrollback), the kept reset removed.
fn visible(screen: &[u8]) -> String {
    let clear = String::from_utf8(crate::terminal_clear(Some(5))).unwrap();
    let keep = String::from_utf8(crate::TERMINAL_RESTORE.to_vec()).unwrap();
    String::from_utf8_lossy(screen)
        .replace(&clear, "<clear>\n")
        .replace(&keep, "")
}

/// Whether `line` is a command, a path or another word alone (it may be
/// wider than the wrap width: such words are never broken).
fn alone(line: &str) -> bool {
    let body = line.trim();
    !body.contains(' ') || crate::texts::KEEP_WHOLE.contains(&body)
}

/// The rules of the screen layout for the visible text of a key step,
/// wrapped to `width`: no line wider than that but a word alone, never
/// two empty lines in a row, and each question (`prompts`, as shown)
/// last on the screen, alone on its line after an empty line.
fn check_layout(text: &str, width: usize, prompts: &[String], what: &str) {
    let lines: Vec<&str> = text.split('\n').collect();
    for l in &lines {
        let l = l.trim_end_matches(' ');
        assert!(
            pezate_i18n::width(l) <= width || alone(l),
            "{what}: {width}: {l}\n{text}"
        );
    }
    for p in lines.windows(2) {
        assert!(
            !(p[0].is_empty() && p[1].is_empty()),
            "{what}: two empty lines\n{text}"
        );
    }
    for q in prompts {
        // The question: the prompt's last paragraph, maybe wrapped.
        let last = q.rsplit("\n\n").next().unwrap();
        let at = text
            .find(&format!("\n\n{last}\n<ssh-keygen"))
            .or_else(|| text.find(&format!("\n\n{last}\n\n")))
            .or_else(|| text.find(&format!("\n\n{last}\n<clear>")));
        assert!(at.is_some(), "{what}: {last:?} is not last\n{text}");
    }
}

#[test]
fn the_key_step_is_wrapped_and_laid_out_in_every_language() {
    use crate::approver as a;
    use crate::approver::{KeyState, Passphrase};
    for lang in pezate_i18n::Lang::ALL {
        let tag = lang.tag();
        for columns in [None, Some(80), Some(60), Some(40), Some(20)] {
            let width = pezate_i18n::wrap_width(columns);
            // A new key: something typed at the pause, then a key
            // without a passphrase that is asked again.
            let mut h = Fake::new();
            h.columns = columns;
            h.typed = 1;
            h.keypass = [Ok(Passphrase::Empty), Ok(Passphrase::Set)].into();
            assert_eq!(run(&mut h, &os(&[tag])), End::Refused("handoff_failed"));
            let text = visible(&h.screen);
            let prompts: Vec<String> = [a::KEY_READY_PROMPT, a::KEY_READY_TYPED_PROMPT]
                .iter()
                .map(|p| crate::texts::step_prompt(lang, p, columns))
                .collect();
            check_layout(&text, width, &prompts, tag);
            // The explanation and the question are two paragraphs.
            for p in &prompts {
                assert!(p.contains("\n\n"), "{tag}: {p}");
                assert!(text.contains(p.as_str()), "{tag}: {p}\n{text}");
            }
            let retry = crate::texts::step_text(lang, &a::key_retry_line(2), columns);
            // After what ssh-keygen printed (its last line ends; the
            // marker here does not), after an empty line.
            assert!(
                text.contains(&format!("<ssh-keygen Create>\n{retry}\n")),
                "{tag}\n{text}"
            );
            // An existing pair.
            let mut h = Fake::new();
            h.columns = columns;
            h.key_states = [Ok(KeyState::Both)].into();
            assert_eq!(run(&mut h, &os(&[tag])), End::Refused("handoff_failed"));
            check_layout(&visible(&h.screen), width, &[], tag);
        }
    }
}

#[test]
fn the_key_step_at_80_columns_in_english() {
    let mut h = Fake::new();
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("handoff_failed"));
    let want = "<clear>
== Approval key ==

pezate setup: approval key step

pezate setup: creating your approval key with ssh-keygen as you (not as
root), in ~/.config/pezate/approval_ed25519. pezate does not read the
private key or its passphrase (only ssh-keygen does).

Choose a passphrase for this key. You type it at every approval, and
pezate refuses an empty one. If you forget it, nobody can recover it:
you then make a new key and register it again (see \"2. Allow yourself to
approve\" in the getting-started guide).

Do not type the passphrase yet. After you press Enter, ssh-keygen starts
and asks for it 3 times: twice to make the key and once to check it.
Nothing appears while you type, not even *; ssh-keygen works that way,
and it does receive what you type.

Press Enter to start ssh-keygen > 
<ssh-keygen Create>
pezate setup: the key was made. To check it, ssh-keygen -y asks you for
the same passphrase once more. Nothing appears while you type.
<ssh-keygen Check><clear>
<hand-off>";
    assert_eq!(visible(&h.screen), want);
}
