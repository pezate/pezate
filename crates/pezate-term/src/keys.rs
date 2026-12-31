// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Bytes from the terminal, turned into keys.
//!
//! The parser is fed one byte at a time and keeps its state between
//! reads, so a sequence may arrive in pieces. What it knows comes from
//! ECMA-48 (the form of a control sequence: `CSI`, parameter bytes
//! `0x30..=0x3F`, intermediate bytes `0x20..=0x2F`, one final byte
//! `0x40..=0x7E`; control strings ended by `ST`), from console_codes(4)
//! and from the xterm control sequences document (the keys a terminal
//! sends, the bracketed paste marks `CSI 200 ~` and `CSI 201 ~`, the
//! mouse reports, the replies to device queries).
//!
//! The rules:
//!
//! - a sequence is at most [`SEQUENCE_MAX`] bytes, a control string
//!   (`OSC`, `DCS`, `APC`, `PM`, `SOS`) with its end included. A longer
//!   one is swallowed up to its end (the final byte; `BEL`, `ST`, `CAN`
//!   or `SUB` for a control string), over as many reads as it takes,
//!   and then every byte left in the read that held its end is
//!   swallowed too ([`Parser::read_ended`]): what comes right behind a
//!   sequence that long was not typed, and no byte of it is a key;
//! - a sequence the parser does not know gives nothing: no part of it
//!   is read as a character;
//! - every reply of a terminal gives nothing: a control sequence with a
//!   private parameter (`CSI ? ... c`, `CSI < ... M`), a cursor position
//!   report (`CSI ... R`), the three bytes after `CSI M` (the oldest
//!   mouse report), and every control string (`OSC`, `DCS`, `APC`, `PM`,
//!   `SOS`), whose text can come from outside (a window title);
//! - a sequence cut short (nothing more arrives within the wait of the
//!   reader) gives nothing; only an `ESC` with nothing after it is the
//!   Esc key;
//! - `CR` is the Enter key only when the reader says it came alone
//!   (the single byte of its read, and more, see `Term::next_event`):
//!   a line end inside pasted or typed-ahead text is no Enter. `LF` is
//!   never Enter;
//! - text between the paste marks is one [`Out::Paste`], never keys.
//!   After the mark that begins a paste, every byte is swallowed up to
//!   the mark that ends it, however slowly the text arrives: the short
//!   wait for the rest of a sequence does not end a paste. Only a long
//!   silence does (the reader's `PASTE_WAIT`), and then all of the
//!   paste is dropped. Dropping the input on purpose
//!   ([`Parser::discard`]) does not end a paste either.
//!
//! What the parser cannot know: whether bytes that arrive later than
//! the wait still belong to a sequence that was cut, or to a paste
//! that was silent for longer than the long wait. They are read as
//! typed. A screen that asks for a decision therefore drops the input
//! after it is drawn, and a decision that matters is asked again in
//! line form (see `Lent::confirm` of this crate).

/// The longest sequence the parser reads, in bytes, from its `ESC` (or
/// first byte) to its final byte.
pub const SEQUENCE_MAX: usize = 16;

/// The longest pasted text kept, in bytes. A longer paste gives nothing.
pub const PASTE_MAX: usize = 4096;

/// The mark that ends a bracketed paste.
const PASTE_END: &[u8] = b"\x1b[201~";

/// A key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    /// A printable character.
    Char(char),
    /// Enter: a `CR` that arrived alone.
    Enter,
    /// Esc: an `ESC` with nothing after it.
    Esc,
    /// Tab.
    Tab,
    /// Shift+Tab.
    BackTab,
    /// Backspace (`DEL` or `BS`).
    Backspace,
    /// Arrow up.
    Up,
    /// Arrow down.
    Down,
    /// Arrow left.
    Left,
    /// Arrow right.
    Right,
    /// Home.
    Home,
    /// End.
    End,
    /// Page up.
    PageUp,
    /// Page down.
    PageDown,
    /// Insert.
    Insert,
    /// Delete.
    Delete,
    /// A function key, 1 to 12.
    F(u8),
    /// A control key by its letter in lower case (`Ctrl('c')`), or
    /// `Ctrl('\\')`. The terminal is raw, so Ctrl+C, Ctrl+Z and Ctrl+\
    /// arrive here and send no signal.
    Ctrl(char),
}

/// What the parser gives for a byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Out {
    /// A key.
    Key(Key),
    /// Pasted text, without its control characters.
    Paste(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Between sequences.
    Ground,
    /// After `ESC`.
    Esc,
    /// In a control sequence, before its final byte.
    Csi,
    /// In a control sequence longer than [`SEQUENCE_MAX`]: swallowed up
    /// to its final byte.
    CsiTooLong,
    /// In a control string longer than [`SEQUENCE_MAX`]: swallowed up
    /// to its end; `true` after an `ESC` inside it.
    StrTooLong(bool),
    /// After the end of a sequence that was too long: every byte is
    /// swallowed until the reader says that the read is over
    /// ([`Parser::read_ended`]) or that nothing more arrived
    /// ([`Parser::expire`]).
    Flood,
    /// After `SS3` (`ESC O`).
    Ss3,
    /// In a control string; `true` after an `ESC` inside it.
    Str(bool),
    /// Swallowing this many more bytes (a mouse report's).
    Skip(u8),
    /// In a UTF-8 character that needs this many more bytes.
    Utf8(u8),
    /// Between the paste marks.
    Paste,
}

/// The parser. See the module's rules.
#[derive(Debug)]
pub struct Parser {
    state: State,
    /// The parameter and intermediate bytes of a control sequence, or
    /// the bytes of a UTF-8 character.
    seq: [u8; SEQUENCE_MAX],
    /// How many bytes of `seq` are used.
    body: usize,
    /// The bytes of the sequence so far, its first byte included.
    len: usize,
    paste: Vec<u8>,
    paste_too_long: bool,
    dropped: u64,
}

impl Default for Parser {
    fn default() -> Self {
        Parser::new()
    }
}

impl Parser {
    /// A parser between sequences.
    pub fn new() -> Parser {
        Parser {
            state: State::Ground,
            seq: [0; SEQUENCE_MAX],
            body: 0,
            len: 0,
            paste: Vec::new(),
            paste_too_long: false,
            dropped: 0,
        }
    }

    /// Forget everything read so far: the state is between sequences.
    pub fn reset(&mut self) {
        self.state = State::Ground;
        self.body = 0;
        self.len = 0;
        // Overwritten, not only forgotten: a paste may be a secret.
        self.seq.fill(0);
        self.paste.fill(0);
        std::hint::black_box(&mut self.paste);
        self.paste.clear();
        self.paste_too_long = false;
    }

    /// Whether a sequence has begun and not ended.
    pub fn pending(&self) -> bool {
        self.state != State::Ground
    }

    /// Whether the parser is between the paste marks: every byte is
    /// swallowed until the mark that ends the paste.
    pub fn in_paste(&self) -> bool {
        self.state == State::Paste
    }

    /// The input was dropped on purpose (`tcflush`): forget what was
    /// read so far. A paste that has begun is not over, since the rest
    /// of it may still be on its way: the parser stays between the
    /// paste marks and that paste gives nothing.
    pub fn discard(&mut self) {
        if self.state == State::Paste {
            self.paste.fill(0);
            std::hint::black_box(&mut self.paste);
            self.paste.clear();
            self.paste_too_long = true;
        } else {
            self.reset();
        }
    }

    /// How many sequences, characters and pastes were dropped so far.
    /// A sequence that was too long counts once, with all that was
    /// swallowed behind it.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// The bytes of one read(2) were all fed, and the read did not fill
    /// the reader's buffer (one that did may go on in the next read).
    /// What was swallowed behind a sequence that was too long ends
    /// here: the next read is read as typed. A sequence that is still
    /// going on, too long or not, is not ended by this.
    pub fn read_ended(&mut self) {
        if self.state == State::Flood {
            self.reset();
        }
    }

    /// Nothing more arrived within the wait: an `ESC` alone is the Esc
    /// key, anything else that had begun is dropped. For a paste the
    /// caller waits much longer than for a sequence
    /// ([`Parser::in_paste`]); all of the paste is dropped then, and no
    /// byte of it is a key.
    pub fn expire(&mut self) -> Option<Key> {
        let state = self.state;
        self.reset();
        match state {
            // Counted when the sequence that was too long ended.
            State::Ground | State::Flood => None,
            State::Esc => Some(Key::Esc),
            _ => {
                self.dropped += 1;
                None
            }
        }
    }

    fn drop_it(&mut self) -> Option<Out> {
        self.dropped += 1;
        self.reset();
        None
    }

    /// A sequence that was too long is over (or broken): it is dropped,
    /// and so is every byte that follows in the same read.
    fn flood(&mut self) -> Option<Out> {
        self.dropped += 1;
        self.reset();
        self.state = State::Flood;
        None
    }

    fn key(&mut self, key: Key) -> Option<Out> {
        self.reset();
        Some(Out::Key(key))
    }

    /// Take one byte. `alone` tells that the byte came alone: the only
    /// one of its read, and not right behind other input.
    pub fn feed(&mut self, b: u8, alone: bool) -> Option<Out> {
        match self.state {
            State::Ground => self.ground(b, alone),
            State::Esc => self.esc(b),
            State::Csi => self.csi(b),
            State::CsiTooLong => self.csi_too_long(b),
            State::Ss3 => self.ss3(b),
            State::Str(after_esc) => self.string(b, after_esc),
            State::StrTooLong(after_esc) => self.string_too_long(b, after_esc),
            State::Flood => None,
            State::Skip(n) => {
                if n <= 1 {
                    self.drop_it()
                } else {
                    self.state = State::Skip(n - 1);
                    None
                }
            }
            State::Utf8(need) => self.utf8(b, need),
            State::Paste => self.paste(b),
        }
    }

    fn ground(&mut self, b: u8, alone: bool) -> Option<Out> {
        match b {
            0x1b => {
                self.state = State::Esc;
                self.len = 1;
                None
            }
            b'\r' if alone => self.key(Key::Enter),
            b'\r' => self.drop_it(),
            b'\t' => self.key(Key::Tab),
            0x08 | 0x7f => self.key(Key::Backspace),
            0x01..=0x1a => self.key(Key::Ctrl(char::from(b + 0x60))),
            0x1c => self.key(Key::Ctrl('\\')),
            0x00 | 0x1d..=0x1f => self.drop_it(),
            0x20..=0x7e => self.key(Key::Char(char::from(b))),
            0x80..=0x9f => self.c1(b, 1),
            0xc2..=0xdf => self.utf8_start(b, 1),
            0xe0..=0xef => self.utf8_start(b, 2),
            0xf0..=0xf4 => self.utf8_start(b, 3),
            _ => self.drop_it(),
        }
    }

    /// A C1 control: the 8-bit forms of `CSI`, `SS3` and the openers of
    /// the control strings begin what their 7-bit forms begin.
    fn c1(&mut self, b: u8, len: usize) -> Option<Out> {
        self.len = len;
        match b {
            0x9b => self.state = State::Csi,
            0x8f => self.state = State::Ss3,
            0x90 | 0x98 | 0x9d | 0x9e | 0x9f => self.state = State::Str(false),
            _ => return self.drop_it(),
        }
        None
    }

    fn esc(&mut self, b: u8) -> Option<Out> {
        self.len = 2;
        match b {
            b'[' => self.state = State::Csi,
            b'O' => self.state = State::Ss3,
            b']' | b'P' | b'X' | b'^' | b'_' => self.state = State::Str(false),
            // The first ESC is dropped; this one begins again.
            0x1b => {
                self.dropped += 1;
                self.len = 1;
            }
            // ESC and a character (Alt and a key): unknown.
            _ => return self.drop_it(),
        }
        None
    }

    fn csi(&mut self, b: u8) -> Option<Out> {
        match b {
            0x20..=0x3f => {
                if self.len >= SEQUENCE_MAX - 1 {
                    // No room left for a final byte.
                    self.state = State::CsiTooLong;
                } else {
                    self.seq[self.body] = b;
                    self.body += 1;
                    self.len += 1;
                }
                None
            }
            0x40..=0x7e => self.csi_final(b),
            _ => self.broken(b),
        }
    }

    fn csi_too_long(&mut self, b: u8) -> Option<Out> {
        match b {
            0x20..=0x3f => None,
            // Its final byte, or a byte that cannot be in a control
            // sequence (an `ESC` too: it begins nothing here).
            _ => self.flood(),
        }
    }

    /// A byte that cannot be in a control sequence ends it with nothing;
    /// an `ESC` begins the next sequence.
    fn broken(&mut self, b: u8) -> Option<Out> {
        self.dropped += 1;
        self.reset();
        if b == 0x1b {
            self.state = State::Esc;
            self.len = 1;
        }
        None
    }

    fn csi_final(&mut self, fin: u8) -> Option<Out> {
        let seq = self.seq;
        let body = &seq[..self.body];
        if body.is_empty() {
            return match fin {
                b'A' => self.key(Key::Up),
                b'B' => self.key(Key::Down),
                b'C' => self.key(Key::Right),
                b'D' => self.key(Key::Left),
                b'H' => self.key(Key::Home),
                b'F' => self.key(Key::End),
                b'Z' => self.key(Key::BackTab),
                // The oldest mouse report: three more bytes follow.
                b'M' => {
                    self.state = State::Skip(3);
                    None
                }
                // The Linux console's F1 to F5 (`ESC [ [ A`): one more
                // byte follows.
                b'[' => {
                    self.state = State::Skip(1);
                    None
                }
                _ => self.drop_it(),
            };
        }
        if fin != b'~' || !body.iter().all(u8::is_ascii_digit) {
            return self.drop_it();
        }
        // At most 13 digits (the length limit): no overflow.
        let n = body.iter().fold(0u64, |n, d| n * 10 + u64::from(*d - b'0'));
        match n {
            1 | 7 => self.key(Key::Home),
            2 => self.key(Key::Insert),
            3 => self.key(Key::Delete),
            4 | 8 => self.key(Key::End),
            5 => self.key(Key::PageUp),
            6 => self.key(Key::PageDown),
            11..=15 => self.key(Key::F((n - 10) as u8)),
            17..=21 => self.key(Key::F((n - 11) as u8)),
            23 | 24 => self.key(Key::F((n - 12) as u8)),
            200 => {
                self.reset();
                self.state = State::Paste;
                None
            }
            _ => self.drop_it(),
        }
    }

    fn ss3(&mut self, b: u8) -> Option<Out> {
        match b {
            b'A' => self.key(Key::Up),
            b'B' => self.key(Key::Down),
            b'C' => self.key(Key::Right),
            b'D' => self.key(Key::Left),
            b'H' => self.key(Key::Home),
            b'F' => self.key(Key::End),
            b'P' => self.key(Key::F(1)),
            b'Q' => self.key(Key::F(2)),
            b'R' => self.key(Key::F(3)),
            b'S' => self.key(Key::F(4)),
            0x1b => self.broken(b),
            _ => self.drop_it(),
        }
    }

    /// A control string is swallowed whole up to `BEL`, `ST` (`ESC \`
    /// or its 8-bit form), `CAN` or `SUB`. One whose end is not within
    /// [`SEQUENCE_MAX`] bytes is too long.
    fn string(&mut self, b: u8, after_esc: bool) -> Option<Out> {
        if self.len >= SEQUENCE_MAX {
            self.state = State::StrTooLong(after_esc);
            return self.string_too_long(b, after_esc);
        }
        self.len += 1;
        match b {
            0x07 | 0x18 | 0x1a | 0x9c => self.drop_it(),
            b'\\' if after_esc => self.drop_it(),
            0x1b => {
                self.state = State::Str(true);
                None
            }
            _ => {
                self.state = State::Str(false);
                None
            }
        }
    }

    /// The rest of a control string that is too long, whatever its
    /// length, up to the same ends as [`Parser::string`].
    fn string_too_long(&mut self, b: u8, after_esc: bool) -> Option<Out> {
        match b {
            0x07 | 0x18 | 0x1a | 0x9c => self.flood(),
            b'\\' if after_esc => self.flood(),
            _ => {
                self.state = State::StrTooLong(b == 0x1b);
                None
            }
        }
    }

    fn utf8_start(&mut self, b: u8, need: u8) -> Option<Out> {
        self.seq[0] = b;
        self.body = 1;
        self.len = 1;
        self.state = State::Utf8(need);
        None
    }

    fn utf8(&mut self, b: u8, need: u8) -> Option<Out> {
        if !(0x80..=0xbf).contains(&b) {
            // Not a continuation: the character is dropped and this
            // byte is read on its own. It is not alone any more.
            self.dropped += 1;
            self.reset();
            return self.ground(b, false);
        }
        self.seq[self.body] = b;
        self.body += 1;
        self.len += 1;
        if need > 1 {
            self.state = State::Utf8(need - 1);
            return None;
        }
        let c = std::str::from_utf8(&self.seq[..self.body])
            .ok()
            .and_then(|s| s.chars().next());
        match c {
            Some(c) if ('\u{80}'..='\u{9f}').contains(&c) => {
                self.reset();
                self.c1(c as u8, 2)
            }
            Some(c) if c.is_control() => self.drop_it(),
            Some(c) => self.key(Key::Char(c)),
            None => self.drop_it(),
        }
    }

    fn paste(&mut self, b: u8) -> Option<Out> {
        self.paste.push(b);
        if self.paste.ends_with(PASTE_END) {
            let text_len = self.paste.len() - PASTE_END.len();
            if self.paste_too_long || text_len > PASTE_MAX {
                return self.drop_it();
            }
            let text: String = String::from_utf8_lossy(&self.paste[..text_len])
                .chars()
                .filter(|c| !c.is_control() && *c != char::REPLACEMENT_CHARACTER)
                .collect();
            self.reset();
            return Some(Out::Paste(text));
        }
        if self.paste.len() > PASTE_MAX + PASTE_END.len() {
            // Keep only what the end mark can still match.
            self.paste_too_long = true;
            let cut = self.paste.len() - PASTE_END.len();
            self.paste.drain(..cut);
        }
        None
    }
}
