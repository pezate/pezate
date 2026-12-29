// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The real device on real descriptors: a socket pair stands for the
//! terminal's input and output, and a pseudo-terminal for its modes.

use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use super::drain;
use crate::{Device, Event, Key, Size, Term, Tty, Waited, TERMINAL_ENTER, TERMINAL_RESET};

/// The real device for reading, waiting and writing, with scripted
/// modes: a socket has none.
struct OverFd {
    tty: Tty,
    mode: u32,
    discards: usize,
}

impl Device for OverFd {
    type Mode = u32;
    fn mode(&mut self) -> io::Result<u32> {
        Ok(self.mode)
    }
    fn raw(mode: &u32) -> u32 {
        mode | super::RAW
    }
    fn set_mode(&mut self, mode: &u32, _discard: bool) -> io::Result<()> {
        self.mode = *mode;
        Ok(())
    }
    fn discard_input(&mut self) -> io::Result<()> {
        // A socket has no tcflush: whatever was written stays readable,
        // which is the hard case for the question.
        self.discards += 1;
        Ok(())
    }
    fn wait(&mut self, timeout: Option<Duration>) -> io::Result<Waited> {
        self.tty.wait(timeout)
    }
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.tty.read(buf)
    }
    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.tty.write_all(bytes)
    }
    fn size(&mut self) -> Option<Size> {
        Some(Size { cols: 80, rows: 24 })
    }
}

/// A device over one end of a socket pair, and the other end.
fn over_socket() -> (OverFd, UnixStream) {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let input: OwnedFd = ours.try_clone().unwrap().into();
    let output: OwnedFd = ours.into();
    (
        OverFd {
            tty: Tty::from_fds(input, output),
            mode: super::COOKED,
            discards: 0,
        },
        theirs,
    )
}

#[test]
fn the_real_device_reads_waits_and_writes_on_its_descriptors() {
    let (mut dev, mut other) = over_socket();
    // Nothing to read: the wait times out.
    assert_eq!(
        dev.wait(Some(Duration::from_millis(1))).unwrap(),
        Waited::TimedOut
    );
    assert_eq!(dev.wait(Some(Duration::ZERO)).unwrap(), Waited::TimedOut);
    other.write_all(b"abc").unwrap();
    assert_eq!(dev.wait(None).unwrap(), Waited::Ready);
    let mut buf = [0u8; 16];
    assert_eq!(dev.read(&mut buf).unwrap(), 3);
    assert_eq!(&buf[..3], b"abc");
    dev.write_all(b"out").unwrap();
    let mut got = [0u8; 3];
    other.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"out");
    // A socket has no modes and no size: the real calls say so.
    assert!(dev.tty.mode().is_err());
    assert!(dev.tty.discard_input().is_err());
    assert_eq!(dev.tty.size(), None);
    assert!(Term::enter(dev.tty).is_err());
    // The other end closed: ready, and the read gives the end.
    let (mut dev, other) = over_socket();
    drop(other);
    assert_eq!(dev.wait(None).unwrap(), Waited::Ready);
    assert_eq!(dev.read(&mut buf).unwrap(), 0);
}

#[test]
fn keys_through_a_real_descriptor() {
    let (dev, mut other) = over_socket();
    let mut term = Term::enter(dev).unwrap();
    let mut entered = vec![0u8; TERMINAL_ENTER.len()];
    other.read_exact(&mut entered).unwrap();
    assert_eq!(entered, TERMINAL_ENTER);
    // A reply of the terminal and a key, in one write.
    other.write_all(b"\x1b[12;40R\x1b[<0;1;1Mq").unwrap();
    assert_eq!(
        term.next_event(Some(Duration::from_secs(5))).unwrap(),
        Event::Key(Key::Char('q'))
    );
    // A lone ESC becomes Esc after the short wait, in real time.
    other.write_all(b"\x1b").unwrap();
    assert_eq!(
        term.next_event(Some(Duration::from_secs(5))).unwrap(),
        Event::Key(Key::Esc)
    );
    // A cut sequence is dropped after the wait and the time-out is
    // told.
    other.write_all(b"\x1b[1;").unwrap();
    assert_eq!(
        term.next_event(Some(Duration::from_millis(200))).unwrap(),
        Event::Timeout
    );
    // A lone CR is Enter.
    other.write_all(b"\r").unwrap();
    assert_eq!(
        term.next_event(Some(Duration::from_secs(5))).unwrap(),
        Event::Key(Key::Enter)
    );
    drop(other);
    assert_eq!(drain(&mut term), [Event::Closed]);
}

#[test]
fn typeahead_in_one_read_does_not_confirm_on_a_real_descriptor() {
    // "G a Enter y Enter" written at once: one read(2) of the key
    // reader takes all of it. Nothing discards it for us here (a
    // socket has no tcflush), so only the reader's own dropping stands
    // between the typed-ahead `y` and the question.
    let (dev, mut other) = over_socket();
    let mut term = Term::enter(dev).unwrap();
    other.write_all(b"Ga\ny\n").unwrap();
    assert_eq!(
        term.next_event(Some(Duration::from_secs(5))).unwrap(),
        Event::Key(Key::Char('G'))
    );
    assert_eq!(
        term.next_event(Some(Duration::from_secs(5))).unwrap(),
        Event::Key(Key::Char('a'))
    );
    let mut lent = term.hand_back().unwrap();
    // Nothing more is typed, and the terminal is quiet: the question
    // is asked and sees no answer when the input ends.
    let asked = std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut buf = [0u8; 256];
        while !out.ends_with(b"[y/N] ") {
            let n = other.read(&mut buf).unwrap();
            assert!(n > 0, "the question was not asked");
            out.extend_from_slice(&buf[..n]);
        }
        other.shutdown(std::net::Shutdown::Write).unwrap();
        out
    });
    assert!(!lent.confirm("Approve this procedure?"));
    // What reached the other end: enter, reset, the question.
    let dev = lent.into_device();
    assert!(dev.discards >= 2);
    drop(dev);
    let mut want = TERMINAL_ENTER.to_vec();
    want.extend_from_slice(TERMINAL_RESET);
    want.extend_from_slice(b"Approve this procedure? [y/N] ");
    assert_eq!(asked.join().unwrap(), want);

    // The same descriptor does answer when `y` is typed after the
    // question is on the screen.
    let (dev, mut other) = over_socket();
    let term = Term::enter(dev).unwrap();
    let mut lent = term.hand_back().unwrap();
    let typist = std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut buf = [0u8; 256];
        while !out.ends_with(b"[y/N] ") {
            let n = other.read(&mut buf).unwrap();
            assert!(n > 0, "the question was not asked");
            out.extend_from_slice(&buf[..n]);
        }
        other.write_all(b"y\n").unwrap();
        other
    });
    assert!(lent.confirm("Approve this procedure?"));
    drop(typist.join().unwrap());
}

#[test]
fn input_that_stays_readable_does_not_confirm_on_a_real_descriptor() {
    // `y` and Enter are there before the question and nothing can drop
    // them (a socket has no tcflush): the terminal never gets quiet,
    // so the question is not asked and the answer is no, without a
    // long wait.
    let (dev, mut other) = over_socket();
    let term = Term::enter(dev).unwrap();
    let mut lent = term.hand_back().unwrap();
    other.write_all(b"y\n").unwrap();
    let began = std::time::Instant::now();
    assert!(!lent.confirm("Approve this procedure?"));
    assert!(!lent.wait_enter());
    assert!(began.elapsed() < Duration::from_secs(5));
    let dev = lent.into_device();
    assert!(dev.discards >= 4);
    // What reached the other end: enter and reset, and no question.
    let mut want = TERMINAL_ENTER.to_vec();
    want.extend_from_slice(TERMINAL_RESET);
    let mut out = vec![0u8; want.len()];
    other.read_exact(&mut out).unwrap();
    assert_eq!(out, want);
    other
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    assert!(other.read(&mut [0u8; 1]).is_err());
    drop(dev);
    // The same at the end of input: the descriptor is ready for ever.
    let (dev, other) = over_socket();
    let term = Term::enter(dev).unwrap();
    let mut lent = term.hand_back().unwrap();
    other.shutdown(std::net::Shutdown::Write).unwrap();
    assert!(!lent.confirm("Approve this procedure?"));
    assert!(!lent.wait_enter());
}

#[test]
fn a_pseudo_terminal_goes_raw_and_comes_back() {
    use rustix::termios::{tcgetattr, LocalModes};
    // The master side of a new pseudo-terminal answers the termios
    // calls for its terminal (pty(7)). Where none can be opened, there
    // is nothing to test.
    let Ok(master) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/ptmx")
    else {
        eprintln!("skipped: no /dev/ptmx");
        return;
    };
    let master: OwnedFd = master.into();
    let Ok(before) = tcgetattr(&master) else {
        eprintln!("skipped: no termios on /dev/ptmx");
        return;
    };
    let canonical = |fd: &OwnedFd| {
        let t = tcgetattr(fd).unwrap();
        (
            t.local_modes.contains(LocalModes::ICANON),
            t.local_modes.contains(LocalModes::ECHO),
            t.local_modes.contains(LocalModes::ISIG),
        )
    };
    let was = canonical(&master);
    let tty = || Tty::from_fds(master.try_clone().unwrap(), master.try_clone().unwrap());

    // Enter: raw (no line editing, no echo, no signal keys). Leave:
    // as before.
    let term = Term::enter(tty()).unwrap();
    assert_eq!(canonical(&master), (false, false, false));
    assert!(crate::device::is_armed_for_test());
    term.leave().unwrap();
    assert_eq!(canonical(&master), was);
    assert!(!crate::device::is_armed_for_test());

    // What the panic hook does: the terminal is given back before the
    // message is printed, once.
    let term = Term::enter(tty()).unwrap();
    assert_eq!(canonical(&master), (false, false, false));
    crate::device::restore_armed_for_test();
    assert_eq!(canonical(&master), was);
    assert!(!crate::device::is_armed_for_test());
    drop(term);
    assert_eq!(canonical(&master), was);

    // While the terminal is handed back, a panic leaves it alone:
    // nothing is armed.
    let term = Term::enter(tty()).unwrap();
    let lent = term.hand_back().unwrap();
    assert!(!crate::device::is_armed_for_test());
    assert_eq!(canonical(&master), was);
    drop(lent);
    let after = tcgetattr(&master).unwrap();
    assert_eq!(after.local_modes, before.local_modes);
    assert_eq!(after.input_modes, before.input_modes);
    assert_eq!(after.output_modes, before.output_modes);
}

#[test]
fn input_and_output_must_be_the_same_device() {
    let open = |path: &str| -> OwnedFd {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap()
            .into()
    };
    let same = crate::device::same_device_for_test;
    // One device opened twice, and a duplicate of a descriptor.
    let null = open("/dev/null");
    assert!(same(&null, &open("/dev/null")));
    assert!(same(&null, &null.try_clone().unwrap()));
    // Two different devices.
    assert!(!same(&null, &open("/dev/zero")));
    assert!(!same(&open("/dev/zero"), &null));
    // What is no character device is never the same, not even as
    // itself: a socket, a file.
    let (a, b) = UnixStream::pair().unwrap();
    let (a, b): (OwnedFd, OwnedFd) = (a.into(), b.into());
    assert!(!same(&a, &b));
    assert!(!same(&a, &a.try_clone().unwrap()));
    assert!(!same(&null, &a));
    let file: OwnedFd =
        std::fs::File::open(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
            .unwrap()
            .into();
    assert!(!same(&file, &file.try_clone().unwrap()));
    assert!(!same(&file, &null));
}
