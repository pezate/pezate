// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! packaging/build-apt-repo.py, the unsigned apt repository tree of a
//! release, run on tiny synthetic packages built here with dpkg-deb
//! --build (named pezate, the one package install_pezate.sh lets apt
//! install, with made-up test versions and no real contents; one test
//! package is pezate-test-dummy, to be refused): the same inputs give
//! the same bytes, the Packages stanzas, the Release hashes and the
//! by-hash copies agree with the files, Date and Valid-Until come from
//! SOURCE_DATE_EPOCH, a Release that would expire within 7 days of now
//! or whose Date is more than 1 day ahead is refused (every date is
//! relative to now, so no test expires), each refusal (65 files, a file
//! over 100 MiB and a FIFO included) leaves no output, and the suite,
//! component, architecture and package agree with what
//! packaging/install_pezate.sh tells apt.
//! Skipped (with a message) when python3 or dpkg-deb is not installed.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const TOOL_SRC: &str = include_str!("../../../packaging/build-apt-repo.py");
const GET: &str = include_str!("../../../packaging/install_pezate.sh");
const RELEASE_YML: &str = include_str!("../../../.github/workflows/release.yml");
const README: &str = include_str!("../../../packaging/README");

const PKG: &str = "pezate";
const V1: &str = "0.0.1-1~test1";
const DEB1: &str = "pezate_0.0.1-1.test1_amd64.deb";
const V2: &str = "0.0.2-1~test1";
const DEB2: &str = "pezate_0.0.2-1.test1_all.deb";
const INDEX: &str = "dists/noble/main/binary-amd64";
const DAY: u64 = 86400;

fn have(cmd: &str, arg: &str) -> bool {
    Command::new(cmd)
        .arg(arg)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn have_tools() -> bool {
    let ok = have("python3", "--version") && have("dpkg-deb", "--version");
    if !ok {
        eprintln!(
            "skipped: python3 or dpkg-deb is not installed, packaging/build-apt-repo.py cannot run"
        );
    }
    ok
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A SOURCE_DATE_EPOCH one day ago: passes the 7-day check.
fn recent() -> String {
    (now() - DAY).to_string()
}

/// The standard control file of a synthetic package, plus `extra`
/// (raw lines, each ending in a newline).
fn control(package: &str, version: &str, arch: &str, extra: &str) -> String {
    format!(
        "Package: {package}\nVersion: {version}\nArchitecture: {arch}\n\
         Maintainer: Nobody <nobody@example.invalid>\nInstalled-Size: 1\n\
         Depends: libc6 (>= 2.34)\nDescription: synthetic test package\n \
         Not a real package.\n .\n Second paragraph.\n{extra}"
    )
}

/// A private scratch directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let dir =
            std::env::temp_dir().join(format!("pezate-aptrepo-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }

    /// Builds a .deb named `file` from the control bytes, with dpkg-deb
    /// --nocheck so that a bad control file can be built too.
    fn deb_raw(&self, file: &str, control: &[u8]) -> PathBuf {
        let root = self.0.join(format!("root-{file}"));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("DEBIAN")).unwrap();
        std::fs::create_dir_all(root.join("usr/share/doc/pezate-synthetic")).unwrap();
        std::fs::write(
            root.join("usr/share/doc/pezate-synthetic/README"),
            "synthetic test data\n",
        )
        .unwrap();
        std::fs::write(root.join("DEBIAN/control"), control).unwrap();
        let out = self.0.join(file);
        let o = Command::new("dpkg-deb")
            .args(["--nocheck", "--root-owner-group", "-Zgzip", "--build"])
            .arg(&root)
            .arg(&out)
            .env("SOURCE_DATE_EPOCH", "1700000000")
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        std::fs::remove_dir_all(&root).unwrap();
        out
    }

    fn deb(&self, file: &str, package: &str, version: &str, arch: &str) -> PathBuf {
        self.deb_raw(file, control(package, version, arch, "").as_bytes())
    }

    /// The default inputs: two versions of pezate, amd64 and all.
    fn debs(&self) -> Vec<PathBuf> {
        vec![
            self.deb(DEB1, PKG, V1, "amd64"),
            self.deb(DEB2, PKG, V2, "all"),
        ]
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs the tool; returns (exit code, stdout, stderr).
fn run(
    out: &Path,
    debs: &[PathBuf],
    epoch: Option<&str>,
    extra: &[&str],
) -> (Option<i32>, String, String) {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/build-apt-repo.py");
    let mut cmd = Command::new("python3");
    cmd.arg("-I")
        .arg(&script)
        .args(extra)
        .arg("--output")
        .arg(out)
        .args(debs);
    cmd.env_remove("SOURCE_DATE_EPOCH");
    if let Some(e) = epoch {
        cmd.env("SOURCE_DATE_EPOCH", e);
    }
    let o = cmd.output().unwrap();
    (
        o.status.code(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

/// Every regular file under dir, relative path -> bytes.
fn tree(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let ft = std::fs::symlink_metadata(&p).unwrap().file_type();
            assert!(!ft.is_symlink(), "{} is a symbolic link", p.display());
            if ft.is_dir() {
                walk(base, &p, out);
            } else {
                let rel = p.strip_prefix(base).unwrap().to_str().unwrap().to_string();
                out.insert(rel, std::fs::read(&p).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

/// Every entry of dir and below with its mode bits.
fn modes(dir: &Path) -> Vec<(PathBuf, u32)> {
    use std::os::unix::fs::PermissionsExt;
    let mut out = vec![(
        dir.to_path_buf(),
        std::fs::metadata(dir).unwrap().permissions().mode() & 0o7777,
    )];
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        let m = std::fs::symlink_metadata(&p).unwrap();
        if m.is_dir() {
            out.extend(modes(&p));
        } else {
            out.push((p, m.permissions().mode() & 0o7777));
        }
    }
    out
}

fn sha256(path: &Path) -> String {
    let o = Command::new("sha256sum").arg(path).output().unwrap();
    assert!(o.status.success());
    String::from_utf8(o.stdout)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_string()
}

/// The stanzas of a deb822 file, as (field name, value) lists; a
/// continuation line is appended to the value after a newline.
fn stanzas(text: &str) -> Vec<Vec<(String, String)>> {
    let mut out = Vec::new();
    let mut cur: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else if line.starts_with(' ') {
            let last = cur.last_mut().unwrap();
            last.1.push('\n');
            last.1.push_str(line);
        } else {
            let (k, v) = line.split_once(':').unwrap();
            cur.push((k.to_string(), v.trim().to_string()));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn get<'a>(stanza: &'a [(String, String)], key: &str) -> &'a str {
    &stanza
        .iter()
        .find(|(k, _)| k == key)
        .unwrap_or_else(|| panic!("no {key}"))
        .1
}

/// Builds the repository into scratch/<name>; returns its path and the
/// tool's stdout.
fn build(s: &Scratch, name: &str, debs: &[PathBuf], epoch: &str) -> (PathBuf, String) {
    let out = s.path(name);
    let (code, stdout, stderr) = run(&out, debs, Some(epoch), &[]);
    assert_eq!(code, Some(0), "{stderr}");
    (out, stdout)
}

/// Names in the scratch directory that the tool left behind: anything
/// but the inputs and the given outputs.
fn leftovers(s: &Scratch, keep: &[&str]) -> Vec<String> {
    std::fs::read_dir(&s.0)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| !n.ends_with(".deb") && !keep.contains(&n.as_str()))
        .collect()
}

#[test]
fn same_inputs_give_the_same_bytes_layout_and_modes() {
    if !have_tools() {
        return;
    }
    let s = Scratch::new("repro");
    let debs = s.debs();
    let epoch = recent();
    let (a, out_a) = build(&s, "a", &debs, &epoch);
    // The order of the arguments does not matter either.
    let reversed: Vec<PathBuf> = debs.iter().rev().cloned().collect();
    let (b, out_b) = build(&s, "b", &reversed, &epoch);
    let ta = tree(&a);
    assert_eq!(ta, tree(&b));
    assert_eq!(out_a, out_b);
    let names: Vec<&str> = ta.keys().map(String::as_str).collect();
    let packages = sha256(&a.join(INDEX).join("Packages"));
    let packages_gz = sha256(&a.join(INDEX).join("Packages.gz"));
    let mut want = vec![
        "dists/noble/Release".to_string(),
        format!("{INDEX}/Packages"),
        format!("{INDEX}/Packages.gz"),
        format!("{INDEX}/by-hash/SHA256/{packages}"),
        format!("{INDEX}/by-hash/SHA256/{packages_gz}"),
        format!("pool/main/p/pezate/{DEB1}"),
        format!("pool/main/p/pezate/{DEB2}"),
    ];
    want.sort();
    assert_eq!(names, want);
    // No InRelease or Release.gpg: signing is by hand.
    assert!(!names
        .iter()
        .any(|n| n.ends_with("InRelease") || n.ends_with(".gpg")));
    // The last line names the Release and its hash.
    let release_sha = sha256(&a.join("dists/noble/Release"));
    assert_eq!(out_a, format!("{release_sha}  dists/noble/Release\n"));
    // The pool copies are the input files, unchanged.
    for d in &debs {
        let name = d.file_name().unwrap().to_str().unwrap();
        let (_, bytes) = ta.iter().find(|(k, _)| k.ends_with(name)).unwrap();
        assert_eq!(bytes, &std::fs::read(d).unwrap());
    }
    // Directories 0755 and files 0644, the output directory included.
    for (p, m) in modes(&a) {
        let want = if p.is_dir() { 0o755 } else { 0o644 };
        assert_eq!(m, want, "{}", p.display());
    }
    assert!(leftovers(&s, &["a", "b"]).is_empty());
}

#[test]
fn packages_stanzas_match_the_control_files_and_the_pool() {
    if !have_tools() {
        return;
    }
    let s = Scratch::new("packages");
    let debs = s.debs();
    let (out, _) = build(&s, "out", &debs, &recent());
    let text = std::fs::read_to_string(out.join(INDEX).join("Packages")).unwrap();
    let st = stanzas(&text);
    assert_eq!(st.len(), 2);
    // Sorted by package, then architecture: all before amd64.
    assert_eq!(get(&st[0], "Architecture"), "all");
    assert_eq!(get(&st[0], "Version"), V2);
    assert_eq!(get(&st[1], "Architecture"), "amd64");
    assert_eq!(get(&st[1], "Version"), V1);
    for (stanza, deb) in st.iter().zip([&debs[1], &debs[0]]) {
        assert_eq!(stanza[0].0, "Package");
        // The control fields, unchanged, in their order.
        let o = Command::new("dpkg-deb")
            .arg("-f")
            .arg(deb)
            .output()
            .unwrap();
        let control = stanzas(&String::from_utf8(o.stdout).unwrap()).remove(0);
        assert_eq!(&stanza[..control.len()], &control[..]);
        assert_eq!(get(stanza, "Depends"), "libc6 (>= 2.34)");
        assert_eq!(get(stanza, "Installed-Size"), "1");
        assert!(get(stanza, "Description").contains("\n .\n Second paragraph."));
        // Then exactly Filename, Size and SHA256, matching the pool file.
        let added: Vec<&str> = stanza[control.len()..]
            .iter()
            .map(|(k, _)| k.as_str())
            .collect();
        assert_eq!(added, ["Filename", "Size", "SHA256"]);
        let filename = get(stanza, "Filename");
        assert!(filename.starts_with("pool/main/p/pezate/"));
        let pool = out.join(filename);
        let len = std::fs::metadata(&pool).unwrap().len();
        assert_eq!(get(stanza, "Size"), len.to_string());
        assert_eq!(get(stanza, "SHA256"), sha256(&pool));
        assert_eq!(get(stanza, "SHA256"), sha256(deb));
        assert!(!stanza.iter().any(|(k, _)| k == "MD5sum" || k == "SHA1"));
    }
    // Packages.gz: gzip, mtime 0, no file name, the same text.
    let gz = std::fs::read(out.join(INDEX).join("Packages.gz")).unwrap();
    assert_eq!(&gz[..4], &[0x1f, 0x8b, 8, 0]);
    assert_eq!(&gz[4..8], &[0, 0, 0, 0]);
    let o = Command::new("gzip")
        .arg("-dc")
        .arg(out.join(INDEX).join("Packages.gz"))
        .output()
        .unwrap();
    assert!(o.status.success());
    assert_eq!(o.stdout, text.as_bytes());
}

#[test]
fn release_fields_hashes_and_by_hash_copies() {
    if !have_tools() {
        return;
    }
    let s = Scratch::new("release");
    let (out, _) = build(&s, "out", &s.debs(), &recent());
    let text = std::fs::read_to_string(out.join("dists/noble/Release")).unwrap();
    assert!(text.is_ascii());
    let st = stanzas(&text);
    assert_eq!(st.len(), 1);
    let r = &st[0];
    let keys: Vec<&str> = r.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys,
        [
            "Origin",
            "Label",
            "Suite",
            "Codename",
            "Date",
            "Valid-Until",
            "Architectures",
            "Components",
            "Acquire-By-Hash",
            "SHA256"
        ]
    );
    assert_eq!(get(r, "Suite"), "noble");
    assert_eq!(get(r, "Codename"), "noble");
    assert_eq!(get(r, "Architectures"), "amd64");
    assert_eq!(get(r, "Components"), "main");
    assert_eq!(get(r, "Acquire-By-Hash"), "yes");
    let lines: Vec<&str> = get(r, "SHA256").lines().filter(|l| !l.is_empty()).collect();
    let mut listed = Vec::new();
    for l in &lines {
        let parts: Vec<&str> = l.split_whitespace().collect();
        assert_eq!(parts.len(), 3, "{l}");
        let (hash, size, rel) = (parts[0], parts[1], parts[2]);
        let file = out.join("dists/noble").join(rel);
        assert_eq!(hash, sha256(&file), "{rel}");
        assert_eq!(
            size,
            std::fs::metadata(&file).unwrap().len().to_string(),
            "{rel}"
        );
        // The by-hash copy has the same bytes.
        let by_hash = out.join(INDEX).join("by-hash/SHA256").join(hash);
        assert_eq!(
            std::fs::read(&by_hash).unwrap(),
            std::fs::read(&file).unwrap()
        );
        listed.push(rel.to_string());
    }
    assert_eq!(
        listed,
        [
            "main/binary-amd64/Packages",
            "main/binary-amd64/Packages.gz"
        ]
    );
}

/// The Release date form of `seconds`, from date(1) in the C locale:
/// an oracle independent of the tool's own arithmetic.
fn date_utc(seconds: u64) -> String {
    let o = Command::new("date")
        .args(["-u", "-d"])
        .arg(format!("@{seconds}"))
        .arg("+%a, %d %b %Y %H:%M:%S UTC")
        .env("LC_ALL", "C")
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8(o.stdout).unwrap().trim_end().to_string()
}

/// Runs `code` in python3 -I with the tool loaded as module `t` (its
/// main() is not run, and -B writes no __pycache__ next to it) and `a`
/// = the further arguments; returns stdout.
fn in_tool(code: &str, args: &[String]) -> String {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/build-apt-repo.py");
    let prelude = "import importlib.util, sys\n\
         spec = importlib.util.spec_from_file_location('build_apt_repo', sys.argv[1])\n\
         t = importlib.util.module_from_spec(spec)\n\
         spec.loader.exec_module(t)\n\
         a = sys.argv[2:]\n";
    let o = Command::new("python3")
        .arg("-I")
        .arg("-B")
        .arg("-c")
        .arg(format!("{prelude}{code}"))
        .arg(&script)
        .args(args)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8(o.stdout).unwrap()
}

/// check_validity(epoch, valid_days, now) with `now` given, in the
/// tool's own process: "ok" or the refusal message.
fn validity(epoch: u64, valid_days: u64, now: u64) -> String {
    in_tool(
        "try:\n    t.check_validity(int(a[0]), int(a[1]), int(a[2]))\n    print('ok')\n\
         except t.Fail as e:\n    print('refused: %s' % e)\n",
        &[epoch.to_string(), valid_days.to_string(), now.to_string()],
    )
    .trim_end()
    .to_string()
}

#[test]
fn date_and_valid_until_come_from_source_date_epoch() {
    if !have_tools() {
        return;
    }
    let s = Scratch::new("dates");
    let debs = vec![s.deb(DEB1, PKG, V1, "amd64")];
    let release = |name: &str, epoch: u64, extra: &[&str]| {
        let out = s.path(name);
        let (code, _, stderr) = run(&out, &debs, Some(&epoch.to_string()), extra);
        assert_eq!(code, Some(0), "{stderr}");
        let text = std::fs::read_to_string(out.join("dists/noble/Release")).unwrap();
        let r = stanzas(&text).remove(0);
        (
            get(&r, "Date").to_string(),
            get(&r, "Valid-Until").to_string(),
        )
    };
    // Relative to now, so the test never expires: 80 days ago plus 90
    // days, and 3 days ago plus the default 30 days.
    let e90 = now() - 80 * DAY;
    assert_eq!(
        release("d90", e90, &["--valid-days", "90"]),
        (date_utc(e90), date_utc(e90 + 90 * DAY))
    );
    let e30 = now() - 3 * DAY;
    assert_eq!(
        release("d30", e30, &[]),
        (date_utc(e30), date_utc(e30 + 30 * DAY))
    );
    // Across a leap day, in the tool's process: 28 February of the next
    // leap year after the current one, plus 30 days, is 29 March (29
    // February counts). The year is computed here, so this never
    // expires, and now is passed to check_validity.
    let year: u64 = date_utc(now())[12..16].parse().unwrap();
    let leap = (year + 1..)
        .find(|y| y % 4 == 0 && (y % 100 != 0 || y % 400 == 0))
        .unwrap();
    let o = Command::new("date")
        .args(["-u", "-d"])
        .arg(format!("{leap}-02-28 00:00:00 UTC"))
        .arg("+%s")
        .output()
        .unwrap();
    let feb28: u64 = String::from_utf8(o.stdout).unwrap().trim().parse().unwrap();
    let until = feb28 + 30 * DAY;
    assert!(date_utc(until).contains(&format!(" 29 Mar {leap} 00:00:00 ")));
    let got = in_tool(
        "print(t.rfc_date(int(a[0])))\nprint(t.rfc_date(int(a[1])))\n",
        &[feb28.to_string(), until.to_string()],
    );
    assert_eq!(got, format!("{}\n{}\n", date_utc(feb28), date_utc(until)));
    assert_eq!(validity(feb28, 30, feb28), "ok");
    // The clock decides only whether to refuse: a build a second later
    // with the same SOURCE_DATE_EPOCH gives the same bytes.
    let e = recent();
    let (a, _) = build(&s, "t1", &debs, &e);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let (b, _) = build(&s, "t2", &debs, &e);
    assert_eq!(tree(&a), tree(&b));
}

/// The 7-day and 1-day limits, exactly, with now passed in: the tool
/// reads the clock once (in main), so the exact boundary can only be
/// pinned in-process; the runs of the tool below use values a day or
/// more from each boundary, so a few seconds between the test reading
/// the clock and the tool reading it do not matter.
#[test]
fn validity_boundaries_are_exact() {
    if !have_tools() {
        return;
    }
    let n = now();
    // Valid-Until exactly 7 days after now is accepted; 1 s less is not.
    assert_eq!(validity(n + 7 * DAY - 30 * DAY, 30, n), "ok");
    let r = validity(n + 7 * DAY - 30 * DAY - 1, 30, n);
    assert!(r.contains("would be less than 7 days from now"), "{r}");
    assert_eq!(validity(n + 7 * DAY - 90 * DAY, 90, n), "ok");
    let r = validity(n + 7 * DAY - 90 * DAY - 1, 90, n);
    assert!(r.contains("would be less than 7 days from now"), "{r}");
    // Date at most 1 day after now: exactly 1 day is accepted, 1 s more
    // is not.
    assert_eq!(validity(n + DAY, 30, n), "ok");
    let r = validity(n + DAY + 1, 30, n);
    assert!(r.contains("more than 1 day in the future"), "{r}");
    assert!(r.contains("apt refuses a Release whose Date is in the future"));
}

#[test]
fn a_release_expiring_within_seven_days_is_refused() {
    if !have_tools() {
        return;
    }
    let s = Scratch::new("expiry");
    let debs = vec![s.deb(DEB1, PKG, V1, "amd64")];
    let ago = |days: u64| (now() - days * DAY).to_string();
    // 22 days ago + 30 days = 8 days from now: accepted.
    build(&s, "ok30", &debs, &ago(22));
    // 24 days ago + 30 days = 6 days from now: refused.
    refuses(
        &s,
        "old30",
        &debs,
        Some(&ago(24)),
        &[],
        "would be less than 7 days from now",
    );
    // A tag time a year ago is refused at any validity.
    refuses(
        &s,
        "old90",
        &debs,
        Some(&ago(365)),
        &["--valid-days", "90"],
        "SOURCE_DATE_EPOCH is too old",
    );
    // A longer validity can carry an older tag: 80 days ago + 90 days.
    let out = s.path("ok90");
    let (code, _, stderr) = run(&out, &debs, Some(&ago(80)), &["--valid-days", "90"]);
    assert_eq!(code, Some(0), "{stderr}");
    // A SOURCE_DATE_EPOCH 2 days ahead is refused; 1 hour ahead (clock
    // skew between machines) is accepted.
    refuses(
        &s,
        "future",
        &debs,
        Some(&(now() + 2 * DAY).to_string()),
        &[],
        "more than 1 day in the future",
    );
    build(&s, "ahead1h", &debs, &(now() + 3600).to_string());
    // No option or variable turns the check off.
    assert!(!TOOL_SRC.contains("add_argument(\"--now"));
    assert!(!TOOL_SRC.contains("os.environ.get(\"PEZATE"));
    assert_eq!(TOOL_SRC.matches("time.time()").count(), 1);
}

/// Runs the tool and expects it to refuse, leaving no output tree and
/// no staging directory.
fn refuses(
    s: &Scratch,
    name: &str,
    debs: &[PathBuf],
    epoch: Option<&str>,
    extra: &[&str],
    msg: &str,
) {
    let out = s.path(name);
    let (code, stdout, stderr) = run(&out, debs, epoch, extra);
    assert_eq!(code, Some(2), "{name}: {stderr}");
    assert!(stdout.is_empty(), "{name}: {stdout}");
    assert!(stderr.contains(msg), "{name}: {stderr}");
    assert!(!out.exists(), "{name}: the output was left behind");
    let left: Vec<String> = leftovers(s, &[])
        .into_iter()
        .filter(|n| n.contains(name))
        .collect();
    assert!(left.is_empty(), "{name}: left {left:?}");
}

#[test]
fn refusals() {
    if !have_tools() {
        return;
    }
    let s = Scratch::new("refuse");
    let good = s.deb(DEB1, PKG, V1, "amd64");
    let one = std::slice::from_ref(&good);
    let e = recent();
    let e = Some(e.as_str());

    let i386 = s.deb("pezate_0.0.1-1.test1_i386.deb", PKG, V1, "i386");
    refuses(&s, "arch", &[i386], e, &[], "Architecture 'i386'");

    // Only the package install_pezate.sh lets apt install.
    let dummy = s.deb(
        "pezate-test-dummy_1.0_amd64.deb",
        "pezate-test-dummy",
        "1.0",
        "amd64",
    );
    refuses(
        &s,
        "unpinned",
        &[dummy],
        e,
        &[],
        "package pezate-test-dummy is not one that install_pezate.sh lets apt install",
    );

    // Same Package and Version, two files (amd64 and all).
    let all = s.deb("pezate_0.0.1-1.test1_all.deb", PKG, V1, "all");
    refuses(
        &s,
        "dup",
        &[good.clone(), all],
        e,
        &[],
        "two .deb files for pezate version 0.0.1-1~test1",
    );
    refuses(
        &s,
        "same-file",
        &[good.clone(), good.clone()],
        e,
        &[],
        "given twice",
    );

    // Names outside the safe set: the "~" of the version, a space.
    let tilde = s.path("pezate_0.0.1-1~test1_amd64.deb");
    std::fs::copy(&good, &tilde).unwrap();
    refuses(&s, "tilde", &[tilde], e, &[], "file name must be");
    let space = s.path("pezate x_amd64.deb");
    std::fs::copy(&good, &space).unwrap();
    refuses(&s, "space", &[space], e, &[], "file name must be");

    // The name must be the one the control fields give: a 0.0.1
    // package named as 9.9.9, or under another package name.
    let wrong_version = s.path("pezate_9.9.9-1.ubuntu24.04.1_amd64.deb");
    std::fs::copy(&good, &wrong_version).unwrap();
    refuses(
        &s,
        "version",
        &[wrong_version],
        e,
        &[],
        "does not match the package, whose control fields give pezate_0.0.1-1.test1_amd64.deb",
    );
    let wrong_arch = s.path("pezate_0.0.1-1.test1_all.deb");
    std::fs::copy(&good, &wrong_arch).unwrap();
    refuses(&s, "name-arch", &[wrong_arch], e, &[], "does not match");
    // An epoch is not part of the name.
    let epoch_deb = s.deb(
        "pezate_0.0.3-1.test1_amd64.deb",
        PKG,
        "1:0.0.3-1~test1",
        "amd64",
    );
    build(&s, "epoch-ok", &[epoch_deb], &recent());

    // A symbolic link as input.
    let link_in = s.path("pezate_0.0.4-1_amd64.deb");
    std::os::unix::fs::symlink(&good, &link_in).unwrap();
    refuses(&s, "link-in", &[link_in], e, &[], "symbolic link");

    // SOURCE_DATE_EPOCH is required and must be whole seconds.
    refuses(
        &s,
        "no-epoch",
        one,
        None,
        &[],
        "SOURCE_DATE_EPOCH must be set",
    );
    refuses(
        &s,
        "bad-epoch",
        one,
        Some("17e8"),
        &[],
        "SOURCE_DATE_EPOCH must be set",
    );

    // Valid-Until: 30 to 90 days only.
    for d in ["29", "91"] {
        refuses(
            &s,
            &format!("days{d}"),
            one,
            e,
            &["--valid-days", d],
            "--valid-days must be from 30 to 90",
        );
    }

    // A non-empty output directory is left as it was.
    let full = s.path("full");
    std::fs::create_dir(&full).unwrap();
    std::fs::write(full.join("keep"), "x").unwrap();
    let (code, _, stderr) = run(&full, one, e, &[]);
    assert_eq!(code, Some(2));
    assert!(stderr.contains("is not empty"), "{stderr}");
    assert_eq!(tree(&full).keys().collect::<Vec<_>>(), ["keep"]);

    // A symbolic link as the output directory.
    let target = s.path("empty");
    std::fs::create_dir(&target).unwrap();
    let link = s.path("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let (code, _, stderr) = run(&link, one, e, &[]);
    assert_eq!(code, Some(2));
    assert!(stderr.contains("is a symbolic link"), "{stderr}");
    assert!(tree(&target).is_empty());

    // An empty directory that exists is accepted and replaced.
    let (code, _, stderr) = run(&target, one, e, &[]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(target.join("dists/noble/Release").is_file());
}

/// Control files the tool must not copy into Packages.
#[test]
fn bad_control_files_are_refused() {
    if !have_tools() {
        return;
    }
    let s = Scratch::new("control");
    let e = recent();
    let e = Some(e.as_str());
    let cases: [(&str, Vec<u8>, &str); 9] = [
        // A value with a newline that starts a field of the index.
        (
            "inject-sha",
            control(PKG, V1, "amd64", "X-Test: a\nSHA256: 00\n").into_bytes(),
            "already has a SHA256 field",
        ),
        (
            "inject-filename",
            control(PKG, V1, "amd64", "Filename: pool/evil.deb\n").into_bytes(),
            "already has a Filename field",
        ),
        // ... or a second Package.
        (
            "inject-package",
            control(PKG, V1, "amd64", "Package: other\n").into_bytes(),
            "control field Package appears twice",
        ),
        (
            "cr",
            control(PKG, V1, "amd64", "X-Test: a\r\n").into_bytes(),
            "carriage return",
        ),
        (
            "latin1",
            [
                control(PKG, V1, "amd64", "").as_bytes(),
                b"X-Test: caf\xe9\n",
            ]
            .concat(),
            "not UTF-8",
        ),
        (
            "c0",
            control(PKG, V1, "amd64", "X-Test: a\x01b\n").into_bytes(),
            "a control character",
        ),
        (
            "del",
            control(PKG, V1, "amd64", "X-Test: a\x7fb\n").into_bytes(),
            "a control character",
        ),
        (
            "dash-name",
            control(PKG, V1, "amd64", "-Test: a\n").into_bytes(),
            "unexpected control line",
        ),
        (
            "big",
            control(
                PKG,
                V1,
                "amd64",
                &format!("X-Big: {}\n", "a".repeat(300 * 1024)),
            )
            .into_bytes(),
            "control file larger than",
        ),
    ];
    for (name, bytes, msg) in cases {
        let deb = s.deb_raw(DEB1, &bytes);
        refuses(&s, name, &[deb], e, &[], msg);
    }
}

/// The first .deb is already staged when the second fails: nothing is
/// left, neither the output nor the staging directory.
#[test]
fn a_failure_midway_leaves_no_output() {
    if !have_tools() {
        return;
    }
    let s = Scratch::new("midway");
    let good = s.deb(DEB1, PKG, V1, "amd64");
    let bad = s.deb("pezate_0.0.2-1.test1_i386.deb", PKG, V2, "i386");
    refuses(
        &s,
        "out",
        &[good, bad],
        Some(&recent()),
        &[],
        "Architecture",
    );
    assert!(leftovers(&s, &[]).is_empty(), "{:?}", leftovers(&s, &[]));
}

/// Exactly 64 .deb files are accepted, 65 are refused.
#[test]
fn sixty_four_debs_accepted_sixty_five_refused() {
    if !have_tools() {
        return;
    }
    let s = Scratch::new("count");
    let debs: Vec<PathBuf> = (1..=65)
        .map(|n| {
            let version = format!("0.0.{n}-1");
            s.deb(
                &format!("pezate_{version}_amd64.deb"),
                PKG,
                &version,
                "amd64",
            )
        })
        .collect();
    let (out, _) = build(&s, "out64", &debs[..64], &recent());
    let text = std::fs::read_to_string(out.join(INDEX).join("Packages")).unwrap();
    assert_eq!(stanzas(&text).len(), 64);
    refuses(
        &s,
        "out65",
        &debs,
        Some(&recent()),
        &[],
        "more than 64 .deb files",
    );
}

/// A file over 100 MiB is refused from its size, before it is read: a
/// sparse file, so no 100 MiB is written to the disk.
#[test]
fn a_deb_over_100_mib_is_refused() {
    if !have_tools() {
        return;
    }
    let s = Scratch::new("huge");
    let huge = s.path(DEB1);
    let f = std::fs::File::create(&huge).unwrap();
    f.set_len(100 * 1024 * 1024 + 1).unwrap();
    drop(f);
    refuses(
        &s,
        "out",
        std::slice::from_ref(&huge),
        Some(&recent()),
        &[],
        "larger than 104857600 bytes",
    );
    std::fs::remove_file(&huge).unwrap();
}

/// A FIFO given as a .deb is refused at once, not opened for reading
/// (which would wait for a writer forever). The tool is killed and the
/// test fails if it has not finished within 30 seconds.
#[test]
fn a_fifo_input_is_refused_without_hanging() {
    if !have_tools() {
        return;
    }
    let s = Scratch::new("fifo");
    let fifo = s.path(DEB1);
    let o = Command::new("mkfifo").arg(&fifo).output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let out = s.path("out");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/build-apt-repo.py");
    let mut child = Command::new("python3")
        .arg("-I")
        .arg(&script)
        .arg("--output")
        .arg(&out)
        .arg(&fifo)
        .env("SOURCE_DATE_EPOCH", recent())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let start = std::time::Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > std::time::Duration::from_secs(30) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("build-apt-repo.py hung on a FIFO input");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let o = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(2), "{stderr}");
    assert!(o.stdout.is_empty());
    assert!(stderr.contains("not a regular file"), "{stderr}");
    assert!(!out.exists());
    assert!(leftovers(&s, &[]).is_empty(), "{:?}", leftovers(&s, &[]));
}

/// A tab inside a value is allowed by deb822(5) and is kept as it is.
#[test]
fn a_control_value_with_a_tab_is_accepted() {
    if !have_tools() {
        return;
    }
    let s = Scratch::new("tab");
    let deb = s.deb_raw(DEB1, control(PKG, V1, "amd64", "X-Test: a\tb\n").as_bytes());
    let (out, _) = build(&s, "out", &[deb], &recent());
    let text = std::fs::read_to_string(out.join(INDEX).join("Packages")).unwrap();
    assert!(text.contains("\nX-Test: a\tb\n"), "{text}");
}

/// Under umask 077 the tree still has directories 0755 and files 0644,
/// the output directory included, and is the same as under the usual
/// umask.
#[test]
fn modes_are_fixed_under_umask_077() {
    if !have_tools() {
        return;
    }
    let s = Scratch::new("umask");
    let debs = s.debs();
    let epoch = recent();
    let out = s.path("out");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/build-apt-repo.py");
    let o = Command::new("sh")
        .arg("-c")
        .arg("umask 077 && exec python3 -I \"$@\"")
        .arg("sh")
        .arg(&script)
        .arg("--output")
        .arg(&out)
        .args(&debs)
        .env("SOURCE_DATE_EPOCH", &epoch)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    for (p, m) in modes(&out) {
        let want = if p.is_dir() { 0o755 } else { 0o644 };
        assert_eq!(m, want, "{}", p.display());
    }
    let (usual, _) = build(&s, "usual", &debs, &epoch);
    assert_eq!(tree(&out), tree(&usual));
}

/// The value assigned to `name` in the tool (NAME = "value").
fn tool_const(name: &str) -> String {
    let prefix = format!("{name} = \"");
    let line = TOOL_SRC
        .lines()
        .find(|l| l.starts_with(&prefix))
        .unwrap_or_else(|| panic!("no {name} in build-apt-repo.py"));
    line[prefix.len()..].trim_end_matches('"').to_string()
}

/// The suites of the tool, each with the target that names its release
/// in a release version: the `"suite": "target",` lines of SUITES.
fn tool_suites() -> Vec<(String, String)> {
    let start = TOOL_SRC.find("\nSUITES = {\n").expect("SUITES") + "\nSUITES = {\n".len();
    let len = TOOL_SRC[start..].find("\n}\n").expect("end of SUITES");
    TOOL_SRC[start..start + len]
        .lines()
        .map(|l| {
            let parts: Vec<&str> = l.trim().trim_end_matches(',').split(": ").collect();
            assert_eq!(parts.len(), 2, "{l}");
            let unquote = |q: &str| q.trim_matches('"').to_string();
            (unquote(parts[0]), unquote(parts[1]))
        })
        .collect()
}

/// The suites of the tool are the four releases of packaging/deb-target.sh
/// (deb12 bookworm, deb13 trixie, ubuntu24.04 noble, ubuntu26.04
/// resolute), and the ones install_pezate.sh picks from os-release, both
/// where the user stages the source and where root checks it again.
#[test]
fn suites_match_deb_target_and_install_pezate_sh() {
    let suites = tool_suites();
    let want = [
        ("bookworm", "deb12"),
        ("trixie", "deb13"),
        ("noble", "ubuntu24.04"),
        ("resolute", "ubuntu26.04"),
    ];
    assert_eq!(suites, want.map(|(a, b)| (a.to_string(), b.to_string())));
    assert_eq!(tool_const("DEFAULT_SUITE"), "noble");
    // deb-target.sh gives each target the same suite.
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/deb-target.sh");
    for (suite, target) in &suites {
        let o = Command::new("sh")
            .arg(&script)
            .arg("suite")
            .env("PEZATE_DEB_TARGET", target)
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(0), "{target}");
        assert_eq!(String::from_utf8_lossy(&o.stdout), format!("{suite}\n"));
    }
    // install_pezate.sh: suite_for_os sets exactly these suites, and the
    // root script accepts exactly these.
    let head = "suite_for_os() {\n";
    let start = GET.find(head).expect("suite_for_os") + head.len();
    let body = &GET[start..start + GET[start..].find("\n}\n").unwrap()];
    let mut set: Vec<String> = body
        .lines()
        .filter_map(|l| l.split("suite=").nth(1))
        .map(|v| v.trim_end_matches(" ;;").to_string())
        .filter(|v| !v.is_empty())
        .collect();
    set.sort();
    let mut names: Vec<String> = suites.iter().map(|(s, _)| s.clone()).collect();
    names.sort();
    assert_eq!(set, names);
    // Each line sets the target of deb-target.sh with its suite (the
    // target is checked against the published targets).
    let mut pairs: Vec<(String, String)> = body
        .lines()
        .filter_map(|l| {
            let rest = l.split(") target=").nth(1)?;
            let (target, rest) = rest.split_once(" suite=")?;
            let suite = rest.strip_suffix(" ;;")?;
            (!suite.is_empty()).then(|| (suite.to_string(), target.to_string()))
        })
        .collect();
    pairs.sort();
    let mut want_pairs = suites.clone();
    want_pairs.sort();
    assert_eq!(pairs, want_pairs);
    let root_case = format!(
        "case \"$suite\" in {}) ;; *) exit 2 ;; esac",
        suites
            .iter()
            .map(|(s, _)| s.as_str())
            .collect::<Vec<_>>()
            .join(" | ")
    );
    assert!(GET.contains(&root_case), "{root_case}");
}

/// The suite, component and architecture of the tree are the ones
/// install_pezate.sh writes into its deb822 source, both where the user
/// stages it and where root writes it again, and the one it derives the
/// apt list name from. The packages the tool accepts are those its pin
/// lets apt install. The key URL of the release workflow is a file at
/// the repository root, next to dists/ and pool/.
#[test]
fn tree_matches_install_pezate_sh() {
    let suite = tool_const("DEFAULT_SUITE");
    let component = tool_const("COMPONENT");
    let arch = tool_const("ARCH");
    let code: Vec<&str> = GET.lines().map(str::trim).collect();
    // write_sources.
    assert!(code.contains(&r#"say "Suites: $suite""#));
    assert!(code.contains(&format!(r#"say "Components: {component}""#).as_str()));
    assert!(code.contains(&format!(r#"say "Architectures: {arch}""#).as_str()));
    // The root script writes the same source again.
    assert!(GET.contains(&format!(
        r#""Types: deb" "URIs: $url" "Suites: $suite" "Components: {component}""#
    )));
    assert!(GET.contains(&format!(
        r#""Architectures: {arch}" "Signed-By: /etc/apt/keyrings/pezate.gpg""#
    )));
    assert!(GET.contains("_dists_$suite\n"));
    // Each Suites/Components value in the script is one of these.
    for l in &code {
        let suites = ["$suite"];
        let components = [component.as_str()];
        for (field, ok) in [("Suites: ", &suites[..]), ("Components: ", &components[..])] {
            if let Some(i) = l.find(field) {
                let value = l[i + field.len()..].split('"').next().unwrap();
                assert!(ok.contains(&value), "{l}");
            }
        }
    }
    // The pin: every "Package:" record but "*" is followed by priority
    // 500, and those names are exactly PINNED_PACKAGES.
    let mut pinned = Vec::new();
    for (i, l) in code.iter().enumerate() {
        if let Some(rest) = l.strip_prefix(r#"say "Package: "#) {
            let name = rest.trim_end_matches('"');
            if name != "*" {
                assert_eq!(code[i + 2], r#"say "Pin-Priority: 500""#);
                pinned.push(format!("\"{name}\""));
            } else {
                assert_eq!(code[i + 2], r#"say "Pin-Priority: -1""#);
            }
        }
    }
    assert!(GET.contains(r#""Package: pezate" "Pin: origin \"$host\"" "Pin-Priority: 500" "" \"#));
    assert!(GET.contains(r#""Package: *" "Pin: origin \"$host\"" "Pin-Priority: -1""#));
    assert_eq!(pinned, ["\"pezate\""]);
    assert!(TOOL_SRC.contains(&format!("PINNED_PACKAGES = ({},)", pinned.join(", "))));
    // The tool writes exactly that index path.
    assert!(TOOL_SRC.contains(r#"index_dir = "%s/binary-%s" % (COMPONENT, ARCH)"#));
    assert!(TOOL_SRC.contains(r#"dist = os.path.join(stage, "dists", suite)"#));
    assert_eq!(INDEX, format!("dists/{suite}/{component}/binary-{arch}"));
    // release.yml: the key file lies directly under the repository URL.
    let value = |key: &str| -> String {
        let line = RELEASE_YML
            .lines()
            .map(str::trim)
            .find(|l| l.starts_with(&format!("{key}: ")))
            .unwrap_or_else(|| panic!("no {key} in release.yml"));
        line.split('"').nth(1).unwrap().to_string()
    };
    let repo = value("PEZATE_REPO_URL");
    let key = value("PEZATE_KEY_URL");
    assert!(!repo.ends_with('/'));
    let file = key
        .strip_prefix(&format!("{repo}/"))
        .expect("key URL under the repository URL");
    assert!(!file.contains('/') && file != "dists" && file != "pool");
}

/// --suite writes dists/<suite>/ with that Suite and Codename; the
/// default is noble. A .deb whose version names the target of another
/// suite (~<target>.<N>) is refused, one of its own suite or with no
/// target is accepted. An unknown suite is refused.
#[test]
fn suite_argument_and_version_suffix() {
    if !have_tools() {
        return;
    }
    let s = Scratch::new("suite");
    let e = recent();
    let deb12 = s.deb(
        "pezate_0.0.1-1.deb12.1_amd64.deb",
        PKG,
        "0.0.1-1~deb12.1",
        "amd64",
    );
    let deb13 = s.deb(
        "pezate_0.0.1-1.deb13.1_amd64.deb",
        PKG,
        "0.0.1-1~deb13.1",
        "amd64",
    );
    let noble = s.deb(
        "pezate_0.0.1-1.ubuntu24.04.1_amd64.deb",
        PKG,
        "0.0.1-1~ubuntu24.04.1",
        "amd64",
    );
    let resolute = s.deb(
        "pezate_0.0.1-1.ubuntu26.04.1_amd64.deb",
        PKG,
        "0.0.1-1~ubuntu26.04.1",
        "amd64",
    );
    let plain = s.deb(DEB1, PKG, V1, "amd64");
    for (suite, deb, other) in [
        ("bookworm", &deb12, &deb13),
        ("trixie", &deb13, &deb12),
        ("noble", &noble, &resolute),
        ("resolute", &resolute, &noble),
    ] {
        let out = s.path(&format!("out-{suite}"));
        let (code, stdout, stderr) = run(
            &out,
            &[deb.clone(), plain.clone()],
            Some(&e),
            &["--suite", suite],
        );
        assert_eq!(code, Some(0), "{suite}: {stderr}");
        let release = out.join(format!("dists/{suite}/Release"));
        assert_eq!(
            stdout,
            format!("{}  dists/{suite}/Release\n", sha256(&release))
        );
        let text = std::fs::read_to_string(&release).unwrap();
        let st = stanzas(&text);
        assert_eq!(get(&st[0], "Suite"), suite);
        assert_eq!(get(&st[0], "Codename"), suite);
        let dists: Vec<String> = std::fs::read_dir(out.join("dists"))
            .unwrap()
            .map(|d| d.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(dists, [suite]);
        let name = other.file_name().unwrap().to_str().unwrap().to_string();
        refuses(
            &s,
            &format!("wrong-{suite}"),
            std::slice::from_ref(other),
            Some(&e),
            &["--suite", suite],
            &format!("{name}: version "),
        );
    }
    // Without --suite: noble, so a Debian package is refused.
    let (out, _) = build(&s, "default", std::slice::from_ref(&noble), &e);
    assert!(out.join("dists/noble/Release").is_file());
    refuses(
        &s,
        "default-deb12",
        &[deb12],
        Some(&e),
        &[],
        "not for the suite noble",
    );
    for bad in ["sid", "Noble", "jammy", ""] {
        refuses(
            &s,
            &format!("suite-{bad}"),
            std::slice::from_ref(&noble),
            Some(&e),
            &["--suite", bad],
            "--suite",
        );
    }
}

/// The four suites with their targets, as in packaging/deb-target.sh.
const FOUR: [(&str, &str); 4] = [
    ("bookworm", "deb12"),
    ("trixie", "deb13"),
    ("noble", "ubuntu24.04"),
    ("resolute", "ubuntu26.04"),
];

/// One release .deb per suite of FOUR, named as the release assets are
/// ("." for "~"): (suite, path), in the order of FOUR.
fn four_debs(s: &Scratch) -> Vec<(&'static str, PathBuf)> {
    FOUR.iter()
        .map(|(suite, target)| {
            let version = format!("0.0.1-1~{target}.1");
            let file = format!("pezate_0.0.1-1.{target}.1_amd64.deb");
            (*suite, s.deb(&file, PKG, &version, "amd64"))
        })
        .collect()
}

/// The paths of `tree` under `prefix`.
fn under(tree: &BTreeMap<String, Vec<u8>>, prefix: &str) -> BTreeMap<String, Vec<u8>> {
    tree.iter()
        .filter(|(k, _)| k.starts_with(prefix))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

/// Four suites in one run: four Release files with their own Suite and
/// Codename, one stanza per Packages, four pool files, every hash
/// matching, one stdout line per suite sorted by name, the same Date
/// and Valid-Until in every Release, and each suite (and the pool) the
/// same bytes as a run with that suite alone.
#[test]
fn four_suites_in_one_run() {
    if !have_tools() {
        return;
    }
    let s = Scratch::new("four");
    let debs = four_debs(&s);
    let e = recent();
    let paths: Vec<PathBuf> = debs.iter().map(|(_, p)| p.clone()).collect();
    // The suites in an order other than the sorted one.
    let opts = [
        "--suite",
        "trixie",
        "--suite",
        "noble",
        "--suite",
        "resolute",
        "--suite",
        "bookworm",
        "--valid-days",
        "90",
    ];
    let out = s.path("out");
    let (code, stdout, stderr) = run(&out, &paths, Some(&e), &opts);
    assert_eq!(code, Some(0), "{stderr}");
    let t = tree(&out);
    let mut sorted: Vec<&str> = FOUR.iter().map(|(suite, _)| *suite).collect();
    sorted.sort_unstable();
    let want_stdout: String = sorted
        .iter()
        .map(|suite| {
            let release = out.join(format!("dists/{suite}/Release"));
            format!("{}  dists/{suite}/Release\n", sha256(&release))
        })
        .collect();
    assert_eq!(stdout, want_stdout);
    let pool: Vec<&String> = t.keys().filter(|k| k.starts_with("pool/")).collect();
    assert_eq!(pool.len(), 4, "{pool:?}");
    let dists: Vec<String> = std::fs::read_dir(out.join("dists"))
        .unwrap()
        .map(|d| d.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(dists.len(), 4);
    let mut dates = Vec::new();
    for (suite, deb) in &debs {
        let dist = out.join(format!("dists/{suite}"));
        let r = stanzas(&std::fs::read_to_string(dist.join("Release")).unwrap()).remove(0);
        assert_eq!(get(&r, "Suite"), *suite);
        assert_eq!(get(&r, "Codename"), *suite);
        dates.push((
            get(&r, "Date").to_string(),
            get(&r, "Valid-Until").to_string(),
        ));
        for l in get(&r, "SHA256").lines().filter(|l| !l.is_empty()) {
            let parts: Vec<&str> = l.split_whitespace().collect();
            let file = dist.join(parts[2]);
            assert_eq!(parts[0], sha256(&file), "{suite} {l}");
            assert_eq!(
                parts[1],
                std::fs::metadata(&file).unwrap().len().to_string()
            );
            let by_hash = dist.join("main/binary-amd64/by-hash/SHA256").join(parts[0]);
            assert_eq!(
                std::fs::read(by_hash).unwrap(),
                std::fs::read(&file).unwrap()
            );
        }
        let text = std::fs::read_to_string(dist.join("main/binary-amd64/Packages")).unwrap();
        let st = stanzas(&text);
        assert_eq!(st.len(), 1, "{suite}");
        let name = deb.file_name().unwrap().to_str().unwrap();
        let filename = get(&st[0], "Filename");
        assert_eq!(filename, format!("pool/main/p/pezate/{name}"));
        assert_eq!(get(&st[0], "SHA256"), sha256(deb));
        assert_eq!(get(&st[0], "SHA256"), sha256(&out.join(filename)));
        // The same bytes as a run with this suite alone.
        let alone = s.path(&format!("alone-{suite}"));
        let (code, one_out, stderr) = run(
            &alone,
            std::slice::from_ref(deb),
            Some(&e),
            &["--suite", suite, "--valid-days", "90"],
        );
        assert_eq!(code, Some(0), "{stderr}");
        assert_eq!(
            one_out,
            format!("{}  dists/{suite}/Release\n", sha256(&dist.join("Release")))
        );
        let ta = tree(&alone);
        let prefix = format!("dists/{suite}/");
        assert_eq!(under(&t, &prefix), under(&ta, &prefix), "{suite}");
        assert_eq!(under(&ta, "pool/").len(), 1);
        assert_eq!(
            under(&t, "pool/").get(&format!("pool/main/p/pezate/{name}")),
            ta.get(&format!("pool/main/p/pezate/{name}"))
        );
    }
    // One SOURCE_DATE_EPOCH and one --valid-days for every suite.
    assert!(dates.iter().all(|d| d == &dates[0]), "{dates:?}");
    assert_eq!(
        dates[0],
        (
            date_utc(e.parse().unwrap()),
            date_utc(e.parse::<u64>().unwrap() + 90 * DAY)
        )
    );
    // The union of the four one-suite trees is the four-suite tree.
    let mut union = BTreeMap::new();
    for (suite, _) in &debs {
        union.extend(tree(&s.path(&format!("alone-{suite}"))));
    }
    assert_eq!(union, t);
    for (p, m) in modes(&out) {
        let want = if p.is_dir() { 0o755 } else { 0o644 };
        assert_eq!(m, want, "{}", p.display());
    }
}

/// A run with noble alone (no --suite, or --suite noble) writes exactly
/// the Release bytes of the one-suite form: this text, field by field,
/// with the index hashes and sizes right-aligned as before, and one
/// line on stdout.
#[test]
fn noble_alone_gives_the_one_suite_release_bytes() {
    if !have_tools() {
        return;
    }
    let s = Scratch::new("golden");
    let debs = s.debs();
    let e = recent();
    let (a, out_a) = build(&s, "a", &debs, &e);
    let b = s.path("b");
    let (code, out_b, stderr) = run(&b, &debs, Some(&e), &["--suite", "noble"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(tree(&a), tree(&b));
    assert_eq!(out_a, out_b);
    let release = std::fs::read(a.join("dists/noble/Release")).unwrap();
    assert_eq!(
        out_a,
        format!(
            "{}  dists/noble/Release\n",
            sha256(&a.join("dists/noble/Release"))
        )
    );
    let entry = |rel: &str| {
        let file = a.join("dists/noble").join(rel);
        (sha256(&file), std::fs::metadata(&file).unwrap().len())
    };
    let (ph, ps) = entry("main/binary-amd64/Packages");
    let (gh, gs) = entry("main/binary-amd64/Packages.gz");
    let w = ps.to_string().len().max(gs.to_string().len());
    let epoch: u64 = e.parse().unwrap();
    let want = format!(
        "Origin: pezate\nLabel: pezate\nSuite: noble\nCodename: noble\n\
         Date: {}\nValid-Until: {}\nArchitectures: amd64\nComponents: main\n\
         Acquire-By-Hash: yes\nSHA256:\n \
         {ph} {ps:>w$} main/binary-amd64/Packages\n \
         {gh} {gs:>w$} main/binary-amd64/Packages.gz\n",
        date_utc(epoch),
        date_utc(epoch + 30 * DAY),
    );
    assert_eq!(String::from_utf8(release).unwrap(), want);
}

/// Refusals of the several-suite form; each leaves no output.
#[test]
fn several_suites_refusals() {
    if !have_tools() {
        return;
    }
    let s = Scratch::new("multi-refuse");
    let debs = four_debs(&s);
    let path = |suite: &str| debs.iter().find(|(x, _)| *x == suite).unwrap().1.clone();
    let e = recent();
    let e = Some(e.as_str());
    let noble = path("noble");
    let trixie = path("trixie");
    // A suite given twice, alone or among others.
    refuses(
        &s,
        "dup1",
        std::slice::from_ref(&noble),
        e,
        &["--suite", "noble", "--suite", "noble"],
        "--suite noble is given more than once",
    );
    refuses(
        &s,
        "dup2",
        &[noble.clone(), trixie.clone()],
        e,
        &["--suite", "noble", "--suite", "trixie", "--suite", "noble"],
        "--suite noble is given more than once",
    );
    // A given suite that gets no .deb.
    refuses(
        &s,
        "empty-suite",
        std::slice::from_ref(&noble),
        e,
        &["--suite", "noble", "--suite", "bookworm"],
        "no .deb is made for the suite bookworm (deb12)",
    );
    // A .deb with no ~<target>.<N>, with two suites.
    let plain = s.deb(DEB1, PKG, V1, "amd64");
    refuses(
        &s,
        "unsuffixed",
        &[noble.clone(), trixie.clone(), plain.clone()],
        e,
        &["--suite", "noble", "--suite", "trixie"],
        &format!("{DEB1}: version {V1} does not end in ~<target>.<N>"),
    );
    // ... which a one-suite run still accepts.
    build(&s, "unsuffixed-one", &[noble.clone(), plain], &recent());
    // A .deb whose suite is not among the given ones.
    let deb12 = path("bookworm");
    let name = deb12.file_name().unwrap().to_str().unwrap().to_string();
    refuses(
        &s,
        "not-given",
        &[noble.clone(), trixie.clone(), deb12],
        e,
        &["--suite", "noble", "--suite", "trixie"],
        &format!("{name}: version 0.0.1-1~deb12.1 is made for deb12, whose suite is not among"),
    );
    // The same file name twice across suites.
    refuses(
        &s,
        "same-file",
        &[noble.clone(), trixie.clone(), noble.clone()],
        e,
        &["--suite", "noble", "--suite", "trixie"],
        "given twice",
    );
    // A missing parent directory of the output: a plain message.
    let out = s.path("no-such-dir/out");
    let (code, stdout, stderr) = run(&out, std::slice::from_ref(&noble), e, &[]);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stdout.is_empty());
    assert!(
        stderr.contains("the parent directory of the output does not exist"),
        "{stderr}"
    );
    assert!(!s.path("no-such-dir").exists());
}

#[test]
fn readme_documents_the_tool() {
    assert!(README.contains("build-apt-repo.py"));
    assert!(README.contains("SOURCE_DATE_EPOCH=$(git log -1 --format=%ct vX.Y.Z)"));
    assert!(README.contains("every 20 days"));
    // The tool never signs or uses the network.
    assert!(!TOOL_SRC.contains("\"gpg"));
    assert!(!TOOL_SRC.contains("import urllib"));
    assert!(!TOOL_SRC.contains("import socket"));
    assert!(TOOL_SRC.contains("Implements the Debian repository format"));
    // Several suites in one run, each Release recorded and signed as an
    // InRelease; the one-suite form stays documented.
    assert!(README.contains("--suite bookworm --suite trixie --suite noble --suite resolute"));
    assert!(README.contains("[--suite noble]"));
    assert!(README.contains("Record the sha256 of each"));
    assert!(README.contains("dists/<suite>/InRelease"));
}
