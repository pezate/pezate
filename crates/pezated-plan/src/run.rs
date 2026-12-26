// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! One run of the analyzer, from its arguments to its exit status
//! ([`run_with`]).
//!
//! The binary (`main.rs`) reads its arguments and the environment
//! ([`RunArgs`]), picks the model backend ([`BackendChoice`]) and calls
//! [`run_with`]; everything else is here, so that the whole flow can be
//! run in this crate's tests with a backend made for the test. The
//! arguments, the files and the exit status are documented on the binary.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use pezate_plan_model::{collect_status, host_id, plan_status};
use pezate_safe_open::os_release;
use serde_json::json;

use crate::ai_backend::{BackendEvent, CallInfo, ChatCompletions};
use crate::last_request::{
    self, Decision, LastRequest, Previous, LAST_REQUEST_BAD_WARNING, LAST_REQUEST_FILE,
    LAST_REQUEST_WRITE_FAILED_WARNING, UNCHANGED_LINE,
};
use crate::{
    accept, build_request_in, event_kind, feeds, follow_up, gather_with_kernel, has_script_steps,
    request_file, request_key, scan_summary, send_line, status_file, submit_line, AdvisoryFile,
    Header, Model, PlanError, Recorded, LEVEL_B_NOT_YET_EXECUTABLE, MAX_SCRIPT_RETRIES,
};

/// How long a plan is valid: its `expires_at` is this many seconds after
/// its `created_at`.
const VALIDITY_SECS: i64 = 24 * 3600;

// The executor applies a plan's expiry later than `expires_at` and may
// still answer `pending` for a plan past it; a skip trusts that answer
// only while the plan is surely valid, so the model is asked again before
// the plan expires (crate::last_request).
const _: () = assert!(last_request::RECALL_SECS < VALIDITY_SECS);

/// The prefix of the environment variables that stand in for arguments.
pub const ENV_PREFIX: &str = "PEZATE_PLAN_";

/// The arguments of one run: `--name value` pairs, and the environment
/// variables `PEZATE_PLAN_<NAME>` that stand in for missing ones.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunArgs {
    args: Vec<(String, String)>,
    env: Vec<(String, String)>,
}

impl RunArgs {
    /// Parse `--name value` pairs (without the program name); of `env`
    /// (as `std::env::vars_os` gives it) only the variables whose names
    /// start with [`ENV_PREFIX`] are kept. An argument, or one of those
    /// variables, that is not UTF-8 is refused; any other variable is
    /// ignored whatever it holds.
    pub fn parse<A, K, V>(
        args: impl IntoIterator<Item = A>,
        env: impl IntoIterator<Item = (K, V)>,
    ) -> Result<Self, String>
    where
        A: Into<std::ffi::OsString>,
        K: Into<std::ffi::OsString>,
        V: Into<std::ffi::OsString>,
    {
        let mut out = Vec::new();
        let mut it = args.into_iter().map(|a| {
            a.into()
                .into_string()
                .map_err(|_| "an argument is not UTF-8".to_string())
        });
        while let Some(k) = it.next() {
            let k = k?;
            let name = k
                .strip_prefix("--")
                .ok_or_else(|| "arguments are --name value".to_string())?;
            let v = it
                .next()
                .ok_or_else(|| format!("--{name} needs a value"))??;
            out.push((name.to_string(), v));
        }
        let mut kept = Vec::new();
        for (k, v) in env {
            let (k, v): (std::ffi::OsString, std::ffi::OsString) = (k.into(), v.into());
            if !std::os::unix::ffi::OsStrExt::as_bytes(k.as_os_str())
                .starts_with(ENV_PREFIX.as_bytes())
            {
                continue;
            }
            let k = k
                .into_string()
                .map_err(|_| format!("a {ENV_PREFIX} variable name is not UTF-8"))?;
            let v = v.into_string().map_err(|_| format!("{k} is not UTF-8"))?;
            kept.push((k, v));
        }
        Ok(RunArgs {
            args: out,
            env: kept,
        })
    }

    /// The value of `--name`, or else of `PEZATE_PLAN_<NAME>` (upper case,
    /// `-` as `_`).
    pub fn get(&self, name: &str) -> Option<String> {
        if let Some((_, v)) = self.args.iter().rev().find(|(k, _)| k == name) {
            return Some(v.clone());
        }
        let env = format!(
            "{ENV_PREFIX}{}",
            name.to_ascii_uppercase().replace('-', "_")
        );
        self.env
            .iter()
            .rev()
            .find(|(k, _)| *k == env)
            .map(|(_, v)| v.clone())
    }

    /// Whether `name` is given, as an argument or as its environment
    /// variable.
    pub fn set(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// Whether `--name` was given as an argument (the environment aside).
    pub fn given(&self, name: &str) -> bool {
        self.args.iter().any(|(k, _)| k == name)
    }

    fn path(&self, name: &str, default: &str) -> PathBuf {
        PathBuf::from(self.get(name).unwrap_or_else(|| default.to_string()))
    }
}

/// Where a run writes its lines, and when it started.
pub struct RunIo<'a> {
    /// Standard output.
    pub out: &'a mut dyn Write,
    /// Standard error.
    pub err: &'a mut dyn Write,
    /// When the run started (the model calls' deadline counts from it).
    pub started: Instant,
}

/// The model backend the binary picked.
#[derive(Debug)]
pub enum BackendChoice {
    /// Recorded answers from this directory (`--recordings`): no network,
    /// no key.
    Recorded(PathBuf),
    /// The Chat Completions endpoint of `[ai]`.
    Chat(crate::ai_backend::ChatSource),
}

/// The backend of a run, once made.
enum Backend {
    Recorded(Recorded, PathBuf),
    Chat(Box<ChatCompletions>),
}

impl Backend {
    fn name(&self) -> &'static str {
        match self {
            Backend::Recorded(..) => RECORDED_BACKEND,
            Backend::Chat(_) => crate::ai_backend::BACKEND_NAME,
        }
    }

    fn model(&mut self) -> &mut dyn Model {
        match self {
            Backend::Recorded(r, _) => r,
            Backend::Chat(c) => c.as_mut(),
        }
    }

    fn last_call(&self) -> Option<CallInfo> {
        match self {
            Backend::Recorded(..) => None,
            Backend::Chat(c) => c.last_call(),
        }
    }

    fn take_events(&mut self) -> Vec<BackendEvent> {
        match self {
            Backend::Recorded(..) => Vec::new(),
            Backend::Chat(c) => c.take_events(),
        }
    }
}

/// The name of the recorded backend in the audit log and the status file.
pub const RECORDED_BACKEND: &str = "recorded";

/// The bytes of the regular file at `path`, at most `max`. The last
/// component is opened without following a link (`O_NOFOLLOW`; a link is
/// "not a regular file"; links in the directories above it are still
/// followed), and without blocking on a FIFO
/// (`O_NONBLOCK`); the type is then checked on that same descriptor, so
/// nothing can be swapped in between.
fn read_limited(path: &Path, max: usize) -> Result<Vec<u8>, String> {
    use rustix::fs::{fstat, openat, FileType, Mode, OFlags, CWD};
    let shown = path.display();
    let fd = openat(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        if e == rustix::io::Errno::LOOP {
            format!("not a regular file: {shown}")
        } else {
            format!("cannot read {shown}")
        }
    })?;
    let st = fstat(&fd).map_err(|_| format!("cannot read {shown}"))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(format!("not a regular file: {shown}"));
    }
    let mut buf = Vec::new();
    fs::File::from(fd)
        .take(max as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| format!("cannot read {shown}"))?;
    if buf.len() > max {
        return Err(format!("too large: {shown}"));
    }
    Ok(buf)
}

/// The code of a configuration file that group or others cannot read,
/// as the executor and `pezate-config-apply` name it.
const CONFIG_NOT_WORLD_READABLE: &str = "config_not_world_readable";

/// A failed read of the configuration: when the file's mode keeps group
/// or others from reading it (such as 0640), say so with
/// [`CONFIG_NOT_WORLD_READABLE`]; `pezate.toml` is `root:root 0644`, read
/// by the planner as its own user, and never holds a secret. Otherwise
/// the read's own error.
/// The fixed code, when there is one: [`CONFIG_NOT_WORLD_READABLE`],
/// recorded in the status file like a refused setting.
fn config_read_error(path: &Path, e: String) -> (String, Option<&'static str>) {
    use std::os::unix::fs::PermissionsExt;
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_file() && m.permissions().mode() & 0o044 != 0o044 => (
            format!(
                "configuration: {CONFIG_NOT_WORLD_READABLE}: {} must be readable by every user \
                 (root:root 0644); it never holds a secret",
                path.display()
            ),
            Some(CONFIG_NOT_WORLD_READABLE),
        ),
        _ => (e, None),
    }
}

/// `YYYY-MM-DDTHH:MM:SSZ` for seconds since 1970 (Howard Hinnant's
/// civil-from-days).
pub(crate) fn format_time(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Seconds since 1970 for `YYYY-MM-DDTHH:MM:SSZ`.
pub(crate) fn parse_time(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[19] != b'Z' {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    let (hh, mm, ss) = (n(11..13)?, n(14..16)?, n(17..19)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || hh > 23 || mm > 59 || ss > 59 {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146_097 + doe - 719_468) * 86_400 + hh * 3600 + mm * 60 + ss)
}

fn random_hex(bytes: usize) -> Result<String, String> {
    let mut buf = vec![0u8; bytes];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .map_err(|_| "cannot read /dev/urandom".to_string())?;
    use std::fmt::Write;
    Ok(buf
        .iter()
        .fold(String::with_capacity(bytes * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        }))
}

fn write_new(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let path = dir.join(name);
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .and_then(|mut f| f.write_all(bytes).and_then(|()| f.sync_data()))
        .map_err(|_| format!("cannot write {}", path.display()))
}

/// The executor's published host id (see "`--host-id <file>`" above).
fn read_host_id(args: &RunArgs) -> Result<String, String> {
    let path = args.path("host-id", host_id::HOST_ID_FILE);
    let owner = match args.get("host-id-owner") {
        Some(u) => u
            .parse::<u32>()
            .map_err(|_| "--host-id-owner must be a uid".to_string())?,
        None => {
            let bytes = read_limited(Path::new("/etc/passwd"), 4 * 1024 * 1024)?;
            let text = String::from_utf8_lossy(&bytes);
            feeds::uid_of(&text, host_id::EXEC_USER)
                .ok_or_else(|| format!("no user {} in /etc/passwd", host_id::EXEC_USER))?
        }
    };
    host_id::read_file(&path, owner).map_err(|code| format!("{code}: {}", path.display()))
}

/// What was read of the advisories (with `--feed-dir`, the feeds).
struct Advisories {
    /// The advisory records.
    file: AdvisoryFile,
    /// The feeds read.
    feeds: Vec<feeds::ReadFeed>,
    /// The collector's uid.
    owner: Option<u32>,
    /// What widening a source-keyed feed counted, when one was read.
    widening: Option<crate::widen::WidenCounts>,
    /// The host's feed sources ([`feeds::host_sources`]).
    sources: &'static [&'static str],
}

/// What [`read_advisories`] found.
enum ReadFeeds {
    /// The advisories, read.
    Read(Box<Advisories>),
    /// No feed yet while a first fill goes on: the progress line
    /// ([`feeds::FillRefusal::Waiting`]). Nothing to plan yet, not a
    /// failure.
    Waiting(String),
}

fn read_advisories(
    args: &RunArgs,
    db: &pezate_pkgdb::Db,
    running_release: Option<&str>,
) -> Result<ReadFeeds, String> {
    let format = pezate_pkgver::Format::Deb;
    let Some(dir) = args.get("feed-dir") else {
        let bytes = read_limited(
            &args.path(
                "advisories",
                "/var/lib/pezate-collect/feeds/advisories.json",
            ),
            crate::MAX_ADVISORY_FILE,
        )?;
        return AdvisoryFile::parse(&bytes, format)
            .map(|file| {
                ReadFeeds::Read(Box::new(Advisories {
                    file,
                    feeds: Vec::new(),
                    owner: None,
                    widening: None,
                    sources: feeds::host_sources(None),
                }))
            })
            .map_err(|e| format!("advisories: {e}"));
    };
    if args.given("advisories") {
        return Err("--feed-dir cannot be used with --advisories".to_string());
    }
    // The os-release ID, when os-release is read (no `--release`): which
    // feed sources the host has, for the first-fill warnings.
    let mut os_id: Option<String> = None;
    let release = match args.get("release") {
        Some(r) => r,
        None => {
            let owner = match args.get("os-release-owner") {
                Some(u) => u
                    .parse::<u32>()
                    .map_err(|_| "--os-release-owner must be a uid".to_string())?,
                None => 0,
            };
            let f = os_release::read_os_release(
                &args.path("os-release-root", "/"),
                owner,
                os_release::MAX_OS_RELEASE_BYTES,
            )
            .map_err(|code| format!("os-release: {code}"))?;
            let path = f.path;
            let text = std::str::from_utf8(&f.bytes).map_err(|_| format!("not text: /{path}"))?;
            os_id = feeds::id_from_os_release(text);
            feeds::release_from_os_release(text)
                .ok_or_else(|| format!("no VERSION_CODENAME in /{path}"))?
        }
    };
    let owner = match args.get("feed-owner") {
        Some(u) => u
            .parse::<u32>()
            .map_err(|_| "--feed-owner must be a uid".to_string())?,
        None => {
            let bytes = read_limited(Path::new("/etc/passwd"), 4 * 1024 * 1024)?;
            let text = String::from_utf8_lossy(&bytes);
            feeds::uid_of(&text, feeds::COLLECTOR_USER)
                .ok_or_else(|| format!("no user {} in /etc/passwd", feeds::COLLECTOR_USER))?
        }
    };
    // While a first fill goes on, having no feed (or no record for the
    // release) is waiting for it, not a failure: the progress line, and
    // nothing to plan yet. When the collector's status file cannot show
    // the progress, the refusal stays a failure and says that not all
    // notices are read yet and what to do then. `read` are the feeds
    // read so far (none when the directory has none).
    let sources = feeds::host_sources(os_id.as_deref());
    let refused = |e: PlanError, read: &[feeds::ReadFeed]| -> Result<ReadFeeds, String> {
        if matches!(e.code, "no_feeds" | "no_feed_for_release") {
            match feeds::fill_refusal(
                collect_status::read_file(
                    &args.path("collect-status", feeds::COLLECT_STATUS_PATH),
                    owner,
                ),
                read,
                sources,
            ) {
                Some(feeds::FillRefusal::Waiting(t)) => return Ok(ReadFeeds::Waiting(t)),
                Some(feeds::FillRefusal::Refused(t)) => return Err(format!("feeds: {e}: {t}")),
                None => {}
            }
        }
        Err(format!("feeds: {e}"))
    };
    let all = match feeds::read_dir(Path::new(&dir), owner, format) {
        Ok(all) => all,
        Err(e) => return refused(e, &[]),
    };
    let host = feeds::Host {
        db,
        running_release,
    };
    let (adv, widening) = match feeds::advisories_for_host(&all, &release, format, &host) {
        Ok(x) => x,
        Err(e) => return refused(e, &all),
    };
    Ok(ReadFeeds::Read(Box::new(Advisories {
        file: adv,
        feeds: all,
        owner: Some(owner),
        widening,
        sources,
    })))
}

/// The data of a `feed_read` audit line: the source, the hashes and the
/// record count, and for a source-keyed feed what widening it counted
/// (`widening`, numbers only). A binary-keyed feed's line is as it always
/// was.
fn feed_read_data(
    f: &feeds::ReadFeed,
    widening: Option<&crate::widen::WidenCounts>,
) -> serde_json::Value {
    let mut v = json!({
        "source": f.feed.source,
        "sha256": f.sha256,
        "input_sha256": f.feed.input_sha256,
        "records": f.feed.records.len(),
    });
    if let (true, Some(w)) = (
        pezate_plan_model::feed::is_source_keyed(&f.feed.source),
        widening,
    ) {
        v["widening"] = json!(w);
    }
    v
}

/// The warning on standard error when installed packages could not be
/// matched against a source-keyed feed ([`crate::widen::WidenCounts`]).
/// `None` when every one could.
fn widening_warning(facts: &crate::Facts) -> Option<String> {
    let w = facts.widening.as_ref()?;
    let n = w.unchecked();
    (n > 0).then(|| {
        format!(
            "pezated-plan: warning: {WIDENING_INCOMPLETE}: {n} installed packages could not be \
             matched against the source-keyed feed (unknown source {}, version mismatch {}, \
             architecture mismatch {}, over the per-source limit {}, kernel image not read {}); \
             their advisories may still be open",
            w.unknown_source,
            w.version_mismatch,
            w.arch_mismatch,
            w.over_cap_binaries,
            w.kernel_unmatched
        )
    })
}

/// The code of [`widening_warning`].
const WIDENING_INCOMPLETE: &str = "source_widening_incomplete";

/// The faults of a refusal: numbers and stable codes only.
fn faults_json(e: &PlanError) -> serde_json::Value {
    e.faults
        .iter()
        .map(|f| json!({"step": f.step, "code": f.code, "line": f.line, "column": f.column}))
        .collect()
}

fn plan_error_json(e: &PlanError) -> serde_json::Value {
    let mut v = json!({
        "code": e.code,
        "step": e.step,
        "record": e.record,
        "input_tokens": e.tokens.map(|t| t.input_tokens),
        "output_tokens": e.tokens.map(|t| t.output_tokens),
    });
    if !e.faults.is_empty() {
        v["faults"] = faults_json(e);
    }
    v
}

/// The running kernel's release bytes: from the file `--osrelease`
/// names (tests only; `None` when it cannot be read), else from
/// `uname(2)`.
fn osrelease_bytes(file: Option<&Path>) -> Option<Vec<u8>> {
    match file {
        Some(p) => read_limited(p, crate::kernel::MAX_OSRELEASE_FILE).ok(),
        None => Some(crate::kernel::uname_release()),
    }
}

/// The warning on standard error when the running kernel could not be
/// checked ([`crate::kernel::RUNNING_KERNEL_UNKNOWN`]).
const RUNNING_KERNEL_UNKNOWN_WARNING: &str = "pezated-plan: warning: running_kernel_unknown: the running kernel could not be checked; kernel advisories may still be open";

/// The warning on standard error when no reboot fixes the running
/// kernel and nothing in the facts would install a fixed one
/// ([`crate::kernel::RUNNING_KERNEL_FIX_NOT_INSTALLED`]).
const RUNNING_KERNEL_FIX_NOT_INSTALLED_WARNING: &str = "pezated-plan: warning: running_kernel_fix_not_installed: the running kernel is not fixed and no fixed kernel is installed or offered by an advisory";

/// Most package names in the [`crate::FIXED_EPOCH_MISSING`] warning;
/// the others are counted.
const FIXED_EPOCH_MISSING_NAMES: usize = 8;

/// The warning on standard error when packages were left out as fixed
/// although an advisory's fixed version may have lost its epoch
/// ([`crate::Facts::fixed_epoch_missing`]). `None` when there are none.
fn fixed_epoch_missing_warning(facts: &crate::Facts) -> Option<String> {
    let names = &facts.fixed_epoch_missing;
    if names.is_empty() {
        return None;
    }
    let shown = names
        .iter()
        .take(FIXED_EPOCH_MISSING_NAMES)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    let more = names.len().saturating_sub(FIXED_EPOCH_MISSING_NAMES);
    let more = if more > 0 {
        format!(" and {more} more")
    } else {
        String::new()
    };
    Some(format!(
        "pezated-plan: warning: {}: counted as fixed, but the installed version has an epoch and an advisory's fixed version has none; check the advisory: {shown}{more}",
        crate::FIXED_EPOCH_MISSING
    ))
}

/// The line printed when there is nothing to plan: [`nothing_to_plan`],
/// or, while not all notices have been read yet (`not_all_read`, from
/// [`feeds::not_all_read`]), `nothing to plan yet: <that text>` and the
/// kernel's parts, never "no installed package is affected". Otherwise,
/// when the OSV feed read had stopped moving upstream
/// (`osv_upstream_old_hours`) and nothing else is said, the fixed
/// [`pezate_render::heading::upstream_old_nothing_line`] instead of
/// "no installed package is affected".
///
/// On a Debian host whose tracker lists issues with no fixed version for
/// the release (`facts.debian_open`), the line ends with
/// [`debian_open_note`]: the feed has no record of them, so nothing to
/// plan is not nothing vulnerable. Any other host's line is as before.
fn nothing_line(facts: &crate::Facts, not_all_read: Option<&str>) -> String {
    let line = nothing_line_feeds(facts, not_all_read);
    match facts.debian_open.filter(|n| *n > 0) {
        Some(n) => format!("{line}; {}", debian_open_note(n)),
        None => line,
    }
}

/// [`nothing_line`] without the Debian tracker's note.
fn nothing_line_feeds(facts: &crate::Facts, not_all_read: Option<&str>) -> String {
    let base = nothing_to_plan(facts);
    let Some(t) = not_all_read else {
        return match facts.osv_upstream_old_hours {
            Some(h) if base.strip_prefix("nothing to plan: ") == Some(NOT_AFFECTED) => {
                pezate_render::heading::upstream_old_nothing_line(h)
            }
            _ => base,
        };
    };
    match base.strip_prefix("nothing to plan: ") {
        Some(rest) if rest != NOT_AFFECTED => format!("nothing to plan yet: {t}; {rest}"),
        _ => format!("nothing to plan yet: {t}"),
    }
}

/// The line printed while the planner waits for a first fill
/// ([`ReadFeeds::Waiting`]): `nothing to plan yet: waiting for the first
/// fill: <progress line>`.
pub(crate) fn waiting_line(progress: &str) -> String {
    format!(
        "nothing to plan yet: {}: {progress}",
        feeds::WAITING_FOR_FILL
    )
}

/// The end of the nothing-to-plan line on a Debian host whose tracker
/// lists `n` issues with no fixed version for the release
/// ([`pezate_plan_model::collect_status::DebianCounts::open`]).
fn debian_open_note(n: u64) -> String {
    format!(
        "the Debian tracker lists {n} issues with no fixed version for this release, so this does not mean that nothing is vulnerable"
    )
}

/// The end of the line for nothing to plan when nothing else is said.
const NOT_AFFECTED: &str = "no installed package is affected";

/// The line printed when there is nothing to plan. Never "not affected"
/// when the running kernel is not fixed or could not be checked: its
/// summary is named with its remedy, and an unknown kernel is said to
/// be unknown.
fn nothing_to_plan(facts: &crate::Facts) -> String {
    let unknown = facts.codes.contains(&crate::kernel::RUNNING_KERNEL_UNKNOWN);
    let mut parts = Vec::new();
    if let Some(k) = &facts.running_kernel {
        let open = k.open;
        let kev = k.kev;
        if k.reboot_fixes {
            parts.push(format!(
                "the running kernel is not fixed for {open} CVEs ({kev} in KEV); a reboot into the installed kernel fixes them, which no procedure does"
            ));
        } else {
            parts.push(format!(
                "the running kernel is not fixed for {open} CVEs ({kev} in KEV) and no fixed kernel is installed"
            ));
        }
    }
    if unknown {
        parts.push(
            "the running kernel could not be checked (running_kernel_unknown), so kernel advisories may still be open"
                .to_string(),
        );
    }
    if let Some(n) = facts
        .widening
        .as_ref()
        .map(crate::widen::WidenCounts::unchecked)
        .filter(|n| *n > 0)
    {
        parts.push(format!(
            "{n} installed packages could not be matched against the source-keyed feed ({WIDENING_INCOMPLETE}), so their advisories may still be open"
        ));
    }
    if parts.is_empty() {
        format!("nothing to plan: {NOT_AFFECTED}")
    } else {
        format!("nothing to plan: {}", parts.join("; "))
    }
}

/// Make the backend `choice` names. For the Chat Completions endpoint: no
/// TLS variable in the environment (`ai_tls_env_set`), no
/// time, no file of calls and no record of the last request given to the
/// run, then the endpoint, the model name, the key and the TLS client, in
/// that order, the first failure as its code. A given time or file would
/// move or restart the limits on calls, which are kept by the system's
/// clock in the one file, and another record could let a run skip that
/// should ask; all are for tests with recorded answers.
fn make_backend(
    choice: BackendChoice,
    ai: &pezate_config::Ai,
    endpoint: Option<&pezate_config::ai::Endpoint>,
    args: &RunArgs,
    uid: u32,
    started: Instant,
) -> Result<Backend, &'static str> {
    match choice {
        BackendChoice::Recorded(dir) => Ok(Backend::Recorded(
            Recorded::new(dir.clone()).owner(uid),
            dir,
        )),
        BackendChoice::Chat(source) => {
            // First: no TLS variable in the environment, before anything
            // here could reach OpenSSL.
            source.check_env()?;
            if args.set("now") {
                return Err(crate::ai_backend::AI_NOW_OVERRIDE_REFUSED);
            }
            if args.set("ai-calls") {
                return Err(crate::ai_backend::AI_CALLS_OVERRIDE_REFUSED);
            }
            if args.set("ai-last-request") {
                return Err(last_request::AI_LAST_REQUEST_OVERRIDE_REFUSED);
            }
            source
                .build(ai, endpoint, started, uid)
                .map(|c| Backend::Chat(Box::new(c)))
        }
    }
}

/// The data of `model_backend`: which backend, and for the endpoint its
/// host (not its path) and limits. Never anything about the key.
fn backend_data(backend: &Backend, plan_id: &str, ai: &pezate_config::Ai) -> serde_json::Value {
    match backend {
        Backend::Recorded(_, dir) => json!({
            "plan_id": plan_id,
            "backend": backend.name(),
            "recordings": dir.display().to_string(),
        }),
        Backend::Chat(c) => json!({
            "plan_id": plan_id,
            "backend": backend.name(),
            "endpoint_host": c.host(),
            "model": ai.model,
            "timeout_sec": ai.timeout_sec,
            "retries": ai.retries,
            "connect_timeout_sec": c.connect_timeout_sec(),
        }),
    }
}

/// Record in the status file an AI stage that stopped before the audit
/// log is opened: the configuration or its `[ai]` settings were refused,
/// or no request could be built. `code` is the fixed code of the refusal. The audit log is
/// left untouched (a refused configuration creates no log), so the status
/// file's own events are dropped; a status file that cannot be written
/// changes nothing, as after a model call.
fn record_early_failure(args: &RunArgs, uid: u32, now: i64, code: &str, backend: &str) {
    let dir = args.path("status-dir", plan_status::PLAN_STATUS_DIR);
    let code = if plan_status::is_result(code) {
        code
    } else {
        plan_status::OTHER_FAILURE
    };
    let _ = status_file::record(
        &dir,
        uid,
        &format_time(now),
        code,
        Some(backend),
        &mut |_, _| Ok(String::new()),
    );
}

/// The line on standard error when the host is not declared `PL0` or
/// `PL1` and the planner skips the run ([`skip_not_preview`]). Fixed: the
/// value read from the file is never printed.
pub const PROTECTION_LEVEL_SKIP_LINE: &str = "pezated-plan: this host is not declared Protect-0 or Protect-1 in [host] protection_level, so no plan is made and the AI is not asked (protection_level_not_preview)";

/// The run when the host is not declared `PL0` or `PL1` (`declaration`
/// from `[host] protection_level`): declared `PL2` or higher, not
/// declared, or invalid. No model is asked, no key is read, no backend is
/// made and no plan is written: the audit log gets `planning_skipped`
/// with the declaration's code (never the value read from the file), the
/// status file gets [`plan_status::NOT_ATTEMPTED`]'s code (not an AI
/// failure), and the fixed [`PROTECTION_LEVEL_SKIP_LINE`] goes to
/// standard error. Exit status 0: the host is configured so, nothing
/// failed.
fn skip_not_preview(
    args: &RunArgs,
    uid: u32,
    now: i64,
    declaration: pezate_config::Declaration,
    io: &mut RunIo<'_>,
) -> Result<u8, String> {
    use pezate_plan_model::protection_level::PROTECTION_LEVEL_NOT_PREVIEW;
    let opened = pezate_auditlog::start::open(
        &args.path("audit-genesis", "/var/lib/pezate/audit.genesis"),
        &args.path("audit-log", "/var/lib/pezate/audit.jsonl"),
        uid,
    )
    .map_err(|e| format!("audit log: {e}"))?;
    let now_text = format_time(now);
    let mut log = opened.log;
    let mut audit = |event: &'static str, data: serde_json::Value| -> Result<String, String> {
        log.append(&now_text, event, data)
            .map_err(|e| format!("audit log: {e}"))
    };
    if let Some(g) = &opened.created {
        audit(
            event_kind::AUDIT_GENESIS_CREATED,
            pezate_auditlog::start::genesis_created_data(g),
        )?;
    }
    audit(
        event_kind::PLANNING_SKIPPED,
        json!({
            "reason": PROTECTION_LEVEL_NOT_PREVIEW,
            "protection_level": declaration.code(),
            "effective_protection_level": declaration.effective().as_str(),
            "protection_level_declared": declaration.declared(),
        }),
    )?;
    status_file::record(
        &args.path("status-dir", plan_status::PLAN_STATUS_DIR),
        uid,
        &now_text,
        PROTECTION_LEVEL_NOT_PREVIEW,
        None,
        &mut audit,
    )?;
    let _ = writeln!(io.err, "{PROTECTION_LEVEL_SKIP_LINE}");
    Ok(0)
}

/// After `plan_submitted`: record that the plan `plan_id`, made by the
/// call at `now` for the key in `unchanged`, waits for approval, so the
/// next run with the same key may skip. Without a key nothing is
/// recorded and the record stays marked as ending without a plan.
fn record_waiting(
    last: &mut LastRun,
    unchanged: Option<&Unchanged>,
    now: i64,
    plan_id: &str,
    io: &mut RunIo<'_>,
) {
    let (Some(file), Some(Unchanged { key: Some(key), .. })) = (&last.file, unchanged) else {
        return;
    };
    if file.record_plan(key, now, plan_id, 0).is_err() {
        // The record still says no plan (marked before the call), or was
        // removed: the next run asks the model.
        let _ = writeln!(io.err, "{LAST_REQUEST_WRITE_FAILED_WARNING}");
    }
    last.done = true;
}

/// What a run decided from the record of the last request.
struct Unchanged {
    /// The key of this run's request; `None` when none could be made.
    key: Option<String>,
    /// Skip or ask.
    decision: Decision,
    /// What the executor said of the previous plan, when it was asked
    /// (the state's word or the failure's code).
    state: Option<&'static str>,
}

/// The record of the last request ([`crate::last_request`]) for one run,
/// and whether the run still has to mark it as ended without a plan.
struct LastRun {
    /// `None` with `--write-request`, and with recorded answers unless
    /// `--ai-last-request` is given.
    file: Option<LastRequest>,
    /// The run's clock, once known.
    now: Option<i64>,
    /// The run's plan id, once known.
    plan_id: Option<String>,
    /// Whether the file is already as this run leaves it (marked before
    /// the call, a plan recorded, or a skip recorded).
    done: bool,
    /// Whether the run read the record (its backend was made): only then
    /// does an end without a plan mark it.
    engaged: bool,
}

/// The record of the last request of a run: with the endpoint always
/// [`LAST_REQUEST_FILE`] (a given file is refused when the backend is
/// made, [`last_request::AI_LAST_REQUEST_OVERRIDE_REFUSED`]); with
/// recorded answers the file `--ai-last-request` names, and none without
/// it (a replay never skips). None with `--write-request`, which asks no
/// model.
fn last_request_file(args: &RunArgs, backend: &BackendChoice, uid: u32) -> Option<LastRequest> {
    if args.set("write-request") {
        return None;
    }
    match backend {
        BackendChoice::Recorded(_) => args
            .get("ai-last-request")
            .map(|p| LastRequest::new(p, uid)),
        BackendChoice::Chat(_source) => {
            #[cfg(test)]
            if let Some(p) = _source.test_last_request() {
                return Some(LastRequest::new(p, uid));
            }
            Some(LastRequest::new(LAST_REQUEST_FILE, uid))
        }
    }
}

/// One run: gather the facts, build the request, ask the model `backend`
/// makes (made only when there is something to plan, and never with
/// `--write-request`), check the answer and submit it. The exit status
/// (`Ok`), or the message of a bad input or setup (exit status 1).
///
/// The model is not asked when nothing changed since the plan the
/// previous run made ([`crate::last_request`]); every end but a submitted
/// plan and such a skip leaves the record of the last request marked
/// [`crate::last_request::OUTCOME_OTHER`], so the next run asks.
pub fn run_with(args: &RunArgs, backend: BackendChoice, io: &mut RunIo<'_>) -> Result<u8, String> {
    let uid = rustix::process::geteuid().as_raw();
    let mut last = LastRun {
        file: last_request_file(args, &backend, uid),
        now: None,
        plan_id: None,
        done: false,
        engaged: false,
    };
    let result = run_once(args, backend, io, &mut last);
    if let (false, true, Some(file), Some(now)) = (last.done, last.engaged, &last.file, last.now) {
        if file
            .mark_other_or_remove(now, last.plan_id.as_deref())
            .is_err()
        {
            let _ = writeln!(io.err, "{LAST_REQUEST_WRITE_FAILED_WARNING}");
        }
    }
    result
}

/// [`run_with`], with the record of the last request in `last`.
fn run_once(
    args: &RunArgs,
    backend: BackendChoice,
    io: &mut RunIo<'_>,
    last: &mut LastRun,
) -> Result<u8, String> {
    let write_to = args.get("write-request").map(PathBuf::from);
    if let Some(p) = &write_to {
        if p.as_os_str().is_empty() {
            return Err("--write-request needs a path".to_string());
        }
        for name in ["recordings", "out-dir", "socket"] {
            if args.given(name) {
                return Err(format!("--write-request cannot be used with --{name}"));
            }
        }
    }

    // Tests only: the fixed clock of the test wiring, so that a recorded
    // answer's times fit the run without `--now`, which that backend
    // refuses.
    #[cfg(test)]
    let fixed = match &backend {
        BackendChoice::Chat(source) => source.test_clock(),
        BackendChoice::Recorded(_) => None,
    };
    #[cfg(not(test))]
    let fixed: Option<i64> = None;
    let now = match (args.get("now"), fixed) {
        (Some(s), _) => parse_time(&s).ok_or("--now must be YYYY-MM-DDTHH:MM:SSZ")?,
        (None, Some(t)) => t,
        (None, None) => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| "clock before 1970")?
            .as_secs()
            .try_into()
            .map_err(|_| "clock out of range")?,
    };
    last.now = Some(now);
    let uid = rustix::process::geteuid().as_raw();
    let backend_name = match &backend {
        BackendChoice::Recorded(_) => RECORDED_BACKEND,
        BackendChoice::Chat(_) => crate::ai_backend::BACKEND_NAME,
    };
    // The configuration. A refusal with a fixed code (a setting against
    // the shared rules, such as `bad_model`, or a file group or others
    // cannot read) stops the AI stage before any model is asked, so it is
    // recorded in the status file as the `[ai]` refusals below are. A file
    // that cannot be read at all has no fixed code and is not recorded.
    let cfg_path = args.path("config", pezate_plan_model::config_hash::CONFIG_PATH);
    let cfg_bytes = match read_limited(&cfg_path, pezate_config::MAX_BYTES) {
        Ok(b) => b,
        Err(e) => {
            let (message, code) = config_read_error(&cfg_path, e);
            if let (Some(code), None) = (code, &write_to) {
                record_early_failure(args, uid, now, code, backend_name);
            }
            return Err(message);
        }
    };
    let cfg = match pezate_config::parse(&cfg_bytes) {
        Ok(c) => c,
        Err(e) => {
            if write_to.is_none() {
                record_early_failure(args, uid, now, e.code, backend_name);
            }
            return Err(format!("configuration: {e}"));
        }
    };
    // The protection level, by the executor's own rule: only a host
    // declared PL0 or PL1 is planned for. Checked before anything else is
    // read and before any backend is made, for recorded answers too.
    // `--write-request` asks no model and stays as it is.
    if write_to.is_none() && !cfg.host.protection_level.applies() {
        return skip_not_preview(args, uid, now, cfg.host.protection_level, io);
    }
    // The analyzer's own strict rules for [ai], before any key is read.
    // The shared parse above stays lenient for the components that never
    // read the table. A refusal stops the AI stage, so it is recorded in
    // the status file like a setup failure, where the notifier and
    // `pezate status` see it.
    let endpoint = match pezate_config::ai::check(&cfg.ai) {
        Ok(e) => e,
        Err(e) => {
            if write_to.is_none() {
                record_early_failure(args, uid, now, e.code, backend_name);
            }
            return Err(format!("configuration: {e}"));
        }
    };
    // The language of the explanation. `ai::check` above refused any value
    // outside the closed list, so this is that value.
    let language = pezate_config::ai::language(&cfg.ai).unwrap_or_default();
    // Sent with the submission: the executor tells when it still uses an
    // older configuration (`config_stale`) instead of a refusal that does
    // not say why.
    let config_sha256 = pezate_plan_model::config_hash::sha256(&cfg_bytes);
    let dpkg_status = args.path("dpkg-status", "/var/lib/dpkg/status");
    let status = read_limited(&dpkg_status, pezate_pkgdb::MAX_INPUT)?;
    let db = pezate_pkgdb::parse_dpkg_status(&status).map_err(|e| format!("dpkg status: {e}"))?;
    // The running kernel's release, from uname(2) unless a test gives a
    // file; unreadable is not an error (`running_kernel_unknown` in the
    // facts).
    let osrelease = osrelease_bytes(args.get("osrelease").map(PathBuf::from).as_deref());
    let running_release = osrelease
        .as_deref()
        .and_then(crate::kernel::parse_osrelease);
    let Advisories {
        file: advisories,
        feeds: feeds_read,
        owner: feed_owner,
        widening,
        sources: host_sources,
    } = match read_advisories(args, &db, running_release.as_deref())? {
        ReadFeeds::Read(a) => *a,
        // Waiting for the first fill: one line, and the run ends as one
        // with nothing to plan (exit status 0), before the host id, the
        // audit log or any model. The collector starts the planner again
        // after each of its runs.
        ReadFeeds::Waiting(t) => {
            let _ = writeln!(io.out, "{}", waiting_line(&t));
            return Ok(0);
        }
    };
    let host_id = read_host_id(args)?;

    // How current the feeds are, from the collector's status file.
    let (stale, upstream_old_hours, debian_open) = match feed_owner {
        Some(owner) => {
            let status = collect_status::read_file(
                &args.path("collect-status", feeds::COLLECT_STATUS_PATH),
                owner,
            );
            let hours = feeds::upstream_old_hours(&status, &feeds_read, now);
            let open = feeds::debian_open(&status, &feeds_read);
            (
                feeds::stale(status, &feeds_read, now, host_sources),
                hours,
                open,
            )
        }
        None => (Vec::new(), None, None),
    };
    // The discovery scanner's summary: data for the explanation only.
    let scan_owner = match args.get("scan-owner") {
        Some(u) => Some(
            u.parse::<u32>()
                .map_err(|_| "--scan-owner must be a uid".to_string())?,
        ),
        None => read_limited(Path::new("/etc/passwd"), 4 * 1024 * 1024)
            .ok()
            .and_then(|b| feeds::uid_of(&String::from_utf8_lossy(&b), scan_summary::SCANNER_USER)),
    };
    let scan = scan_summary::read(
        &args.path("scan-summary", scan_summary::SUMMARY_PATH),
        scan_owner,
        now,
        pezate_pkgver::Format::Deb,
    );
    let created_at = format_time(now);
    let expires_at = format_time(now + VALIDITY_SECS);
    let plan_id = match args.get("plan-id") {
        Some(p) => p,
        None => format!(
            "pp-{}-{}-{}",
            created_at[0..10].replace('-', ""),
            created_at[11..19].replace(':', ""),
            random_hex(4)?
        ),
    };
    last.plan_id = Some(plan_id.clone());

    let header = Header::new(&plan_id, &host_id, &created_at, &expires_at);
    let mut facts = gather_with_kernel(&db, &advisories, &cfg.allow, header, osrelease.as_deref())
        .map_err(|e| format!("facts: {e}"))?;
    // Whether script steps may be written (`[level_b] enabled`). It has no
    // effect until SCRIPTS_EXECUTABLE turns on.
    facts.scripts = cfg.level_b.enabled;
    facts.widening = widening;
    facts.set_scan_summary(&scan);
    // The configuration files of the affected packages: names, owners
    // and who can write them, never their content. dpkg keeps `info`
    // beside `status` in its administrative directory (dpkg(1),
    // --admindir), so a test's own status file finds no lists unless it
    // gives some.
    let dpkg_info = match args.get("dpkg-info") {
        Some(p) => PathBuf::from(p),
        None => dpkg_status.parent().unwrap_or(Path::new("/")).join("info"),
    };
    let info_owner = match args.get("dpkg-info-owner") {
        Some(u) => u
            .parse::<u32>()
            .map_err(|_| "--dpkg-info-owner must be a uid".to_string())?,
        None => 0,
    };
    let config_root = args.path("config-root", "/");
    facts.set_config_files(
        &db,
        &crate::config_files::ConfigScan {
            dpkg_info: &dpkg_info,
            root: &config_root,
            info_owner,
            root_uid: 0,
            root_gid: 0,
        },
    );
    // The profiles a config_test check may name.
    facts.allow.healthcheck_profiles = cfg
        .healthcheck
        .profiles
        .iter()
        .map(|p| p.name.clone())
        .collect();
    let not_all_read = feeds::not_all_read(&stale);
    // Marked in the procedure itself, so show and approve warn from the
    // plan, not from the collector's status at the time they run.
    facts.notices_incomplete = not_all_read.is_some();
    // The same: the OSV feed read had stopped moving upstream (also among
    // the stale warnings, so logged and told on stderr with them).
    facts.osv_upstream_old_hours = upstream_old_hours;
    // The Debian tracker's issues with no fixed version: told with
    // "nothing to plan".
    facts.debian_open = debian_open;
    let nothing = nothing_line(&facts, not_all_read.as_deref());
    if let Some(t) = &not_all_read {
        let _ = writeln!(
            io.err,
            "pezated-plan: warning: {}: {t}; plans may miss fixes until it ends",
            feeds::FEED_FIRST_FILL
        );
    }
    if facts.codes.contains(&crate::kernel::RUNNING_KERNEL_UNKNOWN) {
        let _ = writeln!(io.err, "{RUNNING_KERNEL_UNKNOWN_WARNING}");
    }
    if facts
        .codes
        .contains(&crate::kernel::RUNNING_KERNEL_FIX_NOT_INSTALLED)
    {
        let _ = writeln!(io.err, "{RUNNING_KERNEL_FIX_NOT_INSTALLED_WARNING}");
    }
    if let Some(w) = fixed_epoch_missing_warning(&facts) {
        let _ = writeln!(io.err, "{w}");
    }
    if let Some(w) = widening_warning(&facts) {
        let _ = writeln!(io.err, "{w}");
    }
    if facts.is_empty() && feeds_read.is_empty() {
        let _ = writeln!(io.out, "{nothing}");
        return Ok(0);
    }
    // Checked before the audit log is touched, as when there are no feeds.
    // On the Chat path an empty model name is a setup failure
    // (`ai_model_missing`, from the backend's checks in their order),
    // logged with the others once the log is open; it is kept here
    // instead of refused as a request.
    let deferred_model =
        matches!(backend, BackendChoice::Chat(_)) && write_to.is_none() && cfg.ai.model.is_empty();
    let prepared = if facts.is_empty() {
        None
    } else {
        match build_request_in(&facts, &cfg.ai.model, language) {
            Ok(req) => {
                let key = request_key(&req).map_err(|e| e.to_string())?;
                Some(Ok((req, key)))
            }
            Err(e) if deferred_model => Some(Err(format!("request: {e}"))),
            Err(e) => {
                // No model can be asked: the AI stage stopped, as for a
                // setup failure.
                if write_to.is_none() {
                    record_early_failure(args, uid, now, e.code, backend_name);
                }
                return Err(format!("request: {e}"));
            }
        }
    };

    // What the key needs of the backend's choice, kept before it is made.
    let endpoint_text = match &backend {
        BackendChoice::Recorded(dir) => dir.display().to_string(),
        BackendChoice::Chat(_) => cfg.ai.endpoint.clone().unwrap_or_default(),
    };
    // The backend, when a model will be asked: made before the audit log
    // is opened (the key is read here), and its failure logged once the
    // log is open.
    let made = match (&prepared, &write_to) {
        (Some(_), None) => Some(make_backend(
            backend,
            &cfg.ai,
            endpoint.as_ref(),
            args,
            uid,
            io.started,
        )),
        _ => None,
    };
    // The newest version of each affected package in the host's apt
    // lists, for the checks of the answer only: nothing read there is in
    // the request, which was built above. Read before the decision
    // below, whose key covers what was found, so that a change in the
    // lists alone asks the model again; the reading is logged
    // (apt_lists_read) only when the model is asked. The lists are beside dpkg's
    // directory (/var/lib/dpkg/status, /var/lib/apt/lists), so a test's
    // own status file finds none unless it gives some.
    let apt_lists_dir = match args.get("apt-lists") {
        Some(p) => PathBuf::from(p),
        None => dpkg_status
            .parent()
            .and_then(Path::parent)
            .unwrap_or(Path::new("/"))
            .join("apt")
            .join("lists"),
    };
    let apt_lists_owner = match args.get("apt-lists-owner") {
        Some(u) => u
            .parse::<u32>()
            .map_err(|_| "--apt-lists-owner must be a uid".to_string())?,
        None => 0,
    };
    let apt_scan = if facts.advisories.is_empty() {
        // Only kernel meta packages, which have their own rule.
        crate::apt_lists::Scan::unknown(crate::apt_lists::LISTS_NOT_READ)
    } else {
        crate::apt_lists::read(
            &apt_lists_dir,
            apt_lists_owner,
            &crate::apt_lists::wanted(&facts, &db),
        )
    };
    facts.set_apt_newest(&db, &apt_scan);
    // Whether anything changed since the plan the previous run made
    // (crate::last_request): decided from hashes only, and only once the
    // backend is made: a run that could not ask the model (a setup
    // failure, such as a missing key or a given time, file of calls or
    // record file with the endpoint) neither reads nor writes the record.
    // A record that cannot be used asks the model; before any call the
    // record is marked as ending without a plan, so only a submitted plan
    // can make the next run skip. A skip stands only while the executor
    // still shows that plan as waiting for approval; its answer decides
    // the skip and nothing else. A skipped run makes no call: the backend
    // made is dropped unused.
    let unchanged: Option<Unchanged> = match (&prepared, &last.file, &made) {
        (Some(Ok(_)), Some(file), Some(Ok(_))) => {
            last.engaged = true;
            match last_request::neutral_request(&facts, &cfg.ai.model, language) {
                Err(_) => Some(Unchanged {
                    key: None,
                    decision: Decision::Call(last_request::CALL_KEY_UNAVAILABLE),
                    state: None,
                }),
                Ok(neutral) => {
                    let key = last_request::unchanged_key(&last_request::KeyInputs {
                        backend: backend_name,
                        model: &cfg.ai.model,
                        endpoint: &endpoint_text,
                        config_sha256: &config_sha256,
                        request: &neutral,
                        apt_newest: &facts.apt_newest_hash(),
                    });
                    let previous = file.read();
                    if previous == Previous::Unusable(last_request::AI_LAST_REQUEST_BAD) {
                        let _ = writeln!(io.err, "{LAST_REQUEST_BAD_WARNING}");
                    }
                    let (decision, state) = match last_request::decide(&previous, &key, now) {
                        Decision::Skip {
                            plan_id: previous_id,
                            called_at,
                            skips,
                        } => {
                            let socket = args.path("socket", pezate_ipc::PLAN_SOCKET);
                            let answer = last_request::query_socket(&socket, &previous_id);
                            let (d, word) = last_request::confirm_waiting(
                                Decision::Skip {
                                    plan_id: previous_id,
                                    called_at,
                                    skips,
                                },
                                answer,
                            );
                            (d, Some(word))
                        }
                        d => (d, None),
                    };
                    Some(Unchanged {
                        key: Some(key),
                        decision,
                        state,
                    })
                }
            }
        }
        _ => None,
    };
    // Fields added to `model_backend`: why the model is asked, what the
    // executor said of the previous plan, and whether the record could be
    // marked. They are filled only when the backend was made (`unchanged`
    // needs `Some(Ok(_))` above), so on `model_setup_failed` the list is
    // empty and `with_last` adds nothing there.
    let mut last_fields: Vec<(&'static str, &'static str)> = Vec::new();
    if let (
        Some(Unchanged {
            decision: Decision::Call(reason),
            state,
            ..
        }),
        Some(file),
    ) = (&unchanged, &last.file)
    {
        last_fields.push(("last_request", reason));
        if let Some(word) = state {
            last_fields.push(("previous_plan_state", word));
        }
        match file.mark_other_or_remove(now, Some(&plan_id)) {
            Ok(()) => last.done = true,
            Err(code) => {
                last_fields.push(("last_request_write", code));
                let _ = writeln!(io.err, "{LAST_REQUEST_WRITE_FAILED_WARNING}");
            }
        }
    }
    let with_last = |mut v: serde_json::Value| {
        for (k, code) in &last_fields {
            v[*k] = json!(code);
        }
        v
    };

    // The first start creates the genesis and the log; only one of them
    // is refused (see "Audit log" in the binary's documentation).
    let genesis_path = args.path("audit-genesis", "/var/lib/pezate/audit.genesis");
    let opened = pezate_auditlog::start::open(
        &genesis_path,
        &args.path("audit-log", "/var/lib/pezate/audit.jsonl"),
        uid,
    )
    .map_err(|e| format!("audit log: {e}"))?;
    // The chain's genesis value, sent with the submission so that the
    // executor notices a new chain (the log and genesis removed): the one
    // this start made, or the one the log was just verified against.
    let genesis = match &opened.created {
        Some(g) => g.clone(),
        None => pezate_auditlog::start::read_genesis_file(&genesis_path)
            .map_err(|e| format!("audit log: {e}"))?,
    };
    let mut log = opened.log;
    let mut audit = |event: &'static str, data: serde_json::Value| -> Result<String, String> {
        log.append(&format_time(now), event, data)
            .map_err(|e| format!("audit log: {e}"))
    };
    if let Some(g) = &opened.created {
        audit(
            event_kind::AUDIT_GENESIS_CREATED,
            pezate_auditlog::start::genesis_created_data(g),
        )?;
    }
    // What the facts came from, so this log can be joined with the
    // collector's feed_written lines.
    for f in &feeds_read {
        audit(
            event_kind::FEED_READ,
            feed_read_data(f, facts.widening.as_ref()),
        )?;
    }
    if !stale.is_empty() {
        let warnings: Vec<serde_json::Value> = stale
            .iter()
            .map(|w| json!({"code": w.code, "source": w.source, "detail": w.detail}))
            .collect();
        audit(event_kind::FEEDS_STALE, json!({ "warnings": warnings }))?;
        let codes: Vec<&str> = stale.iter().map(|w| w.code).collect();
        let _ = writeln!(
            io.err,
            "pezated-plan: warning: the feeds are stale ({}); plans may miss recent fixes",
            codes.join(", ")
        );
    }
    // Once per run: the feeds were opened by the component walk, as
    // openat2 answered ENOSYS (a sandbox filter or an old kernel).
    if let Some(data) = feeds::fallback_event(pezate_safe_open::fallback_used()) {
        audit(event_kind::OPENAT2_FALLBACK, data)?;
    }
    let Some(prepared) = prepared else {
        let _ = writeln!(io.out, "{nothing}");
        return Ok(0);
    };
    if let (
        Some(Unchanged {
            key: Some(key),
            decision:
                Decision::Skip {
                    plan_id: previous,
                    called_at,
                    skips,
                },
            ..
        }),
        Some(file),
    ) = (&unchanged, &last.file)
    {
        // Nothing changed since `previous` was made and submitted: the
        // backend made is dropped unused, no call is made or counted, no
        // plan file is written, and the status file is left as it is.
        audit(
            event_kind::PLANNING_UNCHANGED,
            json!({
                "plan_id": plan_id,
                "previous_plan_id": previous,
                "consecutive_skips": skips,
                "unchanged_key": key,
                "last_call_at": format_time(*called_at),
                "previous_plan_state": "pending",
            }),
        )?;
        if file.record_plan(key, *called_at, previous, *skips).is_err() {
            // The next run asks the model.
            let _ = file.mark_other_or_remove(now, Some(&plan_id));
            let _ = writeln!(io.err, "{LAST_REQUEST_WRITE_FAILED_WARNING}");
        }
        last.done = true;
        let _ = writeln!(io.out, "{UNCHANGED_LINE} {previous}");
        return Ok(0);
    }

    if let Some(path) = &write_to {
        let (req, key) = prepared?;
        let bytes = request_file::encode(&facts, &req, &key)?;
        request_file::write_new(path, &bytes)
            .map_err(|code| format!("write request {}: {code}", path.display()))?;
        if let Err(e) = audit(
            event_kind::REQUEST_WRITTEN,
            json!({
                "plan_id": plan_id,
                "request_key": key,
                "request_sha256": format!("sha256:{key}"),
                "inventory_hash": facts.header.inventory_hash,
            }),
        ) {
            // An unlogged request file is not left behind.
            let _ = fs::remove_file(path);
            return Err(e);
        }
        // Which record set each package's highest fixed version, so that
        // one wrong record (every upgrade below_fixed) can be found. Log
        // only, never part of the request.
        for data in crate::fixed_sources(&facts) {
            audit(event_kind::FIXED_SOURCES, data)?;
        }
        let _ = writeln!(io.out, "request {key} written to {}", path.display());
        return Ok(0);
    }
    let made = made.ok_or("no model backend")?;
    let out_dir = args.path("out-dir", "/var/lib/pezate/plans");

    let status_dir = args.path("status-dir", plan_status::PLAN_STATUS_DIR);
    let now_text = format_time(now);
    let ai_attempt =
        |result: &str,
         audit: &mut dyn FnMut(&'static str, serde_json::Value) -> Result<String, String>| {
            status_file::record(
                &status_dir,
                uid,
                &now_text,
                result,
                Some(backend_name),
                audit,
            )
            .map(|_| ())
        };
    let mut backend = match made {
        Ok(b) => b,
        Err(code) => {
            // Nothing was sent: the key, the endpoint or the TLS client
            // could not be used. A fixed code only.
            audit(
                event_kind::MODEL_SETUP_FAILED,
                with_last(json!({"plan_id": plan_id, "backend": backend_name, "code": code})),
            )?;
            ai_attempt(code, &mut audit)?;
            let _ = writeln!(io.err, "pezated-plan: model setup: {code}");
            return Ok(1);
        }
    };
    // Only a deferred empty model name is an error here, and the backend
    // is never made with one.
    let (req, key) = prepared?;
    // The first request, then at most MAX_SCRIPT_RETRIES follow-ups when
    // scripts are turned away. Each follow-up is made from the first
    // request and the faults only, never from an answer's text.
    // As after request_written: which record set each package's highest
    // fixed version. Log only.
    for data in crate::fixed_sources(&facts) {
        audit(event_kind::FIXED_SOURCES, data)?;
    }
    audit(event_kind::APT_LISTS_READ, apt_scan.event(&plan_id, &facts))?;
    audit(
        event_kind::MODEL_BACKEND,
        with_last(backend_data(&backend, &plan_id, &cfg.ai)),
    )?;
    let mut current = req.clone();
    let mut current_key = key.clone();
    let mut retries: usize = 0;
    let mut planned = loop {
        let attempt = retries + 1;
        // What is sent to a model is recorded in full.
        let mut data = json!({
            "plan_id": plan_id,
            "request_sha256": format!("sha256:{current_key}"),
            "model": current.model,
            "system": current.system,
            "user": current.user,
            "max_output_tokens": current.max_output_tokens,
            "attempt": attempt,
        });
        // For the endpoint, also what goes on the wire: the body is made
        // by the same function the backend sends with, so its hash is
        // the hash of the bytes sent, and its output limit is the one
        // sent (not the request's `max_output_tokens`). A body that
        // cannot be made is refused by the backend with its code.
        if let Backend::Chat(_) = backend {
            if let Ok(body) = crate::ai_backend::request_body_for(&current) {
                data["sent"] = json!({
                    "body_sha256": pezate_plan_model::hash_bytes(&body),
                    "body_bytes": body.len(),
                    "max_tokens": crate::chat::MAX_TOKENS,
                    "stream": false,
                });
            }
        }
        audit(event_kind::MODEL_REQUEST, data)?;
        let result = backend.model().complete(&current);
        for ev in backend.take_events() {
            match ev {
                BackendEvent::TransportRetry {
                    attempt,
                    try_no,
                    code,
                    wait_sec,
                } => audit(
                    event_kind::MODEL_TRANSPORT_RETRY,
                    json!({"plan_id": plan_id, "attempt": attempt, "try": try_no,
                           "code": code, "wait_sec": wait_sec}),
                )?,
                BackendEvent::BudgetExceeded {
                    scope,
                    used,
                    limit,
                    window_reopens_at,
                } => audit(
                    event_kind::MODEL_BUDGET_EXCEEDED,
                    json!({"plan_id": plan_id, "scope": scope, "used": used, "limit": limit,
                           "window_reopens_at": window_reopens_at.map(format_time)}),
                )?,
            };
        }
        let call = backend.last_call();
        let resp = match result {
            Ok(r) => r,
            Err(e) => {
                let mut data = json!({"plan_id": plan_id, "code": e.code, "attempt": attempt});
                if let Some(c) = call {
                    data["http_status"] = json!(c.http_status);
                    data["tries"] = json!(c.tries);
                    data["run_input_tokens"] = json!(c.run_input_tokens);
                    data["run_output_tokens"] = json!(c.run_output_tokens);
                }
                audit(event_kind::MODEL_ERROR, data)?;
                ai_attempt(e.code, &mut audit)?;
                let _ = writeln!(io.err, "model: {e}");
                return Ok(2);
            }
        };
        let text_fits = resp.text.len() <= 32 * 1024;
        let mut data = json!({
            "plan_id": plan_id,
            "request_sha256": format!("sha256:{current_key}"),
            "response_sha256": pezate_plan_model::hash_bytes(resp.text.as_bytes()),
            "response_bytes": resp.text.len(),
            "text": if text_fits { Some(&resp.text) } else { None },
            "input_tokens": resp.input_tokens,
            "output_tokens": resp.output_tokens,
            "attempt": attempt,
        });
        if let Some(c) = call {
            data["finish_reason"] = json!(c.finish_reason);
            data["usage_missing"] = json!(c.usage_missing);
            data["http_status"] = json!(c.http_status);
            data["body_bytes"] = json!(c.body_bytes);
            data["tries"] = json!(c.tries);
            data["run_input_tokens"] = json!(c.run_input_tokens);
            data["run_output_tokens"] = json!(c.run_output_tokens);
        }
        audit(event_kind::MODEL_RESPONSE, data)?;

        match accept(&facts, &current, &resp) {
            Ok(p) => break p,
            Err(e) if e.is_retryable() && retries < MAX_SCRIPT_RETRIES => {
                retries += 1;
                audit(
                    event_kind::PLAN_RETRY,
                    json!({
                        "plan_id": plan_id,
                        "code": e.code,
                        "retry": retries,
                        "max_retries": MAX_SCRIPT_RETRIES,
                        "faults": faults_json(&e),
                    }),
                )?;
                let _ = writeln!(io.err,
                    "pezated-plan: scripts refused ({}); asking again ({retries} of {MAX_SCRIPT_RETRIES})",
                    e.code
                );
                current = follow_up(&req, retries, &e.faults);
                current_key = request_key(&current).map_err(|e| e.to_string())?;
            }
            Err(e) => {
                let mut data = plan_error_json(&e);
                data["plan_id"] = json!(plan_id);
                data["retries"] = json!(retries);
                audit(event_kind::PLAN_REFUSED, data.clone())?;
                ai_attempt(plan_status::ANSWER_REFUSED, &mut audit)?;
                let bytes = pezate_plan_model::canonical_of(&data).map_err(|e| e.to_string())?;
                write_new(&out_dir, &format!("{plan_id}.refused.json"), &bytes)?;
                let _ = writeln!(io.err, "refused: {e}");
                let _ = writeln!(
                    io.out,
                    "plan {plan_id} refused ({}): input_tokens={} output_tokens={}",
                    e.code, resp.input_tokens, resp.output_tokens
                );
                return Ok(2);
            }
        }
    };
    planned.meta.retries = u32::try_from(retries).map_err(|_| "retries out of range")?;
    ai_attempt(plan_status::ACCEPTED, &mut audit)?;
    // TODO(9e): the bundles go to the executor with the procedure; until
    // then only their hashes and effects are recorded here.
    for b in &planned.scripts {
        let s = b.script_step();
        audit(
            event_kind::SCRIPT_BUNDLE_MADE,
            json!({
                "plan_id": plan_id,
                "step": b.step,
                "canon_version": s.canon_version,
                "canon_sha256": s.canon_sha256,
                "canon_bytes": s.canon_bytes,
                "human_sha256": s.human_sha256,
                "human_bytes": s.human_bytes,
                "data": s.data.iter().map(|d| json!({"name": d.name, "sha256": d.sha256, "bytes": d.bytes})).collect::<Vec<_>>(),
                "effects": b.effects.to_text(),
                "flags": b.effects.flags.iter().map(|f| f.code()).collect::<Vec<_>>(),
            }),
        )?;
    }
    // The upgrade steps left out because the apt lists cannot serve
    // them; their packages are among those below.
    for data in crate::candidate::events(&plan_id, &planned.refused_steps) {
        audit(event_kind::UPGRADE_STEP_REFUSED, data)?;
    }
    // The affected packages no upgrade step covers, in full (the
    // procedure holds the count and the first names).
    for data in crate::not_planned::events(&facts, &planned.procedure.steps) {
        audit(event_kind::AFFECTED_NOT_PLANNED, data)?;
    }
    let meta = pezate_plan_model::canonical_of(&planned.meta).map_err(|e| e.to_string())?;
    write_new(&out_dir, &format!("{plan_id}.json"), &planned.bytes)?;
    write_new(&out_dir, &format!("{plan_id}.meta.json"), &meta)?;
    let meta_value: serde_json::Value = serde_json::from_slice(&meta).map_err(|e| e.to_string())?;
    let head = audit(event_kind::PLAN_MADE, meta_value)?;

    let m = &planned.meta;
    if has_script_steps(&planned.procedure) {
        // The executor refuses script steps until the runner exists, and
        // the submit message cannot carry the scripts yet: stop before
        // connecting.
        audit(
            event_kind::SUBMIT_WITHHELD,
            json!({"plan_id": plan_id, "code": LEVEL_B_NOT_YET_EXECUTABLE}),
        )?;
        let _ = writeln!(io.err, "submit: {LEVEL_B_NOT_YET_EXECUTABLE}");
        let _ = writeln!(io.out,
            "plan {} not submitted ({LEVEL_B_NOT_YET_EXECUTABLE}): input_tokens={} output_tokens={}",
            m.plan_id, m.input_tokens, m.output_tokens
        );
        return Ok(3);
    }
    let socket = args.path("socket", pezate_ipc::PLAN_SOCKET);
    // The whole line is built and checked before connecting: the executor
    // gives a connection a few seconds from its accept to send it.
    let result = submit_line(
        &planned.bytes,
        &[],
        &head,
        Some(&config_sha256),
        Some(&genesis),
    )
    .and_then(|line| {
        UnixStream::connect(&socket)
            .map_err(|_| crate::SubmitError {
                code: "connect_failed",
                executor_code: None,
                executor_detail: None,
            })
            .and_then(|mut s| {
                let _ = s.set_read_timeout(Some(Duration::from_secs(60)));
                let _ = s.set_write_timeout(Some(Duration::from_secs(60)));
                send_line(&mut s, &line)
            })
    });
    match result {
        Ok(staged) if staged.stage == Some(pezate_ipc::Stage::HandOff) => {
            // Only the executor's codes, each checked for its form.
            let reasons: Vec<&str> = staged
                .reasons
                .iter()
                .map(String::as_str)
                .filter(|r| pezate_ipc::hand_off::REASONS.contains(r))
                .collect();
            audit(
                event_kind::PLAN_STORED_FOR_HAND_OFF,
                json!({"plan_id": plan_id, "reasons": reasons}),
            )?;
            let _ = writeln!(
                io.out,
                "plan {} stored as Depth-B (Prepared for you to run) (hand_off: {}): input_tokens={} output_tokens={}",
                m.plan_id,
                reasons.join(","),
                m.input_tokens,
                m.output_tokens
            );
            // Fixed lines by the reason codes and the executor's causes
            // (not applied, handed off, with the causes the executor
            // gave); only codes of closed lists are named.
            let causes: Vec<&str> = staged.causes.iter().map(String::as_str).collect();
            for line in pezate_render::hand_off::planner_notes(&reasons, &causes) {
                let _ = writeln!(io.out, "{line}");
            }
            Ok(0)
        }
        Ok(staged) if staged.stage == Some(pezate_ipc::Stage::ApplyIrreversible) => {
            // Only the executor's codes, each checked for its form; the
            // reason that makes the stage is always named.
            let mut reasons = vec![pezate_ipc::hand_off::RESTORE_DISABLED_BY_ADMIN];
            for r in &staged.reasons {
                if pezate_ipc::hand_off::IRREVERSIBLE_REASONS.contains(&r.as_str())
                    && !reasons.contains(&r.as_str())
                {
                    reasons.push(r.as_str());
                }
            }
            audit(
                event_kind::PLAN_SUBMITTED,
                json!({
                    "plan_id": plan_id,
                    "stage": pezate_ipc::Stage::ApplyIrreversible.code(),
                    "stage_reasons": reasons,
                }),
            )?;
            record_waiting(last, unchanged.as_ref(), now, &plan_id, io);
            let _ = writeln!(
                io.out,
                "plan {} submitted ({}) as {} ({}): input_tokens={} output_tokens={}",
                m.plan_id,
                m.plan_hash,
                pezate_render::heading::DEPTH_A_IRREVERSIBLE,
                reasons.join(","),
                m.input_tokens,
                m.output_tokens
            );
            let _ = writeln!(io.out, "{}", pezate_render::heading::IRREVERSIBLE_APPLY_WHY);
            Ok(0)
        }
        Ok(_) => {
            audit(event_kind::PLAN_SUBMITTED, json!({"plan_id": plan_id}))?;
            record_waiting(last, unchanged.as_ref(), now, &plan_id, io);
            let _ = writeln!(
                io.out,
                "plan {} submitted ({}): input_tokens={} output_tokens={}",
                m.plan_id, m.plan_hash, m.input_tokens, m.output_tokens
            );
            Ok(0)
        }
        Err(e) => {
            audit(
                event_kind::SUBMIT_FAILED,
                json!({"plan_id": plan_id, "code": e.code, "executor_code": e.executor_code}),
            )?;
            let _ = writeln!(io.err, "submit: {e}");
            // Why, in the fixed lines of the code (never the answer's
            // detail): the procedure is not kept, so nothing else says it.
            for line in e.refusal_lines() {
                let _ = writeln!(io.err, "{line}");
            }
            // Once per run: one submission per run.
            if e.config_stale() {
                audit(
                    event_kind::EXECUTOR_CONFIG_STALE,
                    json!({"plan_id": plan_id, "config_sha256": config_sha256}),
                )?;
                let _ = writeln!(
                    io.err,
                    "pezated-plan: warning: {}: {}",
                    pezate_plan_model::config_hash::EXECUTOR_CONFIG_STALE,
                    pezate_plan_model::config_hash::EXECUTOR_CONFIG_STALE_TEXT
                );
            }
            let _ = writeln!(
                io.out,
                "plan {} not submitted ({}): input_tokens={} output_tokens={}",
                m.plan_id, e.code, m.input_tokens, m.output_tokens
            );
            // A full queue of procedures waiting for approval is not a
            // failure of this run: exit 0, as when there is nothing to
            // submit. The record of the last request is left as `other`
            // (crate::last_request), so a later run asks and offers the
            // plan again. The same when the executor keeps an older
            // procedure for the same package.
            if e.queue_full() || e.older_plan_kept().is_some() {
                return Ok(0);
            }
            Ok(3)
        }
    }
}

#[cfg(test)]
#[path = "run_chat_tests.rs"]
mod chat_tests;
#[cfg(test)]
#[path = "run_tests.rs"]
mod tests;
