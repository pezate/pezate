// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The `pezate-os-support/1` fact: is the running OS release near or past
//! the end of its support?
//!
//! The collector (`pezated-collect`) writes this small file on every run
//! next to its feeds, as `os-support.json`. It is a separate file, not a
//! field of a `pezate-feed/1` feed, so the feed format, its version and
//! its hashes do not change. pezate never upgrades the OS; this fact only
//! tells the operator.
//!
//! ```json
//! {"checked":"2026-11-24","eol":"2029-05-31","eol_esm":"2034-04-25",
//!  "eol_lts":null,"eol_server":"2029-05-31","os":"ubuntu","reason":null,"release":"noble",
//!  "schema":"pezate-os-support/1","status":"supported"}
//! ```
//!
//! Like a feed it holds machine fields only (names fixed here, a
//! codename, dates and a reason code), is in canonical form
//! ([`crate::canonical_of`]) and is read with [`crate::parse_canonical`].
//! Every key is always present; an unknown value is `null`.
//!
//! The planner does not read it yet and its prompt is unchanged.
//! TODO: show this fact in `pezate status`, next to the time of
//! the last feed.

use serde::{Deserialize, Serialize};

use crate::fields::{is_date, is_release};
use crate::Error;

/// The schema name of the fact file.
pub const OS_SUPPORT_SCHEMA: &str = "pezate-os-support/1";
/// The file name of the fact in the collector's feed directory.
pub const OS_SUPPORT_FILE: &str = "os-support.json";
/// Largest fact file, in bytes.
pub const MAX_OS_SUPPORT_BYTES: usize = 4096;
/// Longest reason code.
pub const MAX_REASON: usize = 32;

/// The OS families the fact may name. Fedora and RHEL are not read yet
/// (not yet supported): on them the status is `unknown`.
pub const OS_IDS: &[&str] = &["debian", "ubuntu"];

/// The release is supported for more than the warning window.
pub const SUPPORTED: &str = "supported";
/// Support ends within the warning window.
pub const ENDING_SOON: &str = "ending_soon";
/// Support has ended.
pub const ENDED: &str = "ended";
/// The end of support could not be found; `reason` says why.
pub const UNKNOWN: &str = "unknown";
/// Every status.
pub const STATUSES: &[&str] = &[SUPPORTED, ENDING_SOON, ENDED, UNKNOWN];

/// The fact file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsSupport {
    /// Always [`OS_SUPPORT_SCHEMA`].
    pub schema: String,
    /// The day the status was worked out, `YYYY-MM-DD` (UTC). The status
    /// is only true on that day.
    pub checked: String,
    /// One of [`OS_IDS`], when the OS is one of them.
    pub os: Option<String>,
    /// The release codename, such as `noble`, when known.
    pub release: Option<String>,
    /// The end of standard support, `YYYY-MM-DD`, when known. It decides
    /// the status only when neither `eol_server` nor `eol_lts` is present.
    pub eol: Option<String>,
    /// Debian: the end of Debian LTS, which publishes its security updates
    /// in the same security archive. When present it decides the status
    /// instead of `eol`. Always `null` on other OSes. (Freexian's paid
    /// ELTS, `eol-elts`, is a separate archive pezate does not configure,
    /// so it is not read.)
    pub eol_lts: Option<String>,
    /// Ubuntu: the end of support for the server packages. When present
    /// it decides the status instead of `eol`.
    pub eol_server: Option<String>,
    /// Ubuntu: the end of expanded security maintenance (ESM). Shown
    /// only; it never decides the status.
    pub eol_esm: Option<String>,
    /// One of [`STATUSES`].
    pub status: String,
    /// When `status` is `unknown`, a stable reason code; otherwise none.
    pub reason: Option<String>,
}

/// Reason codes: lowercase ASCII letters and `_`, at most [`MAX_REASON`].
pub fn is_reason(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_REASON && s.bytes().all(|c| c.is_ascii_lowercase() || c == b'_')
}

impl OsSupport {
    /// The date that decides the status: `eol_server` (Ubuntu) or
    /// `eol_lts` (Debian) when present, else `eol`.
    pub fn deciding_eol(&self) -> Option<&str> {
        self.eol_server
            .as_deref()
            .or(self.eol_lts.as_deref())
            .or(self.eol.as_deref())
    }

    /// Check every field and how they fit together.
    pub fn check(&self) -> Result<(), Error> {
        let fail = |code: &'static str| Err(Error::new(code, "os support"));
        if self.schema != OS_SUPPORT_SCHEMA {
            return fail("bad_os_support_schema");
        }
        if !is_date(&self.checked) {
            return fail("bad_os_support_date");
        }
        if self.os.as_deref().is_some_and(|o| !OS_IDS.contains(&o)) {
            return fail("bad_os_support_os");
        }
        if self.release.as_deref().is_some_and(|r| !is_release(r)) {
            return fail("bad_os_support_release");
        }
        let os = self.os.as_deref();
        let ubuntu_only = self.eol_server.is_some() || self.eol_esm.is_some();
        if (ubuntu_only && os != Some("ubuntu")) || (self.eol_lts.is_some() && os != Some("debian"))
        {
            return fail("bad_os_support_os");
        }
        let dates = [&self.eol, &self.eol_lts, &self.eol_server, &self.eol_esm];
        if dates
            .iter()
            .any(|d| d.as_deref().is_some_and(|d| !is_date(d)))
        {
            return fail("bad_os_support_date");
        }
        if !STATUSES.contains(&self.status.as_str()) {
            return fail("bad_os_support_status");
        }
        let unknown = self.status == UNKNOWN;
        match &self.reason {
            Some(r) if !unknown || !is_reason(r) => return fail("bad_os_support_reason"),
            None if unknown => return fail("bad_os_support_reason"),
            _ => {}
        }
        if !unknown && (self.os.is_none() || self.release.is_none() || self.eol.is_none()) {
            return fail("bad_os_support_status");
        }
        Ok(())
    }

    /// Parse and check a fact file.
    pub fn parse(bytes: &[u8]) -> Result<OsSupport, Error> {
        let fact: OsSupport = crate::parse_canonical(bytes, MAX_OS_SUPPORT_BYTES)?;
        fact.check()?;
        Ok(fact)
    }

    /// The canonical bytes, after checking, as the collector writes them.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.check()?;
        let bytes = crate::canonical_of(self)?;
        if bytes.len() > MAX_OS_SUPPORT_BYTES {
            return Err(Error::new("too_large", "os support"));
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn fact() -> OsSupport {
        OsSupport {
            schema: OS_SUPPORT_SCHEMA.to_string(),
            checked: "2026-11-24".to_string(),
            os: Some("ubuntu".to_string()),
            release: Some("noble".to_string()),
            eol: Some("2029-05-31".to_string()),
            eol_lts: None,
            eol_server: None,
            eol_esm: Some("2034-04-25".to_string()),
            status: SUPPORTED.to_string(),
            reason: None,
        }
    }

    #[test]
    fn round_trip_and_canonical() {
        let f = fact();
        let bytes = f.encode().unwrap();
        assert_eq!(OsSupport::parse(&bytes).unwrap(), f);
        assert!(bytes.starts_with(br#"{"checked":"2026-11-24","eol":"2029-05-31","#));
        assert!(std::str::from_utf8(&bytes)
            .unwrap()
            .contains(r#""eol_server":null"#));
        let mut spaced = bytes.clone();
        spaced.insert(1, b' ');
        assert_eq!(OsSupport::parse(&spaced).unwrap_err().code, "not_canonical");
        let unknown_key = br#"{"checked":"2026-11-24","eol":null,"eol_esm":null,"eol_lts":null,"eol_server":null,"extra":1,"os":null,"reason":"x","release":null,"schema":"pezate-os-support/1","status":"unknown"}"#;
        assert_eq!(OsSupport::parse(unknown_key).unwrap_err().code, "bad_json");
    }

    #[test]
    fn deciding_date_prefers_server() {
        let mut f = fact();
        assert_eq!(f.deciding_eol(), Some("2029-05-31"));
        f.eol_server = Some("2030-01-01".into());
        assert_eq!(f.deciding_eol(), Some("2030-01-01"));
        let d = OsSupport {
            os: Some("debian".into()),
            release: Some("bookworm".into()),
            eol: Some("2026-07-11".into()),
            eol_lts: Some("2028-06-30".into()),
            eol_esm: None,
            ..fact()
        };
        assert!(d.check().is_ok());
        assert_eq!(d.deciding_eol(), Some("2028-06-30"));
        let d = OsSupport { eol_lts: None, ..d };
        assert_eq!(d.deciding_eol(), Some("2026-07-11"));
    }

    #[test]
    fn refuses_bad_fields() {
        type Edit = Box<dyn Fn(&mut OsSupport)>;
        let cases: Vec<(&str, Edit)> = vec![
            ("bad_os_support_schema", Box::new(|f| f.schema = "x".into())),
            (
                "bad_os_support_date",
                Box::new(|f| f.checked = "2026-2-1".into()),
            ),
            (
                "bad_os_support_date",
                Box::new(|f| f.eol_esm = Some("soon".into())),
            ),
            (
                "bad_os_support_os",
                Box::new(|f| f.os = Some("fedora".into())),
            ),
            (
                "bad_os_support_os",
                Box::new(|f| f.eol_lts = Some("2030-01-01".into())),
            ),
            (
                "bad_os_support_os",
                Box::new(|f| f.os = Some("debian".into())),
            ),
            (
                "bad_os_support_date",
                Box::new(|f| {
                    f.os = Some("debian".into());
                    f.eol_esm = None;
                    f.eol_lts = Some("2030-1-1".into());
                }),
            ),
            (
                "bad_os_support_release",
                Box::new(|f| f.release = Some("No ble".into())),
            ),
            (
                "bad_os_support_status",
                Box::new(|f| f.status = "fine".into()),
            ),
            ("bad_os_support_status", Box::new(|f| f.eol = None)),
            (
                "bad_os_support_reason",
                Box::new(|f| f.reason = Some("x".into())),
            ),
            (
                "bad_os_support_reason",
                Box::new(|f| f.status = UNKNOWN.into()),
            ),
            (
                "bad_os_support_reason",
                Box::new(|f| {
                    f.status = UNKNOWN.into();
                    f.reason = Some("Not A Code".into());
                }),
            ),
        ];
        for (code, edit) in cases {
            let mut f = fact();
            edit(&mut f);
            assert_eq!(f.check().unwrap_err().code, code, "{f:?}");
        }
        // Unknown with a reason and nothing else is fine.
        let f = OsSupport {
            os: None,
            release: None,
            eol: None,
            eol_esm: None,
            status: UNKNOWN.into(),
            reason: Some("os_not_supported".into()),
            ..fact()
        };
        assert!(f.check().is_ok());
    }
}
