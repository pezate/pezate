// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The users and groups in `/etc/passwd` and `/etc/group`, read from the
//! bytes of the files: the executor and the root rollback helper look up
//! their accounts the same way. Reading the files is left to the callers.

/// Largest `/etc/passwd` or `/etc/group` read.
pub const MAX_ACCOUNTS_FILE: u64 = 4 * 1024 * 1024;

fn number<T: std::str::FromStr>(s: &str) -> Option<T> {
    if s.is_empty() || s.len() > 10 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// The fields of the line for `name` in an `/etc/passwd` or `/etc/group`
/// file. Lines that do not parse are skipped; a name listed twice is
/// refused (`None`), since the two readers could disagree.
fn find<'a>(file: &'a [u8], name: &str) -> Option<Vec<&'a str>> {
    let text = std::str::from_utf8(file).ok()?;
    let mut found = None;
    for line in text.lines() {
        if line.starts_with('#') || line.starts_with('+') || line.starts_with('-') {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.first() == Some(&name) {
            if found.is_some() {
                return None;
            }
            found = Some(fields);
        }
    }
    found
}

/// The uid and gid of user `name` in an `/etc/passwd` file.
pub fn user(passwd: &[u8], name: &str) -> Option<(u32, u32)> {
    let f = find(passwd, name)?;
    if f.len() != 7 {
        return None;
    }
    Some((number(f.get(2)?)?, number(f.get(3)?)?))
}

/// The gid of group `name` in an `/etc/group` file.
pub fn group(groups: &[u8], name: &str) -> Option<u32> {
    let f = find(groups, name)?;
    if f.len() != 4 {
        return None;
    }
    number(f.get(2)?)
}

#[cfg(test)]
#[path = "accounts_tests.rs"]
mod tests;
