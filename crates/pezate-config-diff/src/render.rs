// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The text and JSON forms of a [`Diff`]. Every text value goes through
//! `pezate_render::ident`, so both forms are printable ASCII; nothing is
//! cut short.

use serde_json::{json, Map, Value as Json};

use crate::{Change, Current, Diff, Value, SCHEMA};

/// The first line when there was no current configuration.
pub(crate) const MISSING: &str =
    "There is no current configuration; changes are shown from the built-in defaults.";
/// The only line when nothing changes.
pub(crate) const NO_CHANGES: &str = "No changes.";
/// How an unset value is shown in the text form.
pub(crate) const NOT_SET: &str = "(not set)";

/// A text value, escaped and quoted: `ident` doubles every backslash, so
/// the `\"` added here cannot be mistaken for anything in the input.
fn quoted(s: &str) -> String {
    format!("\"{}\"", pezate_render::ident(s).replace('"', "\\\""))
}

fn shown(v: Option<&Value>) -> String {
    match v {
        None => NOT_SET.to_owned(),
        Some(Value::Text(s)) => quoted(s),
        Some(Value::Word(w)) => pezate_render::ident(w),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
    }
}

fn line(c: &Change) -> String {
    let mut out = format!("{} {} ", c.op.sign(), c.key);
    match c.op {
        crate::Op::Add => out.push_str(&shown(c.after.as_ref())),
        crate::Op::Remove => out.push_str(&shown(c.before.as_ref())),
        crate::Op::Change => {
            out.push_str(&shown(c.before.as_ref()));
            out.push_str(" -> ");
            out.push_str(&shown(c.after.as_ref()));
        }
    }
    if let Some(m) = c.mark {
        out.push(' ');
        out.push_str(m.label());
    }
    out
}

pub(crate) fn text(d: &Diff) -> String {
    let mut out = String::new();
    if d.current == Current::Missing {
        out.push_str(MISSING);
        out.push('\n');
    }
    if d.changes.is_empty() {
        out.push_str(NO_CHANGES);
        out.push('\n');
        return out;
    }
    for c in &d.changes {
        out.push_str(&line(c));
        out.push('\n');
        if let Some(n) = c.note() {
            out.push_str("    ");
            out.push_str(n);
            out.push('\n');
        }
    }
    out.push_str(&format!(
        "{} changes, {} marked.\n",
        d.changes.len(),
        d.marked_count()
    ));
    out
}

fn value_json(v: Option<&Value>) -> Json {
    // Keys inserted in byte order, so the output is the same whether or
    // not serde_json keeps insertion order.
    match v {
        None => Json::Null,
        Some(Value::Bool(b)) => json!({"type": "bool", "value": b}),
        Some(Value::Number(n)) => json!({"type": "number", "value": n}),
        Some(Value::Text(s)) => json!({"type": "text", "value": pezate_render::ident(s)}),
        Some(Value::Word(w)) => json!({"type": "word", "value": pezate_render::ident(w)}),
    }
}

pub(crate) fn json(d: &Diff) -> String {
    let changes: Vec<Json> = d
        .changes
        .iter()
        .map(|c| {
            let mut m = Map::new();
            m.insert("after".into(), value_json(c.after.as_ref()));
            m.insert("before".into(), value_json(c.before.as_ref()));
            m.insert("key".into(), Json::from(c.key));
            m.insert(
                "mark".into(),
                c.mark.map_or(Json::Null, |m| Json::from(m.code())),
            );
            m.insert("note".into(), c.note().map_or(Json::Null, Json::from));
            m.insert("op".into(), Json::from(c.op.code()));
            Json::Object(m)
        })
        .collect();
    let mut top = Map::new();
    top.insert("changes".into(), Json::Array(changes));
    top.insert(
        "current".into(),
        Json::from(match d.current {
            Current::Present => "present",
            Current::Missing => "missing",
        }),
    );
    top.insert("marked".into(), Json::from(d.marked_count()));
    top.insert("schema".into(), Json::from(SCHEMA));
    Json::Object(top).to_string()
}
