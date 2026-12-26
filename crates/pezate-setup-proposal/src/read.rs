// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The strict reader of `pezate-setup-proposal/1`.
//!
//! Two kinds of answer:
//!
//! ```json
//! {"schema":"pezate-setup-proposal/1","kind":"ask",
//!  "questions":[{"id":"q1","text":"...","options":[{"id":"a","text":"..."}]}]}
//! {"schema":"pezate-setup-proposal/1","kind":"propose",
//!  "changes":[{"field":"allow.units","op":"add","value":"nginx.service","reason":"..."}],
//!  "summary":"..."}
//! ```
//!
//! Order of the checks, the first problem being the code: size, UTF-8,
//! the syntax check (one value, nesting, repeated keys), then the
//! top-level object (`schema`, `kind`, then exactly the keys of that
//! kind), then each question or change in order, then the checks across
//! changes (repeated and contradicting changes). A question takes only
//! options to choose from; there is no free-text answer.

use std::collections::BTreeSet;

use serde_json::{Map, Value as Json};

use crate::table::{self, Field, Kind, Rule};
use crate::{codes, json, text, Error};
use crate::{
    MAX_BYTES, MAX_CHANGES, MAX_ID_BYTES, MAX_NAME_BYTES, MAX_NESTING, MAX_OPTIONS, MAX_QUESTIONS,
    MIN_OPTIONS, SCHEMA,
};

/// A proposal that passed every check of the reader. Its texts are
/// still the AI's: show them only as reference, apart from the machine's
/// difference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proposal {
    /// Questions for the person, 1 to [`MAX_QUESTIONS`].
    Ask(Vec<Question>),
    /// Changes to the configuration.
    Propose(Propose),
}

/// One question: the person picks one of its options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// `[a-z0-9]{1,8}`, unique in the answer.
    pub id: String,
    /// Display text.
    pub text: String,
    /// [`MIN_OPTIONS`] to [`MAX_OPTIONS`] options.
    pub options: Vec<Choice>,
}

/// One option of a question.
// Open question: the design allows "choices or yes/no"; a yes/no
// question is read as a question with two options, there is no separate
// form for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    /// `[a-z0-9]{1,8}`, unique in its question.
    pub id: String,
    /// Display text.
    pub text: String,
}

/// The changes of a `propose` answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Propose {
    /// 1 to [`MAX_CHANGES`] changes, no two the same or contradicting.
    pub changes: Vec<Change>,
    /// Display text.
    pub summary: String,
}

/// One change to a field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// The field; always one the AI may propose.
    pub field: Field,
    /// One of [`Field::ops`].
    pub op: Op,
    /// Of the field's [`Kind`].
    pub value: Value,
    /// Display text: why the AI proposes it.
    pub reason: String,
}

/// What a change does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Op {
    /// Add a value to a list.
    Add,
    /// Take a value out of a list.
    Remove,
    /// Set a single value.
    Set,
}

impl Op {
    /// The word in the answer.
    pub fn as_str(self) -> &'static str {
        match self {
            Op::Add => "add",
            Op::Remove => "remove",
            Op::Set => "set",
        }
    }
}

/// The value of a change, already checked against its field's [`Kind`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Value {
    /// A name or a word.
    Name(String),
    /// A truth value.
    Bool(bool),
    /// A whole number (a port, days, seconds).
    Number(u32),
}

/// Read an answer. See the module documentation for the checks.
pub fn read(bytes: &[u8]) -> Result<Proposal, Error> {
    if bytes.len() > MAX_BYTES {
        return Err(Error::new(codes::TOO_LARGE));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::new(codes::NOT_UTF8))?;
    json::check(text, MAX_NESTING).map_err(Error::new)?;
    let value: Json = serde_json::from_str(text).map_err(|_| Error::new(codes::NOT_JSON))?;
    let Json::Object(top) = value else {
        return Err(Error::new(codes::NOT_OBJECT));
    };
    match string(&top, "schema", "schema")? {
        s if s == SCHEMA => {}
        _ => return Err(Error::at(codes::BAD_SCHEMA, "schema")),
    }
    match string(&top, "kind", "kind")? {
        "ask" => {
            keys(&top, &["schema", "kind", "questions"], "kind")?;
            ask(&top).map(Proposal::Ask)
        }
        "propose" => {
            keys(&top, &["schema", "kind", "changes", "summary"], "kind")?;
            propose(&top).map(Proposal::Propose)
        }
        _ => Err(Error::at(codes::BAD_KIND, "kind")),
    }
}

/// Exactly `want`: an unknown key first, then a missing one.
fn keys(obj: &Map<String, Json>, want: &[&str], field: &'static str) -> Result<(), Error> {
    if obj.keys().any(|k| !want.contains(&k.as_str())) {
        return Err(Error::at(codes::UNKNOWN_KEY, field));
    }
    if want.iter().any(|k| !obj.contains_key(*k)) {
        return Err(Error::at(codes::MISSING_KEY, field));
    }
    Ok(())
}

fn string<'a>(
    obj: &'a Map<String, Json>,
    key: &str,
    field: &'static str,
) -> Result<&'a str, Error> {
    match obj.get(key) {
        None => Err(Error::at(codes::MISSING_KEY, field)),
        Some(Json::String(s)) => Ok(s),
        Some(_) => Err(Error::at(codes::BAD_TYPE, field)),
    }
}

fn array<'a>(
    obj: &'a Map<String, Json>,
    key: &str,
    field: &'static str,
) -> Result<&'a [Json], Error> {
    match obj.get(key) {
        None => Err(Error::at(codes::MISSING_KEY, field)),
        Some(Json::Array(a)) => Ok(a),
        Some(_) => Err(Error::at(codes::BAD_TYPE, field)),
    }
}

fn object<'a>(v: &'a Json, field: &'static str) -> Result<&'a Map<String, Json>, Error> {
    match v {
        Json::Object(o) => Ok(o),
        _ => Err(Error::at(codes::NOT_OBJECT, field)),
    }
}

fn display(obj: &Map<String, Json>, key: &str, field: &'static str) -> Result<String, Error> {
    let s = string(obj, key, field)?;
    text::check(s, field)?;
    Ok(s.to_string())
}

fn read_id(obj: &Map<String, Json>, field: &'static str) -> Result<String, Error> {
    let s = string(obj, "id", field)?;
    let ok = (1..=MAX_ID_BYTES).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    if !ok {
        return Err(Error::at(codes::BAD_ID, field));
    }
    Ok(s.to_string())
}

fn ask(top: &Map<String, Json>) -> Result<Vec<Question>, Error> {
    let list = array(top, "questions", "questions")?;
    if list.is_empty() || list.len() > MAX_QUESTIONS {
        return Err(Error::at(codes::QUESTIONS_COUNT, "questions"));
    }
    let mut out: Vec<Question> = Vec::with_capacity(list.len());
    for (i, q) in list.iter().enumerate() {
        let q = question(q).map_err(|e| e.item(i))?;
        if out.iter().any(|o| o.id == q.id) {
            return Err(Error::at(codes::DUPLICATE_ID, "questions.id").item(i));
        }
        out.push(q);
    }
    Ok(out)
}

fn question(v: &Json) -> Result<Question, Error> {
    let obj = object(v, "questions")?;
    keys(obj, &["id", "text", "options"], "questions")?;
    let id = read_id(obj, "questions.id")?;
    let text = display(obj, "text", "questions.text")?;
    let list = array(obj, "options", "questions.options")?;
    if list.len() < MIN_OPTIONS || list.len() > MAX_OPTIONS {
        return Err(Error::at(codes::OPTIONS_COUNT, "questions.options"));
    }
    let mut options: Vec<Choice> = Vec::with_capacity(list.len());
    for o in list {
        let obj = object(o, "questions.options")?;
        keys(obj, &["id", "text"], "questions.options")?;
        let c = Choice {
            id: read_id(obj, "questions.options.id")?,
            text: display(obj, "text", "questions.options.text")?,
        };
        if options.iter().any(|o| o.id == c.id) {
            return Err(Error::at(codes::DUPLICATE_ID, "questions.options.id"));
        }
        options.push(c);
    }
    Ok(Question { id, text, options })
}

fn propose(top: &Map<String, Json>) -> Result<Propose, Error> {
    let list = array(top, "changes", "changes")?;
    if list.is_empty() || list.len() > MAX_CHANGES {
        return Err(Error::at(codes::CHANGES_COUNT, "changes"));
    }
    let mut changes: Vec<Change> = Vec::with_capacity(list.len());
    for (i, c) in list.iter().enumerate() {
        changes.push(change(c).map_err(|e| e.item(i))?);
    }
    across(&changes)?;
    let summary = display(top, "summary", "summary")?;
    Ok(Propose { changes, summary })
}

fn change(v: &Json) -> Result<Change, Error> {
    let obj = object(v, "changes")?;
    keys(obj, &["field", "op", "value", "reason"], "changes")?;
    let name = string(obj, "field", "changes.field")?;
    let field = match table::rule(name) {
        Some(Rule::Proposable(f)) => f,
        Some(Rule::PersonOnly(_)) | Some(Rule::NotInSetup) => {
            let at = table::static_name(name).unwrap_or("changes");
            return Err(Error::at(codes::FIELD_NOT_PROPOSABLE, at));
        }
        Some(Rule::NotSupported) => {
            let at = table::static_name(name).unwrap_or("changes");
            return Err(Error::at(codes::FIELD_NOT_SUPPORTED, at));
        }
        None => return Err(Error::at(codes::UNKNOWN_FIELD, "changes.field")),
    };
    let op = match string(obj, "op", "changes.op")? {
        "add" => Op::Add,
        "remove" => Op::Remove,
        "set" => Op::Set,
        _ => return Err(Error::at(codes::BAD_OP, field.as_str())),
    };
    if !field.ops().contains(&op) {
        return Err(Error::at(codes::BAD_OP, field.as_str()));
    }
    let raw = obj
        .get("value")
        .ok_or(Error::at(codes::MISSING_KEY, "changes.value"))?;
    let value = value(field, raw)?;
    let reason = display(obj, "reason", "changes.reason")?;
    Ok(Change {
        field,
        op,
        value,
        reason,
    })
}

fn value(field: Field, v: &Json) -> Result<Value, Error> {
    let bad = Error::at(codes::BAD_VALUE, field.as_str());
    match field.kind() {
        Kind::Names(set) | Kind::Name(set) => {
            let Json::String(s) = v else { return Err(bad) };
            let ok = !s.is_empty()
                && s.len() <= MAX_NAME_BYTES
                && !s.starts_with('-')
                && s.bytes().all(|b| set.allows(b));
            if !ok {
                return Err(bad);
            }
            Ok(Value::Name(s.clone()))
        }
        Kind::Ports => match v.as_u64() {
            Some(n @ 1..=65535) => Ok(Value::Number(n as u32)),
            _ => Err(bad),
        },
        Kind::Bool => match v {
            Json::Bool(b) => Ok(Value::Bool(*b)),
            _ => Err(bad),
        },
        Kind::Number { min, max } => match v.as_u64() {
            Some(n) if (u64::from(min)..=u64::from(max)).contains(&n) => {
                Ok(Value::Number(n as u32))
            }
            _ => Err(bad),
        },
        Kind::Word(words) => {
            let Json::String(s) = v else { return Err(bad) };
            if !words.contains(&s.as_str()) {
                return Err(bad);
            }
            if field == Field::ApprovalSecondSigner && s != "other" {
                return Err(Error::at(codes::WEAKENING, field.as_str()));
            }
            Ok(Value::Name(s.clone()))
        }
    }
}

/// No change twice, no value both added and removed, no field set
/// twice. The index is that of the later change.
fn across(changes: &[Change]) -> Result<(), Error> {
    let mut seen: BTreeSet<(Field, Op, &Value)> = BTreeSet::new();
    let mut set: BTreeSet<Field> = BTreeSet::new();
    for (i, c) in changes.iter().enumerate() {
        let at = c.field.as_str();
        if !seen.insert((c.field, c.op, &c.value)) {
            return Err(Error::at(codes::DUPLICATE_CHANGE, at).item(i));
        }
        let other = match c.op {
            Op::Add => Some(Op::Remove),
            Op::Remove => Some(Op::Add),
            Op::Set => None,
        };
        if let Some(o) = other {
            if seen.contains(&(c.field, o, &c.value)) {
                return Err(Error::at(codes::CONFLICTING_CHANGE, at).item(i));
            }
        } else if !set.insert(c.field) {
            return Err(Error::at(codes::CONFLICTING_CHANGE, at).item(i));
        }
    }
    Ok(())
}

/// Check a change again with the reader's rules, for changes that did
/// not come from [`read`] (a caller may build them): the op of the
/// field, the value of its kind and range, and the reason's text.
pub(crate) fn recheck(c: &Change) -> Result<(), Error> {
    if !c.field.ops().contains(&c.op) {
        return Err(Error::at(codes::BAD_OP, c.field.as_str()));
    }
    let as_json = match &c.value {
        Value::Name(s) => Json::String(s.clone()),
        Value::Bool(b) => Json::Bool(*b),
        Value::Number(n) => Json::from(*n),
    };
    if value(c.field, &as_json)? != c.value {
        return Err(Error::at(codes::BAD_VALUE, c.field.as_str()));
    }
    text::check(&c.reason, "changes.reason")
}

/// [`across`], for the merge.
pub(crate) fn check_across(changes: &[Change]) -> Result<(), Error> {
    if changes.len() > MAX_CHANGES {
        return Err(Error::at(codes::CHANGES_COUNT, "changes"));
    }
    across(changes)
}
