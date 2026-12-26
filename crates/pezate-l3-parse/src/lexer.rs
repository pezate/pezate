// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The lexer: bytes to tokens, with the quoting of every word kept.
//!
//! Only the accepted forms come out as tokens; every
//! other form stops the lexer with a precise [`Reason`]. Comments and the
//! `#!/bin/bash` first line are dropped. Here-document bodies (quoted
//! delimiter only) are read as plain data. Arithmetic (`$(( ))` and
//! `(( ))`) is read into its own small tokens, and between `[[` and `]]`
//! the lexer reads `<`, `>`, `=~` and glob characters as the test forms
//! they would be there, to turn them away with the right reason.
//!
//! Some decisions belong to the parser (later steps) and are not made here:
//! whether a word is in command position, whether `{`, `}`, `!`, `[[` and
//! `]]` are used as reserved words where bash would see them, and whether an
//! unquoted expansion is in a place where it is not split (the right side of
//! an assignment).

use crate::ast::ArithOp;
use crate::{chars, Limits, Lines, Reason, Rejection};

/// One token, with the position of its first byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    /// What the token is.
    pub kind: TokenKind,
    /// Where it starts.
    pub pos: crate::Pos,
}

/// The kinds of token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    /// A word, made of quoted and unquoted parts.
    Word(Word),
    /// A newline (a command separator).
    Newline,
    /// An operator or a reserved word that the lexer can recognise alone.
    Op(Op),
    /// A redirection operator. For `>`, `>>`, `<`, `2>` and `2>>` the target
    /// is the next word token.
    Redir(Redir),
    /// A here-document with a single-quoted delimiter, body included.
    HereDoc(HereDoc),
    /// `(( ... ))` in command position: the tokens between the parentheses.
    Arith(Vec<ArithToken>),
}

/// One token of an arithmetic expression, with the position of its first
/// byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArithToken {
    /// What the token is.
    pub kind: ArithTokenKind,
    /// Where it starts.
    pub pos: crate::Pos,
}

/// The kinds of arithmetic token. The lexer turns away every operator
/// outside [`ArithOp`] and every number that is not plain decimal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArithTokenKind {
    /// A decimal number: `0` or `[1-9][0-9]{0,17}`.
    Num(String),
    /// A bare name, `[A-Za-z_][A-Za-z0-9_]*`.
    Name(String),
    /// `$name`, `${name}` or a special parameter (the parser decides).
    Param(Param),
    /// An operator.
    Op(ArithOp),
    /// `(`
    LParen,
    /// `)`
    RParen,
}

/// Operators, and the reserved words `{ } ! [[ ]]` when they stand alone as
/// an unquoted word (and `*` before `)`, see [`Op::Star`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// `&&`
    AndAnd,
    /// `||`
    OrOr,
    /// `|`
    Pipe,
    /// `;`
    Semi,
    /// `;;` (ends a case arm)
    DoubleSemi,
    /// `(`
    LParen,
    /// `)`
    RParen,
    /// `!` standing alone
    Bang,
    /// `{` standing alone
    LBrace,
    /// `}` standing alone
    RBrace,
    /// `[[` standing alone
    DoubleLBracket,
    /// `]]` standing alone
    DoubleRBracket,
    /// `*` standing alone right before `)`, outside command substitutions:
    /// the default pattern of a `case`. Anywhere else the parser turns it
    /// away as a glob.
    Star,
}

/// The accepted redirections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Redir {
    /// `>`
    Out,
    /// `>>`
    Append,
    /// `<`
    In,
    /// `2>`
    ErrOut,
    /// `2>>`
    ErrAppend,
    /// `2>&1`
    ErrToOut,
    /// `>&2`
    OutToErr,
}

/// A here-document: `<<'DELIM'`, then the body lines up to the line `DELIM`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HereDoc {
    /// The delimiter, without its quotes.
    pub delimiter: String,
    /// The body, each line with its newline; never expanded.
    pub body: String,
}

/// A word: adjacent parts with no blank between them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Word {
    /// The parts, in order.
    pub parts: Vec<WordPart>,
}

impl Word {
    /// The text when the word is one unquoted literal part.
    pub fn as_bare(&self) -> Option<&str> {
        match self.parts.as_slice() {
            [WordPart::Bare(s)] => Some(s),
            _ => None,
        }
    }
}

/// A part of a word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WordPart {
    /// Unquoted literal text, of `[A-Za-z0-9._/+=-]` only (or a lone `[`,
    /// `]` or `!=`).
    Bare(String),
    /// The text between single quotes.
    SingleQuoted(String),
    /// The parts between double quotes.
    DoubleQuoted(Vec<DqPart>),
    /// An unquoted parameter expansion. Accepted only where bash does not
    /// split it; the parser decides.
    Param(Param),
    /// An unquoted `$(...)`. Accepted only where bash does not split it; the
    /// parser decides.
    CommandSubst(Vec<Token>),
    /// An unquoted `$((...))`: the tokens between the double parentheses.
    Arith(Vec<ArithToken>),
}

/// A part inside double quotes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DqPart {
    /// Literal text, with `\"`, `\\` and `\$` already resolved.
    Lit(String),
    /// `$name` or `${name}` and the accepted special parameters.
    Param(Param),
    /// `$(...)`.
    CommandSubst(Vec<Token>),
    /// `$((...))`.
    Arith(Vec<ArithToken>),
}

/// An accepted parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Param {
    /// A named variable.
    Named(String),
    /// `$1` to `$9`.
    Positional(u8),
    /// `$?`
    Status,
    /// `$#`
    Count,
    /// `$@`
    AllArgs,
}

/// Splits `input` into tokens, after the character check.
///
/// The first problem stops the lexer and is returned; nothing partial is
/// returned with it.
pub fn lex(input: &[u8]) -> Result<Vec<Token>, Rejection> {
    lex_with(input, &Limits::DEFAULT)
}

pub(crate) fn lex_with(input: &[u8], limits: &Limits) -> Result<Vec<Token>, Rejection> {
    chars::check_with(input, limits)?;
    let mut lx = Lexer {
        src: input,
        i: 0,
        lines: Lines::new(input),
        limits: *limits,
        words: 0,
        pending: Vec::new(),
    };
    lx.shebang()?;
    lx.tokens(None, 0)
}

const SHEBANG: &[u8] = b"#!/bin/bash";

struct Lexer<'a> {
    src: &'a [u8],
    i: usize,
    lines: Lines,
    limits: Limits,
    words: usize,
    /// Indices (in the top-level token list) of here-documents whose body
    /// starts after the next newline.
    pending: Vec<usize>,
}

fn is_delim(c: u8) -> bool {
    matches!(
        c,
        b' ' | b'\t' | b'\n' | b'|' | b'&' | b';' | b'(' | b')' | b'<' | b'>'
    )
}

fn is_bare(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b'+' | b'=' | b'-')
}

fn is_name_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_'
}

fn is_name_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

fn is_name(s: &str) -> bool {
    let b = s.as_bytes();
    b.first().is_some_and(|c| is_name_start(*c)) && b.iter().all(|c| is_name_char(*c))
}

fn text(bytes: &[u8]) -> String {
    // The character check has passed, so every byte is ASCII.
    bytes.iter().map(|b| char::from(*b)).collect()
}

enum Dollar {
    Param(Param),
    Subst(Vec<Token>),
    Arith(Vec<ArithToken>),
}

impl Lexer<'_> {
    fn peek(&self) -> Option<u8> {
        self.src.get(self.i).copied()
    }

    fn at(&self, off: usize) -> Option<u8> {
        self.src.get(self.i + off).copied()
    }

    fn delim_at(&self, off: usize) -> bool {
        self.at(off).is_none_or(is_delim)
    }

    fn err<T>(&self, reason: Reason, offset: usize) -> Result<T, Rejection> {
        Err(Rejection {
            reason,
            pos: self.lines.pos(offset),
        })
    }

    fn shebang(&mut self) -> Result<(), Rejection> {
        if !self.src.starts_with(b"#!") {
            return Ok(());
        }
        let end = self
            .src
            .iter()
            .position(|b| *b == b'\n')
            .unwrap_or(self.src.len());
        if self.src.get(..end) != Some(SHEBANG) {
            return self.err(Reason::Shebang, 0);
        }
        self.i = end;
        Ok(())
    }

    /// Reads tokens up to the end of input (`open` is `None`) or up to the
    /// `)` that closes the command substitution opened at `open`.
    fn tokens(&mut self, open: Option<usize>, depth: usize) -> Result<Vec<Token>, Rejection> {
        let mut out: Vec<Token> = Vec::new();
        let mut parens = 0usize;
        // Between `[[` and `]]` (or the end of the line): `<` and `>` are
        // test operators, not redirections, and `(` is always a single
        // parenthesis.
        let mut in_test = false;
        loop {
            while matches!(self.peek(), Some(b' ' | b'\t')) {
                self.i += 1;
            }
            let start = self.i;
            let Some(c) = self.peek() else {
                if let Some(o) = open {
                    return self.err(Reason::UnterminatedCommandSubstitution, o);
                }
                if let Some(first) = self.pending.first() {
                    let off = out.get(*first).map_or(start, |t| t.pos.offset);
                    return self.err(Reason::UnterminatedHeredoc, off);
                }
                return Ok(out);
            };
            let kind = match c {
                b'\n' => {
                    self.i += 1;
                    if !self.pending.is_empty() {
                        if open.is_some() {
                            return self.err(Reason::HeredocInCommandSubstitution, start);
                        }
                        self.push(&mut out, TokenKind::Newline, start);
                        self.heredoc_bodies(&mut out)?;
                        continue;
                    }
                    TokenKind::Newline
                }
                b'#' => {
                    while self.peek().is_some_and(|b| b != b'\n') {
                        self.i += 1;
                    }
                    continue;
                }
                b'&' => match self.at(1) {
                    Some(b'&') => {
                        self.i += 2;
                        TokenKind::Op(Op::AndAnd)
                    }
                    Some(b'>') => return self.err(Reason::RedirectBoth, start),
                    _ => return self.err(Reason::Background, start),
                },
                b'|' => match self.at(1) {
                    Some(b'|') => {
                        self.i += 2;
                        TokenKind::Op(Op::OrOr)
                    }
                    Some(b'&') => return self.err(Reason::PipeStderr, start),
                    _ => {
                        self.i += 1;
                        TokenKind::Op(Op::Pipe)
                    }
                },
                b';' => match (self.at(1), self.at(2)) {
                    (Some(b';'), Some(b'&')) | (Some(b'&'), _) => {
                        return self.err(Reason::CaseFallthrough, start)
                    }
                    (Some(b';'), _) => {
                        self.i += 2;
                        TokenKind::Op(Op::DoubleSemi)
                    }
                    _ => {
                        self.i += 1;
                        TokenKind::Op(Op::Semi)
                    }
                },
                b'(' => {
                    if self.at(1) == Some(b'(') && !in_test {
                        let after_for = matches!(
                            out.last().map(|t| &t.kind),
                            Some(TokenKind::Word(w)) if w.as_bare() == Some("for")
                        );
                        if after_for {
                            return self.err(Reason::CStyleFor, start);
                        }
                        self.i += 2;
                        let toks = self.arith(start)?;
                        self.push(&mut out, TokenKind::Arith(toks), start);
                        continue;
                    }
                    self.i += 1;
                    if open.is_some() {
                        parens += 1;
                    }
                    TokenKind::Op(Op::LParen)
                }
                b')' => {
                    self.i += 1;
                    if open.is_some() {
                        if parens == 0 {
                            return Ok(out);
                        }
                        parens -= 1;
                    }
                    TokenKind::Op(Op::RParen)
                }
                b'<' | b'>' if in_test => return self.err(Reason::TestOperator, start),
                b'<' | b'>' => self.redirect(None, start, open.is_some())?,
                _ => self.word(start, depth, in_test)?,
            };
            match kind {
                TokenKind::Op(Op::DoubleLBracket) => in_test = true,
                TokenKind::Op(Op::DoubleRBracket | Op::Semi) | TokenKind::Newline => {
                    in_test = false
                }
                _ => {}
            }
            if open.is_some() {
                if let TokenKind::Word(w) = &kind {
                    if w.as_bare() == Some("case") {
                        return self.err(Reason::CaseInCommandSubstitution, start);
                    }
                }
            }
            let heredoc = matches!(kind, TokenKind::HereDoc(_));
            self.push(&mut out, kind, start);
            if heredoc {
                self.pending.push(out.len() - 1);
            }
        }
    }

    fn push(&self, out: &mut Vec<Token>, kind: TokenKind, start: usize) {
        out.push(Token {
            kind,
            pos: self.lines.pos(start),
        });
    }

    /// Reads the bodies of the pending here-documents, in order, starting at
    /// the current position (just after a newline).
    fn heredoc_bodies(&mut self, out: &mut [Token]) -> Result<(), Rejection> {
        let pending = std::mem::take(&mut self.pending);
        for idx in pending {
            let Some(Token {
                kind: TokenKind::HereDoc(doc),
                pos,
            }) = out.get_mut(idx)
            else {
                continue;
            };
            let mut body = String::new();
            loop {
                if self.i >= self.src.len() {
                    return Err(Rejection {
                        reason: Reason::UnterminatedHeredoc,
                        pos: *pos,
                    });
                }
                let rest = self.src.get(self.i..).unwrap_or_default();
                let len = rest.iter().position(|b| *b == b'\n');
                let line = rest.get(..len.unwrap_or(rest.len())).unwrap_or_default();
                self.i += line.len() + usize::from(len.is_some());
                if line == doc.delimiter.as_bytes() {
                    break;
                }
                body.push_str(&text(line));
                body.push('\n');
            }
            doc.body = body;
        }
        Ok(())
    }

    /// Lexes a redirection starting at `self.i` (on `<` or `>`). `fd` is the
    /// digits written just before it, if any; `start` is where they began.
    fn redirect(
        &mut self,
        fd: Option<&str>,
        start: usize,
        in_subst: bool,
    ) -> Result<TokenKind, Rejection> {
        let err_fd = match fd {
            None => false,
            Some("2") => true,
            Some(_) => return self.err(Reason::FdNumber, start),
        };
        let c = self.peek();
        if c == Some(b'<') {
            if err_fd {
                return self.err(Reason::FdNumber, start);
            }
            return match self.at(1) {
                Some(b'<') => {
                    self.i += 2;
                    self.heredoc_marker(start, in_subst)
                }
                Some(b'(') => self.err(Reason::ProcessSubstitution, start),
                Some(b'>' | b'&') => self.err(Reason::RedirectOperator, start),
                _ => {
                    self.i += 1;
                    Ok(TokenKind::Redir(Redir::In))
                }
            };
        }
        // `>`
        match self.at(1) {
            Some(b'>') => {
                self.i += 2;
                Ok(TokenKind::Redir(if err_fd {
                    Redir::ErrAppend
                } else {
                    Redir::Append
                }))
            }
            Some(b'|') => self.err(Reason::RedirectOperator, start),
            Some(b'(') => self.err(Reason::ProcessSubstitution, start),
            Some(b'&') => {
                let (want, redir) = if err_fd {
                    (b'1', Redir::ErrToOut)
                } else {
                    (b'2', Redir::OutToErr)
                };
                if self.at(2) == Some(want) && self.delim_at(3) {
                    self.i += 3;
                    Ok(TokenKind::Redir(redir))
                } else {
                    self.err(Reason::RedirectOperator, start)
                }
            }
            _ => {
                self.i += 1;
                Ok(TokenKind::Redir(if err_fd {
                    Redir::ErrOut
                } else {
                    Redir::Out
                }))
            }
        }
    }

    /// Lexes the delimiter after `<<` (already consumed).
    fn heredoc_marker(&mut self, start: usize, in_subst: bool) -> Result<TokenKind, Rejection> {
        match self.peek() {
            Some(b'<') => return self.err(Reason::HereString, start),
            Some(b'-') => return self.err(Reason::HeredocStripTabs, start),
            _ => {}
        }
        if in_subst {
            return self.err(Reason::HeredocInCommandSubstitution, start);
        }
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.i += 1;
        }
        match self.peek() {
            Some(b'\'') => {}
            Some(c) if is_bare(c) || c == b'$' => return self.err(Reason::UnquotedHeredoc, start),
            _ => return self.err(Reason::HeredocDelimiter, start),
        }
        let q = self.i;
        let rest = self.src.get(q + 1..).unwrap_or_default();
        let Some(len) = rest.iter().position(|b| *b == b'\'') else {
            return self.err(Reason::UnterminatedSingleQuote, q);
        };
        let delim = rest.get(..len).unwrap_or_default();
        self.i = q + 1 + len + 1;
        if delim.is_empty()
            || delim.len() > crate::MAX_HEREDOC_DELIMITER_BYTES
            || !delim.iter().all(|c| is_name_char(*c))
            || !self.delim_at(0)
        {
            return self.err(Reason::HeredocDelimiter, start);
        }
        Ok(TokenKind::HereDoc(HereDoc {
            delimiter: text(delim),
            body: String::new(),
        }))
    }

    /// Lexes a word (or a reserved word, or an fd-prefixed redirection)
    /// starting at `self.i`, which is not a blank or an operator.
    fn word(&mut self, start: usize, depth: usize, in_test: bool) -> Result<TokenKind, Rejection> {
        // Reserved words and the test brackets, standing alone.
        let alone: &[(&[u8], Option<Op>)] = &[
            (b"[[", Some(Op::DoubleLBracket)),
            (b"]]", Some(Op::DoubleRBracket)),
            (b"{", Some(Op::LBrace)),
            (b"}", Some(Op::RBrace)),
            (b"!", Some(Op::Bang)),
            (b"!=", None),
            (b"[", None),
            (b"]", None),
        ];
        let rest = self.src.get(self.i..).unwrap_or_default();
        if depth == 0 && !in_test && rest.starts_with(b"*)") {
            self.i += 1;
            return Ok(TokenKind::Op(Op::Star));
        }
        for (lit, op) in alone {
            if rest.starts_with(lit) && self.delim_at(lit.len()) {
                self.i += lit.len();
                return Ok(match op {
                    Some(op) => TokenKind::Op(*op),
                    None => self.word_token(
                        Word {
                            parts: vec![WordPart::Bare(text(lit))],
                        },
                        start,
                    )?,
                });
            }
        }

        let mut parts: Vec<WordPart> = Vec::new();
        let mut bare = String::new();
        while let Some(c) = self.peek() {
            if is_delim(c) {
                if parts.is_empty() && !bare.is_empty() {
                    if (c == b'<' || c == b'>') && bare.bytes().all(|b| b.is_ascii_digit()) {
                        return self.redirect(Some(&bare), start, depth > 0);
                    }
                    if c == b'(' {
                        let name = bare
                            .strip_suffix('=')
                            .map(|n| n.strip_suffix('+').unwrap_or(n));
                        if name.is_some_and(is_name) {
                            return self.err(Reason::Array, self.i);
                        }
                    }
                }
                break;
            }
            match c {
                b'\'' | b'"' | b'$' => {
                    if !bare.is_empty() {
                        parts.push(WordPart::Bare(std::mem::take(&mut bare)));
                    }
                    let part = match c {
                        b'\'' => WordPart::SingleQuoted(self.single_quoted()?),
                        b'"' => WordPart::DoubleQuoted(self.double_quoted(depth)?),
                        _ => match self.dollar(false, depth)? {
                            Dollar::Param(p) => WordPart::Param(p),
                            Dollar::Subst(t) => WordPart::CommandSubst(t),
                            Dollar::Arith(t) => WordPart::Arith(t),
                        },
                    };
                    parts.push(part);
                }
                b'`' => return self.err(Reason::Backquote, self.i),
                b'\\' => return self.err(Reason::UnquotedBackslash, self.i),
                b'*' | b'?' | b'[' if in_test => return self.err(Reason::TestPattern, self.i),
                b'~' if in_test => return self.err(Reason::TestOperator, self.i),
                b'*' | b'?' => return self.err(Reason::Glob, self.i),
                b'[' => {
                    let reason = if parts.is_empty() && is_name(&bare) {
                        Reason::Array
                    } else {
                        Reason::Glob
                    };
                    return self.err(reason, self.i);
                }
                b'~' => return self.err(Reason::Tilde, self.i),
                b'{' | b'}' => return self.err(Reason::BraceExpansion, self.i),
                c if is_bare(c) => {
                    bare.push(char::from(c));
                    self.i += 1;
                }
                _ => return self.err(Reason::BareChar, self.i),
            }
        }
        if !bare.is_empty() {
            parts.push(WordPart::Bare(bare));
        }
        self.word_token(Word { parts }, start)
    }

    fn word_token(&mut self, word: Word, start: usize) -> Result<TokenKind, Rejection> {
        self.words += 1;
        if self.words > self.limits.max_words {
            return self.err(Reason::TooManyWords, start);
        }
        Ok(TokenKind::Word(word))
    }

    /// Lexes `'...'` at `self.i`.
    fn single_quoted(&mut self) -> Result<String, Rejection> {
        let open = self.i;
        let rest = self.src.get(open + 1..).unwrap_or_default();
        let Some(len) = rest.iter().position(|b| *b == b'\'') else {
            return self.err(Reason::UnterminatedSingleQuote, open);
        };
        let inner = rest.get(..len).unwrap_or_default();
        if let Some(nl) = inner.iter().position(|b| *b == b'\n') {
            return self.err(Reason::NewlineInQuotes, open + 1 + nl);
        }
        self.i = open + 1 + len + 1;
        Ok(text(inner))
    }

    /// Lexes `"..."` at `self.i`.
    fn double_quoted(&mut self, depth: usize) -> Result<Vec<DqPart>, Rejection> {
        let open = self.i;
        self.i += 1;
        let mut parts = Vec::new();
        let mut lit = String::new();
        loop {
            let Some(c) = self.peek() else {
                return self.err(Reason::UnterminatedDoubleQuote, open);
            };
            match c {
                b'"' => {
                    self.i += 1;
                    break;
                }
                b'\n' => return self.err(Reason::NewlineInQuotes, self.i),
                b'`' => return self.err(Reason::Backquote, self.i),
                b'\\' => match self.at(1) {
                    Some(e @ (b'"' | b'\\' | b'$')) => {
                        lit.push(char::from(e));
                        self.i += 2;
                    }
                    _ => return self.err(Reason::DqEscape, self.i),
                },
                b'$' => {
                    if !lit.is_empty() {
                        parts.push(DqPart::Lit(std::mem::take(&mut lit)));
                    }
                    parts.push(match self.dollar(true, depth)? {
                        Dollar::Param(p) => DqPart::Param(p),
                        Dollar::Subst(t) => DqPart::CommandSubst(t),
                        Dollar::Arith(t) => DqPart::Arith(t),
                    });
                }
                _ => {
                    lit.push(char::from(c));
                    self.i += 1;
                }
            }
        }
        if !lit.is_empty() {
            parts.push(DqPart::Lit(lit));
        }
        Ok(parts)
    }

    /// Lexes an expansion starting with `$` at `self.i`.
    fn dollar(&mut self, in_dq: bool, depth: usize) -> Result<Dollar, Rejection> {
        let start = self.i;
        match self.at(1) {
            // Refused in both contexts: inside double quotes bash keeps `$'`
            // literal, but the spelling is too close to the forbidden form.
            Some(b'\'') => self.err(Reason::AnsiCQuote, start),
            Some(b'"') if in_dq => self.err(Reason::BareDollar, start),
            Some(b'"') => self.err(Reason::LocaleQuote, start),
            Some(b'{') => self.braced(start).map(Dollar::Param),
            Some(b'(') => {
                if self.at(2) == Some(b'(') {
                    self.i += 3;
                    return self.arith(start).map(Dollar::Arith);
                }
                if depth + 1 > self.limits.max_depth {
                    return self.err(Reason::TooDeep, start);
                }
                self.i += 2;
                self.tokens(Some(start), depth + 1).map(Dollar::Subst)
            }
            Some(b'[') => self.err(Reason::Arithmetic, start),
            Some(c) if is_name_start(c) => {
                let name_start = start + 1;
                let len = self
                    .src
                    .get(name_start..)
                    .unwrap_or_default()
                    .iter()
                    .take_while(|b| is_name_char(**b))
                    .count();
                if len > crate::MAX_NAME_BYTES {
                    return self.err(Reason::NameTooLong, name_start);
                }
                let name = text(
                    self.src
                        .get(name_start..name_start + len)
                        .unwrap_or_default(),
                );
                self.i = name_start + len;
                Ok(Dollar::Param(Param::Named(name)))
            }
            Some(b'0') => self.err(Reason::SpecialParameter, start),
            Some(d @ b'1'..=b'9') => {
                if self.at(2).is_some_and(is_name_char) {
                    return self.err(Reason::AmbiguousPositional, start);
                }
                self.i += 2;
                Ok(Dollar::Param(Param::Positional(d - b'0')))
            }
            Some(b'?') => {
                self.i += 2;
                Ok(Dollar::Param(Param::Status))
            }
            Some(b'#') => {
                self.i += 2;
                Ok(Dollar::Param(Param::Count))
            }
            Some(b'@') => {
                self.i += 2;
                Ok(Dollar::Param(Param::AllArgs))
            }
            Some(b'*' | b'$' | b'!' | b'-') => self.err(Reason::SpecialParameter, start),
            _ => self.err(Reason::BareDollar, start),
        }
    }

    /// Lexes an arithmetic expression after `$((` or `((` (consumed; `open`
    /// is where it started) up to and including the closing `))`.
    ///
    /// Only the accepted operators come out; the others are turned away
    /// here, as are numbers with a base, a prefix or a leading zero, and a
    /// command substitution (which would put data into the expression).
    /// A `)` that closes nothing and is not followed by `)` is refused: bash
    /// would then read the whole thing as a command substitution.
    fn arith(&mut self, open: usize) -> Result<Vec<ArithToken>, Rejection> {
        let mut out = Vec::new();
        let mut parens = 0usize;
        loop {
            while matches!(self.peek(), Some(b' ' | b'\t')) {
                self.i += 1;
            }
            let start = self.i;
            let Some(c) = self.peek() else {
                return self.err(Reason::UnterminatedArithmetic, open);
            };
            let kind = match c {
                // An expression must close on its line.
                b'\n' => return self.err(Reason::UnterminatedArithmetic, open),
                b'(' => {
                    self.i += 1;
                    parens += 1;
                    ArithTokenKind::LParen
                }
                b')' if parens == 0 => {
                    if self.at(1) == Some(b')') {
                        self.i += 2;
                        return Ok(out);
                    }
                    return self.err(Reason::SyntaxError, start);
                }
                b')' => {
                    self.i += 1;
                    parens -= 1;
                    ArithTokenKind::RParen
                }
                b'0'..=b'9' => {
                    let len = self
                        .src
                        .get(start..)
                        .unwrap_or_default()
                        .iter()
                        .take_while(|b| {
                            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'#' | b'@')
                        })
                        .count();
                    let num = self.src.get(start..start + len).unwrap_or_default();
                    let plain = num.iter().all(u8::is_ascii_digit)
                        && num.len() <= 18
                        && (num == b"0" || !num.starts_with(b"0"));
                    if !plain {
                        return self.err(Reason::ArithBase, start);
                    }
                    self.i += len;
                    ArithTokenKind::Num(text(num))
                }
                c if is_name_start(c) => {
                    let len = self
                        .src
                        .get(start..)
                        .unwrap_or_default()
                        .iter()
                        .take_while(|b| is_name_char(**b))
                        .count();
                    if len > crate::MAX_NAME_BYTES {
                        return self.err(Reason::NameTooLong, start);
                    }
                    self.i += len;
                    match self.peek() {
                        Some(b'[') => return self.err(Reason::Array, self.i),
                        Some(b'#') => return self.err(Reason::ArithBase, start),
                        _ => {}
                    }
                    ArithTokenKind::Name(text(self.src.get(start..start + len).unwrap_or_default()))
                }
                b'$' => match self.at(1) {
                    Some(b'(') => return self.err(Reason::ArithData, start),
                    _ => match self.dollar(false, 0)? {
                        Dollar::Param(p) => ArithTokenKind::Param(p),
                        Dollar::Subst(_) | Dollar::Arith(_) => {
                            return self.err(Reason::ArithData, start)
                        }
                    },
                },
                b'`' => return self.err(Reason::Backquote, start),
                b'\\' => return self.err(Reason::UnquotedBackslash, start),
                b'\'' | b'"' => return self.err(Reason::ArithOperand, start),
                b'#' => return self.err(Reason::ArithBase, start),
                _ => {
                    let rest = self.src.get(start..).unwrap_or_default();
                    let ops: &[(&[u8], Option<ArithOp>)] = &[
                        // Longest first. `None`: turned away.
                        (b"<<=", None),
                        (b">>=", None),
                        (b"**", None),
                        (b"++", None),
                        (b"--", None),
                        (b"<<", None),
                        (b">>", None),
                        (b"&&", None),
                        (b"||", None),
                        (b"+=", None),
                        (b"-=", None),
                        (b"*=", None),
                        (b"/=", None),
                        (b"%=", None),
                        (b"&=", None),
                        (b"|=", None),
                        (b"^=", None),
                        (b"<=", Some(ArithOp::Le)),
                        (b">=", Some(ArithOp::Ge)),
                        (b"==", Some(ArithOp::Eq)),
                        (b"!=", Some(ArithOp::Ne)),
                        (b"+", Some(ArithOp::Add)),
                        (b"-", Some(ArithOp::Sub)),
                        (b"*", Some(ArithOp::Mul)),
                        (b"/", Some(ArithOp::Div)),
                        (b"%", Some(ArithOp::Rem)),
                        (b"<", Some(ArithOp::Lt)),
                        (b">", Some(ArithOp::Gt)),
                    ];
                    let Some((lit, op)) = ops.iter().find(|(lit, _)| rest.starts_with(lit)) else {
                        return self.err(Reason::ArithOperator, start);
                    };
                    let Some(op) = op else {
                        return self.err(Reason::ArithOperator, start);
                    };
                    self.i += lit.len();
                    ArithTokenKind::Op(*op)
                }
            };
            out.push(ArithToken {
                kind,
                pos: self.lines.pos(start),
            });
        }
    }

    /// Lexes `${...}`; `start` is at the `$`.
    fn braced(&mut self, start: usize) -> Result<Param, Rejection> {
        let j = start + 2;
        let at = |k: usize| self.src.get(k).copied();
        let is_op = |c: u8| {
            matches!(
                c,
                b':' | b'-' | b'=' | b'?' | b'+' | b'#' | b'%' | b'/' | b'^' | b',' | b'@'
            )
        };
        // After the name or symbol: what follows decides.
        let close = |k: usize, param: Param| -> Result<(Param, usize), Reason> {
            match at(k) {
                Some(b'}') => Ok((param, k + 1)),
                Some(b'[') => Err(Reason::Array),
                Some(c) if is_op(c) => Err(Reason::ParamOperator),
                None => Err(Reason::UnterminatedParameter),
                Some(_) => Err(Reason::BadParameter),
            }
        };
        let result = match at(j) {
            None => Err(Reason::UnterminatedParameter),
            Some(b'!') => Err(Reason::IndirectExpansion),
            Some(b'#') if at(j + 1) == Some(b'}') => Ok((Param::Count, j + 2)),
            Some(b'#') => Err(Reason::ParamLength),
            Some(b'}') => Err(Reason::BadParameter),
            Some(b'?') => close(j + 1, Param::Status),
            Some(b'@') => close(j + 1, Param::AllArgs),
            Some(b'*' | b'$' | b'-') => Err(Reason::SpecialParameter),
            Some(c) if is_name_start(c) => {
                let len = self
                    .src
                    .get(j..)
                    .unwrap_or_default()
                    .iter()
                    .take_while(|b| is_name_char(**b))
                    .count();
                if len > crate::MAX_NAME_BYTES {
                    return self.err(Reason::NameTooLong, j);
                }
                let name = text(self.src.get(j..j + len).unwrap_or_default());
                close(j + len, Param::Named(name))
            }
            Some(c) if c.is_ascii_digit() => {
                let len = self
                    .src
                    .get(j..)
                    .unwrap_or_default()
                    .iter()
                    .take_while(|b| b.is_ascii_digit())
                    .count();
                let digits = self.src.get(j..j + len).unwrap_or_default();
                match digits {
                    [b'0'] => Err(Reason::SpecialParameter),
                    [d @ b'1'..=b'9'] => close(j + 1, Param::Positional(d - b'0')),
                    _ => Err(Reason::PositionalOutOfRange),
                }
            }
            Some(_) => Err(Reason::BadParameter),
        };
        match result {
            Ok((param, next)) => {
                self.i = next;
                Ok(param)
            }
            Err(reason) => self.err(reason, start),
        }
    }
}
