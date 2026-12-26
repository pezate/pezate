// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Why an input was turned away, with a stable code and a position.
//!
//! The codes are part of the interface: the planner sends them back to the
//! model so that it can rewrite the procedure, and they are counted to decide
//! which unsupported forms to add later. Codes are never renamed or reused.
//! Messages are fixed English strings and never contain any input text, so a
//! rejection can be shown or logged without carrying the input along.

use std::fmt;

/// The two kinds of rejection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// The rules forbid this form (or the input is malformed). Rewriting the
    /// same idea in another spelling will not be accepted either.
    Refused,
    /// This version of the reader does not accept the form yet. The model can
    /// rewrite the procedure in an accepted form.
    Unsupported,
}

impl Kind {
    /// The stable lowercase name: `refused` or `unsupported`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Kind::Refused => "refused",
            Kind::Unsupported => "unsupported",
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

macro_rules! reasons {
    ($( $(#[$doc:meta])* $variant:ident => ($kind:ident, $code:literal, $msg:literal), )*) => {
        /// A reason for turning an input away. See [`Reason::code`] for the
        /// stable code.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum Reason {
            $( $(#[$doc])* $variant, )*
        }

        impl Reason {
            /// Every reason, in declaration order.
            pub const ALL: &'static [Reason] = &[ $( Reason::$variant, )* ];

            /// The stable snake_case code.
            pub const fn code(self) -> &'static str {
                match self { $( Reason::$variant => $code, )* }
            }

            /// Whether the rules forbid the form or it is only not supported yet.
            pub const fn kind(self) -> Kind {
                match self { $( Reason::$variant => Kind::$kind, )* }
            }

            /// A fixed English message. It never contains input text.
            pub const fn message(self) -> &'static str {
                match self { $( Reason::$variant => $msg, )* }
            }
        }
    };
}

reasons! {
    // ---- characters and size ----
    /// The input is larger than [`crate::MAX_INPUT_BYTES`].
    InputTooLarge => (Refused, "input_too_large", "the input is larger than the size limit"),
    /// A line is longer than [`crate::MAX_LINE_BYTES`].
    LineTooLong => (Refused, "line_too_long", "a line is longer than the line length limit"),
    /// A NUL byte.
    NulByte => (Refused, "nul_byte", "NUL bytes are not allowed"),
    /// A carriage return (CR), including CRLF line ends.
    CarriageReturn => (Refused, "carriage_return", "carriage returns are not allowed; use LF line ends"),
    /// A control character other than tab and newline.
    ControlCharacter => (Refused, "control_character", "control characters other than tab and newline are not allowed"),
    /// A byte outside ASCII, anywhere, comments included. This also covers
    /// bidi controls, zero-width characters and look-alike letters.
    NonAscii => (Refused, "non_ascii", "only ASCII is allowed, comments included"),
    /// A backslash right before a newline.
    LineContinuation => (Refused, "line_continuation", "line continuation (a backslash before a newline) is not allowed"),

    // ---- limits ----
    /// Nesting deeper than [`crate::MAX_DEPTH`], counting compound
    /// commands, function bodies, command substitutions, and the groups
    /// and negations of tests and arithmetic together.
    TooDeep => (Refused, "too_deep", "the nesting is deeper than the limit"),
    /// More words than [`crate::MAX_WORDS`].
    TooManyWords => (Refused, "too_many_words", "the input has more words than the limit"),
    /// More distinct values than [`crate::MAX_VALUES`], counted while
    /// parsing (the value table holds each distinct literal once).
    TooManyValues => (Refused, "too_many_values", "the input has more values than the limit"),
    /// More functions than [`crate::MAX_FUNCTIONS`].
    TooManyFunctions => (Refused, "too_many_functions", "the input has more functions than the limit"),
    /// A variable name longer than [`crate::MAX_NAME_BYTES`].
    NameTooLong => (Refused, "name_too_long", "a variable name is longer than the limit"),

    // ---- quoting and expansion forms the rules forbid ----
    /// ANSI-C quoting `$'...'`: it can produce bytes the character check never saw.
    AnsiCQuote => (Refused, "ansi_c_quote", "ANSI-C quoting ($'...') is not allowed"),
    /// Locale quoting `$"..."`: the text can be replaced by a translation.
    LocaleQuote => (Refused, "locale_quote", "locale quoting ($\"...\") is not allowed"),
    /// Indirect expansion `${!name}` and its relatives.
    IndirectExpansion => (Refused, "indirect_expansion", "indirect expansion (${!...}) is not allowed"),
    /// A newline inside single or double quotes. Multi-line data goes in a
    /// quoted here-document.
    NewlineInQuotes => (Refused, "newline_in_quotes", "a quoted string must not contain a newline"),

    // ---- malformed input ----
    /// A single quote that is never closed.
    UnterminatedSingleQuote => (Refused, "unterminated_single_quote", "a single-quoted string is not closed"),
    /// A double quote that is never closed.
    UnterminatedDoubleQuote => (Refused, "unterminated_double_quote", "a double-quoted string is not closed"),
    /// `${` that is never closed.
    UnterminatedParameter => (Refused, "unterminated_parameter", "a parameter expansion is not closed"),
    /// `$(` that is never closed.
    UnterminatedCommandSubstitution => (Refused, "unterminated_command_substitution", "a command substitution is not closed"),
    /// A here-document whose closing line never comes.
    UnterminatedHeredoc => (Refused, "unterminated_heredoc", "a here-document is not closed by its delimiter line"),
    /// A malformed `${...}`, such as `${}` or `${a b}`.
    BadParameter => (Refused, "bad_parameter", "a parameter expansion is malformed"),

    // ---- forms this version does not accept yet ----
    /// A first line starting with `#!` that is not exactly `#!/bin/bash`.
    Shebang => (Unsupported, "shebang", "the only accepted first line starting with #! is #!/bin/bash"),
    /// Backquote command substitution.
    Backquote => (Unsupported, "backquote", "backquotes are not supported; use \"$(...)\""),
    /// Process substitution `<(...)` or `>(...)`.
    ProcessSubstitution => (Unsupported, "process_substitution", "process substitution is not supported"),
    /// A lone `&` (running in the background).
    Background => (Unsupported, "background", "running commands in the background (&) is not supported"),
    /// `|&`.
    PipeStderr => (Unsupported, "pipe_stderr", "|& is not supported; use 2>&1 |"),
    /// `&>` or `&>>`.
    RedirectBoth => (Unsupported, "redirect_both", "&> is not supported; use > file 2>&1"),
    /// `;&` or `;;&` in a case statement.
    CaseFallthrough => (Unsupported, "case_fallthrough", "case fall-through (;& and ;;&) is not supported"),
    /// `$[...]`. Until step 3 also `$((...))` and `((...))`, which step 4
    /// reads with its own codes.
    Arithmetic => (Unsupported, "arithmetic", "$[...] is not supported; use $((...))"),
    /// A here-string `<<<`.
    HereString => (Unsupported, "here_string", "here-strings (<<<) are not supported yet"),
    /// A here-document with an unquoted delimiter, whose body would be expanded.
    UnquotedHeredoc => (Unsupported, "unquoted_heredoc", "here-documents need a single-quoted delimiter, as in <<'EOF'"),
    /// `<<-`.
    HeredocStripTabs => (Unsupported, "heredoc_strip_tabs", "<<- is not supported; use <<'EOF'"),
    /// A here-document delimiter that is not one single-quoted word of
    /// `[A-Za-z0-9_]`, 1 to 32 characters.
    HeredocDelimiter => (Unsupported, "heredoc_delimiter", "a here-document delimiter must be 1 to 32 of [A-Za-z0-9_] in single quotes"),
    /// A here-document inside a command substitution.
    HeredocInCommandSubstitution => (Unsupported, "heredoc_in_command_substitution", "here-documents inside a command substitution are not supported"),
    /// `case` inside a command substitution, where `)` of a pattern is easy
    /// to read differently from bash.
    CaseInCommandSubstitution => (Unsupported, "case_in_command_substitution", "case inside a command substitution is not supported"),
    /// A redirection other than `> >> < 2> 2>> 2>&1 >&2`.
    RedirectOperator => (Unsupported, "redirect_operator", "only the redirections > >> < 2> 2>> 2>&1 >&2 are supported"),
    /// An explicit file descriptor number other than 2 for output.
    FdNumber => (Unsupported, "fd_number", "only file descriptor 2 may be named in a redirection"),
    /// A parameter operator such as `${x:-y}`, `${x#p}` or `${x/a/b}`.
    ParamOperator => (Unsupported, "param_operator", "parameter operators are not supported; only ${name} is"),
    /// `${#x}`.
    ParamLength => (Unsupported, "param_length", "${#name} is not supported"),
    /// An array assignment or subscript.
    Array => (Unsupported, "array", "arrays are not supported"),
    /// `$$`, `$!`, `$0`, `$-`, `$*` and the like.
    SpecialParameter => (Unsupported, "special_parameter", "this special parameter is not supported"),
    /// A positional parameter above 9, or with a leading zero.
    PositionalOutOfRange => (Unsupported, "positional_out_of_range", "only positional parameters 1 to 9 are supported"),
    /// `$1` directly followed by a letter, digit or underscore.
    AmbiguousPositional => (Unsupported, "ambiguous_positional", "write ${1} when a positional parameter is followed by a word character"),
    /// A `$` that starts no expansion.
    BareDollar => (Unsupported, "bare_dollar", "a literal $ must be quoted"),
    /// `*`, `?` or `[` in an unquoted word.
    Glob => (Unsupported, "glob", "glob patterns are not supported; quote the word"),
    /// `~` in an unquoted word.
    Tilde => (Unsupported, "tilde", "tilde expansion is not supported; write the full path"),
    /// `{` or `}` inside an unquoted word.
    BraceExpansion => (Unsupported, "brace_expansion", "brace expansion is not supported; quote the word"),
    /// An unquoted character outside `[A-Za-z0-9._/+=-]`.
    BareChar => (Unsupported, "bare_char", "this character must be quoted"),
    /// A backslash outside quotes.
    UnquotedBackslash => (Unsupported, "unquoted_backslash", "backslash escapes outside quotes are not supported; use quotes"),
    /// A backslash inside double quotes other than `\"`, `\\` and `\$`.
    DqEscape => (Unsupported, "dq_escape", "inside double quotes only \\\", \\\\ and \\$ are supported"),

    // ---- the parser (step 2): forms the rules forbid ----
    /// The tokens do not make a well-formed list of commands: a missing
    /// command, operator or redirection target, or a stray `;`, `;;` or `)`.
    SyntaxError => (Refused, "syntax_error", "the commands are not well formed"),
    /// `command`, `builtin`, `enable`, `eval`, `source`, `.`, `exec`,
    /// `alias`, `trap` or `shopt` in command position.
    ForbiddenCommand => (Refused, "forbidden_command", "this builtin is not allowed in command position"),
    /// `set` in any form other than exactly `set -euo pipefail` as a
    /// statement of its own.
    SetOptions => (Refused, "set_options", "the only accepted set command is exactly set -euo pipefail, on its own"),
    /// `bash` or `sh` given `-c` (or an argument that is not literal).
    ShellString => (Refused, "shell_string", "running a shell string (bash -c, sh -c) is not allowed"),
    /// `declare`, `typeset`, `readonly` or `local` with a name that is not
    /// literal, such as `declare "$x"=1`.
    DynamicDeclaration => (Refused, "dynamic_declaration", "a declared name must be literal"),
    /// `echo` or `printf`. Progress is seen from exit codes and traces.
    PrintCommand => (Refused, "print_command", "echo and printf are not allowed"),
    /// An assignment to a name that changes the shell or the tools it
    /// starts: `IFS`, `PATH`, `BASH_ENV`, `ENV`, `LD_*`, `PS4` and the like.
    DangerousAssignment => (Refused, "dangerous_assignment", "assigning to this variable is not allowed"),
    /// `export` of a name outside `LANG`, `LC_ALL`, `DEBIAN_FRONTEND` and
    /// `TZ`, or not in the form `NAME=value`.
    ExportName => (Refused, "export_name", "only LANG, LC_ALL, DEBIAN_FRONTEND and TZ may be exported, as NAME=value"),
    /// `export` with a value that is not literal or not allowed for the name.
    ExportValue => (Refused, "export_value", "this exported value is not allowed for the name"),
    /// An input given as canonical (`level-b-canon/1`) that is not exactly what
    /// the writer produces.
    NotCanonical => (Refused, "not_canonical", "the input is not in the canonical form level-b-canon/1"),

    // ---- the parser (step 2): forms this version does not accept yet ----
    /// A command name that is not in the tool table.
    UnknownCommand => (Unsupported, "unknown_command", "this command is not in the table of accepted tools"),
    /// A command name that is not one unquoted literal word.
    CommandName => (Unsupported, "command_name", "a command name must be one unquoted literal word"),
    /// `declare`, `typeset` or `readonly` with literal names, or `local`
    /// without `name=value`.
    Declaration => (Unsupported, "declaration", "declare, typeset and readonly are not supported; use name=value"),
    /// A variable name outside `[a-z][a-z0-9_]*`.
    VariableName => (Unsupported, "variable_name", "variable names must be lowercase: [a-z][a-z0-9_]*"),
    /// `name+=value`.
    AppendAssignment => (Unsupported, "append_assignment", "+= is not supported; write name=\"${name}...\""),
    /// An assignment before a command name (`name=value command`).
    PrefixAssignment => (Unsupported, "prefix_assignment", "assignments before a command name are not supported"),
    /// A variable read before the script assigns it (environment variables
    /// included).
    UnknownVariable => (Unsupported, "unknown_variable", "a variable is read before the script assigns it"),
    /// An expansion outside double quotes.
    UnquotedExpansion => (Unsupported, "unquoted_expansion", "expansions must be inside double quotes"),
    /// `local`, `return` or a positional parameter (`$1`, `$#`, `$@`)
    /// outside a function.
    OutsideFunction => (Unsupported, "outside_function", "local, return and positional parameters are only accepted inside a function"),
    /// A redirection before the command name, or on an assignment or export.
    RedirectPlacement => (Unsupported, "redirect_placement", "redirections are supported only after a command name"),
    /// A reserved word or a bracket where it is not accepted: `then`, `fi`,
    /// `time`, a second `!`, or `{`, `}`, `!`, `[[`, `]]` as an argument.
    ReservedWord => (Unsupported, "reserved_word", "a reserved word is in a place where it is not supported; quote it if it is data"),
    /// `( ... )` or `{ ...; }`.
    CommandGroup => (Unsupported, "command_group", "command groups ( ... ) and { ...; } are not supported"),
    /// `exit` with something other than one literal status 0 to 255 or
    /// `"$?"`.
    ExitStatus => (Unsupported, "exit_status", "exit takes one status from 0 to 255, or \"$?\""),
    /// An argument before `--` that starts with `-` but is not an option
    /// of the accepted shape (or `--name=value`), such as `---x`, `-o"$x"`
    /// or an option longer than 34 characters. Only a lone `-` is a value.
    OptionShape => (Unsupported, "option_shape", "an option before -- must match ^--?[A-Za-z0-9][A-Za-z0-9-]{0,31}$, optionally with =value; put other values after --"),
    /// Step 2 only: `if`, `case`, `for`, `while`, `until` and function
    /// definitions. Kept so that the code is never reused; no longer
    /// produced from step 3 on.
    NotYetCompound => (Unsupported, "not_yet_compound", "if, case, loops and functions are not supported yet"),
    /// Steps 2 and 3 only: `[[ ... ]]`, `[ ... ]` and `test`. Kept so that
    /// the code is never reused; no longer produced from step 4 on.
    NotYetTest => (Unsupported, "not_yet_test", "[[ ]], [ ] and test are not supported yet"),
    /// Steps 2 and 3 only: `"$(...)"`. Kept so that the code is never
    /// reused; no longer produced from step 4 on (see
    /// [`Reason::ExpansionPlacement`]).
    NotYetCommandSubstitution => (Unsupported, "not_yet_command_substitution", "command substitution is not supported yet"),
    /// Steps 2 to 4 only: here-documents. Kept so that the code is never
    /// reused; no longer produced from step 5 on (see
    /// [`Reason::HeredocTarget`] and [`Reason::HeredocCommand`]).
    NotYetHeredoc => (Unsupported, "not_yet_heredoc", "here-documents are not supported yet"),

    // ---- the parser (step 3): compound commands and functions, refused ----
    /// A function name with a character outside `[A-Za-z0-9_]`, such as a
    /// leading `-`, a `.` or a `/` (bash accepts `/bin/ls() { ...; }`).
    BadFunctionName => (Refused, "bad_function_name", "a function name may contain only letters, digits and underscores"),
    /// A function named like a tool of the table, a builtin, a reserved
    /// word or another command that a reader would take for the real one.
    FunctionShadows => (Refused, "function_shadows", "a function must not have the name of a command or builtin"),
    /// A second definition of the same function name.
    FunctionRedefined => (Refused, "function_redefined", "a function must be defined only once"),
    /// A call, outside any function, of a function that is defined later
    /// (or that calls a function defined later).
    FunctionAfterUse => (Refused, "function_after_use", "a function must be defined before it is called"),
    /// A function definition inside a function or a compound command.
    NestedFunction => (Refused, "nested_function", "functions must be defined at the top level"),
    /// A function that calls itself, directly or through other functions.
    Recursion => (Refused, "recursion", "functions must not call themselves, directly or through others"),

    // ---- the parser (step 3): forms this version does not accept yet ----
    /// A function name that is not `^[a-z][a-z0-9_]{0,31}$`, or not one
    /// unquoted word.
    FunctionName => (Unsupported, "function_name", "function names must match ^[a-z][a-z0-9_]{0,31}$"),
    /// The `function` keyword.
    FunctionKeyword => (Unsupported, "function_keyword", "the function keyword is not supported; write name() { ...; }"),
    /// A function body that is not `{ ...; }`.
    FunctionBody => (Unsupported, "function_body", "a function body must be { ...; }"),
    /// A compound command or a function definition that is not a statement
    /// of its own: in a pipeline, after `!`, `&&` or `||`, in a condition,
    /// or with a redirection.
    CompoundPlacement => (Unsupported, "compound_placement", "if, case, loops and function definitions must stand alone, without pipes, !, &&, || or redirections, and not in a condition"),
    /// A case pattern that is not a literal (or the default `*` alone, as
    /// the last arm), or a pattern list opened with `(`.
    CasePattern => (Unsupported, "case_pattern", "case patterns must be literal words; only the last arm may be *)"),
    /// `for NAME` without `in`.
    ForWithoutIn => (Unsupported, "for_without_in", "for needs in and a list of words"),
    /// `for ((...))`.
    CStyleFor => (Unsupported, "c_style_for", "for ((...)) is not supported; use for NAME in WORD..."),
    /// `return` with something other than one literal status 0 to 255 or
    /// `"$?"`.
    ReturnStatus => (Unsupported, "return_status", "return takes one status from 0 to 255, or \"$?\""),
    /// `"$@"` that is not a whole argument or `for` word of its own.
    AllArgsWord => (Unsupported, "all_args_word", "\"$@\" must be a whole argument or for word on its own"),

    // ---- the parser (step 4): substitution, tests, arithmetic, options ----
    /// `$(...)` or `$((...))` anywhere but as the whole right side of an
    /// assignment (or `local`): in an argument, a condition operand, a
    /// redirection target, a `case` or `for` word, or next to other text.
    ExpansionPlacement => (Unsupported, "expansion_placement", "$(...) and $((...)) are supported only as the whole right side of an assignment"),
    /// Inside `$(...)`: a compound command, a function definition, `local`,
    /// `export`, `exit` or `return`.
    SubstitutionCommand => (Unsupported, "substitution_command", "inside $(...) only commands, function calls and assignments are supported"),
    /// A test operator or form outside the accepted set: `=~`, `<`, `>`,
    /// `=`, `-a`, `-o`, `-nt`, a lone operand, or `( )` and `&&` in `[ ]`.
    TestOperator => (Unsupported, "test_operator", "tests support only -z -n -e -f -d -r -s -L, == and != against a quoted value, -eq -ne -lt -le -gt -ge, and !; && || ( ) only in [[ ]]; in [[ ]] a left operand that spells a unary operator such as -x must be quoted"),
    /// An unquoted right side of `==` or `!=`, or a glob character inside
    /// `[[ ]]`: bash would match it as a pattern.
    TestPattern => (Refused, "test_pattern", "the right side of == and != must be quoted; patterns are not allowed"),
    /// An arithmetic operator outside `+ - * / % ( ) < <= > >= == !=`:
    /// assignment operators, `++`, `--`, `,`, `**`, `?:`, bit and logical
    /// operators, or two signs in a row.
    ArithOperator => (Unsupported, "arith_operator", "arithmetic supports only + - * / % ( ) < <= > >= == != and one sign before an operand"),
    /// An arithmetic operand that is not a decimal number or a bare
    /// variable name: `$x`, `${x}`, `$?`, `$#` or a quoted string.
    ArithOperand => (Unsupported, "arith_operand", "arithmetic operands must be decimal numbers or variable names written without $"),
    /// A number in arithmetic (or an integer operand of a test) with a base
    /// (`16#ff`), a `0x` prefix, a leading zero (octal) or more than 18
    /// digits.
    ArithBase => (Refused, "arith_base", "numbers in arithmetic must be decimal, without a base or a leading zero, and at most 18 digits"),
    /// Data that would be evaluated as arithmetic: a positional parameter,
    /// `"$@"` or a command substitution inside arithmetic, or a variable
    /// (or integer test operand) some assignment of which is not an integer
    /// literal or an arithmetic result (a value from `read`, a command
    /// substitution, a parameter, or a non-integer literal).
    ArithData => (Refused, "arith_data", "a value that may hold data must not reach arithmetic; only integer literals and arithmetic results may"),
    /// `$((` or `((` that is not closed by `))` on the same line.
    UnterminatedArithmetic => (Refused, "unterminated_arithmetic", "an arithmetic expression is not closed on its line"),
    /// Before `--` in the arguments of a tool, a value known only at run
    /// time (a variable, a positional parameter, `"$@"`): it could start
    /// with `-` and carry an option.
    RuntimeValueBeforeOptions => (Refused, "runtime_value_before_options", "a value known only at run time must come after --"),
    /// Inside a function, an assignment (or a `for` variable) that is not
    /// surely a local variable of the function.
    OuterAssignment => (Unsupported, "outer_assignment", "inside a function only local variables may be assigned; declare them with local first"),

    // ---- the per-tool rules (step 6) ----
    /// An option that the rule of the tool does not list, in that
    /// spelling: an option that could run a command, read another
    /// configuration, act on another root, skip a check, or write or
    /// follow links elsewhere (`apt-get -o`, `dpkg --force-...`, `dnf
    /// --setopt=`, `systemctl --root=`, `cp -t`), an abbreviation of a
    /// listed long option, a short option joined to its argument (`-n5`),
    /// or a cluster of short options where the tool does not take one.
    ToolOption => (Refused, "tool_option", "this option is not accepted for this tool"),
    /// The argument of an accepted option is missing, is not one literal,
    /// or does not have the shape the rule gives it.
    ToolOptionValue => (Refused, "tool_option_value", "the value of this option must be one literal of the accepted shape"),
    /// An option the rule of the tool requires is missing (`ln` without
    /// `-s`).
    ToolOptionMissing => (Refused, "tool_option_missing", "this tool needs an option that is missing (ln needs -s)"),
    /// The verb of apt, apt-get, dnf or systemctl is missing, is not one
    /// literal, or is not in the list of the tool (`systemctl edit`,
    /// `apt-get purge`), or dpkg is not given exactly one listed action
    /// (`dpkg -i`).
    ToolVerb => (Refused, "tool_verb", "this verb or action is not accepted for this tool"),
    /// Too few or too many operands for the tool or the verb, or an
    /// operand that does not have the shape the rule gives it: a package
    /// that is a file, a release or a pattern, a unit that is a path, an
    /// owner or a duration that is not a literal of the accepted shape, or
    /// a variable whose literal values do not have it.
    ToolOperand => (Refused, "tool_operand", "an operand does not have the number or shape this tool accepts"),
    /// A file mode (of chmod, or of mkdir -m) that is not one literal of
    /// the accepted shape, or that sets the setuid, setgid or sticky bit
    /// (`u+s`, `g+s`, `+t`, `4755`).
    ToolMode => (Refused, "tool_mode", "a mode must be one literal without setuid, setgid or sticky bits"),
    /// A systemctl verb that changes the state of a unit that pezate never
    /// touches (`pezate_unit_policy::is_refused_unit`: the journal, auditd,
    /// polkit, D-Bus, logind, snapperd, `systemd-*` and pezate's own units),
    /// or that starts, restarts, reloads or enables a unit that is never
    /// started (`debug-shell.service`, the emergency and rescue modes, any
    /// `*.target`), or stops or disables a target; also such a verb on a
    /// unit known only at run time. Checked for every literal a variable
    /// may hold.
    ToolUnitRefused => (Refused, "tool_unit_refused", "this systemctl verb may not be applied to this unit"),

    // ---- here-documents and data sections (step 5) ----
    /// A here-document given to a command that is not a tool of the table:
    /// a shell, an interpreter, a builtin (`exit`, `test`, `export`, ...)
    /// or an unknown command, any of which could read the body as code.
    HeredocCommand => (Refused, "heredoc_command", "a here-document may only be read as data by tee or cat writing a file, never by a shell, an interpreter, a builtin or an unknown command"),
    /// A here-document in any other place: given to another tool of the
    /// table or to a function, `cat` with arguments or without its output
    /// redirected to a file, `tee` without a file, two inputs for one
    /// command, a pipeline of several commands, or a here-document that
    /// does not follow a command name.
    HeredocTarget => (Unsupported, "heredoc_target", "a here-document is supported only as the one input of tee FILE... or of cat > FILE, alone in its pipeline"),
    /// More distinct here-document bodies than
    /// [`crate::MAX_DATA_SECTIONS`].
    TooManyDataSections => (Refused, "too_many_data_sections", "the input has more data sections than the limit"),
    /// A here-document body (a data section) larger than
    /// [`crate::MAX_DATA_BYTES`].
    DataSectionTooLarge => (Refused, "data_section_too_large", "a data section is larger than the size limit"),
    /// An assignment or a read of `PEZATE_DATA`, or of any other name that
    /// starts with `PEZATE_`, which the runner sets. The canonical form
    /// reads it only in the data reference `< "${PEZATE_DATA}/dN"`.
    DataVariable => (Refused, "data_variable", "names starting with PEZATE_ are set by the runner and may not be assigned or read"),
    /// The strict canonical reader: a data reference names a section that
    /// was not given.
    DataReference => (Refused, "data_reference", "a data reference names a data section that does not exist"),
    /// The strict canonical reader: a data section that the script never
    /// references.
    DataUnreferenced => (Refused, "data_unreferenced", "a data section is not referenced by the script"),
    /// The strict canonical reader: two data sections with the same number
    /// or the same content.
    DataDuplicate => (Refused, "data_duplicate", "two data sections have the same number or the same content"),

    // ---- where data lands (step 5) ----
    /// `tee` reading a data section without its standard output sent to
    /// `/dev/null` by exactly one `> /dev/null`: a copy of the data would
    /// reach the output of the run, the log and the planner's AI.
    TeeStdout => (Refused, "tee_stdout", "tee reading a here-document must discard its standard output with exactly > /dev/null"),
    /// A data section written to a path that the system reads as code or
    /// as a security policy ([`crate::DATA_REFUSED_PATHS`]: sudoers,
    /// ld.so.preload, PAM, `.ssh`, polkit, pezate's own configuration and
    /// state); a `cp`, `mv` or `ln -s` that lands on such a path (or, for
    /// a whole tree, above one); or a link that points into (or above)
    /// such a path.
    DataToCodePath => (Refused, "data_to_code_path", "a here-document, copy or link may not be written, or point, where the system reads it as code or security policy"),
    /// Where data or a copy lands, or where a link points, cannot be
    /// checked: a data section written to a path known only at run time
    /// or to a relative path; a `cp`, `mv` or `ln -s` destination (or link
    /// path) known only at run time, or relative; a `cp`, `mv` or `ln -s` of a source whose
    /// final name is not known as text into a directory in, inside or
    /// above a listed path; a link target known only at run time, or a
    /// relative one (the same text names another place once the link is
    /// moved or copied to another directory). A `..` component in any
    /// of these is [`Reason::WritePathDotDot`].
    DataPathUnchecked => (Refused, "data_path_unchecked", "where a here-document, copy or link lands or points must be an absolute path known before the run"),

    // ---- systemctl verbs that change unit files or the manager ----
    /// A systemctl verb that changes unit files, which units are enabled,
    /// or the state of the service manager (`enable`, `disable`,
    /// `daemon-reload`, `mask`, `edit`, `set-property`, `isolate`, `kill`,
    /// `reboot`, ...: the private list `SYSTEMCTL_REFUSED_VERBS`), whatever
    /// options come before or after it.
    SystemctlVerbRefused => (Refused, "systemctl_verb_refused", "this systemctl verb changes unit files, enablement or the service manager and is not accepted in a script"),

    // ---- where every other write lands ----
    /// A redirection (`>`, `>>`, `2>`, `2>>`) or a tool that writes its
    /// operands (`tee`, `chmod`, `chown`, `chgrp`, `touch`, `mkdir`, `rm`,
    /// `rmdir`) writes to a path that the system reads as code or as a
    /// security policy ([`crate::DATA_REFUSED_PATHS`]), without a data
    /// section, or `mv` moves such a path away. A data section, a copy,
    /// a move or a link that lands there is [`Reason::DataToCodePath`].
    WriteToProtectedPath => (Refused, "write_to_protected_path", "a redirection or a tool may not write where the system reads security policy or pezate keeps its own files"),
    /// A recursive write (`rm -r`, `chmod -R`, `chown -R`, `chgrp -R`) of
    /// a directory above a path of [`crate::DATA_REFUSED_PATHS`], a
    /// `mv` that moves such a directory away (another tree could then be
    /// put under its name), or a `chmod`, `chown` or `chgrp` of such a
    /// directory itself (who owns it and who may write to it decides
    /// who may replace what is in it).
    WriteAboveProtectedPath => (Refused, "write_above_protected_path", "a recursive write, a move or a change of mode or owner may not reach where the system reads security policy or pezate keeps its own files"),
    /// A path that is written has a `..` component: the target of a
    /// redirection, an operand a tool writes, the source of `mv`, the
    /// file a data section is written to, the destination of `cp`,
    /// `mv` or `ln -s`, or what a link points to (a later write
    /// through the link lands there). The shell and the tools resolve
    /// `..` from where the path before it really is, links followed,
    /// so the text does not say where the write lands.
    WritePathDotDot => (Refused, "write_path_dot_dot", "a written path may not have a .. component: where it lands would depend on links on the host"),
    /// A redirection or a tool writes (or `mv` moves away) a path known
    /// only at run time, and the strings the script itself may give it
    /// cannot all be listed to be judged: a variable built from itself
    /// (`p="$p/x"` after a literal start), or a value with more than
    /// 4096 such strings or 64 KiB of them (lists multiplied with each
    /// other). The model can write the path as a literal, or give the
    /// variable fewer values.
    WritePathUnbounded => (Unsupported, "write_path_unbounded", "the strings this written path may be given by the script cannot all be listed; write the path as a literal or build it from fewer values"),
    /// A recursive write (`rm -r`, `chmod -R`, `chown -R`, `chgrp -R`),
    /// the source of `mv`, or a `chmod`, `chown` or `chgrp` is given a
    /// path that may hold text read at run time: a command
    /// substitution, arithmetic, `$?` or `$#`, or a variable or a
    /// positional parameter that may hold one. Such a write reaches
    /// everything below (or decides who may replace it), and nothing
    /// says where it lands. A directory written before the part read
    /// at run time (`"/srv/app/releases/$old"`) does not either: the
    /// text read may hold `..` components that lead out of it. A
    /// positional parameter that only ever gets arguments written in
    /// the script is judged on each of them.
    WritePathRunTime => (Refused, "write_path_run_time", "a recursive write, a move and a change of mode or owner need a path written in the script, without a part read at run time"),
    /// A redirection or a tool writes (or `mv` moves away) a relative
    /// path. Where it lands depends on the working directory of the
    /// run, which the script does not say: run from `/`, `etc/sudoers`
    /// is a protected path, and the lists, which name absolute paths,
    /// do not match it. The empty string is not counted as one: it
    /// names no file. A data section, a copy, a move or a link with
    /// a relative destination, and a link with a relative target, is
    /// [`Reason::DataPathUnchecked`].
    WritePathRelative => (Refused, "write_path_relative", "a written path must be absolute: where a relative one lands would depend on the working directory of the run"),
    /// The strings that the variables of the script may hold, all
    /// listed, are more than 1 MiB together. A script gets there only
    /// by joining long variables with each other many times. It is
    /// turned away as a whole, at its first line: reading on with the
    /// values counted as known only at run time would drop what the
    /// extraction says of the paths it reads and the packages it
    /// installs.
    ResolvedValuesTooLarge => (Refused, "resolved_values_too_large", "the strings the variables of the script may hold are larger together than the size limit; join fewer long values"),
}

impl Reason {
    /// Looks a reason up by its code.
    pub fn from_code(code: &str) -> Option<Reason> {
        Reason::ALL.iter().copied().find(|r| r.code() == code)
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// A position in the input. Lines and columns count from 1; the column counts
/// bytes, which equals characters once the character check has passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Pos {
    /// Byte offset from the start of the input, from 0.
    pub offset: usize,
    /// Line number, from 1.
    pub line: usize,
    /// Column in bytes, from 1.
    pub column: usize,
}

/// A rejected input: the reason and where it was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rejection {
    /// Why the input was turned away.
    pub reason: Reason,
    /// Where.
    pub pos: Pos,
}

impl Rejection {
    /// The kind of the reason.
    pub const fn kind(&self) -> Kind {
        self.reason.kind()
    }

    /// The stable code of the reason.
    pub const fn code(&self) -> &'static str {
        self.reason.code()
    }
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} {} at line {}, column {}: {}",
            self.reason.kind(),
            self.reason.code(),
            self.pos.line,
            self.pos.column,
            self.reason.message()
        )
    }
}

impl std::error::Error for Rejection {}
