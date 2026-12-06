//! The standard library: a static table of builtin functions with their
//! signatures, documentation and examples, and their type rules and
//! implementations. Builtins are resolved by name at compile time; nothing
//! is set up per evaluation. The function reference in
//! `MILU_LANG_GUIDE.md` is rendered from the table by
//! [`reference_markdown`].

use std::fmt::Write as _;
use std::future::Future;
use std::mem;
use std::pin::Pin;
use std::sync::Arc;

use anyhow::{Context as _, Result, anyhow, bail};
use regex::Regex;

use super::compile::{TyErr, Typer, compatible, join};
use super::eval::{
    Cx, RegexCache, call_value, force, force_deep, new_seq, print, push_str, values_equal,
};
use super::types::Type;
use super::value::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Builtin {
    ToString,
    ToInteger,
    Split,
    Strcat,
    Like,
    NotLike,
    CharAt,
    CharCodeAt,
    EndsWith,
    Includes,
    IndexOf,
    MatchStr,
    Replace,
    ReplaceRegex,
    Slice,
    StartsWith,
    Substring,
    LowerCase,
    UpperCase,
    Trim,
    Map,
    Reduce,
    Filter,
    Find,
    FindIndex,
    ForEach,
    ArrayIndexOf,
    ArrayIncludes,
    Join,
    ArraySlice,
}

/// Parameter kinds: what the compiler checks an argument against.
#[derive(Clone, Copy, Debug)]
enum P {
    S,
    I,
    Any,
    ArrS,
    Arr,
    Func,
}

/// Where a builtin is listed in the reference.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    Conversion,
    String,
    Regex,
    Array,
}

/// Sections of the reference, in order, with their headings.
const SECTIONS: &[(Section, &str)] = &[
    (Section::Conversion, "Conversion"),
    (Section::String, "Strings"),
    (Section::Regex, "Regular expressions"),
    (Section::Array, "Arrays and higher-order functions"),
];

/// A parameter: its name (used in error messages), the kind the compiler
/// checks and the type shown in the reference.
struct Param {
    name: &'static str,
    kind: P,
    ty: &'static str,
}

const fn p(name: &'static str, kind: P, ty: &'static str) -> Param {
    Param { name, kind, ty }
}

/// An example in the reference; the tests run every one.
enum Example {
    /// The expression evaluates to the value of the second expression.
    Is(&'static str, &'static str),
    /// Compiling or evaluating the expression fails with an error that
    /// contains the message.
    Fails(&'static str, &'static str),
}

use Example::{Fails, Is};

/// A builtin: its name, signature, documentation and examples. The
/// implementation is dispatched on `builtin` in [`type_of`] and [`call`].
struct Def {
    builtin: Builtin,
    name: &'static str,
    section: Section,
    params: &'static [Param],
    /// The result type shown in the reference.
    returns: &'static str,
    doc: &'static str,
    /// When the builtin fails, besides the value limits; empty if never.
    errors: &'static str,
    examples: &'static [Example],
}

use Builtin as B;
use P::{Any, Arr, ArrS, Func, I, S};

const REGEX_ERRORS: &str = "An invalid `pattern` is a compile error (`invalid regex: ...`) when it \
     is a literal, and a runtime error when it is computed.";

/// Every builtin.
const TABLE: &[Def] = &[
    // ---- conversion ----
    Def {
        builtin: B::ToString,
        name: "to_string",
        section: Section::Conversion,
        params: &[p("value", Any, "any")],
        returns: "string",
        doc: "Prints `value` as text: integers and booleans as written, strings quoted and \
              escaped, arrays as `[a,b]` and tuples as `(a,b)` without spaces, printing \
              nested values the same way. A host object that stands for a value is printed \
              as that value. Note that a string is quoted too; strings can be concatenated \
              with templates, `strcat` or `join` instead.",
        errors: "",
        examples: &[
            Is("to_string(123)", r#""123""#),
            Is(r#"to_string("a")"#, r#""\"a\"""#),
            Is(r#"to_string([(1, "a")])"#, r#""[(1,\"a\")]""#),
        ],
    },
    Def {
        builtin: B::ToInteger,
        name: "to_integer",
        section: Section::Conversion,
        params: &[p("text", S, "string")],
        returns: "integer",
        doc: "Parses `text` as a decimal integer with an optional `+` or `-` sign. \
              Whitespace, `_` separators and `0x`/`0o`/`0b` prefixes are not accepted.",
        errors: "`text` is not a decimal integer or does not fit in 64 bits: \
                 `failed to parse integer: <text>`.",
        examples: &[
            Is(r#"to_integer("123")"#, "123"),
            Is(r#"to_integer("-42")"#, "-42"),
            Fails(r#"to_integer("0x10")"#, "failed to parse integer: 0x10"),
        ],
    },
    // ---- strings ----
    Def {
        builtin: B::Split,
        name: "split",
        section: Section::String,
        params: &[p("text", S, "string"), p("separator", S, "string")],
        returns: "[string]",
        doc: "Splits `text` at every occurrence of `separator`. Adjacent separators give \
              empty strings, and an empty `text` gives `[\"\"]`. An empty `separator` \
              splits between all characters and adds an empty string at both ends.",
        errors: "",
        examples: &[
            Is(r#"split("a,b,c", ",")"#, r#"["a", "b", "c"]"#),
            Is(r#"split("a,,b", ",")"#, r#"["a", "", "b"]"#),
            Is(r#"split("ab", "")"#, r#"["", "a", "b", ""]"#),
        ],
    },
    Def {
        builtin: B::Strcat,
        name: "strcat",
        section: Section::String,
        params: &[p("parts", ArrS, "[string]")],
        returns: "string",
        doc: "Concatenates the strings in `parts` without a separator. Use `join` for a \
              separator or for elements that are not strings.",
        errors: "",
        examples: &[
            Is(r#"strcat(["hello", " ", "world"])"#, r#""hello world""#),
            Is("strcat([])", r#""""#),
        ],
    },
    Def {
        builtin: B::CharAt,
        name: "char_at",
        section: Section::String,
        params: &[p("text", S, "string"), p("index", I, "integer")],
        returns: "string",
        doc: "The character at position `index` of `text`, as a one-character string. \
              Positions count Unicode characters (not bytes) from 0. An index past the end \
              gives `\"\"`.",
        errors: "A negative `index`: `Index out of bounds: index cannot be negative`.",
        examples: &[
            Is(r#"char_at("héllo", 1)"#, r#""é""#),
            Is(r#"char_at("abc", 5)"#, r#""""#),
            Fails(r#"char_at("abc", -1)"#, "index cannot be negative"),
        ],
    },
    Def {
        builtin: B::CharCodeAt,
        name: "char_code_at",
        section: Section::String,
        params: &[p("text", S, "string"), p("index", I, "integer")],
        returns: "integer",
        doc: "The Unicode code point of the character at position `index` of `text` \
              (counting characters from 0), or `-1` if `index` is past the end.",
        errors: "A negative `index`: `Index out of bounds: index cannot be negative`.",
        examples: &[
            Is(r#"char_code_at("abc", 0)"#, "97"),
            Is(r#"char_code_at("😂", 0)"#, "128514"),
            Is(r#"char_code_at("abc", 3)"#, "-1"),
        ],
    },
    Def {
        builtin: B::EndsWith,
        name: "ends_with",
        section: Section::String,
        params: &[
            p("text", S, "string"),
            p("search", S, "string"),
            p("length", I, "integer"),
        ],
        returns: "boolean",
        doc: "True if the first `length` characters of `text` end with `search`. A \
              negative `length` counts as 0 and one past the end as the length of `text`, \
              so a large `length` tests the whole string.",
        errors: "",
        examples: &[
            Is(r#"ends_with("hello", "lo", 5)"#, "true"),
            Is(r#"ends_with("hello", "ll", 4)"#, "true"),
            Is(r#"ends_with("hello", "lo", 3)"#, "false"),
        ],
    },
    Def {
        builtin: B::Includes,
        name: "includes",
        section: Section::String,
        params: &[
            p("text", S, "string"),
            p("search", S, "string"),
            p("position", I, "integer"),
        ],
        returns: "boolean",
        doc: "True if `search` occurs in `text` at or after character `position`. A \
              negative `position` counts as 0.",
        errors: "",
        examples: &[
            Is(r#"includes("hello", "ell", 0)"#, "true"),
            Is(r#"includes("hello", "ell", 2)"#, "false"),
        ],
    },
    Def {
        builtin: B::IndexOf,
        name: "index_of",
        section: Section::String,
        params: &[
            p("text", S, "string"),
            p("search", S, "string"),
            p("from_index", I, "integer"),
        ],
        returns: "integer",
        doc: "The character position of the first occurrence of `search` in `text` at or \
              after `from_index`, or `-1` if there is none. A negative `from_index` counts \
              as 0. An empty `search` is found at `from_index`, or at the end of `text` if \
              `from_index` is past it.",
        errors: "",
        examples: &[
            Is(r#"index_of("hello", "l", 0)"#, "2"),
            Is(r#"index_of("hello", "l", 3)"#, "3"),
            Is(r#"index_of("hello", "x", 0)"#, "-1"),
        ],
    },
    Def {
        builtin: B::Replace,
        name: "replace",
        section: Section::String,
        params: &[
            p("text", S, "string"),
            p("pattern", S, "string"),
            p("replacement", S, "string"),
        ],
        returns: "string",
        doc: "Replaces the first occurrence of the plain string `pattern` (not a regex) in \
              `text` with `replacement`. An empty `pattern` returns `text` unchanged. \
              `replacement` is inserted literally: unlike in `replace_regex`, `$` has no \
              special meaning.",
        errors: "",
        examples: &[
            Is(r#"replace("a.b.c", ".", "-")"#, r#""a-b.c""#),
            Is(r#"replace("abc", "b", "[$0]")"#, r#""a[$0]c""#),
        ],
    },
    Def {
        builtin: B::Slice,
        name: "slice",
        section: Section::String,
        params: &[
            p("text", S, "string"),
            p("begin_index", I, "integer"),
            p("end_index", I, "integer"),
        ],
        returns: "string",
        doc: "The characters of `text` from `begin_index` up to, not including, \
              `end_index`. Negative indices count from the end of `text`; the indices are \
              then clamped to the length, and `begin_index >= end_index` gives `\"\"`.",
        errors: "",
        examples: &[
            Is(r#"slice("hello", 1, 3)"#, r#""el""#),
            Is(r#"slice("hello", -3, -1)"#, r#""ll""#),
            Is(r#"slice("hello", 3, 1)"#, r#""""#),
        ],
    },
    Def {
        builtin: B::StartsWith,
        name: "starts_with",
        section: Section::String,
        params: &[
            p("text", S, "string"),
            p("search", S, "string"),
            p("position", I, "integer"),
        ],
        returns: "boolean",
        doc: "True if `search` occurs in `text` starting at character `position`. A \
              negative `position` counts as 0.",
        errors: "",
        examples: &[
            Is(r#"starts_with("hello", "he", 0)"#, "true"),
            Is(r#"starts_with("hello", "ll", 2)"#, "true"),
            Is(r#"starts_with("hello", "ll", 0)"#, "false"),
        ],
    },
    Def {
        builtin: B::Substring,
        name: "substring",
        section: Section::String,
        params: &[
            p("text", S, "string"),
            p("index_start", I, "integer"),
            p("index_end", I, "integer"),
        ],
        returns: "string",
        doc: "The characters of `text` between `index_start` and `index_end`. Unlike \
              `slice`, negative indices count as 0, and the indices are swapped if \
              `index_start` is greater than `index_end`.",
        errors: "",
        examples: &[
            Is(r#"substring("hello", 1, 3)"#, r#""el""#),
            Is(r#"substring("hello", 3, 1)"#, r#""el""#),
            Is(r#"substring("hello", -2, 2)"#, r#""he""#),
        ],
    },
    Def {
        builtin: B::LowerCase,
        name: "lower_case",
        section: Section::String,
        params: &[p("text", S, "string")],
        returns: "string",
        doc: "`text` in lower case, using the Unicode case mapping.",
        errors: "",
        examples: &[Is(r#"lower_case("HeLLo")"#, r#""hello""#)],
    },
    Def {
        builtin: B::UpperCase,
        name: "upper_case",
        section: Section::String,
        params: &[p("text", S, "string")],
        returns: "string",
        doc: "`text` in upper case, using the Unicode case mapping (which can change the \
              length).",
        errors: "",
        examples: &[
            Is(r#"upper_case("Hello")"#, r#""HELLO""#),
            Is(r#"upper_case("straße")"#, r#""STRASSE""#),
        ],
    },
    Def {
        builtin: B::Trim,
        name: "trim",
        section: Section::String,
        params: &[p("text", S, "string")],
        returns: "string",
        doc: "`text` without leading and trailing whitespace (Unicode white space, \
              including tabs and newlines).",
        errors: "",
        examples: &[Is(r#"trim("  hi \n")"#, r#""hi""#)],
    },
    // ---- regular expressions ----
    Def {
        builtin: B::Like,
        name: "like",
        section: Section::Regex,
        params: &[p("text", S, "string"), p("pattern", S, "string")],
        returns: "boolean",
        doc: "True if the regular expression `pattern` matches anywhere in `text`; anchor \
              it with `^` and `$` to match the whole string. The same as `text =~ pattern`. \
              Patterns use the syntax of the Rust `regex` crate (no look-around or \
              backreferences).",
        errors: REGEX_ERRORS,
        examples: &[
            Is(r#"like("hello", "^h")"#, "true"),
            Is(r#"like("hello", "^e")"#, "false"),
            Fails(r#"like("hello", "(")"#, "invalid regex"),
        ],
    },
    Def {
        builtin: B::NotLike,
        name: "not_like",
        section: Section::Regex,
        params: &[p("text", S, "string"), p("pattern", S, "string")],
        returns: "boolean",
        doc: "True if the regular expression `pattern` matches nowhere in `text`. The same \
              as `text !~ pattern`.",
        errors: REGEX_ERRORS,
        examples: &[
            Is(r#"not_like("hello", "x")"#, "true"),
            Is(r#"not_like("hello", "^h")"#, "false"),
        ],
    },
    Def {
        builtin: B::MatchStr,
        name: "match_str",
        section: Section::Regex,
        params: &[p("text", S, "string"), p("pattern", S, "string")],
        returns: "[string]",
        doc: "Searches `text` for the first match of `pattern`. Returns the matched text \
              followed by one element per capture group (`\"\"` for a group that did not \
              take part in the match), or `[]` if `pattern` does not match.",
        errors: REGEX_ERRORS,
        examples: &[
            Is(
                r#"match_str("key=val", "(\\w+)=(\\w+)")"#,
                r#"["key=val", "key", "val"]"#,
            ),
            Is(r#"match_str("ab", "a(x)?")"#, r#"["a", ""]"#),
            Is(r#"match_str("abc", "x")"#, "[]"),
        ],
    },
    Def {
        builtin: B::ReplaceRegex,
        name: "replace_regex",
        section: Section::Regex,
        params: &[
            p("text", S, "string"),
            p("pattern", S, "string"),
            p("replacement", S, "string"),
        ],
        returns: "string",
        doc: "Replaces every match of `pattern` in `text` with `replacement`. In \
              `replacement`, `$0` is the matched text, `$1`, `$2`, ... and `$name` are \
              capture groups (write `${1}` when a letter, digit or `_` follows), and `$$` is \
              a literal `$`. A group that does not exist or did not take part in the match \
              is replaced by `\"\"`. (`replace` inserts its replacement literally.)",
        errors: REGEX_ERRORS,
        examples: &[
            Is(r##"replace_regex("a1b22", "[0-9]+", "#")"##, r##""a#b#""##),
            Is(
                r#"replace_regex("john smith", "(\\w+) (\\w+)", "$2 $1")"#,
                r#""smith john""#,
            ),
        ],
    },
    // ---- arrays and higher-order functions ----
    Def {
        builtin: B::Map,
        name: "map",
        section: Section::Array,
        params: &[p("array", Arr, "[T]"), p("f", Func, "T => U")],
        returns: "[U]",
        doc: "Calls `f` on every element of `array`, in order, and returns the results.",
        errors: "",
        examples: &[
            Is(
                "let double(x) = x * 2 in map([1, 2, 3], double)",
                "[2, 4, 6]",
            ),
            Is("map([1, 2], to_string)", r#"["1", "2"]"#),
        ],
    },
    Def {
        builtin: B::Filter,
        name: "filter",
        section: Section::Array,
        params: &[p("array", Arr, "[T]"), p("f", Func, "T => boolean")],
        returns: "[T]",
        doc: "The elements of `array` for which `f` returns `true`, in order.",
        errors: "`f` does not return a boolean: \
                 `filter function must return a boolean` (a compile error).",
        examples: &[Is(
            "let even(x) = x % 2 == 0 in filter([1, 2, 3, 4], even)",
            "[2, 4]",
        )],
    },
    Def {
        builtin: B::Reduce,
        name: "reduce",
        section: Section::Array,
        params: &[
            p("array", Arr, "[T]"),
            p("initial_value", Any, "U"),
            p("f", Func, "(U, T) => U"),
        ],
        returns: "U",
        doc: "Folds `array` from the left: the accumulator starts as `initial_value` and \
              becomes `f(accumulator, element)` for each element in order. Returns the \
              final accumulator, which is `initial_value` for an empty array.",
        errors: "`f` returns a type that does not fit the accumulator: \
                 `reduce function returns ..., but the accumulator is ...` (a compile \
                 error).",
        examples: &[
            Is("let add(a, b) = a + b in reduce([1, 2, 3], 0, add)", "6"),
            Is(
                "let count(n, s) = n + 1 in reduce([\"a\", \"b\"], 0, count)",
                "2",
            ),
        ],
    },
    Def {
        builtin: B::Find,
        name: "find",
        section: Section::Array,
        params: &[p("array", Arr, "[T]"), p("f", Func, "T => boolean")],
        returns: "T | false",
        doc: "The first element of `array` for which `f` returns `true`, or `false` if \
              there is none. Because the result is an element or `false`, its static type \
              is `boolean` for a `[boolean]` array and `any` otherwise, and an `any` \
              result cannot be used where a typed value is required (a rule filter, for \
              example). Use `find_index` or `filter` to get a typed result.",
        errors: "`f` does not return a boolean: \
                 `find function must return a boolean` (a compile error).",
        examples: &[
            Is("let big(x) = x > 1 in find([1, 2, 3], big)", "2"),
            Is("let big(x) = x > 5 in find([1, 2, 3], big)", "false"),
        ],
    },
    Def {
        builtin: B::FindIndex,
        name: "find_index",
        section: Section::Array,
        params: &[p("array", Arr, "[T]"), p("f", Func, "T => boolean")],
        returns: "integer",
        doc: "The index of the first element of `array` for which `f` returns `true`, or \
              `-1` if there is none.",
        errors: "`f` does not return a boolean: \
                 `find_index function must return a boolean` (a compile error).",
        examples: &[
            Is("let big(x) = x > 1 in find_index([1, 2, 3], big)", "1"),
            Is("let big(x) = x > 5 in find_index([1, 2, 3], big)", "-1"),
        ],
    },
    Def {
        builtin: B::ForEach,
        name: "for_each",
        section: Section::Array,
        params: &[p("array", Arr, "[T]"), p("f", Func, "T => U")],
        returns: "boolean",
        doc: "Calls `f` on every element of `array`, in order, discards the results and \
              returns `true`. Milu functions have no side effects, so this only checks \
              that `f` succeeds for every element.",
        errors: "",
        examples: &[Is("let f(x) = x * 2 in for_each([1, 2], f)", "true")],
    },
    Def {
        builtin: B::ArrayIndexOf,
        name: "array_index_of",
        section: Section::Array,
        params: &[
            p("array", Arr, "[T]"),
            p("value", Any, "any"),
            p("from_index", I, "integer"),
        ],
        returns: "integer",
        doc: "The index of the first element of `array`, at or after `from_index`, that \
              is equal to `value` (compared like `==`), or `-1` if there is none. A \
              negative `from_index` counts from the end of the array (`-1` is the last \
              element). `value` is not required to have the element type; a value of \
              another type is never found.",
        errors: "",
        examples: &[
            Is("array_index_of([1, 2, 1], 1, 1)", "2"),
            Is("array_index_of([1, 2, 1], 1, -1)", "2"),
            Is("array_index_of([1, 2], 3, 0)", "-1"),
        ],
    },
    Def {
        builtin: B::ArrayIncludes,
        name: "array_includes",
        section: Section::Array,
        params: &[
            p("array", Arr, "[T]"),
            p("value", Any, "any"),
            p("from_index", I, "integer"),
        ],
        returns: "boolean",
        doc: "True if an element of `array` at or after `from_index` is equal to `value` \
              (compared like `==`). `from_index` is used like in `array_index_of`. Unlike \
              `value _: array`, a `value` of another type than the elements is not a \
              compile error; it is never found.",
        errors: "",
        examples: &[
            Is("array_includes([1, 2, 3], 2, 0)", "true"),
            Is("array_includes([1, 2, 3], 1, 1)", "false"),
            Is(r#"array_includes([[1], [2]], [2], 0)"#, "true"),
        ],
    },
    Def {
        builtin: B::Join,
        name: "join",
        section: Section::Array,
        params: &[p("array", Arr, "[T]"), p("separator", S, "string")],
        returns: "string",
        doc: "Concatenates the elements of `array` with `separator` between them. String \
              elements are inserted as they are; other elements are printed like \
              `to_string` does (so strings inside arrays or tuples are quoted).",
        errors: "",
        examples: &[
            Is(r#"join(["a", "b"], ", ")"#, r#""a, b""#),
            Is(r#"join([1, 2, 3], "-")"#, r#""1-2-3""#),
            Is(r#"join([(1, "a")], ";")"#, r#""(1,\"a\")""#),
        ],
    },
    Def {
        builtin: B::ArraySlice,
        name: "array_slice",
        section: Section::Array,
        params: &[
            p("array", Arr, "[T]"),
            p("begin_index", I, "integer"),
            p("end_index", I, "integer"),
        ],
        returns: "[T]",
        doc: "The elements of `array` from `begin_index` up to, not including, \
              `end_index`, with the same index rules as `slice`.",
        errors: "",
        examples: &[
            Is("array_slice([1, 2, 3, 4], 1, 3)", "[2, 3]"),
            Is("array_slice([1, 2, 3, 4], -2, 4)", "[3, 4]"),
        ],
    },
];

impl Builtin {
    pub fn lookup(name: &str) -> Option<Builtin> {
        TABLE.iter().find(|d| d.name == name).map(|d| d.builtin)
    }

    fn def(self) -> &'static Def {
        TABLE
            .iter()
            .find(|d| d.builtin == self)
            .unwrap_or(&TABLE[0])
    }

    pub fn name(self) -> &'static str {
        self.def().name
    }

    pub fn arity(self) -> usize {
        self.def().params.len()
    }

    /// Names of all builtins.
    pub fn names() -> impl Iterator<Item = &'static str> {
        TABLE.iter().map(|d| d.name)
    }

    /// Index of the argument that is a regex pattern, if any; a literal
    /// there is compiled at load time.
    pub fn regex_arg(self) -> Option<usize> {
        match self {
            B::Like | B::NotLike | B::MatchStr | B::ReplaceRegex => Some(1),
            _ => None,
        }
    }
}

/// Text before the first section of the reference.
const REFERENCE_INTRO: &str = "\
All parameters are required. In signatures, `T` and `U` stand for any type, `[T]` is an array \
of `T`, and `T => U` is a function taking a `T` and returning a `U` (a builtin, a host function \
or a function defined with `let`; builtins are values too, e.g. `map(xs, to_string)`). Indices \
count from 0, and positions in strings count Unicode characters, not bytes. Besides the errors \
listed, every builtin that builds a string or an array fails when the result exceeds the value \
limits (§1.6). A `let` binding with the name of a builtin shadows it.";

/// Renders the builtin function reference as markdown: the intro, then
/// one `####` section per group with every builtin's signature,
/// description, errors and examples. The output only depends on the table.
pub fn reference_markdown() -> String {
    let mut out = String::new();
    out.push_str(REFERENCE_INTRO);
    out.push('\n');
    for (section, heading) in SECTIONS {
        let _ = write!(out, "\n#### {heading}\n");
        for d in TABLE.iter().filter(|d| d.section == *section) {
            render_def(&mut out, d);
        }
    }
    out
}

fn render_def(out: &mut String, d: &Def) {
    let params: Vec<String> = d
        .params
        .iter()
        .map(|p| format!("{}: {}", p.name, p.ty))
        .collect();
    let sig = format!("{}({}) => {}", d.name, params.join(", "), d.returns);
    let _ = writeln!(out, "\n-   **{}**", code(&sig));
    let _ = writeln!(out, "    -   {}", d.doc);
    if !d.errors.is_empty() {
        let _ = writeln!(out, "    -   Errors: {}", d.errors);
    }
    let _ = writeln!(out, "    -   Examples:");
    for e in d.examples {
        let _ = match e {
            Is(src, want) => writeln!(
                out,
                "        -   {} evaluates to {}.",
                code(src),
                code(want)
            ),
            Fails(src, want) => {
                writeln!(out, "        -   {} fails with {}.", code(src), code(want))
            }
        };
    }
}

/// `s` as a markdown code span.
fn code(s: &str) -> String {
    if s.contains('`') {
        format!("`` {s} ``")
    } else {
        format!("`{s}`")
    }
}

/// Checks the number of arguments of a call of `b`.
pub fn check_arity(b: Builtin, n: usize) -> Result<()> {
    let params = b.def().params;
    if n < params.len() {
        bail!("missing argument: {}", params[n].name);
    }
    if n > params.len() {
        bail!(
            "too many arguments for `{}`: expected {}, got {n}",
            b.name(),
            params.len()
        );
    }
    Ok(())
}

fn msg<T>(s: String) -> Result<T, TyErr> {
    Err(TyErr::Msg(s))
}

fn param_type(p: P) -> Type {
    match p {
        P::S => Type::String,
        P::I => Type::Integer,
        P::ArrS => Type::array_of(Type::String),
        P::Arr => Type::array_of(Type::Never),
        P::Any | P::Func => Type::Any,
    }
}

/// Element type of an array argument. Only an object standing for the
/// array itself is replaced by its value (as `force` does at run time);
/// elements are passed to callbacks and returned unchanged, so they keep
/// their own (object) types.
fn elem(name: &str, t: &Type) -> Result<Type, TyErr> {
    let t = match t {
        Type::Object(o) => o.value().unwrap_or(t),
        t => t,
    };
    match t {
        Type::Array(e) => Ok((**e).clone()),
        Type::Any => Ok(Type::Any),
        Type::Never => Ok(Type::Never),
        t => msg(format!(
            "argument {name} type mismatch, required: array provided: {t}"
        )),
    }
}

fn expect_bool(what: &str, t: &Type) -> Result<(), TyErr> {
    if !compatible(t, &Type::Boolean) {
        return msg(format!("{what} function must return a boolean, got {t}"));
    }
    Ok(())
}

/// Result type of calling `b` with arguments of types `args` (arity
/// already checked).
pub fn type_of(b: Builtin, args: &[Type], typer: &mut dyn Typer) -> Result<Type, TyErr> {
    let params = b.def().params;
    for (param, t) in params.iter().zip(args) {
        if matches!(param.kind, P::Any | P::Func | P::Arr) {
            continue;
        }
        if !compatible(t, &param_type(param.kind)) {
            return msg(format!(
                "argument {} type mismatch, required: {} provided: {t}",
                param.name,
                param_type(param.kind)
            ));
        }
    }
    Ok(match b {
        B::ToString => Type::String,
        B::ToInteger => Type::Integer,
        B::Split | B::MatchStr => Type::array_of(Type::String),
        B::Strcat
        | B::CharAt
        | B::Replace
        | B::ReplaceRegex
        | B::Slice
        | B::Substring
        | B::LowerCase
        | B::UpperCase
        | B::Trim => Type::String,
        B::Join => {
            elem("array", &args[0])?;
            Type::String
        }
        B::Like | B::NotLike | B::EndsWith | B::Includes | B::StartsWith => Type::Boolean,
        B::CharCodeAt | B::IndexOf => Type::Integer,
        B::Map => {
            let e = elem("array", &args[0])?;
            let r = typer.call_type(&args[1], vec![e])?;
            Type::array_of(r)
        }
        B::Filter => {
            let e = elem("array", &args[0])?;
            let r = typer.call_type(&args[1], vec![e.clone()])?;
            expect_bool("filter", &r)?;
            Type::array_of(e)
        }
        B::Find => {
            let e = elem("array", &args[0])?;
            let r = typer.call_type(&args[1], vec![e.clone()])?;
            expect_bool("find", &r)?;
            // the element, or `false` when none matches
            if e == Type::Boolean {
                Type::Boolean
            } else {
                Type::Any
            }
        }
        B::FindIndex => {
            let e = elem("array", &args[0])?;
            let r = typer.call_type(&args[1], vec![e])?;
            expect_bool("find_index", &r)?;
            Type::Integer
        }
        B::ForEach => {
            let e = elem("array", &args[0])?;
            typer.call_type(&args[1], vec![e])?;
            Type::Boolean
        }
        B::ArrayIndexOf => {
            elem("array", &args[0])?;
            Type::Integer
        }
        B::ArrayIncludes => {
            elem("array", &args[0])?;
            Type::Boolean
        }
        B::ArraySlice => Type::array_of(elem("array", &args[0])?),
        B::Reduce => {
            let e = elem("array", &args[0])?;
            let mut acc = args[1].clone();
            for _ in 0..8 {
                let r = typer.call_type(&args[2], vec![acc.clone(), e.clone()])?;
                let Some(j) = join(&acc, &r) else {
                    return msg(format!(
                        "reduce function returns {r}, but the accumulator is {acc}"
                    ));
                };
                if j == acc {
                    return Ok(acc);
                }
                acc = j;
            }
            return msg(format!(
                "cannot infer the accumulator type of reduce (last: {acc})"
            ));
        }
    })
}

fn int(v: &Value) -> Result<i64> {
    v.as_i64()
}

/// Calls builtin `b`; `regex` is the precompiled pattern argument, if any.
pub fn call<'a>(
    b: Builtin,
    args: Vec<Value>,
    regex: Option<&'a Arc<Regex>>,
    cache: &'a RegexCache,
    cx: &'a mut Cx<'_>,
) -> Pin<Box<dyn Future<Output = Result<Value>> + Send + 'a>> {
    Box::pin(call_inner(b, args, regex, cache, cx))
}

async fn call_inner(
    b: Builtin,
    args: Vec<Value>,
    regex: Option<&Arc<Regex>>,
    cache: &RegexCache,
    cx: &mut Cx<'_>,
) -> Result<Value> {
    let params = b.def().params;
    check_arity(b, args.len())?;
    let mut a = Vec::with_capacity(args.len());
    for (v, param) in args.into_iter().zip(params.iter()) {
        a.push(match param.kind {
            // `to_string` prints nested values too
            P::Any if b == B::ToString => force_deep(v).await?,
            // typed as given: a `reduce` accumulator keeps its fields, and
            // searched values are compared like `==` does
            P::Func | P::Any => v,
            _ => force(v).await?,
        });
    }
    let re = |i: usize| -> Result<Arc<Regex>> {
        match regex {
            Some(r) => Ok(r.clone()),
            None => cache.get(a[i].as_str()?),
        }
    };
    Ok(match b {
        B::ToString => {
            cx.charge(a[0].size())?;
            print(&a[0])?.into()
        }
        B::ToInteger => {
            let s = a[0].as_str()?;
            s.parse::<i64>()
                .with_context(|| format!("failed to parse integer: {s}"))?
                .into()
        }
        B::Split => {
            let parts = a[0]
                .as_str()?
                .split(a[1].as_str()?)
                .map(Value::from)
                .collect();
            Value::Array(new_seq(parts)?)
        }
        B::Strcat => {
            let mut out = String::new();
            for v in a[0].as_seq()?.iter() {
                let v = force(v.clone()).await?;
                push_str(&mut out, v.as_str()?)?;
            }
            out.into()
        }
        B::Like | B::NotLike => {
            let s = a[0].as_str()?;
            let m = match regex {
                Some(r) => r.is_match(s),
                None => cache
                    .get(a[1].as_str()?)
                    .context("failed to compile regex")?
                    .is_match(s),
            };
            (m == (b == B::Like)).into()
        }
        B::CharAt | B::CharCodeAt => {
            let s = a[0].as_str()?;
            let idx = int(&a[1])?;
            if idx < 0 {
                bail!("Index out of bounds: index cannot be negative, got {idx}");
            }
            let ch = usize::try_from(idx).ok().and_then(|i| s.chars().nth(i));
            match (b, ch) {
                (B::CharAt, Some(c)) => c.to_string().into(),
                (B::CharAt, None) => "".into(),
                (_, Some(c)) => Value::Integer(c as i64),
                (_, None) => Value::Integer(-1),
            }
        }
        B::EndsWith => {
            let s = a[0].as_str()?;
            let search = a[1].as_str()?;
            let len = int(&a[2])?;
            let n = s.chars().count();
            let effective = (len.max(0) as usize).min(n);
            let sub: String = s.chars().take(effective).collect();
            sub.ends_with(search).into()
        }
        B::Includes => {
            let s = a[0].as_str()?;
            let search = a[1].as_str()?;
            let start = clamp_start(int(&a[2])?, s.chars().count());
            let sub: String = s.chars().skip(start).collect();
            sub.contains(search).into()
        }
        B::IndexOf => {
            let s = a[0].as_str()?;
            let search = a[1].as_str()?;
            let n = s.chars().count();
            let start = clamp_start(int(&a[2])?, n);
            if search.is_empty() {
                return Ok(Value::Integer(start.min(n) as i64));
            }
            if start >= n {
                return Ok(Value::Integer(-1));
            }
            let sub: String = s.chars().skip(start).collect();
            match sub.find(search) {
                Some(byte) => Value::Integer((start + sub[..byte].chars().count()) as i64),
                None => Value::Integer(-1),
            }
        }
        B::MatchStr => {
            let s = a[0].as_str()?;
            let pattern = a[1].as_str()?;
            let r = re(1).map_err(|e| anyhow!("Invalid regex pattern: {pattern} - Error: {e}"))?;
            let items = match r.captures(s) {
                Some(caps) => caps
                    .iter()
                    .map(|c| Value::from(c.map_or("", |m| m.as_str())))
                    .collect(),
                None => Vec::new(),
            };
            Value::Array(new_seq(items)?)
        }
        B::Replace => {
            let s = a[0].as_str()?;
            let p = a[1].as_str()?;
            if p.is_empty() {
                return Ok(a[0].clone());
            }
            limit(s.replacen(p, a[2].as_str()?, 1))?
        }
        B::ReplaceRegex => {
            let s = a[0].as_str()?;
            let pattern = a[1].as_str()?;
            let r = re(1).map_err(|e| {
                anyhow!("Invalid regex pattern for StringReplaceRegex: {pattern} - Error: {e}")
            })?;
            let out = r.replace_all(s, a[2].as_str()?);
            limit(out.into_owned())?
        }
        B::Slice => {
            let chars: Vec<char> = a[0].as_str()?.chars().collect();
            let (start, end) = slice_bounds(int(&a[1])?, int(&a[2])?, chars.len());
            chars[start..end.max(start)]
                .iter()
                .collect::<String>()
                .into()
        }
        B::StartsWith => {
            let s = a[0].as_str()?;
            let search = a[1].as_str()?;
            let start = clamp_start(int(&a[2])?, s.chars().count());
            let mut main = s.chars().skip(start);
            search.chars().all(|c| main.next() == Some(c)).into()
        }
        B::Substring => {
            let chars: Vec<char> = a[0].as_str()?.chars().collect();
            let len = chars.len();
            let mut start = (int(&a[1])?.max(0) as usize).min(len);
            let mut end = (int(&a[2])?.max(0) as usize).min(len);
            if start > end {
                mem::swap(&mut start, &mut end);
            }
            chars[start..end].iter().collect::<String>().into()
        }
        B::LowerCase => a[0].as_str()?.to_lowercase().into(),
        B::UpperCase => a[0].as_str()?.to_uppercase().into(),
        B::Trim => a[0].as_str()?.trim().into(),
        B::Map => {
            let items = a[0].as_seq()?.clone();
            let mut out = Vec::with_capacity(items.len());
            for item in items.iter() {
                out.push(call_value(&a[1], vec![item.clone()], cache, cx).await?);
            }
            Value::Array(new_seq(out)?)
        }
        B::Filter => {
            let items = a[0].as_seq()?.clone();
            let mut out = Vec::new();
            for item in items.iter() {
                if predicate("Filter", &a[1], item, cache, cx).await? {
                    out.push(item.clone());
                }
            }
            Value::Array(new_seq(out)?)
        }
        B::Find => {
            let items = a[0].as_seq()?.clone();
            for item in items.iter() {
                if predicate("Find", &a[1], item, cache, cx).await? {
                    return Ok(item.clone());
                }
            }
            false.into()
        }
        B::FindIndex => {
            let items = a[0].as_seq()?.clone();
            for (i, item) in items.iter().enumerate() {
                if predicate("FindIndex", &a[1], item, cache, cx).await? {
                    return Ok(Value::Integer(i as i64));
                }
            }
            Value::Integer(-1)
        }
        B::ForEach => {
            let items = a[0].as_seq()?.clone();
            for item in items.iter() {
                call_value(&a[1], vec![item.clone()], cache, cx).await?;
            }
            true.into()
        }
        B::ArrayIndexOf | B::ArrayIncludes => {
            let items = a[0].as_seq()?.clone();
            let len = items.len();
            let from = int(&a[2])?;
            let start = if from >= len as i64 {
                len
            } else if from < 0 {
                (len as i64 + from).max(0) as usize
            } else {
                from as usize
            };
            let mut found = None;
            for (i, item) in items.iter().enumerate().skip(start) {
                if values_equal(item, &a[1], cx).await? {
                    found = Some(i);
                    break;
                }
            }
            if b == B::ArrayIncludes {
                found.is_some().into()
            } else {
                Value::Integer(found.map_or(-1, |i| i as i64))
            }
        }
        B::Join => {
            let items = a[0].as_seq()?.clone();
            cx.charge(items.size())?;
            let sep = a[1].as_str()?;
            let mut out = String::new();
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    push_str(&mut out, sep)?;
                }
                match force(item.clone()).await? {
                    Value::String(s) => push_str(&mut out, &s)?,
                    other => push_str(&mut out, &print(&other)?)?,
                }
            }
            out.into()
        }
        B::ArraySlice => {
            let items = a[0].as_seq()?;
            let (start, end) = slice_bounds(int(&a[1])?, int(&a[2])?, items.len());
            Value::Array(new_seq(items[start..end.max(start)].to_vec())?)
        }
        B::Reduce => {
            let items = a[0].as_seq()?.clone();
            let mut acc = a[1].clone();
            for item in items.iter() {
                acc = call_value(&a[2], vec![acc, item.clone()], cache, cx).await?;
            }
            acc
        }
    })
}

fn limit(s: String) -> Result<Value> {
    let mut out = String::new();
    push_str(&mut out, &s)?;
    Ok(out.into())
}

/// Start position for `includes`/`index_of`/`starts_with`: negative is 0,
/// past the end is the end.
fn clamp_start(pos: i64, len: usize) -> usize {
    if pos < 0 {
        0
    } else {
        usize::try_from(pos).unwrap_or(usize::MAX).min(len)
    }
}

/// `slice` bounds: negative counts from the end, then clamped to `0..=len`.
fn slice_bounds(begin: i64, end: i64, len: usize) -> (usize, usize) {
    let fix = |i: i64| {
        let i = if i < 0 {
            i.saturating_add(len as i64)
        } else {
            i
        };
        i.clamp(0, len as i64) as usize
    };
    (fix(begin), fix(end))
}

async fn predicate(
    name: &str,
    f: &Value,
    item: &Value,
    cache: &RegexCache,
    cx: &mut Cx<'_>,
) -> Result<bool> {
    let r = call_value(f, vec![item.clone()], cache, cx).await?;
    match force(r).await? {
        Value::Boolean(b) => Ok(b),
        other => bail!("{name} function must return a Boolean, got {other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use anyhow::{Result, anyhow};

    use super::{Def, Example, P, SECTIONS, TABLE};
    use crate::script::{Env, Value, compile};

    async fn run(src: &str) -> Result<Value> {
        let program = compile(src, &Env::new()).map_err(|e| anyhow!("{e}"))?;
        program.eval(&[]).await
    }

    /// Checks one example; returns a description of the failure, if any.
    async fn check(d: &Def, e: &Example) -> Option<String> {
        match e {
            Example::Is(src, want) => {
                let want = match run(want).await {
                    Ok(v) => v,
                    Err(err) => {
                        return Some(format!("{}: expected `{want}` fails: {err:#}", d.name));
                    }
                };
                match run(src).await {
                    Ok(got) if got == want => None,
                    Ok(got) => Some(format!("{}: `{src}` is {got}, documented {want}", d.name)),
                    Err(err) => Some(format!("{}: `{src}` fails: {err:#}", d.name)),
                }
            }
            Example::Fails(src, needle) => match run(src).await {
                Ok(got) => Some(format!("{}: `{src}` is {got}, documented to fail", d.name)),
                Err(err) if format!("{err:#}").contains(needle) => None,
                Err(err) => Some(format!(
                    "{}: `{src}` fails with `{err:#}`, documented `{needle}`",
                    d.name
                )),
            },
        }
    }

    /// Every example in the reference compiles, runs and has the
    /// documented result.
    #[tokio::test]
    async fn examples_evaluate_as_documented() {
        let mut failures = Vec::new();
        for d in TABLE {
            for e in d.examples {
                failures.extend(check(d, e).await);
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    /// The documented parameter types agree with what the compiler checks,
    /// and every entry is complete.
    #[test]
    fn table_is_consistent() {
        let mut names = HashSet::new();
        let mut builtins = HashSet::new();
        for d in TABLE {
            assert!(names.insert(d.name), "duplicate name {}", d.name);
            assert!(
                builtins.insert(d.builtin),
                "duplicate builtin {:?}",
                d.builtin
            );
            assert!(
                SECTIONS.iter().any(|(s, _)| *s == d.section),
                "{}: section not rendered",
                d.name
            );
            assert!(!d.doc.is_empty() && !d.returns.is_empty(), "{}", d.name);
            assert!(
                (1..=3).contains(&d.examples.len()),
                "{}: needs 1 to 3 examples",
                d.name
            );
            for p in d.params {
                let ok = match p.kind {
                    P::S => p.ty == "string",
                    P::I => p.ty == "integer",
                    P::ArrS => p.ty == "[string]",
                    P::Arr => p.ty.starts_with('[') && p.ty.ends_with(']'),
                    P::Func => p.ty.contains(" => "),
                    P::Any => !p.ty.is_empty(),
                };
                assert!(
                    ok,
                    "{}: parameter {} is {:?} but documented as {}",
                    d.name, p.name, p.kind, p.ty
                );
            }
        }
    }

    /// `replace` inserts its replacement literally; `replace_regex`
    /// expands `$` references.
    #[tokio::test]
    async fn replace_is_literal_and_replace_regex_expands() {
        let cases = [
            (r#"replace("abc", "b", "$x")"#, "a$xc"),
            (r#"replace("abc", "b", "$0")"#, "a$0c"),
            (r#"replace("abc", "b", "$$")"#, "a$$c"),
            (r#"replace("a$b", "$", "${1}")"#, "a${1}b"),
            (r#"replace_regex("abc", "b", "$x")"#, "ac"),
            (r#"replace_regex("abc", "b", "$0$0")"#, "abbc"),
            (r#"replace_regex("abc", "b", "$$")"#, "a$c"),
        ];
        for (src, want) in cases {
            assert_eq!(run(src).await.unwrap(), Value::from(want), "{src}");
        }
    }
}
