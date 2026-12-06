//! End-to-end tests for the Milu language (BEA-12).
//!
//! Every row goes through the full pipeline: `parser::parse` -> `real_type_of`
//! -> `real_value_of` on a fresh `ScriptContext::default()`. Most unit tests
//! in `src/` call stdlib functions directly and never touch the parser, which
//! is how the P0 parser bugs (`>=`, `<=`, `>>>`, keyword boundaries) slipped
//! through. New language features should add rows here.
//!
//! `real_*` variants are used because `let ... in` evaluates to a lazy native
//! scope object; the `real_*` helpers force it to the underlying value/type,
//! which is what embedders observe.
//!
//! Known bugs that are out of scope are kept as `#[ignore = "BEA-xx: ..."]`
//! tests at the bottom so they are tracked and can be un-ignored when fixed.

use std::fmt::Debug;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};

use milu::parser::parse;
use milu::script::{ScriptContext, Type, Value};

/// Expected outcome of one phase (type check or evaluation).
enum Expect<T> {
    Ok(T),
    /// The phase must fail with an error containing this substring.
    Err(&'static str),
    /// Do not check this phase.
    Skip,
}

use Expect::{Err as E, Ok as V, Skip};

struct Row {
    src: &'static str,
    ty: Expect<Type>,
    val: Expect<Value>,
}

fn row(src: &'static str, ty: Expect<Type>, val: Expect<Value>) -> Row {
    Row { src, ty, val }
}

fn i(n: i64) -> Value {
    Value::Integer(n)
}
fn b(x: bool) -> Value {
    Value::Boolean(x)
}
fn s(x: &str) -> Value {
    Value::String(x.to_string())
}
fn arr(v: Vec<Value>) -> Value {
    Value::Array(Arc::new(v))
}
fn tup(v: Vec<Value>) -> Value {
    Value::Tuple(Arc::new(v))
}

const TI: Expect<Type> = V(Type::Integer);
const TB: Expect<Type> = V(Type::Boolean);
const TS: Expect<Type> = V(Type::String);

/// Shorthand rows for the common cases.
fn int(src: &'static str, n: i64) -> Row {
    row(src, TI, V(i(n)))
}
fn boolean(src: &'static str, x: bool) -> Row {
    row(src, TB, V(b(x)))
}
fn string(src: &'static str, x: &str) -> Row {
    row(src, TS, V(s(x)))
}
/// Type checks, evaluation fails.
fn eval_err(src: &'static str, ty: Expect<Type>, msg: &'static str) -> Row {
    row(src, ty, E(msg))
}

fn rows() -> Vec<Row> {
    vec![
        // ---- literals: integers ----
        int("0", 0),
        int("42", 42),
        int("0xFF", 255),
        int("0XfF", 255),
        int("0o17", 15),
        int("0O17", 15),
        int("0b1010", 10),
        int("0B11110000", 240),
        int("1_000_000", 1_000_000),
        int("0xFF_FF", 0xFFFF),
        int("9223372036854775807", i64::MAX),
        // ---- literals: booleans and keyword boundaries ----
        boolean("true", true),
        boolean("false", false),
        eval_err("true_x", Skip, "\"true_x\" is undefined"),
        eval_err("iffy", Skip, "\"iffy\" is undefined"),
        int(
            "let letter = 1; index = 2; order = 3 in letter + index + order",
            6,
        ),
        int("let True = 7 in True", 7),
        // ---- literals: strings and escapes ----
        string(r#""hello""#, "hello"),
        string(r#""""#, ""),
        string(r#""a\tb""#, "a\tb"),
        string(r#""a\nb""#, "a\nb"),
        string(r#""\r\b\f""#, "\r\u{8}\u{c}"),
        string(r#""q\"q""#, "q\"q"),
        string(r#""back\\slash""#, "back\\slash"),
        string(r#""\/""#, "/"),
        string(r#""\u{41}\u{1F602}""#, "A\u{1F602}"),
        string(r#""a\   b""#, "ab"),
        string(r#""中文""#, "中文"),
        // ---- templates ----
        string("`plain`", "plain"),
        string("``", ""),
        string(r#"`a${"b"}c`"#, "abc"),
        string(r#"`${"x"}${"y"}`"#, "xy"),
        string(r#"`a${to_string(1+1)}`"#, "a2"),
        string(r#"let n = "w" in `hello ${n}!`"#, "hello w!"),
        string(r#"`$5 and \${x} and \``"#, "$5 and ${x} and `"),
        string(r#"`tab\there`"#, "tab\there"),
        string(r#"`nested ${`in${"ner"}`}`"#, "nested inner"),
        // ---- comments ----
        int("1 + # line comment\n 2", 3),
        int("# leading comment\n5", 5),
        int("1 /* block */ + 2", 3),
        int("/* multi\nline */ 7", 7),
        int("let x = /* inside */ 10 in x", 10),
        // ---- unary operators ----
        boolean("!true", false),
        boolean("!!true", true),
        boolean("!(1 > 2)", true),
        int("~0", -1),
        int("~~5", 5),
        int("-5", -5),
        int("-(-5)", 5),
        int("-(2 + 3)", -5),
        eval_err("!1", Skip, ""),
        eval_err("~true", Skip, ""),
        eval_err("-\"a\"", Skip, ""),
        // ---- arithmetic ----
        int("5 * 3", 15),
        int("15 / 3", 5),
        int("-7 / 2", -3),
        int("15 % 4", 3),
        int("-7 % 3", -1),
        int("5 + 3", 8),
        int("5 - 3", 2),
        row("1 + \"a\"", E(""), E("")),
        // arithmetic associativity / precedence
        int("10 - 2 - 3", 5),
        int("100 / 10 / 5", 2),
        int("7 % 4 * 2", 6),
        int("2 * 3 % 4", 2),
        int("1 + 2 * 3", 7),
        int("(1 + 2) * 3", 9),
        int("10 - 4 / 2", 8),
        int("-2 * 3", -6),
        int("~1 + 1", -1),
        int("2 * -3", -6),
        // ---- shifts ----
        int("1 << 2", 4),
        int("-8 >> 1", -4),
        int("8 >>> 1", 4),
        int("-8 >>> 1", ((-8i64 as u64) >> 1) as i64),
        int("-1 >>> 63", 1),
        int("1 << 2 >> 1", 2),
        int("256 >> 2 >>> 1", 32),
        int("1 << 1 + 1", 4),
        int("16 >>> 1 * 2", 4),
        // ---- comparisons ----
        boolean("1 < 2", true),
        boolean("2 < 1", false),
        boolean("1 <= 1", true),
        boolean("2 <= 1", false),
        boolean("2 > 1", true),
        boolean("1 > 1", false),
        boolean("1 >= 1", true),
        boolean("1 >= 2", false),
        boolean("1>=1", true),
        boolean("1<=0", false),
        boolean(r#""a" < "b""#, true),
        boolean(r#""b" >= "a""#, true),
        boolean("1 << 2 > 3", true),
        boolean("1 + 1 >= 2", true),
        // ---- equality, regex, membership ----
        boolean("1 == 1", true),
        boolean("1 != 1", false),
        boolean(r#""a" == "a""#, true),
        boolean(r#""a" != "b""#, true),
        boolean("true == false", false),
        boolean("1 < 2 == true", true),
        boolean("1 == 1 == true", true),
        boolean("2 > 1 != 1 > 2", true),
        boolean(r#""abc" =~ "^a.c$""#, true),
        boolean(r#""abc" =~ "^b""#, false),
        boolean(r#""abc" !~ "z""#, true),
        boolean(r#""abc" !~ "b""#, false),
        boolean(r#"let s = "x" in s =~ "x""#, true),
        boolean("1 _: [1, 2]", true),
        boolean("3 _: [1, 2]", false),
        boolean(r#""b" _: ["a", "b"]"#, true),
        boolean("1 + 1 _: [2]", true),
        eval_err(r#""abc" =~ "(""#, Skip, ""),
        // ---- structural equality (BEA-11) ----
        boolean("[1, 2] == [1, 2]", true),
        boolean("[1, 2] != [1, 2]", false),
        boolean("[1, 2] == [2, 1]", false),
        boolean("[1, 2] == [1, 2, 3]", false),
        boolean("(1, 2) == (1, 2)", true),
        boolean(r#"(1, "a") != (1, "b")"#, true),
        boolean("[1 + 1] == [2]", true),
        boolean("[[1, 2], [3]] == [[1, 2], [3]]", true),
        boolean("[(1, [2])] == [(1, [1 + 1])]", true),
        boolean("[1, 2] _: [[0], [1, 2]]", true),
        boolean("(1, 2) _: [(3, 4), (1, 2)]", true),
        boolean("[3] _: [[1], [2]]", false),
        row(r#"1 == "a""#, Skip, V(b(false))),
        // ---- bitwise ----
        int("6 & 3", 2),
        int("6 ^ 3", 5),
        int("6 | 3", 7),
        int("6 & 3 ^ 1", 3), // (6 & 3) ^ 1, not 6 & (3 ^ 1) == 2
        int("1 | 6 ^ 3", 5), // 1 | (6 ^ 3), not (1 | 6) ^ 3 == 4
        int("4 | 1 & 2", 4), // 4 | (1 & 2), not (4 | 1) & 2 == 0
        int("1 | 2 | 4", 7),
        int("15 & 7 & 3", 3),
        int("1 ^ 1 ^ 1", 1),
        boolean("(1 & 3) == 1", true),
        row("1 & 3 == 1", E(""), E("")), // == binds tighter: 1 & (3 == 1)
        row("1 | 2 == 3 && true", E(""), E("")),
        boolean("(1 | 2) == 3 && true", true),
        // ---- logical ----
        boolean("true && false", false),
        boolean("true && true", true),
        boolean("false || true", true),
        boolean("false || false", false),
        boolean("true ^^ true", false),
        boolean("true ^^ false", true),
        boolean("true and false", false),
        boolean("false or true", true),
        boolean("true xor false", true),
        boolean("true AND true", true),
        boolean("false Or true", true),
        boolean("true XOR true", false),
        boolean("true || false && false", true), // && tighter than ||
        boolean("false && false || true", true),
        boolean("true ^^ true || true", true), // (t ^^ t) || t; t ^^ (t || t) == false
        boolean("false && true ^^ true", true), // (f && t) ^^ t; f && (t ^^ t) == false
        boolean("true || true ^^ true", true), // t || (t ^^ t)
        boolean("true ^^ true ^^ true", true),
        boolean("1 < 2 && 2 < 3", true),
        row("1 & 1 == 1 || true", E(""), E("")),
        boolean("!false && !false", true),
        eval_err("1 && true", Skip, ""),
        // ---- conditionals ----
        int("true ? 1 : 2", 1),
        int("false ? 1 : 2", 2),
        int("false ? 1 : true ? 2 : 3", 2),
        int("true ? false ? 1 : 2 : 3", 2),
        int("1 > 2 ? 10 : 20", 20),
        int("if true then 1 else 2", 1),
        int("if false then 1 else 2", 2),
        int("if false then 1 else if true then 2 else 3", 2),
        int("if 1 < 2 && true then 1 + 1 else 0", 2),
        int("(if true then 1 else 2) + 10", 11),
        string(r#"if 1 >= 1 then "ge" else "lt""#, "ge"),
        row("if 1 then 2 else 3", Skip, E("")),
        row(r#"if true then 1 else "a""#, E(""), Skip),
        row(r#"true ? 1 : "a""#, E(""), Skip),
        // ---- let bindings ----
        int("let a = 1 in a + 1", 2),
        int("let a = 1; b = 2 in a + b", 3),
        int("let a = 1; b = 2; in a + b", 3),
        int("let x = 10 in (let x = 20 in x)", 20),
        int("let x = 10 in (let x = 20 in x) + x", 30),
        int("let x = 5 in let a = x + 1; b = a * 2 in a + b", 18),
        int("let a = b; b = 1 in a", 1),
        boolean("let c = true in if c then c else false", true),
        int("let c = true in c ? 1 : 2", 1),
        int("let add(x, y) = x + y in add(5, 3)", 8),
        int("let sq(x) = x * x in sq(sq(3))", 81),
        int("let k() = 42 in k()", 42),
        int(
            "let fact(n) = if n == 0 then 1 else n * fact(n - 1) in fact(10)",
            3_628_800,
        ),
        int(
            "let fib(n) = if n < 2 then n else fib(n - 1) + fib(n - 2) in fib(15)",
            610,
        ),
        boolean(
            "let even(n) = if n == 0 then true else odd(n - 1); \
             odd(n) = if n == 0 then false else even(n - 1) in even(10)",
            true,
        ),
        int("let f(x) = x + 1; g(x) = f(x) * 2 in g(3)", 8),
        int("let n = 3; f(x) = x * n in f(4)", 12),
        eval_err("x", Skip, "\"x\" is undefined"),
        eval_err("let a = 1 in b", Skip, "\"b\" is undefined"),
        // ---- recursion limit & cyclic bindings (BEA-10) ----
        eval_err(
            "let f(n) = if n == 0 then 0 else f(n - 1) in f(3000)",
            Skip,
            "recursion limit exceeded",
        ),
        eval_err(
            "let f(n) = f(n + 1) in f(0)",
            Skip,
            "recursion limit exceeded",
        ),
        row(
            "let a = a in a",
            E("cyclic binding: a -> a"),
            E("cyclic binding: a -> a"),
        ),
        row(
            "let a = b; b = a in a",
            E("cyclic binding: a -> b -> a"),
            E("cyclic binding: a -> b -> a"),
        ),
        row(
            "let a = b + 1; b = c; c = a in a",
            E("cyclic binding: a -> b -> c -> a"),
            E("cyclic binding: a -> b -> c -> a"),
        ),
        // ---- overflow and arithmetic errors (BEA-9) ----
        eval_err("9223372036854775807 + 1", TI, "integer overflow in Plus"),
        eval_err("-9223372036854775807 - 2", TI, "integer overflow"),
        eval_err("9223372036854775807 * 2", TI, "integer overflow"),
        eval_err("-9223372036854775807 - 1 / 0", TI, ""),
        eval_err("(-9223372036854775807 - 1) / -1", TI, "integer overflow"),
        eval_err("(-9223372036854775807 - 1) % -1", TI, "integer overflow"),
        eval_err("-(-9223372036854775807 - 1)", TI, "integer overflow"),
        eval_err("1 / 0", TI, ""),
        eval_err("1 % 0", TI, ""),
        eval_err("1 << 64", TI, "Shift amount for ShiftLeft"),
        eval_err("1 >> 64", TI, "Shift amount for ShiftRight"),
        eval_err("1 << -1", TI, "Shift amount for ShiftLeft"),
        eval_err(
            r#"to_integer("9223372036854775807") + 1"#,
            TI,
            "integer overflow in Plus",
        ),
        int("-9223372036854775807 - 1", i64::MIN),
        // shifting bits out is not an overflow error
        int("1 << 63", i64::MIN),
        int("3 << 63", i64::MIN),
        // ---- arrays ----
        row(
            "[1, 2, 3]",
            V(Type::array_of(Type::Integer)),
            V(arr(vec![i(1), i(2), i(3)])),
        ),
        row(
            r#"["a", "b"]"#,
            V(Type::array_of(Type::String)),
            V(arr(vec![s("a"), s("b")])),
        ),
        row("[]", Skip, V(arr(vec![]))),
        // value_of of `[1 + 1, 2 * 2]` returns unevaluated elements (BEA-22,
        // see known_bug_* below); observe it through == and indexing instead.
        boolean("[1 + 1, 2 * 2] == [2, 4]", true),
        int("[1 + 1, 2 * 2][1]", 4),
        row(
            "[[1], [2, 3]]",
            V(Type::array_of(Type::array_of(Type::Integer))),
            V(arr(vec![arr(vec![i(1)]), arr(vec![i(2), i(3)])])),
        ),
        row(r#"[1, "a"]"#, E(""), Skip),
        int("[10, 20, 30][1]", 20),
        int("[10, 20, 30][-1]", 30),
        int("[10, 20, 30][1 + 1]", 30),
        eval_err("[10, 20, 30][3]", Skip, ""),
        int("let arr = [10, 20, 30] in arr[-2]", 20),
        int("let a = [1, 2]; i = 1 in a[i]", 2),
        // ---- tuples ----
        row(
            r#"(1, "a", true)"#,
            V(Type::tuple_of(vec![
                Type::Integer,
                Type::String,
                Type::Boolean,
            ])),
            V(tup(vec![i(1), s("a"), b(true)])),
        ),
        row("(1, 2)", Skip, V(tup(vec![i(1), i(2)]))),
        int("(10, \"hi\").0", 10),
        string("(10, \"hi\").1", "hi"),
        int("(1, (2, 3)).1.0", 2),
        int("let t = (1, 2) in t.1", 2),
        row("(1, 2).2", Skip, E("")),
        int("(1)", 1),
        int("((((1))))", 1),
        // ---- index / access / call chaining ----
        int("[[1, 2], [3]][0][1]", 2),
        string(r#"[(1, "a")][0].1"#, "a"),
        int("([1, 2], 3).0[1]", 2),
        string(r#"split("a,b,c", ",")[1]"#, "b"),
        int(r#"split("a,b,c", ",")[1 + 1] == "c" ? 1 : 0"#, 1),
        string("to_string(1 + 1)", "2"),
        int(r#"to_integer("41") + 1"#, 42),
        string(r#"strcat(split("a,b", ","))"#, "ab"),
        eval_err("1(2)", Skip, ""),
        eval_err("nope(1)", Skip, "\"nope\" is undefined"),
        // builtins called with too few arguments (found by fuzzing; used to panic)
        row("split( 2)", E("missing argument"), E("missing argument")),
        row(
            r#"split("a")"#,
            E("missing argument"),
            E("missing argument"),
        ),
        row("map([1])", E("missing argument"), E("missing argument")),
    ]
}

fn check<T: Debug + PartialEq>(
    phase: &str,
    src: &str,
    got: Result<T>,
    want: &Expect<T>,
) -> Option<String> {
    match (want, got) {
        (Skip, _) => None,
        (V(w), Ok(g)) if &g == w => None,
        (V(w), Ok(g)) => Some(format!("{phase} of `{src}`: expected {w:?}, got {g:?}")),
        (V(w), Err(e)) => Some(format!(
            "{phase} of `{src}`: expected {w:?}, got error: {e:#}"
        )),
        (E(needle), Err(e)) => {
            let msg = format!("{e:#}");
            (!msg.contains(needle))
                .then(|| format!("{phase} of `{src}`: error `{msg}` does not contain `{needle}`"))
        }
        (E(needle), Ok(g)) => Some(format!(
            "{phase} of `{src}`: expected error containing `{needle}`, got {g:?}"
        )),
    }
}

/// Runs a single source through parse + type_of + value_of.
async fn run(src: &str) -> (Result<Type>, Result<Value>) {
    let parsed = match parse(src) {
        Ok(v) => v,
        Err(e) => {
            let msg = e.to_string();
            return (Err(anyhow!("{msg}")), Err(anyhow!("{msg}")));
        }
    };
    let ty = parsed.real_type_of(ScriptContext::default().into()).await;
    let val = parsed.real_value_of(ScriptContext::default().into()).await;
    (ty, val)
}

#[tokio::test]
async fn e2e_table() {
    let rows = rows();
    let mut failures = Vec::new();
    for r in &rows {
        if parse(r.src).is_err() {
            failures.push(format!(
                "`{}` failed to parse: {}",
                r.src,
                parse(r.src).err().unwrap()
            ));
            continue;
        }
        let (ty, val) = run(r.src).await;
        failures.extend(check("type_of", r.src, ty, &r.ty));
        failures.extend(check("value_of", r.src, val, &r.val));
    }
    assert!(
        failures.is_empty(),
        "{} of {} e2e rows failed:\n{}",
        failures.len(),
        rows.len(),
        failures.join("\n")
    );
}

/// Malformed input must be rejected by the parser (and must not panic).
#[test]
fn e2e_syntax_errors() {
    let bad = [
        "",
        "1 +",
        "* 2",
        "(1",
        "1)",
        "[1, 2",
        "[1,, 2]",
        "(1,, 2)",
        "1 2",
        "let a = 1 in",
        "let a = 1",
        "let = 1 in 2",
        "let if = 1 in if",
        "let true = 1 in 2",
        "let a(1) = 1 in a(1)",
        "if true then 1",
        "if true 1 else 2",
        "true ? 1",
        "true ? 1 :",
        "\"unterminated",
        "`unterminated",
        "`${1 +}`",
        "`${`",
        "/* unterminated comment",
        "\"bad \\u{110000}\"",
        "\"bad \\q escape\"",
        "0x",
        "0b2",
        "99999999999999999999",
        "1 <=> 2",
        "a.",
        "f(1,",
        "[1][",
        "@",
    ];
    let mut unexpected = Vec::new();
    for src in bad {
        if let Ok(v) = parse(src) {
            unexpected.push(format!("`{src}` parsed as {v:?}"));
        }
    }
    assert!(
        unexpected.is_empty(),
        "malformed input accepted:\n{}",
        unexpected.join("\n")
    );
}

/// Parsing is linear (BEA-15): the previous nom parser was exponential in
/// `(`/`[` nesting (depth 14 took ~1.5s in debug, ~x6 per level when
/// unclosed). Depth 200 of every bracket kind, closed or not, must finish
/// well under 100ms in a debug build. Long operator chains are rejected
/// quickly too (tree depth limit, `parser::MAX_AST_DEPTH`).
#[test]
fn e2e_parser_nesting_perf_guard() {
    const DEPTH: usize = 200;
    let closed = [
        format!("{}1{}", "(".repeat(DEPTH), ")".repeat(DEPTH)),
        format!("{}1{}", "[".repeat(DEPTH), "]".repeat(DEPTH)),
        format!("{}1{}", "([".repeat(DEPTH / 2), "])".repeat(DEPTH / 2)),
        format!("{}1{}", "f(".repeat(DEPTH), ")".repeat(DEPTH)),
        // each template adds two tree levels (MAX_AST_DEPTH is 320)
        format!("{}1{}", "`${".repeat(DEPTH / 2), "}`".repeat(DEPTH / 2)),
    ];
    let unclosed = [
        "(".repeat(DEPTH),
        "[".repeat(DEPTH),
        format!("{}x", "([".repeat(DEPTH / 2)),
        format!("{}if)", "(".repeat(DEPTH)),
        format!("{}1", "`${".repeat(DEPTH)),
    ];
    let timed = |src: &str| {
        let start = Instant::now();
        let r = parse(src);
        let took = start.elapsed();
        assert!(
            took < Duration::from_millis(100),
            "parsing `{}...` took {took:?} (nesting depth {DEPTH})",
            &src[..10]
        );
        r
    };
    for src in &closed {
        timed(src).unwrap_or_else(|e| panic!("`{}...` failed to parse: {e}", &src[..10]));
    }
    for src in &unclosed {
        assert!(timed(src).is_err(), "`{}...` parsed", &src[..10]);
    }
    let chain = format!("1{}", " + 1".repeat(100_000));
    assert!(timed(&chain).is_err(), "100k-term chain parsed");
}

/// BEA-15 regression, found by fuzzing: unclosed `(` made the nom parser
/// re-try every alternative at every level (depth 7 ~50s, 8 ~2min in debug).
#[test]
fn e2e_parser_unbalanced_nesting_is_fast() {
    for src in ["((((((x)", "((((((if)", "(((((i((((if)f)))"] {
        let start = Instant::now();
        assert!(parse(src).is_err());
        let took = start.elapsed();
        assert!(
            took < Duration::from_millis(100),
            "parsing `{src}` took {took:?}"
        );
    }
}

/// Error messages carry line:column, what was expected and what was found;
/// unterminated constructs point at their opening position.
#[test]
fn e2e_syntax_error_messages() {
    let cases = [
        (
            "(1 + )",
            "SyntaxError at 1:6: expected expression, found ')'",
        ),
        (
            "1 2",
            "SyntaxError at 1:3: expected operator or end of input, found '2'",
        ),
        (
            "[1, 2 3]",
            "SyntaxError at 1:7: expected ',' or ']', found '3'",
        ),
        (
            "if a then b",
            "SyntaxError at 1:12: expected 'else', found end of input",
        ),
        (
            "x +\n  * 2",
            "SyntaxError at 2:3: expected expression, found '*'",
        ),
        (
            "1 + (2 * (3",
            "SyntaxError at 1:10: unclosed '(': expected ',' or ')', found end of input",
        ),
        (
            "f(a, b",
            "SyntaxError at 1:2: unclosed '(': expected ',' or ')', found end of input",
        ),
        ("  \"abc", "SyntaxError at 1:3: unterminated string literal"),
        (
            "`a ${x",
            "SyntaxError at 1:4: unclosed '${': expected '}', found end of input",
        ),
        ("`abc", "SyntaxError at 1:1: unterminated template literal"),
        ("1 /* x", "SyntaxError at 1:3: unterminated comment"),
        (
            "\"\\q\"",
            "SyntaxError at 1:2: invalid escape sequence '\\q'",
        ),
        (
            "let x in y",
            "SyntaxError at 1:5: expected assignment or 'in', found 'x'",
        ),
        (
            "a + then",
            "SyntaxError at 1:5: expected expression, found keyword 'then'",
        ),
        (
            "99999999999999999999",
            "SyntaxError at 1:1: integer literal '99999999999999999999' out of range",
        ),
    ];
    let mut wrong = Vec::new();
    for (src, want) in cases {
        match parse(src) {
            Ok(v) => wrong.push(format!("`{src}` parsed as {v:?}")),
            Err(e) if e.to_string() != want => {
                wrong.push(format!("`{src}`: got `{e}`, want `{want}`"))
            }
            Err(_) => {}
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Regenerates the fuzz seed corpus (`milu/fuzz/seeds/`) from the e2e
/// sources. Run with `cargo test -p milu --test e2e dump_fuzz_seeds -- --ignored`.
#[test]
#[ignore = "generator, not a test"]
fn dump_fuzz_seeds() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds");
    fs::create_dir_all(&dir).unwrap();
    for (n, r) in rows().iter().enumerate() {
        fs::write(dir.join(format!("e2e_{n:03}.milu")), r.src).unwrap();
    }
}

// ---------------------------------------------------------------------------
// Known bugs, tracked but out of scope for BEA-12. Un-ignore when fixed.
// ---------------------------------------------------------------------------

async fn assert_value(src: &str, want: Value) {
    let (_, val) = run(src).await;
    match val {
        Ok(v) => assert_eq!(v, want, "value_of `{src}`"),
        Err(e) => panic!("value_of `{src}` failed: {e:#}"),
    }
}

#[tokio::test]
#[ignore = "BEA-20: template interpolation of non-string values"]
async fn known_bug_template_integer_interpolation() {
    assert_value("`x${1+1}`", s("x2")).await;
}

#[tokio::test]
#[ignore = "BEA-20: template interpolation of non-string values"]
async fn known_bug_template_boolean_interpolation() {
    assert_value("`ok=${1 < 2}`", s("ok=true")).await;
}

#[tokio::test]
#[ignore = "BEA-19: closures / higher-order calls"]
async fn known_bug_closure_call_chain() {
    assert_value("let f(x) = let g(y) = x + y in g in f(1)(2)", i(3)).await;
}

#[tokio::test]
#[ignore = "BEA-22: lazy array literal in UDF body"]
async fn known_bug_lazy_array_literal_in_udf() {
    assert_value(
        "let f(n) = if n == 0 then [0] else [f(n-1)[0]] in f(2)",
        arr(vec![i(0)]),
    )
    .await;
}

#[tokio::test]
#[ignore = "BEA-22: lazy array literal in UDF body"]
async fn known_bug_array_literal_value_not_forced() {
    // Top-level array literal elements come back as unevaluated OpCalls.
    assert_value("[1 + 1, 2 * 2]", arr(vec![i(2), i(4)])).await;
}

#[tokio::test]
#[ignore = "BEA-22: lazy array literal in UDF body"]
async fn known_bug_index_into_udf_returned_array() {
    // value_of: "x" is undefined; type_of: call result is not Indexable.
    assert_value("let f(x) = [x, x + 1] in f(1)[1] + f(10)[0]", i(12)).await;
}

#[tokio::test]
#[ignore = "BEA-22: lazy array literal in UDF body"]
async fn known_bug_access_into_udf_returned_tuple() {
    assert_value("let pair(x) = (x, [x, x * 2]) in pair(3).1[1]", i(6)).await;
}
