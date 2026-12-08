use std::thread;
use std::time::{Duration, Instant};

use crate::parser::ast::{AccessKey, BinOp, Binding, Expr, ExprKind, Span, UnOp};
use crate::parser::{MAX_DEPTH, parse};
use crate::script::{Env, Value, compile};

fn e(kind: ExprKind) -> Expr {
    Expr::new(kind, Span::default())
}

macro_rules! id {
    ($s:expr) => {
        e(ExprKind::Ident($s.to_string()))
    };
}
macro_rules! str {
    ($s:expr) => {
        e(ExprKind::String($s.to_string()))
    };
}
macro_rules! int {
    ($s:expr) => {
        e(ExprKind::Integer($s))
    };
}
macro_rules! bool {
    ($s:expr) => {
        e(ExprKind::Boolean($s))
    };
}
macro_rules! array { ($($x:expr),* $(,)?) => { e(ExprKind::Array(vec![$($x),*])) }; }
macro_rules! tuple { ($($x:expr),* $(,)?) => { e(ExprKind::Tuple(vec![$($x),*])) }; }
macro_rules! template { ($($x:expr),* $(,)?) => { e(ExprKind::Template(vec![$($x),*])) }; }
macro_rules! unary {
    ($op:ident, $a:expr) => {
        e(ExprKind::Unary(UnOp::$op, Box::new($a)))
    };
}
macro_rules! not {
    ($a:expr) => {
        unary!(Not, $a)
    };
}
macro_rules! bit_not {
    ($a:expr) => {
        unary!(BitNot, $a)
    };
}
macro_rules! neg {
    ($a:expr) => {
        unary!(Neg, $a)
    };
}
macro_rules! bin {
    ($op:ident, $a:expr, $b:expr $(,)?) => {
        e(ExprKind::Binary(BinOp::$op, Box::new($a), Box::new($b)))
    };
}
macro_rules! chain {
    ($op:ident, $($x:expr),+ $(,)?) => {
        e(ExprKind::Chain(BinOp::$op, vec![$($x),+]))
    };
}
macro_rules! and { ($($x:expr),+) => { chain!(And, $($x),+) }; }
macro_rules! or { ($($x:expr),+) => { chain!(Or, $($x),+) }; }
macro_rules! band { ($($x:expr),+) => { chain!(BitAnd, $($x),+) }; }
macro_rules! bor { ($($x:expr),+) => { chain!(BitOr, $($x),+) }; }
macro_rules! bxor { ($($x:expr),+) => { chain!(BitXor, $($x),+) }; }
macro_rules! plus { ($($x:expr),+) => { chain!(Plus, $($x),+) }; }
macro_rules! mul { ($($x:expr),+) => { chain!(Mul, $($x),+) }; }
macro_rules! minus {
    ($a:expr, $b:expr) => {
        bin!(Minus, $a, $b)
    };
}
macro_rules! div {
    ($a:expr, $b:expr) => {
        bin!(Div, $a, $b)
    };
}
macro_rules! equal {
    ($a:expr, $b:expr) => {
        bin!(Eq, $a, $b)
    };
}
macro_rules! member_of {
    ($a:expr, $b:expr) => {
        bin!(MemberOf, $a, $b)
    };
}
macro_rules! call {
    ($f:expr $(, $x:expr)* $(,)?) => {
        e(ExprKind::Call(Box::new($f), vec![$($x),*]))
    };
}
macro_rules! index {
    ($a:expr, $i:expr) => {
        e(ExprKind::Index(Box::new($a), Box::new($i)))
    };
}
macro_rules! access {
    ($a:expr, $n:literal) => {
        e(ExprKind::Access(
            Box::new($a),
            AccessKey::Name($n.to_string()),
        ))
    };
}
macro_rules! access_idx {
    ($a:expr, $n:expr) => {
        e(ExprKind::Access(Box::new($a), AccessKey::Index($n)))
    };
}
macro_rules! branch {
    ($c:expr, $a:expr, $b:expr) => {
        e(ExprKind::If(Box::new($c), Box::new($a), Box::new($b)))
    };
}

fn bind(name: &str, value: Expr) -> Binding {
    Binding {
        name: name.to_string(),
        params: None,
        value,
        span: Span::default(),
    }
}

fn func(name: &str, params: &[&str], value: Expr) -> Binding {
    Binding {
        name: name.to_string(),
        params: Some(params.iter().map(|p| p.to_string()).collect()),
        value,
        span: Span::default(),
    }
}

fn scope(bindings: Vec<Binding>, body: Expr) -> Expr {
    e(ExprKind::Let(bindings, Box::new(body)))
}

#[inline]
fn assert_ast(input: &str, value: Expr) {
    let output = parse(input);
    println!("input={}\noutput={:?}", input, output);
    assert_eq!(output.unwrap(), value);
}

#[test]
fn simple_op() {
    let input = "x+1";
    let value = plus!(id!("x"), int!(1));
    assert_ast(input, value);
}

#[test]
fn root_is_value() {
    let input = "x";
    let value = id!("x");
    assert_ast(input, value);
    let input = "\r\n\t x \r\n\t ";
    let value = id!("x");
    assert_ast(input, value);
    let input = " ( ( ( ( x ) ) ) ) ";
    let value = id!("x");
    assert_ast(input, value);
}

#[test]
fn opreator_priority() {
    let input = "1 && ( 2 ) || 3 == 4";
    let value = or!(and!(int!(1), int!(2)), equal!(int!(3), int!(4)));
    assert_ast(input, value);
    let input = "1 ^ 4 & ( 2 | 3 )";
    let value = { bxor!(int!(1), band!(int!(4), bor!(int!(2), int!(3)))) };
    assert_ast(input, value);
}

#[test]
fn op_8() {
    let input = "a(b).c[d]";
    let value = index!(access!(call!(id!("a"), id!("b")), "c"), id!("d"));
    assert_ast(input, value);
}

#[test]
fn op_7() {
    let input = " ! ! ( ~ true ) ";
    let value = not!(not!(bit_not!(bool!(true))));
    assert_ast(input, value);
}

#[test]
fn op_6() {
    let input = "1 * 1 / -2";
    let value = div!(mul!(int!(1), int!(1)), neg!(int!(2)));
    assert_ast(input, value);
}

#[test]
fn op_5() {
    let input = "1+1-2";
    let value = minus!(plus!(int!(1), int!(1)), int!(2));
    assert_ast(input, value);
}

#[test]
fn template_string() {
    let input = "`a=${1+1}`";
    let value = template!(str!("a="), plus!(int!(1), int!(1)));
    assert_ast(input, value);
    let input = r#"`a=\${a}`"#;
    let value = template!(str!("a="), str!("$"), str!("{a}"));
    assert_ast(input, value);
    let input = "`a=${`x=${x}`}`";
    let value = template!(str!("a="), template!(str!("x="), id!("x")));
    assert_ast(input, value);
}

#[test]
fn tuple_array() {
    let input = "[ ( ) , ( ( 1 ) , ) , ( 1 , 2 ) , ( 1 , 2 , ) ]";
    let value = array!(
        tuple!(),
        tuple!(int!(1)),
        tuple!(int!(1), int!(2)),
        tuple!(int!(1), int!(2))
    );
    assert_ast(input, value);
}

#[test]
fn test_branch_rules() {
    // Renamed from fn branch()
    let input = "if a then b else if c then d else e";
    let value = branch!(id!("a"), id!("b"), branch!(id!("c"), id!("d"), id!("e")));
    assert_ast(input, value);
    let input = "if if a then b else c then d else e";
    let value = branch!(branch!(id!("a"), id!("b"), id!("c")), id!("d"), id!("e"));
    assert_ast(input, value);
    let input = "(a ? b : c) ? d : e";
    let value = branch!(branch!(id!("a"), id!("b"), id!("c")), id!("d"), id!("e"));
    assert_ast(input, value);
}

#[test]
fn test_scope_rules() {
    // Renamed from fn scope()
    let value = scope(
        vec![bind("a", int!(1)), bind("b", int!(2))],
        plus!(id!("a"), id!("b")),
    );
    let input = "let a=1;b=2 in a+b";
    assert_ast(input, value.clone());
    let input = "let a=1;b=2; in a+b";
    assert_ast(input, value);
}

#[test]
fn comments() {
    let input = "if #comments\r\n a /* \r\n /* */then/**/b else c";
    let value = branch!(id!("a"), id!("b"), id!("c"));
    assert_ast(input, value);
    let input = r#" [
            " #not a comment ",
            " /* also not a comment " , " */"
        ]"#;
    let value = array!(
        str!(" #not a comment "),
        str!(" /* also not a comment "),
        str!(" */")
    );
    assert_ast(input, value);
}

#[test]
fn complex() {
    let input = " 1 _: [ \"test\" , 0x1 , 0b10 , 0o3 , false , if xyz == 1 then 2 else 3] ";
    let value = {
        member_of!(
            int!(1),
            array!(
                str!("test"),
                int!(1),
                int!(2),
                int!(3),
                bool!(false),
                branch!(equal!(id!("xyz"), int!(1)), int!(2), int!(3))
            )
        )
    };
    assert_ast(input, value);
}

#[test]
fn parse_simple_function_definition() {
    let input = "let f(a) = a + 1 in f(5)";
    let expected = scope(
        vec![func("f", &["a"], plus!(id!("a"), int!(1)))],
        call!(id!("f"), int!(5)),
    );
    assert_ast(input, expected);
}

#[test]
fn parse_function_definition_multiple_args() {
    let input = "let add(x, y) = x + y in add(3, 4)";
    let expected = scope(
        vec![func("add", &["x", "y"], plus!(id!("x"), id!("y")))],
        call!(id!("add"), int!(3), int!(4)),
    );
    assert_ast(input, expected);
}

#[test]
fn parse_function_definition_no_args() {
    let input = "let get_num() = 42 in get_num()";
    let expected = scope(vec![func("get_num", &[], int!(42))], call!(id!("get_num")));
    assert_ast(input, expected);
}

#[test]
fn parse_function_definition_mixed_with_vars() {
    let input = "let a = 1; f(b) = b + a; c = 2 in f(c)";
    let expected = scope(
        vec![
            bind("a", int!(1)),
            func("f", &["b"], plus!(id!("b"), id!("a"))),
            bind("c", int!(2)),
        ],
        call!(id!("f"), id!("c")),
    );
    assert_ast(input, expected);
}

#[test]
fn assignment_outside_let_is_a_syntax_error() {
    for (input, at, head) in [
        ("x = 1", "1:1", "x"),
        ("a = 1; b = 2", "1:1", "a"),
        ("f(a) = a + 1", "1:1", "f(a)"),
        ("f() = 1", "1:1", "f()"),
        ("g(a,b)=a", "1:1", "g(a, b)"),
        ("(a = 1)", "1:2", "a"),
        ("[1, x = ~y]", "1:5", "x"),
        ("let a = 1 in b = a", "1:14", "b"),
        ("c ? x = 1 : 2", "1:5", "x"),
        ("`${ y = 2 }`", "1:5", "y"),
        ("if c then\n  z = 3 else 1", "2:3", "z"),
    ] {
        let e = parse(input).expect_err(input).to_string();
        let want = format!(
            "SyntaxError at {at}: unexpected assignment `{head} = ...`: bindings are only \
             allowed between `let` and `in`, as in `let {head} = ... in ...`"
        );
        assert_eq!(e, want, "{input:?}");
    }
    // Not assignments.
    assert_ast("x =~ y", bin!(Like, id!("x"), id!("y")));
    assert_ast("x == y", bin!(Eq, id!("x"), id!("y")));
    assert_ast("f(a) == 1", bin!(Eq, call!(id!("f"), id!("a")), int!(1)));
    assert_ast("f(1) == 1", bin!(Eq, call!(id!("f"), int!(1)), int!(1)));
    assert!(compile("let x = 1 in x", &Env::new()).is_ok());
}

#[test]
fn test_unmatched_parentheses() {
    assert!(parse("(1 + 2").is_err());
    assert!(parse("1 + 2)").is_err());
    assert!(parse("((1 + 2").is_err());
}

#[test]
fn test_incomplete_expressions() {
    assert!(parse("let a = ;").is_err());
    assert!(parse("1 +").is_err());
    assert!(parse("a ==").is_err());
}

#[test]
fn test_invalid_operator_usage() {
    assert!(parse("1 + * 2").is_err());
    assert!(parse("1 ** 2").is_err());
    assert!(parse("/ 2").is_err());
}

#[test]
fn test_malformed_integer_literals() {
    assert!(parse("0xZ").is_err());
    assert!(parse("0b3").is_err());
    assert!(parse("0o9").is_err());
    assert!(parse("1_").is_err());
}

#[test]
fn test_errors_in_let_bindings() {
    assert!(parse("let a in expr").is_err());
    assert!(parse("let = 1 in expr").is_err());
    assert!(parse("let a = 1 expr").is_err());
    assert!(parse("leta = 1 in expr").is_err());
}

#[test]
fn test_errors_in_function_definitions() {
    assert!(parse("let f() = ; in f()").is_err());
    assert!(parse("let f(a b) = a+b in f(1,2)").is_err());
    assert!(parse("let f(a,) = a in f(1)").is_err());
    assert!(parse("f(a) = ").is_err());
}

#[test]
fn test_integer_formats() {
    assert_ast("0b1010", int!(10));
    assert_ast("0o12", int!(10));
    assert_ast("0xCafe", int!(51966));
    assert_ast("0b1_010", int!(10));
    assert_ast("0o1_2", int!(10));
    assert_ast("0xCa_fe", int!(51966));
    assert_ast("1_000_000", int!(1000000));
}

#[test]
fn test_empty_array() {
    assert_ast("[]", array!());
}

#[test]
fn test_array_with_trailing_comma() {
    assert_ast("[1,]", array!(int!(1)));
    assert_ast("[1,2,]", array!(int!(1), int!(2)));
}

#[test]
fn test_tuple_with_trailing_comma() {
    assert_ast("(1,2,)", tuple!(int!(1), int!(2)));
}

#[test]
fn test_comment_at_end_of_input() {
    assert_ast("1 + 1 # This is a comment", plus!(int!(1), int!(1)));
    assert_ast("1 + 1 /* block comment */", plus!(int!(1), int!(1)));
}

#[test]
fn test_comment_eof_after_spaces() {
    assert_ast("1 + 1   # comment", plus!(int!(1), int!(1)));
    assert_ast("1 /* comment */ ", int!(1));
}

#[test]
fn test_comments_interspersed() {
    assert_ast(
        "1 # comment\n + # another comment\n 2",
        plus!(int!(1), int!(2)),
    );
    assert_ast("1 /* block1 */ + /* block2 */ 2", plus!(int!(1), int!(2)));
    assert_ast(
        "let a = 1; # comment for a\n /* block comment */ b = 2; # comment for b\n in a + b",
        scope(
            vec![bind("a", int!(1)), bind("b", int!(2))],
            plus!(id!("a"), id!("b")),
        ),
    );
    assert_ast(
        "1 + /* comment before op */ - /* comment after op */ 2",
        plus!(int!(1), neg!(int!(2))),
    );
}

#[test]
fn test_empty_input_with_comment() {
    assert!(parse("# just a comment").is_err());
    assert!(parse("/* block comment */").is_err());
    assert!(parse("   # comment   ").is_err());
}

#[test]
fn test_semicolon_termination() {
    assert_ast("1+2;;", plus!(int!(1), int!(2)));
    assert_ast("1+2 ;;", plus!(int!(1), int!(2)));
    assert_ast("let a=1 in a;;", scope(vec![bind("a", int!(1))], id!("a")));
}

// ---------------------------------------------------------------------------
// End-to-end tests: source -> parse -> evaluate (BEA-7, BEA-8)
// ---------------------------------------------------------------------------

async fn eval(input: &str) -> Value {
    let program =
        compile(input, &Env::new()).unwrap_or_else(|e| panic!("compile error for {input:?}: {e}"));
    program
        .eval(&[])
        .await
        .unwrap_or_else(|e| panic!("eval error for {input:?}: {e:?}"))
}

async fn assert_eval(input: &str, expected: Value) {
    assert_eq!(eval(input).await, expected, "input: {input:?}");
}

fn assert_parse_err(input: &str) {
    let res = parse(input);
    assert!(
        res.is_err(),
        "expected syntax error for {input:?}, got {res:?}"
    );
}

#[test]
fn comparison_and_shift_operators_ast() {
    let (a, b) = (id!("a"), id!("b"));
    assert_ast("a < b", bin!(Lt, a.clone(), b.clone()));
    assert_ast("a <= b", bin!(Le, a.clone(), b.clone()));
    assert_ast("a > b", bin!(Gt, a.clone(), b.clone()));
    assert_ast("a >= b", bin!(Ge, a.clone(), b.clone()));
    assert_ast("a << b", bin!(Shl, a.clone(), b.clone()));
    assert_ast("a >> b", bin!(Shr, a.clone(), b.clone()));
    assert_ast("a >>> b", bin!(Shru, a.clone(), b.clone()));
    // no whitespace
    assert_ast("a>=b", bin!(Ge, a.clone(), b.clone()));
    assert_ast("a<=b", bin!(Le, a.clone(), b.clone()));
    assert_ast("a>>>b", bin!(Shru, a, b));
}

#[tokio::test]
async fn comparison_operators_eval() {
    assert_eval("3 >= 2", Value::Boolean(true)).await;
    assert_eval("2 >= 2", Value::Boolean(true)).await;
    assert_eval("1 >= 2", Value::Boolean(false)).await;
    assert_eval("3 <= 2", Value::Boolean(false)).await;
    assert_eval("2 <= 2", Value::Boolean(true)).await;
    assert_eval("1 <= 2", Value::Boolean(true)).await;
    assert_eval("3 > 2", Value::Boolean(true)).await;
    assert_eval("2 > 2", Value::Boolean(false)).await;
    assert_eval("3 < 2", Value::Boolean(false)).await;
    assert_eval("1 < 2", Value::Boolean(true)).await;
    assert_eval("3>=-2", Value::Boolean(true)).await;
    // precedence: arithmetic and shifts bind tighter than comparisons
    assert_eval("1 + 1 >= 2", Value::Boolean(true)).await;
    assert_eval("1 << 2 >= 4", Value::Boolean(true)).await;
    assert_eval("1 < 2 == true", Value::Boolean(true)).await;
}

#[tokio::test]
async fn shift_operators_eval() {
    assert_eval("1 << 4", Value::Integer(16)).await;
    assert_eval("256 >> 4", Value::Integer(16)).await;
    assert_eval("-8 >> 1", Value::Integer(-4)).await;
    assert_eval("-8 >>> 1", Value::Integer(((-8i64 as u64) >> 1) as i64)).await;
    assert_eval("16 >>> 2", Value::Integer(4)).await;
}

#[test]
fn malformed_comparison_operators() {
    assert_parse_err("1 > = 2");
    assert_parse_err("1 < = 2");
    assert_parse_err("1 >>>= 2");
    assert_parse_err("1 >>>> 2");
    assert_parse_err("1 =< 2");
    assert_parse_err("1 => 2");
}

#[tokio::test]
async fn bitwise_vs_logical_operators_eval() {
    assert_eval("6 & 3", Value::Integer(2)).await;
    assert_eval("6 | 3", Value::Integer(7)).await;
    assert_eval("6 ^ 3", Value::Integer(5)).await;
    assert_eval("true && false", Value::Boolean(false)).await;
    assert_eval("true || false", Value::Boolean(true)).await;
    assert_eval("true ^^ false", Value::Boolean(true)).await;
    assert_eval("true ^^ true", Value::Boolean(false)).await;
    assert_eval("true xor false", Value::Boolean(true)).await;
    assert_eval("true and false", Value::Boolean(false)).await;
    assert_eval("false or true", Value::Boolean(true)).await;
    // bitwise binds tighter than logical
    assert_eval("6 & 3 | 8", Value::Integer(10)).await;
    assert_eval("(6 & 3) == 2 && true", Value::Boolean(true)).await;
}

#[test]
fn logical_xor_precedence_ast() {
    // `^^` sits between `&&` (tighter) and `||` (looser)
    assert_ast(
        "a || b ^^ c && d",
        or!(id!("a"), chain!(Xor, id!("b"), and!(id!("c"), id!("d")))),
    );
    assert_ast("a xor b", chain!(Xor, id!("a"), id!("b")));
}

#[tokio::test]
async fn logical_xor_precedence_eval() {
    // or(true, xor(true, true)) == true; (true || true) ^^ true would be false
    assert_eval("true || true ^^ true", Value::Boolean(true)).await;
    // xor(true, and(true, false)) == true; (true ^^ true) && false would be false
    assert_eval("true ^^ true && false", Value::Boolean(true)).await;
}

#[test]
fn malformed_logical_operators() {
    assert_parse_err("true ^^^ false");
    assert_parse_err("true &&& false");
    assert_parse_err("true ||| false");
}

#[tokio::test]
async fn operator_words_are_case_insensitive() {
    assert_eval("true AND false", Value::Boolean(false)).await;
    assert_eval("false Or true", Value::Boolean(true)).await;
    assert_eval("true XOR true", Value::Boolean(false)).await;
}

#[tokio::test]
async fn assignment_eq_does_not_eat_comparison_ops() {
    assert_eval("let x = 1 in x == 1", Value::Boolean(true)).await;
    assert_eval(r#"let s = "abc" in s =~ "b""#, Value::Boolean(true)).await;
    assert_eval(r#"let s = "abc" in s !~ "b""#, Value::Boolean(false)).await;
}

#[test]
fn identifiers_starting_with_keywords_ast() {
    for name in [
        "true_flag",
        "true_x",
        "false_y",
        "iffy",
        "letter",
        "index",
        "order",
        "android",
        "then_x",
        "inside",
        "elsewhere",
        "xored",
        "truex",
        "if_",
        "in_",
    ] {
        assert_ast(name, id!(name));
    }
}

#[tokio::test]
async fn identifiers_starting_with_keywords_eval() {
    assert_eval("let true_x = 1 in true_x", Value::Integer(1)).await;
    assert_eval("let true_flag = false in true_flag", Value::Boolean(false)).await;
    assert_eval("let false_y = 2 in false_y", Value::Integer(2)).await;
    assert_eval(
        "let iffy = 1; letter = 2; index = 3; order = 4; android = 5; \
         then_x = 6; inside = 7; elsewhere = 8; xored = 9 in \
         iffy + letter + index + order + android + then_x + inside + elsewhere + xored",
        Value::Integer(45),
    )
    .await;
    // keyword-prefixed identifiers on the right of operator words
    assert_eval(
        "let a = true; android = false in a and android",
        Value::Boolean(false),
    )
    .await;
    assert_eval(
        "let a = false; order = true in a or order",
        Value::Boolean(true),
    )
    .await;
    assert_eval(
        "let a = true; xored = true in a xor xored",
        Value::Boolean(false),
    )
    .await;
    // and in the branches of if/then/else. (The condition is a comparison
    // rather than a bare let-bound identifier: `If` currently fails to cast a
    // bare let-bound identifier to bool at eval time, an interpreter issue
    // unrelated to parsing.)
    assert_eval(
        "let iffy = 1; then_x = 1; elsewhere = 2 in if iffy == 1 then then_x else elsewhere",
        Value::Integer(1),
    )
    .await;
}

#[tokio::test]
async fn keywords_without_whitespace_around_punctuation() {
    assert_eval("if(true)then(1)else(2)", Value::Integer(1)).await;
    assert_eval("let/* c */a = 1 in(a)", Value::Integer(1)).await;
    assert_eval("if true then 1 else 2", Value::Integer(1)).await;
    assert_eval("!true", Value::Boolean(false)).await;
    assert_eval("true", Value::Boolean(true)).await;
    assert_eval("false", Value::Boolean(false)).await;
}

#[test]
fn keywords_require_word_boundary() {
    // operator words glued to an identifier are not operators
    assert_parse_err("a andy b");
    assert_parse_err("a andy");
    assert_parse_err("a ory");
    assert_parse_err("a xory");
    // `if`/`then`/`else`/`in` glued to the next token are not keywords
    assert_parse_err("ifx then 1 else 2");
    assert_parse_err("if x thenx else 2");
    assert_parse_err("if x then 1 elsex");
    assert_parse_err("let a = 1 ina");
    assert_parse_err("leta = 1 in a");
}

#[test]
fn reserved_words_are_not_identifiers() {
    assert_parse_err("let in = 1 in in");
    assert_parse_err("let if = 1 in if");
    assert_parse_err("let then = 1 in then");
    assert_parse_err("let else = 1 in else");
    assert_parse_err("let let = 1 in let");
    assert_parse_err("let true = 1 in true");
    assert_parse_err("let false = 1 in 1");
    assert_parse_err("let and = 1 in 1");
    assert_parse_err("let AND = 1 in 1");
    assert_parse_err("let or = 1 in 1");
    assert_parse_err("let xor = 1 in 1");
    assert_parse_err("let f(in) = 1 in f(1)");
    assert_parse_err("in");
    assert_parse_err("then");
    // `true`/`false` remain boolean literals
    assert_ast("true", bool!(true));
    assert_ast("false", bool!(false));
}

#[test]
fn member_access_allows_reserved_words() {
    assert_ast("x.in", access!(id!("x"), "in"));
    assert_ast("x.true_x", access!(id!("x"), "true_x"));
}

// ---- string literals (ported from the nom parser's string.rs tests) ----

#[test]
fn string_escapes() {
    assert_ast(r#""abc""#, str!("abc"));
    assert_ast(r#""""#, str!(""));
    assert_ast(
        r#""tab:\tafter tab, newline:\nnew line, quote: \", emoji: \u{1F602}, escaped whitespace: \    abc""#,
        str!("tab:\tafter tab, newline:\nnew line, quote: \", emoji: 😂, escaped whitespace: abc"),
    );
    assert_ast(
        r#""\b\f\n\r\t\"\\\/\u{0041}""#,
        str!("\u{08}\u{0C}\n\r\t\"\\/A"),
    );
    assert_ast("\"a\\   b\\ \t\nc\"", str!("abc"));
    assert_ast("\"line\nbreak é\"", str!("line\nbreak é"));
}

#[test]
fn string_errors() {
    for src in [
        "\"abc",
        r#""\u{FFFFFFF}""#,
        r#""\u{}""#,
        r#""\u{FFFG}""#,
        r#""\u{D800}""#,
        r#""\u{110000}""#,
        r#""\x""#,
        "\"\\",
        "\"abc\\",
        r#""\$""#,
    ] {
        assert!(parse(src).is_err(), "{src:?} should not parse");
    }
}

// ---- template literals (ported from the nom parser's template.rs tests) ----

fn assert_template(input: &str, parts: Vec<Expr>) {
    assert_ast(input, e(ExprKind::Template(parts)));
}

#[test]
fn templates() {
    assert_template("``", vec![]);
    assert_template("`hello world`", vec![str!("hello world")]);
    assert_template("`${1+2}`", vec![plus!(int!(1), int!(2))]);
    assert_template("`${1} ${2}`", vec![int!(1), str!(" "), int!(2)]);
    assert_template(
        "`hello ${name} world`",
        vec![str!("hello "), id!("name"), str!(" world")],
    );
    assert_template("`${1}text`", vec![int!(1), str!("text")]);
    assert_template("`text${2}`", vec![str!("text"), int!(2)]);
    assert_template(
        "`value: ${if x > 0 then y else z}`",
        vec![
            str!("value: "),
            branch!(bin!(Gt, id!("x"), int!(0)), id!("y"), id!("z")),
        ],
    );
    assert_template(
        "`hello $world`",
        vec![str!("hello "), str!("$"), str!("world")],
    );
    assert_template("`$`", vec![str!("$")]);
    assert_template(
        "`\\`\\${value}`",
        vec![str!("`"), str!("$"), str!("{value}")],
    );
    // each escape is its own element, escaped whitespace splits literal runs
    assert_template("`a\\nb`", vec![str!("a"), str!("\n"), str!("b")]);
    assert_template("`a\\  \n b`", vec![str!("a"), str!("b")]);
    assert_template(
        "`outer: ${`inner: ${x}`}`",
        vec![str!("outer: "), template!(str!("inner: "), id!("x"))],
    );
    // blanks and comments around the expression
    assert_template("`${ x }`", vec![id!("x")]);
    assert_template("`${ /* a */ x # b\n}`", vec![id!("x")]);
}

#[test]
fn template_errors() {
    for src in [
        "`abc",
        "`${1+2`",
        "`${1+`",
        "`\\x`",
        "`${1 + * 2}`",
        "`${}`",
        "`$",
        "`\\u{110000}`",
    ] {
        assert!(parse(src).is_err(), "{src:?} should not parse");
    }
}

// ---- quirks of the previous parser that are kept on purpose ----

#[test]
fn grammar_edge_cases() {
    assert_ast("[,]", array!());
    assert_ast("let ; in 1", scope(vec![], int!(1)));
    assert_ast("let in 1", scope(vec![], int!(1)));
    assert_ast("(1,)", tuple!(int!(1)));
    assert_ast("()", tuple!());
    // word operators need no space after a number
    assert_ast("1or 2", or!(int!(1), int!(2)));
    assert_ast("0xor 1", chain!(Xor, int!(0), int!(1)));
    // `_:` is an operator after an operand, `_` an identifier before one
    assert_ast("1_: x", member_of!(int!(1), id!("x")));
    assert_ast("c ? _: d", branch!(id!("c"), id!("_"), id!("d")));
    // `!~` in front of an operand is two unary operators
    assert_ast("!~x", not!(bit_not!(id!("x"))));
    assert_ast("a!~b", bin!(NotLike, id!("a"), id!("b")));
    // `x = ~y` binds, `x =~ y` matches
    assert_ast(
        "let x = ~y in x",
        scope(vec![bind("x", bit_not!(id!("y")))], id!("x")),
    );
    assert_ast("x =~ y", bin!(Like, id!("x"), id!("y")));
    // access keys: reserved words and signed integers
    assert_ast("x.in", access!(id!("x"), "in"));
    assert_ast("t . -1", access_idx!(id!("t"), -1));
    assert_ast("1.5", access_idx!(int!(1), 5));
    assert!(parse("t.- 1").is_err());
    assert!(parse("t.1_0").is_err());
    // trailing `;;`, with or without blanks after it
    assert_ast("1 ;;", int!(1));
    assert_ast("1;;\n# done\n", int!(1));
    assert!(parse("1;").is_err());
    assert!(parse("f(a,)").is_err());
}

/// Every nesting construct at the depth limit must parse (or fail cleanly)
/// on a 2 MiB thread in a debug build, the default for spawned threads and
/// tokio workers. The process aborts on stack overflow.
#[test]
fn nesting_limit_fits_small_stack() {
    use crate::parser::MAX_DEPTH;
    fn shapes(n: usize) -> Vec<String> {
        vec![
            format!("{}1{}", "(".repeat(n), ")".repeat(n)),
            format!("{}1{}", "[".repeat(n), "]".repeat(n)),
            format!("{}1{}", "-(".repeat(n / 2), ")".repeat(n / 2)),
            format!("{}1{}", "a[".repeat(n), "]".repeat(n)),
            format!("{}1{}", "f(".repeat(n), ")".repeat(n)),
            format!("{}1{}", "`${".repeat(n), "}`".repeat(n)),
            format!("{}1", "if 1 then 1 else ".repeat(n)),
            format!("{}1", "1 ? 1 : ".repeat(n)),
            format!("{}1", "let a = 1 in ".repeat(n)),
            format!("{}1{}", "let a = ".repeat(n), " in a".repeat(n)),
            format!("{}1{}", "let f(x) = ".repeat(n), " in f".repeat(n)),
            format!("{}1", "-".repeat(n)),
            format!("{}1", "!~".repeat(n / 2)),
        ]
    }
    thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(|| {
            // within the nesting limit; shapes that add more than one tree
            // level per nesting level (templates) hit MAX_AST_DEPTH instead
            for src in shapes(MAX_DEPTH - 2) {
                if let Err(e) = parse(&src) {
                    assert!(
                        e.message().contains("nested too deeply"),
                        "{}...: {e}",
                        &src[..20]
                    );
                }
            }
            for src in shapes(MAX_DEPTH + 2) {
                let e = parse(&src).unwrap_err();
                assert!(
                    e.message().contains("nested too deeply"),
                    "{}...: {e}",
                    &src[..20]
                );
            }
            for src in shapes(100_000) {
                assert!(parse(&src).is_err());
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

/// Left-nested chains of a non-associative operator build one tree level
/// per operator with no bracket nesting; the tree depth is capped at
/// `MAX_AST_DEPTH`. Chains of an associative operator are one flat node
/// (BEA-24) and are not capped.
#[test]
fn long_operator_chains_are_capped() {
    use crate::parser::MAX_AST_DEPTH;
    // `1` is depth 1 and each `-1` adds a level
    let at_limit = format!("1{}", "-1".repeat(MAX_AST_DEPTH - 1));
    parse(&at_limit).unwrap();
    let over = format!("1{}", "-1".repeat(MAX_AST_DEPTH));
    let e = parse(&over).unwrap_err();
    assert_eq!(e.line(), 1);
    assert_eq!(e.column(), 2 * MAX_AST_DEPTH, "{e}");
    assert_eq!(
        e.message(),
        format!(
            "expression nested too deeply (limit {MAX_AST_DEPTH}); for long alternatives use `x _: [...]`"
        )
    );
    let unary_chain = format!("{}x", "! ".repeat(MAX_AST_DEPTH));
    assert!(parse(&unary_chain).is_err());
    let items = vec!["\"h\""; 10_000].join(",");
    parse(&format!("host _: [{items}]")).unwrap();
}

#[test]
fn associative_chains_are_flat() {
    for (op, kind) in [
        ("||", BinOp::Or),
        (" or ", BinOp::Or),
        ("&&", BinOp::And),
        ("^^", BinOp::Xor),
        ("+", BinOp::Plus),
        ("*", BinOp::Mul),
        ("&", BinOp::BitAnd),
        ("|", BinOp::BitOr),
        ("^", BinOp::BitXor),
    ] {
        let src = format!("a{}", format!("{op}a").repeat(10_000));
        let v = parse(&src).unwrap();
        match &v.kind {
            ExprKind::Chain(k, items) => {
                assert_eq!(*k, kind);
                assert_eq!(items.len(), 10_001);
            }
            other => panic!("{op}: {other:?}"),
        }
    }
    // precedence still applies inside chains
    assert_ast(
        "a || b && c || d",
        or!(id!("a"), and!(id!("b"), id!("c")), id!("d")),
    );
    assert_ast(
        "1 + 2 * 3 + 4",
        plus!(int!(1), mul!(int!(2), int!(3)), int!(4)),
    );
    // a parenthesized right operand stays nested; a left one is merged,
    // which is the same left-to-right evaluation order
    assert_ast("a || (b || c)", or!(id!("a"), or!(id!("b"), id!("c"))));
    assert_ast("(a || b) || c", or!(id!("a"), id!("b"), id!("c")));
    // different operators of the same precedence do not merge
    assert_ast(
        "1 + 2 - 3 + 4",
        plus!(minus!(plus!(int!(1), int!(2)), int!(3)), int!(4)),
    );
}

/// Huge inputs parse or fail fast and without overflowing a small stack.
#[test]
fn huge_operator_chain_fails_fast() {
    // Loose on purpose: normal parses take milliseconds, quadratic parsing of
    // 100k terms takes minutes, and loaded CI runners must not flake (#736).
    const LIMIT: Duration = Duration::from_secs(5);
    thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(|| {
            for (src, ok) in [
                (format!("1{}", " - 1".repeat(100_000)), false),
                (format!("1{}", " + 1".repeat(100_000)), true),
                (format!("a{}", " || a".repeat(100_000)), true),
                (format!("1{}", "*1+1".repeat(50_000)), true),
                (format!("1{}", "*1-1".repeat(50_000)), false),
            ] {
                let start = Instant::now();
                let r = parse(&src);
                assert_eq!(r.is_ok(), ok, "{}", &src[..20]);
                drop(r);
                let took = start.elapsed();
                assert!(took < LIMIT, "{took:?}");
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

/// For every shape that builds deep trees, the deepest tree the parser
/// accepts can be printed (`Display` and `Debug`), compared, compiled and
/// dropped on a 2 MiB thread in a debug build. All of these recurse once per
/// tree level.
#[test]
fn deepest_accepted_trees_are_safe_to_use() {
    type Shape = fn(usize) -> String;
    let shapes: &[(&str, Shape)] = &[
        ("chain", |k| format!("1{}", "-1".repeat(k))),
        ("compares", |k| format!("a{}", "==a".repeat(k))),
        ("right", |k| {
            format!("{}1{}", "1+(".repeat(k), ")".repeat(k))
        }),
        ("unary", |k| format!("{}1", "-".repeat(k))),
        ("array", |k| format!("{}1{}", "[".repeat(k), "]".repeat(k))),
        ("tuple", |k| {
            format!("{}1{}", "(1,".repeat(k), ")".repeat(k))
        }),
        ("call", |k| format!("{}1{}", "f(".repeat(k), ")".repeat(k))),
        ("index", |k| format!("{}1{}", "a[".repeat(k), "]".repeat(k))),
        ("access", |k| format!("a{}", ".b".repeat(k))),
        ("template", |k| {
            format!("{}1{}", "`${".repeat(k), "}`".repeat(k))
        }),
        ("if", |k| format!("{}1", "if 1 then 1 else ".repeat(k))),
        ("let", |k| format!("{}1", "let a = 1 in ".repeat(k))),
        ("func", |k| format!("{}1", "f(x) = ".repeat(k))),
        ("arrays_of_chains", |k| {
            let inner = format!("1{}", "-1".repeat(k));
            format!("{}{inner}{}", "[".repeat(100), "]".repeat(100))
        }),
    ];
    thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(move || {
            for (name, shape) in shapes {
                // largest k that still parses
                let (mut lo, mut hi) = (0usize, 4096usize);
                assert!(parse(&shape(hi)).is_err(), "{name}: {hi} parsed");
                while hi - lo > 1 {
                    let mid = (lo + hi) / 2;
                    if parse(&shape(mid)).is_ok() {
                        lo = mid;
                    } else {
                        hi = mid;
                    }
                }
                let v = parse(&shape(lo)).unwrap();
                assert!(!v.to_string().is_empty(), "{name}");
                assert!(!format!("{v:?}").is_empty(), "{name}");
                let w = parse(&shape(lo)).unwrap();
                assert_eq!(v, w, "{name}");
                // compiling fails (names, types) but must not overflow
                let _ = compile(&shape(lo), &Env::new());
                drop((v, w));
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

// ---- records, spread and qualified variants ----

fn sexp(input: &str) -> String {
    parse(input)
        .unwrap_or_else(|err| panic!("`{input}` failed to parse: {err}"))
        .to_string()
}

fn parse_err(input: &str) -> String {
    match parse(input) {
        Ok(v) => panic!("`{input}` parsed as {v}"),
        Err(err) => err.to_string(),
    }
}

#[test]
fn record_literals() {
    assert_eq!(sexp("{}"), "(record)");
    assert_eq!(sexp("{ }"), "(record)");
    assert_eq!(sexp("{a: 1}"), "(record (a 1))");
    assert_eq!(sexp("{a: 1, b: \"x\",}"), "(record (a 1) (b \"x\"))");
    assert_eq!(sexp("{ a, b }"), "(record (a a) (b b))");
    assert_eq!(sexp("{a, b: 2, c,}"), "(record (a a) (b 2) (c c))");
    assert_eq!(sexp("{ a: { b: 1 } }"), "(record (a (record (b 1))))");
    assert_eq!(sexp("{a: 1}.a"), "(. (record (a 1)) a)");
    assert_eq!(
        sexp("{a: 1 + 2, b: c ? 1 : 2}"),
        "(record (a (+ 1 2)) (b (if c 1 2)))"
    );
    assert_eq!(sexp("[{}, {a}]"), "[(record) (record (a a))]");
    assert_eq!(sexp("{a: `x${y}`}"), "(record (a (template \"x\" y)))");
}

#[test]
fn record_keys_may_be_reserved_words() {
    assert_eq!(
        sexp("{in: 1, if: 2, then: 3, else: 4, let: 5, true: 6, false: 7, and: 8, OR: 9, Xor: 10}"),
        "(record (in 1) (if 2) (then 3) (else 4) (let 5) (true 6) (false 7) (and 8) (OR 9) (Xor 10))"
    );
    assert_eq!(sexp("{ in : 1 }"), "(record (in 1))");
}

#[test]
fn record_shorthand_rejects_reserved_words() {
    for word in [
        "if", "then", "else", "let", "in", "true", "false", "and", "or", "xor", "AND", "Or", "xOr",
    ] {
        let src = format!("{{ {word} }}");
        let msg = parse_err(&src);
        assert!(
            msg.contains(&format!("reserved word '{word}'")) && msg.contains("shorthand"),
            "{src}: {msg}"
        );
        let src = format!("{{ a, {word} }}");
        assert!(parse_err(&src).contains("reserved word"), "{src}");
    }
}

#[test]
fn record_spread() {
    assert_eq!(sexp("{..a}"), "(record (.. a))");
    assert_eq!(sexp("{..a, b: 1}"), "(record (.. a) (b 1))");
    assert_eq!(
        sexp("{a: 1, ..b, ..c, d,}"),
        "(record (a 1) (.. b) (.. c) (d d))"
    );
    assert_eq!(sexp("{..{a: 1}}"), "(record (.. (record (a 1))))");
    assert_eq!(sexp("{.. a}"), "(record (.. a))");
}

#[test]
fn record_syntax_errors() {
    assert!(parse_err("{a: 1 b: 2}").contains("expected ',' or '}'"));
    assert!(parse_err("{a: }").contains("expected expression"));
    assert!(parse_err("{,}").contains("expected field name"));
    assert!(parse_err("{a: 1,, b: 2}").contains("expected field name"));
    assert!(parse_err("{\"a\": 1}").contains("expected field name"));
    assert!(parse_err("{1: 1}").contains("expected field name"));
    assert!(parse_err("{a: 1").contains("unclosed '{'"));
    assert!(parse_err("{a::B}").contains("expected ',' or '}'"));
    assert!(parse_err("{..}").contains("expected expression"));
}

#[test]
fn no_named_record_literals() {
    // `Name { ... }` is not a syntax: the `{` is a stray token
    assert!(parse_err("Point { x: 1 }").contains("expected operator or end of input"));
    assert!(parse_err("Connector::Socks { server: \"a\" }").contains("expected operator"));
}

#[test]
fn qualified_variants() {
    assert_eq!(sexp("Connector::Deny"), "(variant Connector::Deny)");
    assert_eq!(sexp("Option::None"), "(variant Option::None)");
    assert_eq!(sexp("Option::Some(42)"), "(variant Option::Some 42)");
    assert_eq!(sexp("Option::Some ( 42 )"), "(variant Option::Some 42)");
    // no blanks around `::`
    assert!(parse("Option :: Some(1)").is_err());
    assert_eq!(
        sexp(r#"Connector::Socks({ server: "1.2.3.4", port: 1080 })"#),
        r#"(variant Connector::Socks (record (server "1.2.3.4") (port 1080)))"#
    );
    assert_eq!(sexp("E::V((1, 2))"), "(variant E::V (tuple 1 2))");
    assert_eq!(sexp("[A::B, A::C(1)]"), "[(variant A::B) (variant A::C 1)]");
    assert_eq!(sexp("A::B(C::D(1))"), "(variant A::B (variant C::D 1))");
    assert_eq!(sexp("A::B == A::C"), "(== (variant A::B) (variant A::C))");
    assert_eq!(sexp("A::B.x"), "(. (variant A::B) x)");
    assert_eq!(
        sexp("c ? A::B : A::C"),
        "(if c (variant A::B) (variant A::C))"
    );
    assert_eq!(sexp("x _: [1]"), "(_: x [1])");
}

#[test]
fn qualified_variant_errors() {
    let msg = parse_err("E::V(a, b)");
    assert!(
        msg.contains("single argument") && msg.contains("E::V((a, b))"),
        "{msg}"
    );
    assert!(parse_err("E::").contains("expected variant name"));
    assert!(parse_err("E::1").contains("expected variant name"));
    assert!(parse_err("E::if").contains("expected variant name"));
    assert!(parse_err("E::V()").contains("expected expression"));
    assert!(parse_err("E::V(1").contains("unclosed '('"));
    assert!(parse_err("if::V").contains("expected expression"));
}

#[test]
fn fat_arrow_is_not_an_assignment() {
    // `=>` is never an assignment `=`
    for src in [
        "a => 1",
        "let a => 1 in a",
        "let f(x) => x in 1",
        "f(x) => 1",
    ] {
        let msg = parse_err(src);
        assert!(!msg.contains("unexpected assignment"), "{src}: {msg}");
        assert!(!msg.contains("bindings are only allowed"), "{src}: {msg}");
    }
    // while a plain `=` still is
    assert!(parse_err("a = 1").contains("unexpected assignment"));
    assert!(parse_err("f(x) = 1").contains("unexpected assignment"));
    // `=>` is shown as one token in messages
    assert!(parse_err("1 => 2").contains("'=>'"));
    assert!(parse_err("1 :: 2").contains("'::'"));
    assert!(parse_err("1 .. 2").contains("expected"));
}

#[test]
fn record_nesting_limits() {
    let deep = |k: usize| format!("{}1{}", "{a: ".repeat(k), "}".repeat(k));
    assert!(parse(&deep(100)).is_ok());
    let msg = parse_err(&deep(MAX_DEPTH + 10));
    assert!(msg.contains("nested too deeply"), "{msg}");
    let deep = |k: usize| format!("{}1{}", "E::V(".repeat(k), ")".repeat(k));
    assert!(parse(&deep(100)).is_ok());
    assert!(parse_err(&deep(MAX_DEPTH + 10)).contains("nested too deeply"));
    let deep = |k: usize| format!("{}1", "{..".repeat(k));
    assert!(parse_err(&deep(MAX_DEPTH + 10)).contains("nested too deeply"));
}

#[test]
fn deep_record_trees_are_safe() {
    // the deepest accepted nestings can be compiled, printed and dropped
    // on a 2 MiB stack
    type Shape = fn(usize) -> String;
    let shapes: &[(&str, Shape)] = &[
        ("record", |k| {
            format!("{}1{}", "{a: ".repeat(k), "}".repeat(k))
        }),
        ("spread", |k| {
            format!("{}1{}", "{..".repeat(k), "}".repeat(k))
        }),
        ("variant", |k| {
            format!("{}1{}", "E::V(".repeat(k), ")".repeat(k))
        }),
        ("some", |k| {
            format!("{}1{}", "Some(".repeat(k), ")".repeat(k))
        }),
    ];
    thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(move || {
            for (name, shape) in shapes {
                let (mut lo, mut hi) = (0usize, 4096usize);
                assert!(parse(&shape(hi)).is_err(), "{name}: {hi} parsed");
                while hi - lo > 1 {
                    let mid = (lo + hi) / 2;
                    if parse(&shape(mid)).is_ok() {
                        lo = mid;
                    } else {
                        hi = mid;
                    }
                }
                let v = parse(&shape(lo)).unwrap();
                assert!(!v.to_string().is_empty(), "{name}");
                assert!(!format!("{v:?}").is_empty(), "{name}");
                assert_eq!(v, parse(&shape(lo)).unwrap(), "{name}");
                let _ = compile(&shape(lo), &Env::new());
                drop(v);
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn record_ast_ignores_spans() {
    assert_eq!(parse("{a:1,b}").unwrap(), parse("{ a : 1 , b , }").unwrap());
    assert_ne!(parse("{a: 1}").unwrap(), parse("{a: 2}").unwrap());
    assert_ne!(
        parse("{a: 1, b: 2}").unwrap(),
        parse("{b: 2, a: 1}").unwrap()
    );
    assert_ne!(parse("{..a}").unwrap(), parse("{a}").unwrap());
}

// ---- Phase 1b: `match` and top-level `type` declarations ----

mod phase1b {
    use super::*;
    use crate::parser::{TypeDeclKind, TypeExprKind, parse_script};

    fn script(input: &str) -> crate::parser::Script {
        parse_script(input).unwrap_or_else(|err| panic!("`{input}` failed to parse: {err}"))
    }

    fn script_err(input: &str) -> String {
        match parse_script(input) {
            Ok(s) => panic!("`{input}` parsed as {} declarations", s.types.len()),
            Err(err) => err.to_string(),
        }
    }

    /// The types of the first declaration, printed.
    fn alias(input: &str) -> String {
        match &script(input).types[0].kind {
            TypeDeclKind::Alias(t) => t.to_string(),
            TypeDeclKind::Enum(_) => panic!("`{input}` is an enum"),
        }
    }

    fn variants(input: &str) -> Vec<(String, Option<String>)> {
        match &script(input).types[0].kind {
            TypeDeclKind::Enum(vs) => vs
                .iter()
                .map(|v| (v.name.clone(), v.payload.as_ref().map(|t| t.to_string())))
                .collect(),
            TypeDeclKind::Alias(_) => panic!("`{input}` is an alias"),
        }
    }

    // ---- match ----

    #[test]
    fn match_expressions() {
        assert_eq!(sexp("match x with end"), "(match x)");
        assert_eq!(sexp("match x with _ -> 1 end"), "(match x (_ -> 1))");
        assert_eq!(sexp("match x with | _ -> 1 end"), "(match x (_ -> 1))");
        assert_eq!(
            sexp("match x with | 1 -> 2 | -1 -> 3 | true -> 4 | \"s\" -> 5 | y -> y end"),
            "(match x (1 -> 2) (-1 -> 3) (true -> 4) (\"s\" -> 5) (y -> y))"
        );
        assert_eq!(
            sexp("match x with 1 -> 2 | 3 -> 4 end"),
            "(match x (1 -> 2) (3 -> 4))"
        );
        assert_eq!(
            sexp("match x with | y if y > 1 -> 1 | _ -> 0 end"),
            "(match x (y if (> y 1) -> 1) (_ -> 0))"
        );
        // `match` is an expression of the same level as `if` and `let`
        assert_eq!(
            sexp("if match x with | _ -> true end then 1 else 2"),
            "(if (match x (_ -> true)) 1 2)"
        );
        assert_eq!(
            sexp("1 + (match x with | _ -> 1 end)"),
            "(+ 1 (match x (_ -> 1)))"
        );
        assert!(parse_err("1 + match x with | _ -> 1 end").contains("expected expression"));
        assert_eq!(
            sexp("match match x with | _ -> 1 end with | _ -> 2 end"),
            "(match (match x (_ -> 1)) (_ -> 2))"
        );
        // nested match inside an arm body needs no parentheses because `end` closes it
        assert_eq!(
            sexp("match x with | 1 -> match y with | 2 -> 20 | _ -> 30 end | _ -> 40 end"),
            "(match x (1 -> (match y (2 -> 20) (_ -> 30))) (_ -> 40))"
        );
        // a record literal can be scrutinee and result without brace collision
        assert_eq!(
            sexp("match {a: 1} with | _ -> {b: 2} end"),
            "(match (record (a 1)) (_ -> (record (b 2))))"
        );
        // the ternary is part of the arm body
        assert_eq!(
            sexp("match x with | _ -> a ? 1 : 2 end"),
            "(match x (_ -> (if a 1 2)))"
        );
    }

    #[test]
    fn match_bar_and_bitwise_or() {
        // `||` (logical OR) stays an operator inside arm bodies
        assert_eq!(
            sexp("match x with | 1 -> a || b | _ -> false end"),
            "(match x (1 -> (|| a b)) (_ -> false))"
        );
        // bitwise `|` works freely in scrutinee, guard, brackets, records,
        // `if` cond/then, ternary yes, and `let` binding values
        assert_eq!(
            sexp("match a | b with | x if (x | 1) > 0 -> (x | 2) | _ -> 0 end"),
            "(match (| a b) (x if (> (| x 1) 0) -> (| x 2)) (_ -> 0))"
        );
        assert_eq!(
            sexp("match x with | x if x | 1 == 1 -> [x | 2] | _ -> [{k: 1 | 2}.k] end"),
            "(match x (x if (| x (== 1 1)) -> [(| x 2)]) (_ -> [(. (record (k (| 1 2))) k)]))"
        );
        assert_eq!(
            sexp(
                "match x with | 1 -> if a | b then c | d else (e | f) | 2 -> let v = 1 | 2 in v | _ -> c ? a | b : 0 end"
            ),
            "(match x (1 -> (if (| a b) (| c d) (| e f))) (2 -> (let ((v (| 1 2))) v)) (_ -> (if c (| a b) 0)))"
        );
        // unparenthesized `|` at the top level of an arm body starts the next arm
        assert!(parse_err("match x with | 1 -> a | b end").contains("'if' or '->'"));
    }

    #[test]
    fn match_patterns() {
        let pat = |p: &str| sexp(&format!("match x with | {p} -> 1 end"));
        let arm = |p: &str| format!("(match x ({p} -> 1))");
        assert_eq!(pat("None"), arm("None"));
        assert_eq!(pat("Some(y)"), arm("(Some y)"));
        assert_eq!(pat("Some(Some(_))"), arm("(Some (Some _))"));
        assert_eq!(pat("Option::None"), arm("Option::None"));
        assert_eq!(pat("Option::Some(1)"), arm("(Option::Some 1)"));
        assert_eq!(pat("C::Deny"), arm("C::Deny"));
        assert_eq!(pat("C::V((a, b))"), arm("(C::V (tuple a b))"));
        assert_eq!(pat("()"), arm("(tuple)"));
        assert_eq!(pat("(a)"), arm("a"));
        assert_eq!(pat("(a,)"), arm("(tuple a)"));
        assert_eq!(pat("(a, 1, _,)"), arm("(tuple a 1 _)"));
        assert_eq!(pat("((a, b), c)"), arm("(tuple (tuple a b) c)"));
        assert_eq!(pat("{}"), arm("(record)"));
        assert_eq!(pat("{ a, b: 1 }"), arm("(record (a a) (b 1))"));
        assert_eq!(pat("{ a: Some(x), .. }"), arm("(record (a (Some x)) ..)"));
        assert_eq!(pat("{ .. }"), arm("(record ..)"));
        assert_eq!(pat("{ a, }"), arm("(record (a a))"));
        assert_eq!(pat("-5"), arm("-5"));
        assert_eq!(pat("0x10"), arm("16"));
        assert_eq!(pat("_x"), arm("_x"));
        // reserved words are fine as explicit keys
        assert_eq!(
            pat("{ match: m, with: w, end: e, in: _ }"),
            arm("(record (match m) (with w) (end e) (in _))")
        );
        // whitespace and comments between tokens
        assert_eq!(pat("Some ( /* c */ y )"), arm("(Some y)"));
    }

    #[test]
    fn match_pattern_errors() {
        let e = |src: &str| parse_err(src);
        assert!(e("match x with | Some(a, b) -> 1 end").contains("single pattern"));
        assert!(e("match x with | C::V(a, b) -> 1 end").contains("C::V((a, b))"));
        assert!(e("match x with | { a, a } -> 1 end").contains("duplicate field `a`"));
        assert!(e("match x with | { a: 1, a: 2 } -> 1 end").contains("duplicate field `a`"));
        assert!(e("match x with | { .., .. } -> 1 end").contains("only appear once"));
        assert!(e("match x with | { if } -> 1 end").contains("shorthand"));
        assert!(e("match x with | { _ } -> 1 end").contains("shorthand"));
        assert!(e("match x with | { None } -> 1 end").contains("shorthand"));
        assert!(e("match x with | 1 end").contains("'if' or '->'"));
        assert!(e("match x with | 1 if y end").contains("'->'"));
        assert!(e("match x with | 1 -> 2 3 end").contains("'|' or 'end'"));
        assert!(e("match x with | - -> 1 end").contains("expected pattern"));
        assert!(e("match x with | -> 1 end").contains("expected pattern"));
        assert!(e("match x with | if -> 1 end").contains("expected pattern"));
        assert!(e("match x with | C:: -> 1 end").contains("variant name"));
        assert!(e("match x").contains("unclosed 'match'"));
        assert!(e("match x with").contains("unclosed 'match'"));
        assert!(e("match x with | 1 -> 2").contains("unclosed 'match'"));
        assert!(e("match x with | end").contains("expected pattern"));
        assert!(e("match x with | 1 -> 2 | end").contains("expected pattern"));
        assert!(e("match x with || 1 -> 2 end").contains("expected pattern"));
        assert!(e("match x with | 1 -> 2 || 3 -> 4 end").contains("'|' or 'end'"));
    }

    #[test]
    fn match_is_reserved_but_usable_as_a_key() {
        for src in [
            "let match = 1 in match",
            "match",
            "match + 1",
            "f(match)",
            "let with = 1 in with",
            "let end = 1 in end",
            "with + 1",
            "end + 1",
        ] {
            assert!(parse(src).is_err(), "{src}");
        }
        assert_eq!(sexp("x.match"), "(. x match)");
        assert_eq!(sexp("x.with"), "(. x with)");
        assert_eq!(sexp("x.end"), "(. x end)");
        assert_eq!(
            sexp("{match: 1, with: 2, end: 3}"),
            "(record (match 1) (with 2) (end 3))"
        );
        assert_eq!(sexp("{match: 1}.match"), "(. (record (match 1)) match)");
        assert!(parse_err("{match}").contains("reserved word 'match'"));
        assert!(parse_err("{with}").contains("reserved word 'with'"));
        assert!(parse_err("{end}").contains("reserved word 'end'"));
        assert_eq!(sexp("matches"), "matches");
        assert_eq!(
            sexp("rematch + match_1 + within + ends"),
            "(+ rematch match_1 within ends)"
        );
        // case-sensitive
        assert_eq!(sexp("Match"), "Match");
        assert_eq!(sexp("With"), "With");
        assert_eq!(sexp("End"), "End");
        assert!(parse_err("match = 1").contains("expected"));
    }

    #[test]
    fn guard_arrow_is_not_an_assignment() {
        // `->` stops guard expressions cleanly (does not parse as `-` followed by `>`)
        assert_eq!(
            sexp("match x with | y if y == 1 -> 2 | z -> 3 end"),
            "(match x (y if (== y 1) -> 2) (z -> 3))"
        );
        assert_eq!(
            sexp("match x with | y if y - 1 == 0 -> 2 | z -> 3 end"),
            "(match x (y if (== (- y 1) 0) -> 2) (z -> 3))"
        );
        assert_eq!(
            sexp("match x with | y if let a = 1 in a == y -> 2 | _ -> 3 end"),
            "(match x (y if (let ((a 1)) (== a y)) -> 2) (_ -> 3))"
        );
    }

    #[test]
    fn match_nesting_limits() {
        let nested =
            |k: usize| format!("{}1{}", "match 1 with | _ -> ".repeat(k), " end".repeat(k));
        assert!(parse(&nested(100)).is_ok());
        assert!(parse_err(&nested(MAX_DEPTH + 10)).contains("nested too deeply"));
        let pat = |k: usize| {
            format!(
                "match 1 with | {}x{} -> 1 end",
                "Some(".repeat(k),
                ")".repeat(k)
            )
        };
        assert!(parse(&pat(100)).is_ok());
        assert!(parse_err(&pat(MAX_DEPTH + 10)).contains("nested too deeply"));
        let pat = |k: usize| {
            format!(
                "match 1 with | {}x{} -> 1 end",
                "(".repeat(k),
                ",)".repeat(k)
            )
        };
        assert!(parse(&pat(100)).is_ok());
        assert!(parse_err(&pat(MAX_DEPTH + 10)).contains("nested too deeply"));
        let pat = |k: usize| {
            format!(
                "match 1 with | {}x{} -> 1 end",
                "{a: ".repeat(k),
                "}".repeat(k)
            )
        };
        assert!(parse(&pat(100)).is_ok());
        assert!(parse_err(&pat(MAX_DEPTH + 10)).contains("nested too deeply"));
        let pat = |k: usize| {
            format!(
                "match 1 with | {}x{} -> 1 end",
                "E::V(".repeat(k),
                ")".repeat(k)
            )
        };
        assert!(parse(&pat(100)).is_ok());
        assert!(parse_err(&pat(MAX_DEPTH + 10)).contains("nested too deeply"));
    }

    #[test]
    fn deep_match_trees_are_safe() {
        type Shape = fn(usize) -> String;
        let shapes: &[(&str, Shape)] = &[
            ("match", |k| {
                format!("{}1{}", "match 1 with | _ -> ".repeat(k), " end".repeat(k))
            }),
            ("some pattern", |k| {
                format!(
                    "match 1 with | {}x{} -> 1 end",
                    "Some(".repeat(k),
                    ")".repeat(k)
                )
            }),
            ("tuple pattern", |k| {
                format!(
                    "match 1 with | {}x{} -> 1 end",
                    "(".repeat(k),
                    ",)".repeat(k)
                )
            }),
            ("record pattern", |k| {
                format!(
                    "match 1 with | {}x{} -> 1 end",
                    "{a: ".repeat(k),
                    "}".repeat(k)
                )
            }),
            ("guard", |k| {
                format!(
                    "match 1 with | _ if {}true{} -> 1 end",
                    "match 1 with | _ -> ".repeat(k),
                    " end".repeat(k)
                )
            }),
        ];
        thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(move || {
                for (name, shape) in shapes {
                    let (mut lo, mut hi) = (0usize, 4096usize);
                    assert!(parse(&shape(hi)).is_err(), "{name}: {hi} parsed");
                    while hi - lo > 1 {
                        let mid = (lo + hi) / 2;
                        if parse(&shape(mid)).is_ok() {
                            lo = mid;
                        } else {
                            hi = mid;
                        }
                    }
                    let v = parse(&shape(lo)).unwrap();
                    assert!(!v.to_string().is_empty(), "{name}");
                    assert!(!format!("{v:?}").is_empty(), "{name}");
                    assert_eq!(v, parse(&shape(lo)).unwrap(), "{name}");
                    let _ = compile(&shape(lo), &Env::new());
                    drop(v);
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn match_ast_ignores_spans() {
        assert_eq!(
            parse("match x with Some(a)if a>1->a|_->0 end").unwrap(),
            parse("match  x  with | Some( a ) if a > 1 -> a | _ -> 0 end").unwrap()
        );
        assert_ne!(
            parse("match x with | 1 -> 1 end").unwrap(),
            parse("match x with | 2 -> 1 end").unwrap()
        );
        assert_ne!(
            parse("match x with | a -> 1 end").unwrap(),
            parse("match x with | _ -> 1 end").unwrap()
        );
    }

    // ---- type declarations ----

    #[test]
    fn script_without_declarations() {
        let s = script("1 + 2");
        assert!(s.types.is_empty());
        assert_eq!(s.body.to_string(), "(+ 1 2)");
        assert_eq!(parse("1 + 2").unwrap(), s.body);
        // `;;` still ends the program
        assert!(script("1 ;;").types.is_empty());
        // errors of the expression keep their positions
        assert_eq!(script_err("1 +").to_string(), parse_err("1 +"));
    }

    #[test]
    fn alias_declarations() {
        assert_eq!(alias("type A = string; 1"), "string");
        assert_eq!(alias("type A = integer; 1"), "integer");
        assert_eq!(alias("type A = boolean; 1"), "boolean");
        assert_eq!(alias("type A = Option<string>; 1"), "Option<string>");
        assert_eq!(alias("type A = [integer]; 1"), "[integer]");
        assert_eq!(alias("type A = B; 1"), "B");
        assert_eq!(alias("type A = {}; 1"), "{ }");
        assert_eq!(
            alias("type A = { a: string, b?: integer, c: [A2], }; 1"),
            "{ a: string, b?: integer, c: [A2] }"
        );
        assert_eq!(
            alias("type A = { in: integer, match?: string }; 1"),
            "{ in: integer, match?: string }"
        );
        // trailing `;` is required, then the expression
        let s = script("type A = integer; type B = [A]; type C = { x: B }; 42");
        assert_eq!(s.types.len(), 3);
        assert_eq!(s.types[1].name, "B");
        assert_eq!(s.body.to_string(), "42");
        // comments and blanks anywhere
        assert_eq!(
            script("# c\ntype /* x */ A /* y */ = /* z */ integer /* w */ ; /* v */ 1")
                .types
                .len(),
            1
        );
    }

    #[test]
    fn option_closes_one_byte_at_a_time() {
        assert_eq!(
            alias("type A = Option<Option<string>>; 1"),
            "Option<Option<string>>"
        );
        assert_eq!(
            alias("type A = Option<Option<Option<integer>>>; 1"),
            "Option<Option<Option<integer>>>"
        );
        assert_eq!(
            alias("type A = Option<Option<Option<integer> > >; 1"),
            "Option<Option<Option<integer>>>"
        );
        assert_eq!(
            alias("type A = Option< Option<[Option<B>]>>; 1"),
            "Option<Option<[Option<B>]>>"
        );
        assert_eq!(
            alias("type A = (Option<Option<integer>>, string); 1"),
            "(Option<Option<integer>>, string)"
        );
        assert_eq!(
            alias("type A = { a?: B, b: Option<Option<integer>> }; 1"),
            "{ a?: B, b: Option<Option<integer>> }"
        );
    }

    #[test]
    fn parenthesized_types() {
        assert_eq!(alias("type A = (); 1"), "()");
        assert_eq!(alias("type A = (integer); 1"), "integer");
        assert_eq!(alias("type A = ((integer)); 1"), "integer");
        assert_eq!(alias("type A = (integer,); 1"), "(integer,)");
        assert_eq!(alias("type A = (integer, string); 1"), "(integer, string)");
        assert_eq!(alias("type A = (integer, string,); 1"), "(integer, string)");
        assert_eq!(
            alias("type A = ((integer, string), [()]); 1"),
            "((integer, string), [()])"
        );
        assert!(script_err("type A = (,); 1").contains("expected type"));
        assert!(script_err("type A = (integer string); 1").contains("',' or ')'"));
        assert!(
            script_err("type A = (integer; 1").contains("unclosed '('")
                || script_err("type A = (integer; 1").contains("',' or ')'")
        );
    }

    #[test]
    fn enum_declarations() {
        assert_eq!(
            variants("type E = | A | B(integer) | C((integer, string)); 1"),
            vec![
                ("A".into(), None),
                ("B".into(), Some("integer".into())),
                ("C".into(), Some("(integer, string)".into()))
            ]
        );
        // single variant needs the leading bar; the first bar is optional otherwise
        assert_eq!(variants("type E = | A; 1"), vec![("A".into(), None)]);
        assert_eq!(
            variants("type E = | A(Q); 1"),
            vec![("A".into(), Some("Q".into()))]
        );
        assert_eq!(
            variants("type E = A | B; 1"),
            vec![("A".into(), None), ("B".into(), None)]
        );
        assert_eq!(
            variants("type E = A(integer) | B; 1"),
            vec![("A".into(), Some("integer".into())), ("B".into(), None)]
        );
        assert_eq!(
            variants("type E = |A|B(()) |C ; 1"),
            vec![
                ("A".into(), None),
                ("B".into(), Some("()".into())),
                ("C".into(), None)
            ]
        );
        assert_eq!(
            variants("type E = | A({ x: integer }) | B([string]); 1"),
            vec![
                ("A".into(), Some("{ x: integer }".into())),
                ("B".into(), Some("[string]".into()))
            ]
        );
    }

    #[test]
    fn enum_declaration_errors() {
        let single = "single-variant enum needs a leading '|'";
        assert!(script_err("type E = A(integer); 1").contains(single));
        assert!(script_err("type E = A(()); 1").contains(single));
        assert!(script_err("type E = A(); 1").contains("expected type"));
        for name in ["string", "integer", "boolean", "Option"] {
            for src in [
                format!("type E = | {name}; 1"),
                format!("type E = | A | {name}; 1"),
                format!("type E = | A | {name}(integer); 1"),
                format!("type E = {name} | A; 1"),
                format!("type E = A | {name}; 1"),
            ] {
                let msg = script_err(&src);
                assert!(
                    msg.contains("variant") || msg.contains("`|`"),
                    "{src}: {msg}"
                );
            }
        }
        assert!(
            script_err("type T = string | integer; 1")
                .contains("`string` cannot be used as a variant name")
        );
        assert!(script_err("type T = [string] | A; 1").contains("not a type operator"));
        assert!(script_err("type T = | A(string, integer); 1").contains("A((a, b))"));
        assert!(script_err("type T = | A(string,); 1").contains("A((a, b))"));
        assert!(script_err("type T = | if; 1").contains("variant name"));
        assert!(script_err("type T = |; 1").contains("variant name"));
        assert!(script_err("type T = | A | ; 1").contains("variant name"));
        assert!(script_err("type T = | A 1; 1").contains("expected"));
        assert!(script_err("type T = | A").contains("expected"));
    }

    #[test]
    fn type_expression_errors() {
        assert!(script_err("type A = ; 1").contains("expected type"));
        assert!(script_err("type A = 1; 1").contains("expected type"));
        assert!(script_err("type A = Option; 1").contains("'<' after Option"));
        assert!(script_err("type A = Option<>; 1").contains("expected type"));
        assert!(script_err("type A = Option<integer; 1").contains("'>'"));
        assert!(script_err("type A = [integer; 1").contains("']'"));
        assert!(script_err("type A = [integer, string]; 1").contains("']'"));
        assert!(script_err("type A = { a integer }; 1").contains("':'"));
        assert!(script_err("type A = { a: integer b: string }; 1").contains("',' or '}'"));
        assert!(
            script_err("type A = { a: integer, a: string }; 1").contains("duplicate field `a`")
        );
        assert!(
            script_err("type A = { a?: Option<integer> }; 1").contains("field is already optional")
        );
        assert!(script_err("type A = { 1: integer }; 1").contains("field name"));
        assert!(script_err("type A = integer").contains("';' after type declaration"));
        assert!(script_err("type A = integer 1").contains("';' after type declaration"));
        assert!(script_err("type A = if; 1").contains("expected type"));
        // `k: Option<T>` is a required field
        assert_eq!(
            alias("type A = { k: Option<integer> }; 1"),
            "{ k: Option<integer> }"
        );
    }

    #[test]
    fn type_is_not_reserved() {
        // everything that is not `type IDENT =` is an ordinary expression
        for src in [
            "type",
            "type + 1",
            "type == 1",
            "type =~ \"a\"",
            "type.x",
            "type(1)",
            "let type = 1 in type + 1",
            "{type: 1}.type",
            "{type}",
            "request.type",
            "[type, type]",
            "type x",
        ] {
            let in_expr = parse_script(src);
            let plain = parse(src);
            assert_eq!(in_expr.is_ok(), plain.is_ok(), "{src}");
            if let (Ok(a), Ok(b)) = (in_expr, plain) {
                assert!(a.types.is_empty(), "{src}");
                assert_eq!(a.body, b, "{src}");
            }
        }
    }

    #[test]
    fn type_head_excludes_other_equals() {
        // `type x == 1`, `type x =~ 1`, `type x => 1` are not declarations
        for src in ["type x == 1", "type x =~ \"a\"", "type x => 1"] {
            let msg = script_err(src);
            assert!(!msg.contains("type declaration"), "{src}: {msg}");
        }
        // a lone `=` makes it a declaration
        assert_eq!(script("type x = integer; 1").types.len(), 1);
        assert_eq!(script("type x=integer;1").types.len(), 1);
        // a reserved word cannot be a type name: the input is an expression
        assert!(script_err("type if = integer; 1").contains("expected"));
        assert!(script_err("type match = integer; 1").contains("expected"));
    }

    #[test]
    fn declarations_only_at_the_start() {
        assert!(parse_script("1; type A = integer; 2").is_err());
        assert!(!script_err("let x = 1 in type A = integer; x").is_empty());
        // not inside templates or brackets
        assert!(!script_err("`${type A = integer; 1}`").is_empty());
        assert!(!script_err("(type A = integer; 1)").is_empty());
        assert!(!script_err("if true then type A = integer; 1 else 2").is_empty());
        // not after the expression
        assert!(!script_err("1 type A = integer;").is_empty());
        // `parse` (expressions only) rejects declarations
        assert!(parse("type A = integer; 1").is_err());
        // a declaration is not an assignment error
        assert!(!script_err("type A = integer").contains("unexpected assignment"));
    }

    #[test]
    fn type_declaration_nesting_limit() {
        let deep = |k: usize| format!("type A = {}integer{}; 1", "[".repeat(k), "]".repeat(k));
        assert!(parse_script(&deep(100)).is_ok());
        assert!(script_err(&deep(MAX_DEPTH + 10)).contains("nested too deeply"));
        let deep = |k: usize| {
            format!(
                "type A = {}integer{}; 1",
                "Option<".repeat(k),
                ">".repeat(k)
            )
        };
        assert!(parse_script(&deep(100)).is_ok());
        assert!(script_err(&deep(MAX_DEPTH + 10)).contains("nested too deeply"));
        let deep = |k: usize| format!("type A = {}integer{}; 1", "(".repeat(k), ",)".repeat(k));
        assert!(parse_script(&deep(100)).is_ok());
        assert!(script_err(&deep(MAX_DEPTH + 10)).contains("nested too deeply"));
        let deep = |k: usize| format!("type A = {}integer{}; 1", "{a: ".repeat(k), "}".repeat(k));
        assert!(parse_script(&deep(100)).is_ok());
        assert!(script_err(&deep(MAX_DEPTH + 10)).contains("nested too deeply"));
    }

    #[test]
    fn deep_type_trees_are_safe() {
        thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(|| {
                for shape in [
                    |k: usize| format!("type A = {}integer{}; 1", "[".repeat(k), "]".repeat(k)),
                    |k: usize| {
                        format!(
                            "type A = {}integer{}; 1",
                            "Option<".repeat(k),
                            ">".repeat(k)
                        )
                    },
                    |k: usize| format!("type A = {}integer{}; 1", "(".repeat(k), ",)".repeat(k)),
                    |k: usize| format!("type A = {}integer{}; 1", "{a: ".repeat(k), "}".repeat(k)),
                ] {
                    let (mut lo, mut hi) = (0usize, 4096usize);
                    assert!(parse_script(&shape(hi)).is_err());
                    while hi - lo > 1 {
                        let mid = (lo + hi) / 2;
                        if parse_script(&shape(mid)).is_ok() {
                            lo = mid;
                        } else {
                            hi = mid;
                        }
                    }
                    let s = parse_script(&shape(lo)).unwrap();
                    assert!(!format!("{s:?}").is_empty());
                    let _ = compile(&shape(lo), &Env::new());
                    drop(s);
                }
            })
            .unwrap()
            .join()
            .unwrap();
    }

    #[test]
    fn script_ast_ignores_spans() {
        assert_eq!(
            parse_script("type A={a:integer,b?:[string]};type E=|X|Y(A);1").unwrap(),
            parse_script(
                "type  A = { a : integer , b ? : [ string ] , } ;\n type E = | X | Y ( A ) ; 1"
            )
            .unwrap()
        );
        assert_ne!(
            parse_script("type A = integer; 1").unwrap(),
            parse_script("type A = string; 1").unwrap()
        );
        assert_ne!(
            parse_script("type A = | X; 1").unwrap(),
            parse_script("type A = integer; 1").unwrap()
        );
        let s = parse_script("type A = { x: Q }; 1").unwrap();
        let TypeDeclKind::Alias(t) = &s.types[0].kind else {
            panic!()
        };
        assert!(matches!(t.kind, TypeExprKind::Record(_)));
    }
}
