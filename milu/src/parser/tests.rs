use crate::parser::parse;
// For Not, Plus, etc. types used by macros
use crate::script::stdlib::{
    Greater, GreaterOrEqual, Lesser, LesserOrEqual, Like, NotLike, ShiftLeft, ShiftRight,
    ShiftRightUnsigned, Xor,
};
use crate::script::{Evaluatable, ParsedFunction, ScriptContextRef, Value};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

// Import ALL necessary macros from crate root (exported from test_utils)

#[inline]
fn assert_ast(input: &str, value: Value) {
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
    let value = index!(access!(call!(id!("a"), id!("b")), id!("c")), id!("d"));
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
    let value = strcat!(array!(str!("a="), plus!(int!(1), int!(1))));
    assert_ast(input, value);
    let input = r#"`a=\${a}`"#;
    let value = strcat!(array!(str!("a="), str!("$"), str!("{a}")));
    assert_ast(input, value);
    let input = "`a=${`x=${x}`}`";
    let value = strcat!(array!(str!("a="), strcat!(array!(str!("x="), id!("x")))));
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
    let value: Value = scope!(
        array!(tuple!(id!("a"), int!(1)), tuple!(id!("b"), int!(2))),
        plus!(id!("a"), id!("b"))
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
    let expected_vars = array!(Value::ParsedFunction(Arc::new(ParsedFunction {
        name_ident: id!("f"),
        arg_idents: vec![id!("a")],
        body: plus!(id!("a"), int!(1)),
    })));
    let expected_expr_in_scope = call!(id!("f"), int!(5));
    let expected_value = scope!(expected_vars, expected_expr_in_scope);
    assert_ast(input, expected_value);
}

#[test]
fn parse_function_definition_multiple_args() {
    let input = "let add(x, y) = x + y in add(3, 4)";
    let expected_vars = array!(Value::ParsedFunction(Arc::new(ParsedFunction {
        name_ident: id!("add"),
        arg_idents: vec![id!("x"), id!("y")],
        body: plus!(id!("x"), id!("y")),
    })));
    let expected_expr_in_scope = call!(id!("add"), int!(3), int!(4));
    let expected_value = scope!(expected_vars, expected_expr_in_scope);
    assert_ast(input, expected_value);
}

#[test]
fn parse_function_definition_no_args() {
    let input = "let get_num() = 42 in get_num()";
    let expected_vars = array!(Value::ParsedFunction(Arc::new(ParsedFunction {
        name_ident: id!("get_num"),
        arg_idents: vec![],
        body: int!(42),
    })));
    let expected_expr_in_scope = call!(vec![id!("get_num")]);
    let expected_value = scope!(expected_vars, expected_expr_in_scope);
    assert_ast(input, expected_value);
}

#[test]
fn parse_function_definition_mixed_with_vars() {
    let input = "let a = 1; f(b) = b + a; c = 2 in f(c)";
    let expected_vars = array!(
        tuple!(id!("a"), int!(1)),
        Value::ParsedFunction(Arc::new(ParsedFunction {
            name_ident: id!("f"),
            arg_idents: vec![id!("b")],
            body: plus!(id!("b"), id!("a")),
        })),
        tuple!(id!("c"), int!(2))
    );
    let expected_expr_in_scope = call!(id!("f"), id!("c"));
    let expected_value = scope!(expected_vars, expected_expr_in_scope);
    assert_ast(input, expected_value);
}

#[test]
fn parse_standalone_function_assignment() {
    let input = "f(a) = a + 1";
    let expected_value = Value::ParsedFunction(Arc::new(ParsedFunction {
        name_ident: id!("f"),
        arg_idents: vec![id!("a")],
        body: plus!(id!("a"), int!(1)),
    }));
    assert_ast(input, expected_value);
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
        scope!(
            array!(tuple!(id!("a"), int!(1)), tuple!(id!("b"), int!(2))),
            plus!(id!("a"), id!("b"))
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
    assert_ast(
        "let a=1 in a;;",
        scope!(array!(tuple!(id!("a"), int!(1))), id!("a")),
    );
}

// ---------------------------------------------------------------------------
// End-to-end tests: source -> parse -> evaluate (BEA-7, BEA-8)
// ---------------------------------------------------------------------------

async fn eval(input: &str) -> Value {
    let parsed = parse(input).unwrap_or_else(|e| panic!("parse error for {input:?}: {e:?}"));
    parsed
        .value_of(ScriptContextRef::default())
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
    assert_ast("a < b", Lesser::make_call(a.clone(), b.clone()).into());
    assert_ast(
        "a <= b",
        LesserOrEqual::make_call(a.clone(), b.clone()).into(),
    );
    assert_ast("a > b", Greater::make_call(a.clone(), b.clone()).into());
    assert_ast(
        "a >= b",
        GreaterOrEqual::make_call(a.clone(), b.clone()).into(),
    );
    assert_ast("a << b", ShiftLeft::make_call(a.clone(), b.clone()).into());
    assert_ast("a >> b", ShiftRight::make_call(a.clone(), b.clone()).into());
    assert_ast(
        "a >>> b",
        ShiftRightUnsigned::make_call(a.clone(), b.clone()).into(),
    );
    // no whitespace
    assert_ast(
        "a>=b",
        GreaterOrEqual::make_call(a.clone(), b.clone()).into(),
    );
    assert_ast(
        "a<=b",
        LesserOrEqual::make_call(a.clone(), b.clone()).into(),
    );
    assert_ast("a>>>b", ShiftRightUnsigned::make_call(a, b).into());
}

#[tokio::test]
async fn comparison_operators_eval() {
    assert_eval("3 >= 2", bool!(true)).await;
    assert_eval("2 >= 2", bool!(true)).await;
    assert_eval("1 >= 2", bool!(false)).await;
    assert_eval("3 <= 2", bool!(false)).await;
    assert_eval("2 <= 2", bool!(true)).await;
    assert_eval("1 <= 2", bool!(true)).await;
    assert_eval("3 > 2", bool!(true)).await;
    assert_eval("2 > 2", bool!(false)).await;
    assert_eval("3 < 2", bool!(false)).await;
    assert_eval("1 < 2", bool!(true)).await;
    assert_eval("3>=-2", bool!(true)).await;
    // precedence: arithmetic and shifts bind tighter than comparisons
    assert_eval("1 + 1 >= 2", bool!(true)).await;
    assert_eval("1 << 2 >= 4", bool!(true)).await;
    assert_eval("1 < 2 == true", bool!(true)).await;
}

#[tokio::test]
async fn shift_operators_eval() {
    assert_eval("1 << 4", int!(16)).await;
    assert_eval("256 >> 4", int!(16)).await;
    assert_eval("-8 >> 1", int!(-4)).await;
    assert_eval("-8 >>> 1", int!(((-8i64 as u64) >> 1) as i64)).await;
    assert_eval("16 >>> 2", int!(4)).await;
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
    assert_eval("6 & 3", int!(2)).await;
    assert_eval("6 | 3", int!(7)).await;
    assert_eval("6 ^ 3", int!(5)).await;
    assert_eval("true && false", bool!(false)).await;
    assert_eval("true || false", bool!(true)).await;
    assert_eval("true ^^ false", bool!(true)).await;
    assert_eval("true ^^ true", bool!(false)).await;
    assert_eval("true xor false", bool!(true)).await;
    assert_eval("true and false", bool!(false)).await;
    assert_eval("false or true", bool!(true)).await;
    // bitwise binds tighter than logical
    assert_eval("6 & 3 | 8", int!(10)).await;
    assert_eval("(6 & 3) == 2 && true", bool!(true)).await;
}

#[test]
fn logical_xor_precedence_ast() {
    // `^^` sits between `&&` (tighter) and `||` (looser)
    assert_ast(
        "a || b ^^ c && d",
        or!(
            id!("a"),
            Xor::make_call(id!("b"), and!(id!("c"), id!("d"))).into()
        ),
    );
    assert_ast("a xor b", Xor::make_call(id!("a"), id!("b")).into());
}

#[tokio::test]
async fn logical_xor_precedence_eval() {
    // or(true, xor(true, true)) == true; (true || true) ^^ true would be false
    assert_eval("true || true ^^ true", bool!(true)).await;
    // xor(true, and(true, false)) == true; (true ^^ true) && false would be false
    assert_eval("true ^^ true && false", bool!(true)).await;
}

#[test]
fn malformed_logical_operators() {
    assert_parse_err("true ^^^ false");
    assert_parse_err("true &&& false");
    assert_parse_err("true ||| false");
}

#[tokio::test]
async fn operator_words_are_case_insensitive() {
    assert_eval("true AND false", bool!(false)).await;
    assert_eval("false Or true", bool!(true)).await;
    assert_eval("true XOR true", bool!(false)).await;
}

#[tokio::test]
async fn assignment_eq_does_not_eat_comparison_ops() {
    assert_eval("let x = 1 in x == 1", bool!(true)).await;
    assert_eval(r#"let s = "abc" in s =~ "b""#, bool!(true)).await;
    assert_eval(r#"let s = "abc" in s !~ "b""#, bool!(false)).await;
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
    assert_eval("let true_x = 1 in true_x", int!(1)).await;
    assert_eval("let true_flag = false in true_flag", bool!(false)).await;
    assert_eval("let false_y = 2 in false_y", int!(2)).await;
    assert_eval(
        "let iffy = 1; letter = 2; index = 3; order = 4; android = 5; \
         then_x = 6; inside = 7; elsewhere = 8; xored = 9 in \
         iffy + letter + index + order + android + then_x + inside + elsewhere + xored",
        int!(45),
    )
    .await;
    // keyword-prefixed identifiers on the right of operator words
    assert_eval(
        "let a = true; android = false in a and android",
        bool!(false),
    )
    .await;
    assert_eval("let a = false; order = true in a or order", bool!(true)).await;
    assert_eval("let a = true; xored = true in a xor xored", bool!(false)).await;
    // and in the branches of if/then/else. (The condition is a comparison
    // rather than a bare let-bound identifier: `If` currently fails to cast a
    // bare let-bound identifier to bool at eval time, an interpreter issue
    // unrelated to parsing.)
    assert_eval(
        "let iffy = 1; then_x = 1; elsewhere = 2 in if iffy == 1 then then_x else elsewhere",
        int!(1),
    )
    .await;
}

#[tokio::test]
async fn keywords_without_whitespace_around_punctuation() {
    assert_eval("if(true)then(1)else(2)", int!(1)).await;
    assert_eval("let/* c */a = 1 in(a)", int!(1)).await;
    assert_eval("if true then 1 else 2", int!(1)).await;
    assert_eval("!true", bool!(false)).await;
    assert_eval("true", bool!(true)).await;
    assert_eval("false", bool!(false)).await;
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
    assert_ast("x.in", access!(id!("x"), id!("in")));
    assert_ast("x.true_x", access!(id!("x"), id!("true_x")));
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

fn assert_template(input: &str, parts: Vec<Value>) {
    assert_ast(input, strcat!(Value::Array(Arc::new(parts))));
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
            branch!(
                Greater::make_call(id!("x"), int!(0)).into(),
                id!("y"),
                id!("z")
            ),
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
        vec![str!("outer: "), strcat!(array!(str!("inner: "), id!("x")))],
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
    assert_ast("let ; in 1", scope!(array!(), int!(1)));
    assert_ast("let in 1", scope!(array!(), int!(1)));
    assert_ast("(1,)", tuple!(int!(1)));
    assert_ast("()", tuple!());
    assert_ast("(a = 1)", tuple!(id!("a"), int!(1)));
    // word operators need no space after a number
    assert_ast("1or 2", or!(int!(1), int!(2)));
    assert_ast("0xor 1", Xor::make_call(int!(0), int!(1)).into());
    // `_:` is an operator after an operand, `_` an identifier before one
    assert_ast("1_: x", member_of!(int!(1), id!("x")));
    assert_ast("c ? _: d", branch!(id!("c"), id!("_"), id!("d")));
    // `!~` in front of an operand is two unary operators
    assert_ast("!~x", not!(bit_not!(id!("x"))));
    assert_ast("a!~b", NotLike::make_call(id!("a"), id!("b")).into());
    // `x = ~y` binds, `x =~ y` matches
    assert_ast("x = ~y", tuple!(id!("x"), bit_not!(id!("y"))));
    assert_ast("x =~ y", Like::make_call(id!("x"), id!("y")).into());
    // access keys: reserved words and signed integers
    assert_ast("x.in", access!(id!("x"), id!("in")));
    assert_ast("t . -1", access!(id!("t"), int!(-1)));
    assert_ast("1.5", access!(int!(1), int!(5)));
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
            format!("{}1", "a = ".repeat(n)),
            format!("{}1", "f(x) = ".repeat(n)),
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

/// Left-nested binary chains build one tree level per operator with no
/// bracket nesting; the tree depth is capped at `MAX_AST_DEPTH`.
#[test]
fn long_operator_chains_are_capped() {
    use crate::parser::MAX_AST_DEPTH;
    // `1` is depth 1 and each `+1` adds a level
    let at_limit = format!("1{}", "+1".repeat(MAX_AST_DEPTH - 1));
    parse(&at_limit).unwrap();
    let over = format!("1{}", "+1".repeat(MAX_AST_DEPTH));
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
    // the suggested rewrite of a long `||` chain stays flat
    let items = vec!["\"h\""; 10_000].join(",");
    parse(&format!("host _: [{items}]")).unwrap();
}

/// A huge chain fails fast and without overflowing a small stack.
#[test]
fn huge_operator_chain_fails_fast() {
    thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(|| {
            for src in [
                format!("1{}", " + 1".repeat(100_000)),
                format!("a{}", " || a".repeat(100_000)),
                format!("1{}", "*1+1".repeat(50_000)),
            ] {
                let start = Instant::now();
                assert!(parse(&src).is_err());
                let took = start.elapsed();
                assert!(took < Duration::from_millis(100), "{took:?}");
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

/// For every shape that builds deep trees, the deepest tree the parser
/// accepts can be printed (`Display` and `Debug`), hashed, compared and
/// dropped on a 2 MiB thread in a debug build. All of these recurse once per
/// tree level; `Display` is the most expensive.
#[test]
fn deepest_accepted_trees_are_safe_to_use() {
    type Shape = fn(usize) -> String;
    let shapes: &[(&str, Shape)] = &[
        ("chain", |k| format!("1{}", "+1".repeat(k))),
        ("ors", |k| format!("a{}", "||a".repeat(k))),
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
            let inner = format!("1{}", "+1".repeat(k));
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
                let mut h = DefaultHasher::new();
                v.hash(&mut h);
                let _ = h.finish();
                let w = parse(&shape(lo)).unwrap();
                assert_eq!(v, w, "{name}");
                drop((v, w));
            }
        })
        .unwrap()
        .join()
        .unwrap();
}
