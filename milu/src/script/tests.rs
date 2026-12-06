//! Tests for the compiler and evaluator.

use std::result::Result as StdResult;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use async_trait::async_trait;
use tokio::{runtime, spawn};

use super::*;
use Want::{E, V};

fn rt() -> runtime::Runtime {
    runtime::Builder::new_current_thread().build().unwrap()
}

/// Compiles and evaluates `src` with no host declarations.
async fn eval(src: &str) -> StdResult<Value, String> {
    eval_in(src, &Env::new(), &[]).await
}

async fn eval_in(src: &str, env: &Env, globals: &[Value]) -> StdResult<Value, String> {
    let prog = compile(src, env).map_err(|e| e.to_string())?;
    prog.eval(globals).await.map_err(|e| e.to_string())
}

async fn ok(src: &str) -> Value {
    eval(src)
        .await
        .unwrap_or_else(|e| panic!("`{src}` failed: {e}"))
}

async fn err(src: &str, want: &str) {
    match eval(src).await {
        Ok(v) => panic!("`{src}`: expected error containing {want:?}, got {v:?}"),
        Err(e) => assert!(
            e.contains(want),
            "`{src}`: error {e:?} does not contain {want:?}"
        ),
    }
}

fn ty(src: &str) -> Type {
    compile(src, &Env::new())
        .unwrap_or_else(|e| panic!("`{src}` failed to compile: {e}"))
        .output_type()
        .clone()
}

fn compile_err(src: &str) -> CompileError {
    match compile(src, &Env::new()) {
        Ok(p) => panic!(
            "`{src}`: expected a compile error, got {:?}",
            p.output_type()
        ),
        Err(e) => e,
    }
}

fn arr(v: Vec<Value>) -> Value {
    Value::array(v)
}

/// Runs `f` on a thread with a 2 MiB stack (the tokio worker default).
fn on_small_stack<F: FnOnce() + Send + 'static>(f: F) {
    thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap();
}

// ---- host objects used by the tests ----

#[derive(Debug)]
struct Addr {
    host: &'static str,
    port: i64,
}

#[async_trait]
impl HostObject for Addr {
    async fn get(&self, name: &str) -> Result<Value> {
        Ok(match name {
            "host" => self.host.into(),
            "port" => self.port.into(),
            _ => bail!("no such field: {name}"),
        })
    }
    async fn value(&self) -> Result<Value> {
        Ok(format!("{}:{}", self.host, self.port).into())
    }
}

#[derive(Debug)]
struct Request {
    listener: &'static str,
    target: Value,
    gets: Arc<AtomicUsize>,
}

#[async_trait]
impl HostObject for Request {
    async fn get(&self, name: &str) -> Result<Value> {
        self.gets.fetch_add(1, Ordering::Relaxed);
        Ok(match name {
            "listener" => self.listener.into(),
            "target" => self.target.clone(),
            _ => bail!("no such field: {name}"),
        })
    }
}

struct StartsWith;

#[async_trait]
impl HostFunction for StartsWith {
    async fn call(&self, args: Vec<Value>) -> Result<Value> {
        let s = args[0].as_str()?;
        let p = args[1].as_str()?;
        Ok(s.starts_with(p).into())
    }
}

fn addr_type() -> Type {
    Type::object(
        ObjectType::new("address")
            .with_field("host", Type::String)
            .with_field("port", Type::Integer)
            .with_value(Type::String),
    )
}

fn request_env() -> Env {
    let request = ObjectType::new("request")
        .with_field("listener", Type::String)
        .with_field("target", addr_type());
    Env::new()
        .with_global("request", Type::object(request))
        .with_function(
            "has_prefix",
            vec![Type::String, Type::String],
            Type::Boolean,
            StartsWith,
        )
}

fn request(gets: &Arc<AtomicUsize>) -> Value {
    Value::object(Request {
        listener: "http",
        target: Value::object(Addr {
            host: "example.com",
            port: 443,
        }),
        gets: gets.clone(),
    })
}

// ---- stdlib and operator rows ----

enum Want {
    /// Evaluates to the value of this source.
    V(&'static str),
    /// Fails (at compile or evaluation time) with this substring.
    E(&'static str),
}

/// Helpers used by the rows below.
const PRELUDE: &str = "let add_one(x) = x + 1; to_str(x) = to_string(x); sum(a, b) = a + b; \
     is_even(x) = x % 2 == 0; always(x) = true; never_(x) = false in ";

#[rustfmt::skip]
const ROWS: &[(&str, &str, Want)] = &[
    (r#"plus"#, r#"1234 + 4"#, V(r#"1238"#)),
    (r#"minus"#, r#"1234 - 4"#, V(r#"1230"#)),
    (r#"mul"#, r#"1234 * 4"#, V(r#"4936"#)),
    (r#"div"#, r#"1234 / 4"#, V(r#"308"#)),
    (r#"imod"#, r#"1234 % 4"#, V(r#"2"#)),
    (r#"band"#, r#"1234 & 4"#, V(r#"0"#)),
    (r#"bor"#, r#"1234 | 4"#, V(r#"1238"#)),
    (r#"bxor"#, r#"1234 ^ 4"#, V(r#"1238"#)),
    (r#"shl"#, r#"1234 << 4"#, V(r#"19744"#)),
    (r#"shr"#, r#"1234 >> 4"#, V(r#"77"#)),
    (r#"and"#, r#"true && false"#, V(r#"false"#)),
    (r#"or"#, r#"true || false"#, V(r#"true"#)),
    (r#"xor"#, r#"true ^^ false"#, V(r#"true"#)),
    (r#"greater"#, r#"1234 > 4567"#, V(r#"false"#)),
    (r#"lesser"#, r#"1234 < 4567"#, V(r#"true"#)),
    (r#"greater_or_equal"#, r#"1234 >= 4567"#, V(r#"false"#)),
    (r#"lesser_or_equal"#, r#"1234 <= 4567"#, V(r#"true"#)),
    (r#"equal"#, r#"1234 == 4567"#, V(r#"false"#)),
    (r#"not_equal"#, r#"1234 != 4567"#, V(r#"true"#)),
    (r#"shru"#, r#"1234 >>> 45"#, V(r#"0"#)),
    (r#"negative_max"#, r#"-9223372036854775807"#, V(r#"(0 - 9223372036854775807)"#)),
    (r#"not"#, r#"!false"#, V(r#"true"#)),
    (r#"bit_not"#, r#"~(~1234)"#, V(r#"1234"#)),
    (r#"negative"#, r#"-1234"#, V(r#"(-1234)"#)),
    (r#"shru_negative_shift"#, r#"10 >>> (-1)"#, E(r#"Shift amount for ShiftRightUnsigned must be between 0 and 63"#)),
    (r#"shru_large_shift"#, r#"10 >>> 64"#, E(r#"Shift amount for ShiftRightUnsigned must be between 0 and 63"#)),
    (r#"greater_int_string"#, r#"1 > "hello""#, E(r#"Comparison not implemented for these types"#)),
    (r#"greater_string_int"#, r#""hello" > 1"#, E(r#"Comparison not implemented for these types"#)),
    (r#"greater_bool_int"#, r#"true > 1"#, E(r#"Comparison not implemented for these types"#)),
    (r#"lesser_int_string"#, r#"1 < "hello""#, E(r#"Comparison not implemented for these types"#)),
    (r#"goe_int_string"#, r#"1 >= "hello""#, E(r#"Comparison not implemented for these types"#)),
    (r#"loe_int_string"#, r#"1 <= "hello""#, E(r#"Comparison not implemented for these types"#)),
    (r#"like"#, r#"like("abc", "a")"#, V(r#"true"#)),
    (r#"not_like"#, r#"not_like("abc", "a")"#, V(r#"false"#)),
    (r#"is_member_of"#, r#"1 _: [1]"#, V(r#"true"#)),
    (r#"to_string"#, r#"to_string(false)"#, V(r#""false""#)),
    (r#"to_integer"#, r#"to_integer("1234")"#, V(r#"1234"#)),
    (r#"split"#, r#"split("1,2", ",")"#, V(r#"["1", "2"]"#)),
    (r#"string_concat"#, r#"strcat(["1", "2"])"#, V(r#""12""#)),
    (r#"index_with_non_integer"#, r#"([1])["a"]"#, E(r#"Index not a integer type"#)),
    (r#"index_on_non_indexable_script_value"#, r#"("abc")[0]"#, E(r#"Object does not implement Indexable"#)),
    (r#"access_with_non_string_or_int_key_for_tuple"#, r#"((1,)).true"#, E(r#"Can not access a tuple with"#)),
    (r#"is_member_of_empty_array"#, r#"1 _: []"#, V(r#"false"#)),
    (r#"is_member_of_array_different_type"#, r#"1 _: ["a"]"#, E(r#"subject must have on same type with array"#)),
    (r#"divide_by_zero_stdlib"#, r#"1 / 0"#, E(r#"division by zero"#)),
    (r#"mod_by_zero_stdlib"#, r#"1 % 0"#, E(r#"division by zero"#)),
    (r#"like_invalid_regex"#, r#"like("abc", "[")"#, E(r#"invalid regex"#)),
    (r#"to_integer_non_integer_string"#, r#"to_integer("abc")"#, E(r#"failed to parse integer: abc"#)),
    (r#"to_integer_float_string"#, r#"to_integer("1.0")"#, E(r#"failed to parse integer: 1.0"#)),
    (r#"to_integer_empty_string"#, r#"to_integer("")"#, E(r#"failed to parse integer: "#)),
    (r#"split_by_empty_delimiter"#, r#"split("abc", "")"#, V(r#"["", "a", "b", "c", ""]"#)),
    (r#"split_empty_string"#, r#"split("", ",")"#, V(r#"[""]"#)),
    (r#"split_by_delimiter_not_present"#, r#"split("abc", "d")"#, V(r#"["abc"]"#)),
    (r#"strcat_empty_array"#, r#"strcat([])"#, V(r#""""#)),
    (r#"strcat_array_one_string"#, r#"strcat(["a"])"#, V(r#""a""#)),
    (r#"strcat_array_with_empty_strings"#, r#"strcat(["a", "", "b"])"#, V(r#""ab""#)),
    (r#"strcat_array_non_string"#, r#"strcat([1])"#, E(r#"type mismatch"#)),
    (r#"and_op_true_true"#, r#"true && true"#, V(r#"true"#)),
    (r#"or_op_false_false"#, r#"false || false"#, V(r#"false"#)),
    (r#"equal_different_types"#, r#"1 == "1""#, V(r#"false"#)),
    (r#"not_equal_different_types"#, r#"1 != "1""#, V(r#"true"#)),
    (r#"map_empty_array"#, r#"map([], add_one)"#, V(r#"[]"#)),
    (r#"map_integers_add_one"#, r#"map([1, 2, 3], add_one)"#, V(r#"[2, 3, 4]"#)),
    (r#"map_integers_to_string"#, r#"map([1, 2], to_str)"#, V(r#"["1", "2"]"#)),
    (r#"reduce_empty_array"#, r#"reduce([], 10, sum)"#, V(r#"10"#)),
    (r#"reduce_integers_sum"#, r#"reduce([1, 2, 3], 0, sum)"#, V(r#"6"#)),
    (r#"reduce_integers_sum_with_initial"#, r#"reduce([1, 2, 3], 10, sum)"#, V(r#"16"#)),
    (r#"filter_empty_array"#, r#"filter([], is_even)"#, V(r#"[]"#)),
    (r#"filter_integers_is_even"#, r#"filter([1, 2, 3, 4, 5], is_even)"#, V(r#"[2, 4]"#)),
    (r#"filter_integers_keep_all"#, r#"filter([1, 2], always)"#, V(r#"[1, 2]"#)),
    (r#"filter_integers_remove_all"#, r#"filter([1, 2], never_)"#, V(r#"[]"#)),
    (r#"find_empty_array"#, r#"find([], is_even)"#, V(r#"false"#)),
    (r#"find_integer_is_even_found"#, r#"find([1, 3, 4, 6], is_even)"#, V(r#"4"#)),
    (r#"find_integer_is_even_not_found"#, r#"find([1, 3, 5], is_even)"#, V(r#"false"#)),
    (r#"find_index_empty_array"#, r#"find_index([], is_even)"#, V(r#"(-1)"#)),
    (r#"find_index_integer_is_even_found"#, r#"find_index([1, 3, 4, 6], is_even)"#, V(r#"2"#)),
    (r#"find_index_integer_is_even_not_found"#, r#"find_index([1, 3, 5], is_even)"#, V(r#"(-1)"#)),
    (r#"for_each_empty_array"#, r#"for_each([], add_one)"#, V(r#"true"#)),
    (r#"for_each_integers"#, r#"for_each([1, 2], add_one)"#, V(r#"true"#)),
    (r#"index_of_empty_array"#, r#"array_index_of([], 1, 0)"#, V(r#"(-1)"#)),
    (r#"index_of_found"#, r#"array_index_of([10, 20, 30], 20, 0)"#, V(r#"1"#)),
    (r#"index_of_not_found"#, r#"array_index_of([10, 20, 30], 40, 0)"#, V(r#"(-1)"#)),
    (r#"index_of_from_index_positive_found"#, r#"array_index_of([10, 20, 30, 20], 20, 2)"#, V(r#"3"#)),
    (r#"index_of_from_index_positive_not_found"#, r#"array_index_of([10, 20, 30], 20, 2)"#, V(r#"(-1)"#)),
    (r#"index_of_from_index_negative_found"#, r#"array_index_of([10, 20, 30], 10, (-3))"#, V(r#"0"#)),
    (r#"index_of_from_index_negative_found_mid"#, r#"array_index_of([10, 20, 30, 40], 30, (-2))"#, V(r#"2"#)),
    (r#"index_of_from_index_out_of_bounds_positive"#, r#"array_index_of([10, 20], 10, 5)"#, V(r#"(-1)"#)),
    (r#"index_of_from_index_out_of_bounds_negative"#, r#"array_index_of([10, 20], 10, (-5))"#, V(r#"0"#)),
    (r#"includes_empty_array"#, r#"array_includes([], 1, 0)"#, V(r#"false"#)),
    (r#"includes_found"#, r#"array_includes([10, 20, 30], 20, 0)"#, V(r#"true"#)),
    (r#"includes_not_found"#, r#"array_includes([10, 20, 30], 40, 0)"#, V(r#"false"#)),
    (r#"includes_from_index_positive_found"#, r#"array_includes([10, 20, 30, 20], 20, 2)"#, V(r#"true"#)),
    (r#"includes_from_index_positive_not_found"#, r#"array_includes([10, 20, 30], 20, 2)"#, V(r#"false"#)),
    (r#"includes_from_index_negative_found"#, r#"array_includes([10, 20, 30], 10, (-3))"#, V(r#"true"#)),
    (r#"includes_from_index_out_of_bounds_positive"#, r#"array_includes([10, 20], 10, 5)"#, V(r#"false"#)),
    (r#"includes_from_index_out_of_bounds_negative"#, r#"array_includes([10, 20], 10, (-5))"#, V(r#"true"#)),
    (r#"join_empty_array"#, r#"join([], ",")"#, V(r#""""#)),
    (r#"join_single_element"#, r#"join(["a"], ",")"#, V(r#""a""#)),
    (r#"join_multiple_elements"#, r#"join(["a", "b", "c"], ",")"#, V(r#""a,b,c""#)),
    (r#"join_with_empty_separator"#, r#"join(["a", "b", "c"], "")"#, V(r#""abc""#)),
    (r#"slice_empty_array"#, r#"array_slice([], 0, 0)"#, V(r#"[]"#)),
    (r#"slice_basic"#, r#"array_slice([1, 2, 3, 4], 1, 3)"#, V(r#"[2, 3]"#)),
    (r#"slice_to_end"#, r#"array_slice([1, 2, 3, 4], 2, 4)"#, V(r#"[3, 4]"#)),
    (r#"slice_from_beginning"#, r#"array_slice([1, 2, 3, 4], 0, 2)"#, V(r#"[1, 2]"#)),
    (r#"slice_negative_begin"#, r#"array_slice([1, 2, 3, 4], (-2), 4)"#, V(r#"[3, 4]"#)),
    (r#"slice_negative_end"#, r#"array_slice([1, 2, 3, 4], 1, (-1))"#, V(r#"[2, 3]"#)),
    (r#"slice_negative_begin_and_end"#, r#"array_slice([1, 2, 3, 4], (-3), (-1))"#, V(r#"[2, 3]"#)),
    (r#"slice_begin_out_of_bounds_positive"#, r#"array_slice([1, 2], 5, 6)"#, V(r#"[]"#)),
    (r#"slice_end_out_of_bounds_positive"#, r#"array_slice([1, 2], 0, 5)"#, V(r#"[1, 2]"#)),
    (r#"slice_begin_greater_than_end"#, r#"array_slice([1, 2], 1, 0)"#, V(r#"[]"#)),
    (r#"slice_full_array_clone"#, r#"array_slice([1, 2], 0, 2)"#, V(r#"[1, 2]"#)),
    (r#"slice_begin_equals_end"#, r#"array_slice([1, 2, 3], 1, 1)"#, V(r#"[]"#)),
    (r#"string_char_at_basic"#, r#"char_at("hello", 1)"#, V(r#""e""#)),
    (r#"string_char_at_start"#, r#"char_at("hello", 0)"#, V(r#""h""#)),
    (r#"string_char_at_end"#, r#"char_at("hello", 4)"#, V(r#""o""#)),
    (r#"string_char_at_out_of_bounds_positive"#, r#"char_at("hello", 10)"#, V(r#""""#)),
    (r#"string_char_code_at_basic"#, r#"char_code_at("hello", 1)"#, V(r#"101"#)),
    (r#"string_char_code_at_start"#, r#"char_code_at("hello", 0)"#, V(r#"104"#)),
    (r#"string_char_code_at_out_of_bounds_positive"#, r#"char_code_at("hello", 10)"#, V(r#"(-1)"#)),
    (r#"string_ends_with_true"#, r#"ends_with("hello", "lo", 5)"#, V(r#"true"#)),
    (r#"string_ends_with_false"#, r#"ends_with("hello", "lo", 4)"#, V(r#"false"#)),
    (r#"string_ends_with_length_param"#, r#"ends_with("hello", "o", 4)"#, V(r#"false"#)),
    (r#"string_ends_with_full_match_with_len"#, r#"ends_with("hello", "hell", 4)"#, V(r#"true"#)),
    (r#"string_ends_with_empty_search"#, r#"ends_with("hello", "", 5)"#, V(r#"true"#)),
    (r#"string_includes_true"#, r#"includes("hello world", "world", 0)"#, V(r#"true"#)),
    (r#"string_includes_false"#, r#"includes("hello world", "worldz", 0)"#, V(r#"false"#)),
    (r#"string_includes_position_true"#, r#"includes("hello world", "world", 5)"#, V(r#"true"#)),
    (r#"string_includes_position_false"#, r#"includes("hello world", "hello", 5)"#, V(r#"false"#)),
    (r#"string_starts_with_true"#, r#"starts_with("hello", "he", 0)"#, V(r#"true"#)),
    (r#"string_starts_with_false"#, r#"starts_with("hello", "hi", 0)"#, V(r#"false"#)),
    (r#"string_starts_with_position_true"#, r#"starts_with("hello", "ll", 2)"#, V(r#"true"#)),
    (r#"string_starts_with_position_false"#, r#"starts_with("hello", "he", 2)"#, V(r#"false"#)),
    (r#"string_starts_with_empty_search"#, r#"starts_with("hello", "", 0)"#, V(r#"true"#)),
    (r#"string_index_of_found"#, r#"index_of("hello", "ll", 0)"#, V(r#"2"#)),
    (r#"string_index_of_not_found"#, r#"index_of("hello", "x", 0)"#, V(r#"(-1)"#)),
    (r#"string_index_of_from_index_found"#, r#"index_of("hello hello", "h", 1)"#, V(r#"6"#)),
    (r#"string_index_of_empty_search"#, r#"index_of("hello", "", 0)"#, V(r#"0"#)),
    (r#"string_index_of_empty_search_at_len"#, r#"index_of("hello", "", 5)"#, V(r#"5"#)),
    (r#"string_match_found"#, r#"match_str("hello", "l+")"#, V(r#"["ll"]"#)),
    (r#"string_match_not_found"#, r#"match_str("hello", "x+")"#, V(r#"[]"#)),
    (r#"string_match_optional_group_not_matched"#, r#"match_str("hello", "(\\w+)( \\d+)?")"#, V(r#"["hello", "hello", ""]"#)),
    (r#"string_match_with_groups"#, r#"match_str("hello 123", "(\\w+) (\\d+)")"#, V(r#"["hello 123", "hello", "123"]"#)),
    (r#"string_replace_literal"#, r#"replace("hello world", "world", "Rust")"#, V(r#""hello Rust""#)),
    (r#"string_replace_literal_no_match"#, r#"replace("hello", "x", "y")"#, V(r#""hello""#)),
    (r#"string_replace_unicode_pattern"#, r#"replace("😊😊", "😊", "X")"#, V(r#""X😊""#)),
    (r#"string_replace_unicode_pattern_no_match"#, r#"replace("ab", "😊", "X")"#, V(r#""ab""#)),
    (r#"string_replace_unicode_text"#, r#"replace("hello😊world", "😊", "X")"#, V(r#""helloXworld""#)),
    (r#"string_replace_empty_pattern"#, r#"replace("abc", "", "X")"#, V(r#""abc""#)),
    (r#"string_replace_regex_first"#, r#"replace_regex("abab", "b", "c")"#, V(r#""acac""#)),
    (r#"string_replace_regex_all"#, r#"replace_regex("abab", "b", "c")"#, V(r#""acac""#)),
    (r#"string_replace_regex_groups_not_supported_yet"#, r#"replace_regex("hello 123", "(\\w+) (\\d+)", "$2 $1")"#, V(r#""123 hello""#)),
    (r#"string_slice_basic"#, r#"slice("hello", 1, 4)"#, V(r#""ell""#)),
    (r#"string_slice_negative_begin"#, r#"slice("hello", (-3), 4)"#, V(r#""ll""#)),
    (r#"string_slice_negative_end"#, r#"slice("hello", 1, (-1))"#, V(r#""ell""#)),
    (r#"string_slice_begin_greater_than_end"#, r#"slice("hello", 3, 1)"#, V(r#""""#)),
    (r#"string_slice_full"#, r#"slice("hello", 0, 5)"#, V(r#""hello""#)),
    (r#"string_substring_basic"#, r#"substring("hello", 1, 4)"#, V(r#""ell""#)),
    (r#"string_substring_start_greater_than_end"#, r#"substring("hello", 4, 1)"#, V(r#""ell""#)),
    (r#"string_substring_negative_treated_as_zero"#, r#"substring("hello", (-2), 3)"#, V(r#""hel""#)),
    (r#"string_substring_index_out_of_bounds"#, r#"substring("hello", 0, 10)"#, V(r#""hello""#)),
    (r#"string_lower_case"#, r#"lower_case("HeLlO")"#, V(r#""hello""#)),
    (r#"string_upper_case"#, r#"upper_case("HeLlO")"#, V(r#""HELLO""#)),
    (r#"string_trim_basic"#, r#"trim("  hello  ")"#, V(r#""hello""#)),
    (r#"string_trim_no_whitespace"#, r#"trim("hello")"#, V(r#""hello""#)),
    (r#"string_trim_only_whitespace"#, r#"trim("   ")"#, V(r#""""#)),
    (r#"map_non_array_arg"#, r#"map(1, add_one)"#, E(r#"argument array type mismatch"#)),
    (r#"map_non_function_callback"#, r#"map([], 1)"#, E(r#"integer is not callable"#)),
    (r#"reduce_non_array_arg"#, r#"reduce(1, 0, sum)"#, E(r#"argument array type mismatch"#)),
    (r#"reduce_non_function_callback"#, r#"reduce([], 0, 1)"#, E(r#"integer is not callable"#)),
    (r#"filter_non_array_arg"#, r#"filter(1, is_even)"#, E(r#"argument array type mismatch"#)),
    (r#"filter_non_function_callback"#, r#"filter([], 1)"#, E(r#"integer is not callable"#)),
    (r#"filter_callback_returns_non_boolean"#, r#"filter([1], add_one)"#, E(r#"filter function must return a boolean"#)),
    (r#"find_non_array_arg"#, r#"find(1, is_even)"#, E(r#"argument array type mismatch"#)),
    (r#"find_non_function_callback"#, r#"find([], 1)"#, E(r#"integer is not callable"#)),
    (r#"find_callback_returns_non_boolean"#, r#"find([1], add_one)"#, E(r#"find function must return a boolean"#)),
    (r#"find_index_non_array_arg"#, r#"find_index(1, is_even)"#, E(r#"argument array type mismatch"#)),
    (r#"find_index_non_function_callback"#, r#"find_index([], 1)"#, E(r#"integer is not callable"#)),
    (r#"find_index_callback_returns_non_boolean"#, r#"find_index([1], add_one)"#, E(r#"find_index function must return a boolean"#)),
    (r#"for_each_non_array_arg"#, r#"for_each(1, add_one)"#, E(r#"argument array type mismatch"#)),
    (r#"for_each_non_function_callback"#, r#"for_each([], 1)"#, E(r#"integer is not callable"#)),
    (r#"index_of_non_array_arg"#, r#"array_index_of(1, 1, 0)"#, E(r#"argument array type mismatch"#)),
    (r#"index_of_non_integer_from_index"#, r#"array_index_of([], 1, "a")"#, E(r#"argument from_index type mismatch"#)),
    (r#"includes_non_array_arg"#, r#"array_includes(1, 1, 0)"#, E(r#"argument array type mismatch"#)),
    (r#"includes_non_integer_from_index"#, r#"array_includes([], 1, "a")"#, E(r#"argument from_index type mismatch"#)),
    (r#"join_non_array_arg"#, r#"join(1, ",")"#, E(r#"argument array type mismatch"#)),
    (r#"join_non_string_separator"#, r#"join([], 1)"#, E(r#"argument separator type mismatch"#)),
    (r#"slice_non_array_arg"#, r#"array_slice(1, 0, 1)"#, E(r#"argument array type mismatch"#)),
    (r#"slice_non_integer_begin"#, r#"array_slice([], "a", 1)"#, E(r#"argument begin_index type mismatch"#)),
    (r#"slice_non_integer_end"#, r#"array_slice([], 0, "a")"#, E(r#"argument end_index type mismatch"#)),
    (r#"string_char_at_non_string"#, r#"char_at(1, 0)"#, E(r#"argument text type mismatch"#)),
    (r#"string_char_at_non_integer_index"#, r#"char_at("hi", "a")"#, E(r#"argument index type mismatch"#)),
    (r#"string_char_at_negative_index"#, r#"char_at("hello", (-1))"#, E(r#"Index out of bounds: index cannot be negative"#)),
    (r#"string_char_code_at_non_string"#, r#"char_code_at(1, 0)"#, E(r#"argument text type mismatch"#)),
    (r#"string_char_code_at_non_integer_index"#, r#"char_code_at("hi", "a")"#, E(r#"argument index type mismatch"#)),
    (r#"string_char_code_at_negative_index"#, r#"char_code_at("hello", (-1))"#, E(r#"Index out of bounds: index cannot be negative"#)),
    (r#"string_match_invalid_regex"#, r#"match_str("hello", "[")"#, E(r#"invalid regex"#)),
    (r#"string_replace_regex_invalid_regex"#, r#"replace_regex("h", "[", "a")"#, E(r#"invalid regex"#)),
    (r#"plus_overflow"#, r#"9223372036854775807 + 1"#, E(r#"integer overflow in Plus"#)),
    (r#"minus_overflow"#, r#"(-9223372036854775807 - 1) - 1"#, E(r#"integer overflow in Minus"#)),
    (r#"mul_overflow"#, r#"(-9223372036854775807 - 1) * (-1)"#, E(r#"integer overflow in Multiply"#)),
    (r#"mul_overflow_large"#, r#"9223372036854775807 * 2"#, E(r#"integer overflow in Multiply"#)),
    (r#"div_overflow"#, r#"(-9223372036854775807 - 1) / (-1)"#, E(r#"integer overflow in Divide"#)),
    (r#"mod_overflow"#, r#"(-9223372036854775807 - 1) % (-1)"#, E(r#"integer overflow in Mod"#)),
    (r#"negative_overflow"#, r#"-(-9223372036854775807 - 1)"#, E(r#"integer overflow in Negative"#)),
    (r#"shl_by_64"#, r#"1 << 64"#, E(r#"Shift amount for ShiftLeft must be between 0 and 63"#)),
    (r#"shl_by_negative"#, r#"1 << (-1)"#, E(r#"Shift amount for ShiftLeft must be between 0 and 63"#)),
    (r#"shr_by_64"#, r#"1 >> 64"#, E(r#"Shift amount for ShiftRight must be between 0 and 63"#)),
    (r#"shr_by_negative"#, r#"1 >> (-1)"#, E(r#"Shift amount for ShiftRight must be between 0 and 63"#)),
    (r#"plus_at_max"#, r#"9223372036854775806 + 1"#, V(r#"9223372036854775807"#)),
    (r#"minus_at_min"#, r#"(-9223372036854775807) - 1"#, V(r#"(-9223372036854775807 - 1)"#)),
    (r#"div_min_by_one"#, r#"(-9223372036854775807 - 1) / 1"#, V(r#"(-9223372036854775807 - 1)"#)),
    (r#"mod_negative"#, r#"(-7) % 2"#, V(r#"(-1)"#)),
    (r#"shl_by_63"#, r#"1 << 63"#, V(r#"(-9223372036854775807 - 1)"#)),
    (r#"shr_by_63"#, r#"(-9223372036854775807 - 1) >> 63"#, V(r#"(-1)"#)),
    (r#"equal_arrays"#, r#"[1, 2] == [1, 2]"#, V(r#"true"#)),
    (r#"equal_arrays_differ"#, r#"[1, 2] == [2, 1]"#, V(r#"false"#)),
    (r#"equal_arrays_len"#, r#"[1] == [1, 2]"#, V(r#"false"#)),
    (r#"equal_empty_arrays"#, r#"[] == []"#, V(r#"true"#)),
    (r#"not_equal_arrays"#, r#"[1, 2] != [1, 2]"#, V(r#"false"#)),
    (r#"not_equal_arrays_differ"#, r#"[1] != [2]"#, V(r#"true"#)),
    (r#"equal_tuples"#, r#"(1, "a") == (1, "a")"#, V(r#"true"#)),
    (r#"equal_tuples_differ"#, r#"(1, "a") == (1, "b")"#, V(r#"false"#)),
    (r#"equal_tuple_mixed_types"#, r#"(1,) == ("1",)"#, V(r#"false"#)),
    (r#"equal_array_vs_tuple"#, r#"[1] == (1,)"#, V(r#"false"#)),
    (r#"equal_array_vs_int"#, r#"[1] == 1"#, V(r#"false"#)),
    (r#"equal_nested"#, r#"[(1, [true])] == [(1, [true])]"#, V(r#"true"#)),
    (r#"equal_nested_differ"#, r#"[(1, [true])] == [(1, [false])]"#, V(r#"false"#)),
    (r#"equal_unevaluated_elements"#, r#"[(1 + 1)] == [2]"#, V(r#"true"#)),
    (r#"equal_nested_unevaluated_elements"#, r#"([(2 * 3)],) == ([6],)"#, V(r#"true"#)),
    (r#"is_member_of_array_of_arrays"#, r#"[1, 2] _: [[0], [1, 2]]"#, V(r#"true"#)),
    (r#"is_member_of_array_of_arrays_missing"#, r#"[2, 1] _: [[1, 2]]"#, V(r#"false"#)),
    (r#"is_member_of_unevaluated"#, r#"[2] _: [[(1 + 1)]]"#, V(r#"true"#)),
    (r#"is_member_of_tuples"#, r#"(1, "a") _: [(1, "a"), (2, "b")]"#, V(r#"true"#)),
    (r#"index_of_unevaluated_array"#, r#"array_index_of([[0], [(1 + 1)]], [2], 0)"#, V(r#"1"#)),
    (r#"includes_unevaluated_array"#, r#"array_includes([[(1 + 1)]], [2], 0)"#, V(r#"true"#)),
];

#[tokio::test]
async fn stdlib_rows() {
    let mut failures = Vec::new();
    for (name, src, want) in ROWS {
        let src = format!("{PRELUDE}{src}");
        let got = eval(&src).await;
        match (want, got) {
            (V(w), Ok(v)) => {
                let w = eval(&format!("{PRELUDE}{w}")).await;
                if w.as_ref() != Ok(&v) {
                    failures.push(format!("{name}: got {v:?}, want {w:?}"));
                }
            }
            (V(w), Err(e)) => failures.push(format!("{name}: error {e:?}, want value of {w}")),
            (E(w), Ok(v)) => failures.push(format!("{name}: got {v:?}, want error {w:?}")),
            (E(w), Err(e)) => {
                if !e.contains(w) {
                    failures.push(format!("{name}: error {e:?} does not contain {w:?}"));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

// ---- basics ----

#[tokio::test]
async fn basics() {
    assert_eq!(ok("1+1").await, 2.into());
    assert_eq!(ty("1+1"), Type::Integer);
    assert_eq!(ok("to_string(100*2)").await, "200".into());
    assert_eq!(ty("to_string(100*2)"), Type::String);
    assert_eq!(ok("[1,2,3][1]").await, 2.into());
    assert_eq!(ok("[1,2,3][-1]").await, 3.into());
    assert_eq!(ok("(1,\"a\").1").await, "a".into());
    assert_eq!(ok("let a = 1; b = a + 1 in b * 10").await, 20.into());
    assert_eq!(ok("`a${to_string(1+1)}b${\"c\"}`").await, "a2bc".into());
    assert_eq!(
        ty("(1, \"a\")"),
        Type::tuple_of(vec![Type::Integer, Type::String])
    );
    assert_eq!(ty("[[1]]"), Type::array_of(Type::array_of(Type::Integer)));
    assert_eq!(ok("if 1 > 2 then \"a\" else \"b\"").await, "b".into());
    err("[1][5]", "index out of bounds").await;
    err("1 / 0", "division by zero").await;
}

#[tokio::test]
async fn functions_and_closures() {
    assert_eq!(ok("let f(x) = x * 2 in f(21)").await, 42.into());
    assert_eq!(
        ok("let even(n) = if n == 0 then true else odd(n - 1); \
            odd(n) = if n == 0 then false else even(n - 1) in even(10)")
        .await,
        true.into()
    );
    // Closures capture their defining scope (BEA-19).
    assert_eq!(
        ok("let adder(n) = (let add(x) = x + n in add) in adder(1)(41)").await,
        42.into()
    );
    assert_eq!(
        ok("let mk(n) = (let f(x) = x + n in f); fs = map([1, 2, 3], mk) in map(fs, (let g(f) = f(10) in g))")
            .await,
        arr(vec![11.into(), 12.into(), 13.into()])
    );
    // Lexical, not dynamic, scoping.
    assert_eq!(
        ok("let n = 1; f(x) = x + n in (let n = 100 in f(0))").await,
        1.into()
    );
    // Array literals inside functions (BEA-22).
    assert_eq!(
        ok("let f(x) = [x, x + 1] in f(1)").await,
        arr(vec![1.into(), 2.into()])
    );
    // Builtins and user functions are values.
    assert_eq!(ok("let f = to_string in f(1)").await, "1".into());
}

#[tokio::test]
async fn call_errors() {
    let e = compile_err("let a = 1 in a(1)");
    assert!(e.message().contains("integer is not callable"), "{e}");
    let e = compile_err("let f(x) = x in f(1, 2)");
    assert!(e.message().contains("expected 1 arguments, got 2"), "{e}");
    let e = compile_err("to_string(1, 2)");
    assert!(e.message().contains("too many arguments"), "{e}");
    let e = compile_err("split(\"a\")");
    assert!(e.message().contains("missing argument"), "{e}");
    // Also through a function-typed parameter.
    err(
        "let f(x) = x; g(h) = h(1, 2) in g(f)",
        "expected 1 arguments, got 2",
    )
    .await;
}

#[tokio::test]
async fn shadowing() {
    assert_eq!(ok("let a = 1 in let a = 2 in a").await, 2.into());
    assert_eq!(ok("let a = 1; a = 2 in a").await, 2.into());
    assert_eq!(
        ok("let to_string(x) = x + 1 in to_string(1)").await,
        2.into()
    );
    assert_eq!(ok("let f(a) = a in let a = 5 in f(1)").await, 1.into());
}

#[tokio::test]
async fn to_string_formatting() {
    assert_eq!(ok("to_string(\"a\")").await, "\"a\"".into());
    assert_eq!(ok("to_string(true)").await, "true".into());
    assert_eq!(ok("to_string([1, 2])").await, "[1,2]".into());
    assert_eq!(ok("to_string((1, \"a\"))").await, "(1,\"a\")".into());
    assert_eq!(ok("to_string([\"a\"])").await, "[\"a\"]".into());
}

#[tokio::test]
async fn integer_overflow_is_an_error() {
    err("9223372036854775807 + 1", "integer overflow in Plus").await;
    err("(0 - 9223372036854775807) - 2", "integer overflow in Minus").await;
    err("9223372036854775807 * 2", "integer overflow in Multiply").await;
    err(
        "(0 - 9223372036854775807 - 1) / (0 - 1)",
        "integer overflow in Divide",
    )
    .await;
    err(
        "(0 - 9223372036854775807 - 1) % (0 - 1)",
        "integer overflow in Mod",
    )
    .await;
    err("-(0 - 9223372036854775807 - 1)", "overflow").await;
    err("1 << 64", "Shift amount").await;
}

#[tokio::test]
async fn structural_equality() {
    assert_eq!(ok("[1, 2] == [1, 2]").await, true.into());
    assert_eq!(ok("[1, 2] == [2, 1]").await, false.into());
    assert_eq!(ok("(1, \"a\") == (1, \"a\")").await, true.into());
    assert_eq!(ok("[[1], [2]] != [[1], [3]]").await, true.into());
    assert_eq!(ok("\"a\" _: [\"b\", \"a\"]").await, true.into());
    // Values of different types are never equal.
    assert_eq!(ok("1 == \"1\"").await, false.into());
    let e = compile_err("1 < \"1\"");
    assert!(e.message().contains("Comparison not implemented"), "{e}");
}

#[tokio::test]
async fn regexes() {
    assert_eq!(ok("\"abc\" =~ \"^a\"").await, true.into());
    assert_eq!(ok("\"abc\" !~ \"^b\"").await, true.into());
    assert_eq!(
        ok("replace_regex(\"aaa\", \"a+\", \"b\")").await,
        "b".into()
    );
    let e = compile_err("\"abc\" =~ \"[\"");
    assert!(e.message().contains("invalid regex"), "{e}");
    assert_eq!((e.line(), e.column()), (1, 10));
    // A computed pattern is compiled at run time.
    err("let p = \"[\" in \"a\" =~ p", "regex").await;
}

#[tokio::test]
async fn regex_cache_is_bounded() {
    let prog = compile(
        "let p(i) = `^${to_string(i)}$` in \
         filter(map([0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29], \
         (let f(i) = to_string(i) =~ p(i) in f)), (let id(b) = b in id))",
        &Env::new(),
    )
    .unwrap();
    let v = prog.eval(&[]).await.unwrap();
    assert_eq!(v.as_seq().unwrap().len(), 30);
    assert_eq!(prog.regex_cache_len(), 16);
    // Literal patterns never use the cache.
    let prog = compile(
        "\"a\" =~ \"a\" && match_str(\"a\", \"a\") == [\"a\"] && replace_regex(\"a\", \"a\", \"b\") == \"b\"",
        &Env::new(),
    ).unwrap();
    prog.eval(&[]).await.unwrap();
    assert_eq!(prog.regex_cache_len(), 0);
}

// ---- compile-time checks ----

#[test]
fn compile_errors_have_positions() {
    let e = compile_err("1 +\n  foo");
    assert_eq!(e.to_string(), "CompileError at 2:3: \"foo\" is undefined");
    assert!(!e.is_syntax_error());
    let e = compile_err("1 +");
    assert!(e.is_syntax_error());
    assert!(e.to_string().starts_with("SyntaxError at 1:"), "{e}");
    let e = compile_err("a = 1");
    assert!(e.is_syntax_error());
    assert!(
        e.message().contains("only allowed between `let` and `in`"),
        "{e}"
    );
}

#[test]
fn cycles_are_compile_errors() {
    let e = compile_err("let a = b; b = a in a");
    assert_eq!(e.message(), "cyclic binding: a -> b -> a");
    let e = compile_err("let a = a + 1 in 1");
    assert_eq!(e.message(), "cyclic binding: a -> a");
    let e = compile_err("let x = f(); f() = x in x");
    assert!(e.message().contains("cyclic binding"), "{e}");
    // Recursive functions are fine.
    assert_eq!(
        ty("let f(n) = if n == 0 then 0 else f(n - 1) in f(3)"),
        Type::Integer
    );
}

#[tokio::test]
async fn let_is_lazy_and_order_independent() {
    assert_eq!(ok("let a = b; b = 1 in a").await, 1.into());
    assert_eq!(ok("let x = 1 / 0 in 2").await, 2.into());
    // Bindings are evaluated once.
    let prog = compile(
        "let fib(n) = if n < 2 then n else fib(n - 1) + fib(n - 2); x = fib(15) in \
         x + x + x + x + x + x + x + x + x + x",
        &Env::new(),
    )
    .unwrap();
    let (once, _) = compile(
        "let fib(n) = if n < 2 then n else fib(n - 1) + fib(n - 2) in fib(15)",
        &Env::new(),
    )
    .unwrap()
    .eval_counting(&[], EvalLimits::default())
    .await;
    let _ = once.unwrap();
    let (v, steps) = prog.eval_counting(&[], EvalLimits::default()).await;
    assert_eq!(v.unwrap(), 6100.into());
    let (_, single) = compile(
        "let fib(n) = if n < 2 then n else fib(n - 1) + fib(n - 2) in fib(15)",
        &Env::new(),
    )
    .unwrap()
    .eval_counting(&[], EvalLimits::default())
    .await;
    assert!(steps < single + 100, "memoized: {steps} vs single {single}");
}

#[test]
fn static_types() {
    assert_eq!(ty("split(\"a,b\", \",\")"), Type::array_of(Type::String));
    assert_eq!(ty("map([1], to_string)"), Type::array_of(Type::String));
    assert_eq!(
        ty("reduce([1, 2], 0, (let s(a, b) = a + b in s))"),
        Type::Integer
    );
    assert_eq!(ty("find([true], (let id(b) = b in id))"), Type::Boolean);
    assert_eq!(ty("find([1], (let e(b) = b == 1 in e))"), Type::Any);
    assert_eq!(ty("let f(x) = x in f").to_string(), "fn f/1");
    assert_eq!(ty("to_string").to_string(), "fn to_string");
    let e = compile_err("if 1 then 2 else 3");
    assert!(e.message().contains("is not a Boolean"), "{e}");
    let e = compile_err("if true then 2 else \"a\"");
    assert!(
        e.message().contains("Condition return type must be same"),
        "{e}"
    );
    let e = compile_err("[1, \"a\"]");
    assert!(
        e.message().contains("array member must have same type"),
        "{e}"
    );
    let e = compile_err("let f(x) = x + 1 in f(\"a\")");
    assert!(e.message().contains("expected integer, got string"), "{e}");
}

/// `n` functions, each calling the previous one from inside `d` levels of
/// nested expressions.
fn call_chain(n: usize, d: usize) -> String {
    let mut src = String::from("let f0(x) = x");
    for i in 1..n {
        let (open, close) = ("1 - (".repeat(d), ")".repeat(d));
        src.push_str(&format!("; f{i}(x) = {open}f{}(x){close}", i - 1));
    }
    src.push_str(&format!(" in f{}(1)", n - 1));
    src
}

#[test]
fn checker_is_stack_safe() {
    on_small_stack(|| {
        for (n, d) in [(64, 0), (64, 7), (30, 16), (10, 50), (3, 250)] {
            let p = compile(&call_chain(n, d), &Env::new())
                .unwrap_or_else(|e| panic!("n={n} d={d}: {e}"));
            assert_eq!(p.output_type(), &Type::Integer);
        }
        for (n, d) in [(65, 0), (600, 0), (64, 250)] {
            let e = compile(&call_chain(n, d), &Env::new()).unwrap_err();
            assert!(
                e.message().contains("too complex to type check"),
                "n={n} d={d}: {e}"
            );
        }
        // Types that grow on each recursive call never reach a fixpoint.
        for src in [
            "let f(n, a) = if n == 0 then a else f(n - 1, [a]) in f(600, [])",
            "let f(n) = if n == 0 then [] else [f(n - 1)] in f(3)",
        ] {
            let e = compile(src, &Env::new()).unwrap_err();
            assert!(
                e.message().contains("too complex") || e.message().contains("cannot infer"),
                "{src}: {e}"
            );
        }
    });
}

// ---- host objects and functions ----

#[tokio::test]
async fn host_objects() {
    let env = request_env();
    let gets = Arc::new(AtomicUsize::new(0));
    let req = [request(&gets)];
    let run = |src: &'static str| {
        let env = env.clone();
        let req = req.clone();
        async move { eval_in(src, &env, &req).await }
    };
    assert_eq!(run("request.listener").await.unwrap(), "http".into());
    assert_eq!(run("request.target.port + 1").await.unwrap(), 444.into());
    // Objects with a value act as that value.
    assert_eq!(
        run("request.target == \"example.com:443\"").await.unwrap(),
        true.into()
    );
    assert_eq!(
        run("request.target =~ \":443$\"").await.unwrap(),
        true.into()
    );
    assert_eq!(
        run("`to ${request.target}`").await.unwrap(),
        "to example.com:443".into()
    );
    assert_eq!(
        run("has_prefix(request.target, \"example\")")
            .await
            .unwrap(),
        true.into()
    );
    // The output is coerced to the value.
    assert_eq!(
        run("request.target").await.unwrap(),
        "example.com:443".into()
    );
    let p = compile("request.target", &env).unwrap();
    assert_eq!(p.output_type(), &Type::String);
    let p = compile("[request.target]", &env).unwrap();
    assert_eq!(p.output_type(), &Type::array_of(Type::String));
    assert_eq!(
        p.eval(&req).await.unwrap(),
        arr(vec!["example.com:443".into()])
    );
    // Unknown fields and objects without a value are compile errors.
    let e = compile("request.nope", &env).unwrap_err();
    assert!(e.message().contains("has no field `nope`"), "{e}");
    // An object without a value only equals itself.
    let e = compile("request == \"x\"", &env).unwrap_err();
    assert!(e.message().contains("Comparison not implemented"), "{e}");
    assert_eq!(run("request == request").await.unwrap(), true.into());
    let e = compile("has_prefix(1, \"a\")", &env).unwrap_err();
    assert!(
        e.message()
            .contains("type mismatch, required: string provided: integer"),
        "{e}"
    );
    // Field reads go to the host each time.
    gets.store(0, Ordering::Relaxed);
    run("request.listener == \"http\" && request.listener != \"x\"")
        .await
        .unwrap();
    assert_eq!(gets.load(Ordering::Relaxed), 2);
    // Wrong number of global values.
    let p = compile("1", &env).unwrap();
    let e = p.eval(&[]).await.unwrap_err();
    assert!(
        e.to_string().contains("expected 1 global values, got 0"),
        "{e}"
    );
}

#[tokio::test]
async fn concurrent_evaluations() {
    let prog = Arc::new(
        compile(
            "let f(n) = if n == 0 then 0 else n + f(n - 1) in f(50)",
            &Env::new(),
        )
        .unwrap(),
    );
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let p = prog.clone();
        tasks.push(spawn(async move { p.eval(&[]).await.unwrap() }));
    }
    for t in tasks {
        assert_eq!(t.await.unwrap(), 1275.into());
    }
}

// ---- limits ----

#[tokio::test]
async fn recursion_limit() {
    err(
        "let f(n) = if n == 0 then 0 else 1 + f(n - 1) in f(100000)",
        "recursion limit exceeded",
    )
    .await;
    assert_eq!(
        ok("let f(n) = if n == 0 then 0 else 1 + f(n - 1) in f(50)").await,
        50.into()
    );
}

#[test]
fn depth_limit_is_stack_safe_on_2mib_thread() {
    on_small_stack(|| {
        rt().block_on(async {
            err(
                "let f(n) = if n == 0 then 0 else 1 + f(n - 1) in f(100000)",
                "recursion limit exceeded",
            )
            .await;
            err(
                "let f(n) = if n == 0 then [] else [f(n - 1)] in f(10000)",
                "",
            )
            .await;
            // Each level uses two evaluation frames (the call and the `if`).
            let deep = format!(
                "let f(n) = if n == 0 then 0 else f(n - 1) in f({})",
                MAX_EVAL_DEPTH / 2 - 10
            );
            assert_eq!(ok(&deep).await, 0.into());
        })
    });
}

#[tokio::test]
async fn step_budget() {
    let exp = "let f(n) = if n == 0 then 1 else f(n - 1) + f(n - 1) in f(40)";
    err(exp, "evaluation step budget exceeded").await;
    // Each evaluation gets a fresh budget.
    let prog = compile(
        "let f(n) = if n == 0 then 1 else f(n - 1) + f(n - 1) in f(10)",
        &Env::new(),
    )
    .unwrap();
    for _ in 0..1000 {
        assert_eq!(prog.eval(&[]).await.unwrap(), 1024.into());
    }
    // Custom limits.
    let tight = EvalLimits {
        max_depth: 8,
        max_steps: 1_000_000,
    };
    let e = prog.eval_with_limits(&[], tight).await.unwrap_err();
    assert!(e.to_string().contains("recursion limit exceeded"), "{e}");
    let tight = EvalLimits {
        max_depth: 256,
        max_steps: 100,
    };
    let e = prog.eval_with_limits(&[], tight).await.unwrap_err();
    assert!(
        e.to_string().contains("step budget exceeded: 100 steps"),
        "{e}"
    );
}

#[tokio::test]
async fn realistic_filters_use_few_steps() {
    let env = request_env();
    let gets = Arc::new(AtomicUsize::new(0));
    let req = [request(&gets)];
    let filter = "request.listener == \"http\" && (request.target.host =~ \"\\\\.com$\" || \
                  request.target.port _: [80, 443, 8080]) && !has_prefix(request.target.host, \"internal.\")";
    let prog = compile(filter, &env).unwrap();
    assert_eq!(prog.output_type(), &Type::Boolean);
    let (v, steps) = prog.eval_counting(&req, EvalLimits::default()).await;
    assert_eq!(v.unwrap(), true.into());
    assert!(steps < 50, "{steps} steps");
    // A 1000-term `||` chain (BEA-24) is far within the budget.
    let mut src = String::from("request.listener == \"x0\"");
    for i in 1..1000 {
        src.push_str(&format!(" || request.listener == \"x{i}\""));
    }
    let prog = compile(&src, &env).unwrap();
    let (v, steps) = prog.eval_counting(&req, EvalLimits::default()).await;
    assert_eq!(v.unwrap(), false.into());
    assert!(steps < 5_000, "{steps} steps");
}

#[test]
fn value_depth_is_limited() {
    on_small_stack(|| {
        rt().block_on(async {
            // `find` returns `any` here, so the type does not grow while the
            // value nests 7 levels deeper on each call (`find` returns the element).
            let src = "let f(n, a) = if n == 0 then a else \
                       f(n - 1, find([[[[[[[[a]]]]]]]], (let t(x) = true in t))) in f(100, 1)";
            err(src, "value nested too deeply").await;
            let src = src.replace("f(100, 1)", "f(20, 1)");
            assert_eq!(eval(&src).await.unwrap().depth(), 140);
        })
    });
}

#[tokio::test]
async fn string_length_is_limited() {
    err(
        "let d(s, n) = if n == 0 then s else d(`${s}${s}`, n - 1) in d(\"a\", 30)",
        "string too long",
    )
    .await;
}

#[tokio::test]
async fn template_interpolation() {
    // Scalars are converted; strings are not quoted.
    assert_eq!(
        ok(r#"`${"s"} ${1 + 1} ${-3} ${true} ${1 > 2}`"#).await,
        "s 2 -3 true false".into()
    );
    // The conversion follows the argument types of each instantiation.
    assert_eq!(
        ok(r#"let f(x) = `<${x}>` in `${f(1)}${f("a")}${f(true)}`"#).await,
        "<1><a><true>".into()
    );
    for (src, want) in [
        (
            "`${[1]}`",
            "cannot interpolate [integer] into a template; use join(...) or to_string(...)",
        ),
        (
            "`${(1, 2)}`",
            "cannot interpolate (integer,integer) into a template; use to_string(...)",
        ),
        ("`${split}`", "cannot interpolate fn split into a template"),
        (
            "let f(x) = `${x}` in f([1])",
            "cannot interpolate [integer]",
        ),
    ] {
        let e = compile_err(src);
        assert!(e.message().contains(want), "`{src}`: {e}");
    }

    // Host objects: by value, or a compile error without one.
    let env = request_env();
    let gets = Arc::new(AtomicUsize::new(0));
    let req = [request(&gets)];
    assert_eq!(
        eval_in("`${request.target}:${request.target.port}`", &env, &req)
            .await
            .unwrap(),
        "example.com:443:443".into()
    );
    let e = compile("`${request}`", &env).unwrap_err();
    assert!(
        e.message()
            .contains("cannot interpolate request into a template: the object has no value"),
        "{e}"
    );

    // `any` is checked when the program runs.
    let env = Env::new().with_global("x", Type::Any);
    let run = |v: Value| {
        let env = env.clone();
        async move { eval_in("`<${x}>`", &env, &[v]).await }
    };
    assert_eq!(run(7.into()).await.unwrap(), "<7>".into());
    assert_eq!(
        run(Value::object(Addr { host: "h", port: 1 }))
            .await
            .unwrap(),
        "<h:1>".into()
    );
    let e = run(arr(vec![1.into()])).await.unwrap_err();
    assert!(
        e.contains("cannot interpolate array into a template; use join(...)"),
        "{e}"
    );
    let e = run(request(&gets)).await.unwrap_err();
    assert!(e.contains("the object has no value"), "{e}");

    // Conversions count against the step budget.
    let prog = compile("`${1}${2}${3}${4}`", &Env::new()).unwrap();
    let tight = EvalLimits {
        max_depth: 256,
        max_steps: 3,
    };
    let e = prog.eval_with_limits(&[], tight).await.unwrap_err();
    assert!(e.to_string().contains("step budget exceeded"), "{e}");
}

#[tokio::test]
async fn guide_examples() {
    assert_eq!(ok("false && 1 / 0 == 1").await, false.into());
    assert_eq!(ok("true || 1 / 0 == 1").await, true.into());
    err("true ^^ 1 / 0 == 1", "division by zero").await;
    assert_eq!(
        ok("let id(x) = x in (id(1), id(\"a\"))").await,
        Value::tuple(vec![1.into(), "a".into()])
    );
    assert_eq!(
        ok("let double(x) = x * 2 in map([1, 2, 3], double)").await,
        arr(vec![2.into(), 4.into(), 6.into()])
    );
    let e = compile("request.target.hots", &request_env()).unwrap_err();
    assert!(e.message().contains("has no field `hots`"), "{e}");
    let e = compile_err("1 + \"a\"");
    assert!(
        e.message()
            .contains("operand of `+`: expected integer, got string"),
        "{e}"
    );
    let e = compile_err("if 1 then 2 else 3");
    assert!(
        e.message()
            .contains("Condition type integer is not a Boolean"),
        "{e}"
    );
    let e = compile_err("split(\"a\")");
    assert_eq!(e.message(), "missing argument: separator");
}

// ---- review fixes (PR #732) ----

/// Describes the kinds of its arguments, e.g. `"object,string"`.
struct Kinds;

#[async_trait]
impl HostFunction for Kinds {
    async fn call(&self, args: Vec<Value>) -> Result<Value> {
        let kinds: Vec<String> = args
            .iter()
            .map(|a| match a {
                Value::Array(items) => {
                    let inner: Vec<&str> = items.iter().map(Value::kind).collect();
                    format!("[{}]", inner.join(","))
                }
                v => v.kind().to_string(),
            })
            .collect();
        Ok(kinds.join(",").into())
    }
}

fn kinds_env() -> Env {
    let request = ObjectType::new("request")
        .with_field("listener", Type::String)
        .with_field("target", addr_type());
    let request = Type::object(request);
    Env::new()
        .with_global("request", request.clone())
        .with_function("of_request", vec![request], Type::String, Kinds)
        .with_function("of_address", vec![addr_type()], Type::String, Kinds)
        .with_function("of_string", vec![Type::String], Type::String, Kinds)
        .with_function("of_any", vec![Type::Any], Type::String, Kinds)
        .with_function(
            "of_strings",
            vec![Type::array_of(Type::String)],
            Type::String,
            Kinds,
        )
}

/// Review comment 1: object parameters of host functions get the object.
#[tokio::test]
async fn host_functions_receive_declared_objects() {
    let env = kinds_env();
    let gets = Arc::new(AtomicUsize::new(0));
    let req = [request(&gets)];
    for (src, want) in [
        ("of_request(request)", "object"),
        ("of_address(request.target)", "object"),
        // a parameter of a plain type gets the object's value
        ("of_string(request.target)", "string"),
        ("of_strings([request.target])", "[string]"),
        // also after joining with a string in an `if` or array
        ("of_string(if true then request.target else \"\")", "string"),
        (
            "of_strings([if true then request.target else \"\"])",
            "[string]",
        ),
        // `any` passes the argument unchanged
        ("of_any(request)", "object"),
        ("of_any(request.target)", "object"),
        ("of_any(1)", "integer"),
        // also when called through a function value
        ("let f = of_request in f(request)", "object"),
        ("map([request.target], of_string)", "[string]"),
    ] {
        let got = eval_in(src, &env, &req)
            .await
            .unwrap_or_else(|e| panic!("{src}: {e}"));
        let want: Value = if want == "[string]" && src.starts_with("map") {
            arr(vec!["string".into()])
        } else {
            want.into()
        };
        assert_eq!(got, want, "{src}");
    }
}

/// Review comment 2: calls made by higher-order builtins are charged.
#[tokio::test]
async fn higher_order_calls_use_steps() {
    let long = "x".repeat(10_000);
    let limits = EvalLimits {
        max_depth: MAX_EVAL_DEPTH,
        max_steps: 1_000,
    };
    for src in [
        format!("let id(c) = c in map(split(\"{long}\", \"\"), id)"),
        format!("let t(c) = true in filter(split(\"{long}\", \"\"), t)"),
        format!("let t(c) = false in find_index(split(\"{long}\", \"\"), t)"),
        format!("let t(c) = 1 in for_each(split(\"{long}\", \"\"), t)"),
        format!("let s(a, c) = a in reduce(split(\"{long}\", \"\"), \"\", s)"),
        format!("map(split(\"{long}\", \"\"), to_string)"),
    ] {
        let prog = compile(&src, &Env::new()).unwrap();
        match prog.eval_with_limits(&[], limits).await {
            Ok(_) => panic!("{}...: expected the step budget error", &src[..30]),
            Err(e) => assert!(
                e.to_string().contains("step budget exceeded"),
                "{}: {e}",
                &src[..30]
            ),
        }
    }
    let env = request_env();
    let gets = Arc::new(AtomicUsize::new(0));
    let src = format!("map(split(\"{long}\", \"\"), (let p(c) = has_prefix(c, \"x\") in p))");
    let prog = compile(&src, &env).unwrap();
    match prog.eval_with_limits(&[request(&gets)], limits).await {
        Ok(_) => panic!("host function calls: expected the step budget error"),
        Err(e) => assert!(e.to_string().contains("step budget exceeded"), "{e}"),
    }
}

/// Review comment 3: a local function is equal to itself.
#[tokio::test]
async fn local_function_identity() {
    assert_eq!(
        ok("let f(x) = x in array_includes([f], f, 0)").await,
        true.into()
    );
    assert_eq!(
        ok("let f(x) = x in array_index_of([f], f, 0)").await,
        0.into()
    );
    assert_eq!(ok("let f(x) = x in f == f").await, true.into());
    assert_eq!(ok("let f(x) = x in f _: [f]").await, true.into());
    assert_eq!(ok("let f(x) = x; g(x) = x in f == g").await, false.into());
    // the same definition in different scope instances are different closures
    assert_eq!(
        ok("let mk(n) = (let f(x) = x + n in f) in mk(1) == mk(2)").await,
        false.into()
    );
}

/// Review comment 4: bindings inside function bodies are per call.
#[tokio::test]
async fn per_call_bindings_are_not_cycles() {
    for (src, want) in [
        (
            "let f(n) = (let x = if n == 0 then 0 else f(n - 1) in x) in f(3)",
            0,
        ),
        (
            "let f(n) = (let x = if n == 0 then 0 else f(n - 1) + 1 in x) in f(5)",
            5,
        ),
        (
            "let even(n) = (let r = if n == 0 then 1 else odd(n - 1) in r); \
             odd(n) = (let r = if n == 0 then 0 else even(n - 1) in r) in even(10)",
            1,
        ),
        (
            "let f(n) = (let a = b; b = if n == 0 then 7 else f(n - 1) in a) in f(4)",
            7,
        ),
    ] {
        assert_eq!(ok(src).await, want.into(), "{src}");
    }
    for (src, want) in [
        ("let a = b; b = a in a", "cyclic binding: a -> b -> a"),
        ("let x = f(1); f(n) = x + n in x", "cyclic binding: x -> x"),
        ("let a = (a, 1) in a", "cyclic binding: a -> a"),
        (
            "let f(n) = (let x = x in x) in f(1)",
            "cyclic binding: x -> x",
        ),
        (
            "let f(n) = (let a = b; b = a in a) in f(1)",
            "cyclic binding: a -> b -> a",
        ),
        // a cycle through a function called inside the body of a let in
        // a function is still within one invocation
        (
            "let f(n) = (let x = g(); g() = x in x) in f(1)",
            "cyclic binding: x -> x",
        ),
    ] {
        let e = compile_err(src);
        assert_eq!(e.message(), want, "{src}");
    }
}

/// Function types belong to the program they were compiled in.
#[test]
fn foreign_closure_types_are_rejected() {
    let first = compile("let f(x) = x + 1 in f", &Env::new()).unwrap();
    let env = Env::new().with_global("f", first.output_type().clone());
    for src in ["f(1)", "map([1], f)", "let g(h) = h(1) in g(f)"] {
        let e = compile(src, &env).unwrap_err();
        assert!(
            e.message().contains("belongs to another program"),
            "{src}: {e}"
        );
    }
    // merely passing it around is fine
    assert!(compile("[f]", &env).is_ok());
}

// ---- review fixes, third pass (PR #732) ----

/// Arrays and tuples share their parts; walking one (printing, comparing,
/// forcing, returning it) must not expand the sharing without limit.
#[test]
fn shared_values_are_bounded() {
    on_small_stack(|| {
        rt().block_on(async {
            let build = "let yes(x) = true; f(n, a) = if n == 0 then a else \
                         f(n - 1, find([[a, a]], yes)) in";
            let quick = Duration::from_secs(5);
            for (src, want) in [
                // 2^31 parts: too large to build
                (
                    format!("{build} to_string(f(30, 0)) == \"\""),
                    "value too large",
                ),
                (format!("{build} f(30, 0) == f(30, 0)"), "value too large"),
                (format!("{build} f(30, 0)"), "value too large"),
                // 2^19 parts: walking them takes more steps than the budget
                (
                    format!("{build} to_string(f(18, 0)) == \"\""),
                    "step budget",
                ),
                (
                    format!("{build} join([f(18, 0)], \",\") == \"\""),
                    "step budget",
                ),
                (format!("{build} f(18, 0) == f(18, 0)"), "step budget"),
                (format!("{build} [f(18, 0)] == [f(18, 0)]"), "step budget"),
                (format!("{build} f(18, 0) != f(18, 0)"), "step budget"),
            ] {
                let started = Instant::now();
                match eval(&src).await {
                    Ok(_) => panic!("{src}: expected an error"),
                    Err(e) => assert!(e.contains(want), "{src}: {e}"),
                }
                assert!(started.elapsed() < quick, "{src}: slow");
            }
            // returning one and comparing it with itself are cheap
            for (src, want) in [
                (format!("{build} let x = f(18, 0) in x == x"), true),
                (
                    format!("{build} let x = f(18, 0) in [x, 1] == [x, 1]"),
                    true,
                ),
                (format!("{build} array_includes([f(18, 0)], 1, 0)"), false),
            ] {
                let started = Instant::now();
                assert_eq!(eval(&src).await, Ok(want.into()), "{src}");
                assert!(started.elapsed() < quick, "{src}: slow");
            }
            let started = Instant::now();
            let v = eval(&format!("{build} f(18, 0)")).await.unwrap();
            assert_eq!(v.size(), (1 << 19) - 1);
            assert!(started.elapsed() < quick, "returning: slow");
            // strings count by length
            let s = "x".repeat(STRING_SIZE_UNIT * 100);
            assert_eq!(Value::array(vec![s.into(), 1.into()]).size(), 1 + 101 + 1);
        })
    });
}

/// Types are bounded in size, so exponential types fail fast.
#[test]
fn large_types_are_rejected_quickly() {
    on_small_stack(|| {
        let chain_to = |n: usize, first: &str, step: &str| {
            let mut src = format!("let a0 = {first}");
            for i in 1..=n {
                let prev = format!("a{}", i - 1);
                src.push_str(&format!("; a{i} = {}", step.replace('a', &prev)));
            }
            src + &format!(" in a{n} == a{n}")
        };
        let chain = |first: &str, step: &str| chain_to(30, first, step);
        let mut calls = String::from("let d(x) = (x, x) in ");
        calls.push_str(&"d(".repeat(30));
        calls.push('0');
        calls.push_str(&")".repeat(30));
        calls.push_str(" == 0");
        for src in [chain("(0, 0)", "(a, a)"), chain("[0]", "[(a, a)]"), calls] {
            let started = Instant::now();
            let r = compile(&src, &Env::new());
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "{}: slow",
                &src[..30]
            );
            let e = r.expect_err(&src[..30]);
            assert!(e.message().contains("type too large"), "{e}");
        }
        // arrays of equal elements do not grow
        let started = Instant::now();
        compile(&chain("[0, 0]", "[a, a]"), &Env::new()).unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
        // messages print large types abbreviated
        let src = chain_to(8, "(0, 0)", "(a, a)").replace(" == a8", " + 1");
        let e = compile(&src, &Env::new()).unwrap_err();
        assert!(e.message().contains('…') && e.message().len() < 600, "{e}");
    });
}

#[derive(Debug)]
struct Opaque;

#[async_trait]
impl HostObject for Opaque {
    async fn get(&self, _name: &str) -> Result<Value> {
        Ok(1.into())
    }
}

/// Objects without a value compare by identity.
#[tokio::test]
async fn opaque_objects_compare_by_identity() {
    let t = Type::object(ObjectType::new("opaque").with_field("x", Type::Integer));
    let env = Env::new().with_global("a", t.clone()).with_global("b", t);
    let a = Value::object(Opaque);
    let b = Value::object(Opaque);
    let globals = [a.clone(), b];
    for (src, want) in [
        ("a == b", false),
        ("a != b", true),
        ("a == a", true),
        ("array_includes([a], b, 0)", false),
        ("array_includes([b, a], a, 0)", true),
        ("array_index_of([a], b, 0) == -1", true),
        ("b _: [a]", false),
        ("[a] == [b]", false),
        ("(a, 1) == (a, 1)", true),
    ] {
        assert_eq!(eval_in(src, &env, &globals).await, Ok(want.into()), "{src}");
    }
}
