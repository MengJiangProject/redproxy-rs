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

// ---- records, enums and options ----

mod adt {
    use std::collections::BTreeSet;

    use super::*;

    #[derive(Debug)]
    struct Show;

    #[async_trait]
    impl HostFunction for Show {
        async fn call(&self, args: Vec<Value>) -> Result<Value> {
            Ok(Value::string(args[0].to_string()))
        }
    }

    fn auth_def() -> Arc<RecordDef> {
        Arc::new(
            RecordDef::new("Auth")
                .with_field("username", Type::String)
                .with_field("password", Type::String),
        )
    }

    fn socks_def() -> Arc<RecordDef> {
        Arc::new(
            RecordDef::new("SocksConfig")
                .with_field("server", Type::String)
                .with_field("port", Type::Integer)
                .with_optional_field("auth", Type::Record(auth_def())),
        )
    }

    fn derive_def() -> Arc<RecordDef> {
        Arc::new(
            RecordDef::new("DeriveConfig")
                .with_literal_field("base")
                .with_optional_literal_field("tag")
                .with_optional_field("server", Type::String),
        )
    }

    fn connector() -> Arc<EnumDef> {
        static C: std::sync::OnceLock<Arc<EnumDef>> = std::sync::OnceLock::new();
        C.get_or_init(connector_new).clone()
    }

    fn connector_new() -> Arc<EnumDef> {
        Arc::new(
            EnumDef::new("Connector")
                .with_unit_variant("Deny")
                .with_literal_variant("Static", Type::String)
                .with_literal_variant("Derive", Type::Record(derive_def()))
                .with_variant("Socks", Type::Record(socks_def()))
                .with_variant("Pair", Type::tuple_of(vec![Type::String, Type::Integer])),
        )
    }

    fn env() -> Env {
        Env::new()
            .with_enum(connector())
            .with_global("s", Type::String)
            .with_global("n", Type::Integer)
            .with_function("show", vec![Type::Any], Type::String, Show)
            .with_function(
                "show_socks",
                vec![Type::Record(socks_def())],
                Type::String,
                Show,
            )
            .with_function(
                "show_opt",
                vec![Type::option_of(Type::Integer)],
                Type::String,
                Show,
            )
    }

    fn globals() -> Vec<Value> {
        vec!["host".into(), 7.into()]
    }

    async fn run(src: &str) -> StdResult<Value, String> {
        eval_in(src, &env(), &globals()).await
    }

    async fn show(src: &str) -> String {
        match run(src).await {
            Ok(v) => v.to_string(),
            Err(e) => panic!("`{src}` failed: {e}"),
        }
    }

    async fn fails(src: &str, want: &str) {
        match run(src).await {
            Ok(v) => panic!("`{src}`: expected an error containing {want:?}, got {v}"),
            Err(e) => assert!(
                e.contains(want),
                "`{src}`: error {e:?} does not contain {want:?}"
            ),
        }
    }

    fn compile_in(src: &str) -> StdResult<Program, String> {
        compile(src, &env()).map_err(|e| e.to_string())
    }

    fn type_in(src: &str) -> Type {
        compile_in(src)
            .unwrap_or_else(|e| panic!("`{src}` failed to compile: {e}"))
            .output_type()
            .clone()
    }

    fn set(items: &[&str]) -> BTreeSet<Arc<str>> {
        items.iter().map(|s| Arc::<str>::from(*s)).collect()
    }

    // ---- record literals ----

    #[tokio::test]
    async fn record_values() {
        assert_eq!(show("{}").await, "{}");
        assert_eq!(show(r#"{a: 1, b: "x"}"#).await, r#"{a: 1, b: "x"}"#);
        // fields are kept sorted
        assert_eq!(show(r#"{b: "x", a: 1}"#).await, r#"{a: 1, b: "x"}"#);
        assert_eq!(show("{a: 1,}").await, "{a: 1}");
        assert_eq!(
            show("{a: {b: [1, 2], c: (1, true)}}").await,
            "{a: {b: [1,2], c: (1,true)}}"
        );
        assert_eq!(
            show("let a = 1; b = true in {a, b}").await,
            "{a: 1, b: true}"
        );
        assert_eq!(show("{a: 1}.a + {a: 2}.a").await, "3");
        assert_eq!(show("{a: {b: 5}}.a.b").await, "5");
        assert_eq!(show("{a: 1} == {a: 1}").await, "true");
        assert_eq!(show("{a: 1} == {a: 2}").await, "false");
        assert_eq!(show("{a: 1} == {b: 1}").await, "false");
        assert_eq!(show("{a: 1} != {a: 1, b: 2}").await, "true");
        assert_eq!(show("{} == {}").await, "true");
        assert_eq!(show("[{a: 1}, {a: 2}][1].a").await, "2");
        assert_eq!(show("{a: 1} _: [{a: 1}, {a: 2}]").await, "true");
        assert_eq!(
            show("let a(r) = r.a in map([{a: 1}, {a: 2}], a)").await,
            "[1,2]"
        );
    }

    #[tokio::test]
    async fn record_keys_can_be_reserved_words() {
        assert_eq!(show("{in: 1, if: 2, and: 3}.if").await, "2");
        assert_eq!(
            show("{in: 1, if: 2, and: 3}").await,
            "{and: 3, if: 2, in: 1}"
        );
    }

    #[tokio::test]
    async fn record_types() {
        assert_eq!(ty("{}").to_string(), "{}");
        assert_eq!(
            ty(r#"{a: 1, b: "x"}"#).to_string(),
            "{a: integer, b: string}"
        );
        assert_eq!(
            ty("{a: [1], b: {c: true}}").to_string(),
            "{a: [integer], b: {c: boolean}}"
        );
        assert_eq!(ty("{a: 1} == {a: 1}"), Type::Boolean);
    }

    #[tokio::test]
    async fn record_errors() {
        err("{a: 1, a: 2}", "duplicate field `a`").await;
        err("{a: 1, b: 2, a: 3}", "duplicate field `a`").await;
        err("{a, a}", "duplicate field").await;
        err("let a = 1 in {a, a: 2}", "duplicate field").await;
        err("{a: 1}.b", "has no field `b`").await;
        err("{a: 1}.0", "Can not access").await;
        err("{a: 1}[0]", "does not implement Indexable").await;
        err("{a: 1} + 1", "operand of `+`").await;
        err("{x}", "\"x\" is undefined").await;
        err("`${ {a: 1} }`", "cannot interpolate").await;
        // shorthand with a reserved word is a syntax error
        let e = compile_err("{ if }");
        assert!(e.is_syntax_error(), "{e}");
        assert!(e.message().contains("reserved word 'if'"), "{e}");
        let e = compile_err("{ AND }");
        assert!(e.message().contains("reserved word 'AND'"), "{e}");
    }

    #[tokio::test]
    async fn record_spread() {
        assert_eq!(show("{..{a: 1}, b: 2}").await, "{a: 1, b: 2}");
        assert_eq!(show("{a: 0, ..{a: 1, b: 2}}").await, "{a: 1, b: 2}");
        assert_eq!(show("{..{a: 1, b: 2}, a: 9}").await, "{a: 9, b: 2}");
        assert_eq!(show("{..{a: 1}, ..{a: 2, c: 3}}").await, "{a: 2, c: 3}");
        assert_eq!(
            show("let r = {a: 1, b: 2} in {..r, b: 3}").await,
            "{a: 1, b: 3}"
        );
        assert_eq!(show("{..{}}").await, "{}");
        // an override may change the type of the field
        assert_eq!(ty(r#"{..{a: 1}, a: "x"}"#).to_string(), "{a: string}");
        assert_eq!(
            ty("{..{a: 1}, b: 2}").to_string(),
            "{a: integer, b: integer}"
        );
        err("{..1}", "cannot spread integer").await;
        err("{..[1]}", "cannot spread").await;
        fails("{..s}", "cannot spread string").await;
        // a duplicate explicit key is an error even beside a spread
        err("{..{a: 1}, a: 1, a: 2}", "duplicate field").await;
        // only anonymous records, in this version
        let r = run("{..Connector::Socks({server: \"a\", port: 1}).x}").await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn spread_of_schema_records_is_rejected() {
        let env = env().with_global("cfg", Type::Record(socks_def()));
        let g = [globals(), vec![Value::Integer(0)]].concat();
        let e = eval_in("{..cfg}", &env, &g).await.unwrap_err();
        assert!(e.contains("cannot spread SocksConfig"), "{e}");
    }

    #[tokio::test]
    async fn record_in_collections_and_functions() {
        assert_eq!(show("let f(r) = r.a * 2 in f({a: 21})").await, "42");
        assert_eq!(
            show("let f(a) = {a, b: a + 1} in f(1)").await,
            "{a: 1, b: 2}"
        );
        assert_eq!(show("[{a: 1}, {a: 2}]").await, "[{a: 1},{a: 2}]");
        assert_eq!(
            show("let add(acc, x) = {sum: acc.sum + x} in reduce([1, 2, 3], {sum: 0}, add).sum")
                .await,
            "6"
        );
        assert_eq!(
            show("let big(r) = r.a > 1 in filter([{a: 1}, {a: 2}], big)").await,
            "[{a: 2}]"
        );
        assert_eq!(
            show("to_string({a: \"x\", b: [1]})").await,
            r#""{a: \"x\", b: [1]}""#
        );
        assert_eq!(
            show("join([{a: 1}, {a: 2}], \";\")").await,
            r#""{a: 1};{a: 2}""#
        );
        // arrays of records with different keys do not join
        err("[{a: 1}, {b: 1}]", "array member must have same type").await;
        assert_eq!(ty("[{a: 1}, {a: 2}]").to_string(), "[{a: integer}]");
        assert_eq!(
            ty_of("if s == \"a\" then {a: 1} else {a: 2}"),
            "{a: integer}"
        );
        fails(
            "if s == \"a\" then {a: 1} else {b: 2}",
            "Condition return type must be same",
        )
        .await;
        fails(
            "if s == \"a\" then {a: 1} else {a: \"x\"}",
            "Condition return type must be same",
        )
        .await;
    }

    // ---- options ----

    #[tokio::test]
    async fn options() {
        assert_eq!(show("None").await, "None");
        assert_eq!(show("Some(1)").await, "Some(1)");
        assert_eq!(show("Option::None").await, "None");
        assert_eq!(show("Option::Some(42)").await, "Some(42)");
        assert_eq!(show("Some(Some(\"x\"))").await, "Some(Some(\"x\"))");
        assert_eq!(show("Some({a: Some(1)})").await, "Some({a: Some(1)})");
        assert_eq!(show("Some(1) == Option::Some(1)").await, "true");
        assert_eq!(show("None == Option::None").await, "true");
        assert_eq!(show("Some(1) == Some(2)").await, "false");
        assert_eq!(show("Some(1) == None").await, "false");
        assert_eq!(show("None != Some(1)").await, "true");
        assert_eq!(show("[None, Some(1)] == [None, Some(1)]").await, "true");
        assert_eq!(show("Some(1) _: [None, Some(1)]").await, "true");
        assert_eq!(
            show("array_includes([Some(1), None], None, 0)").await,
            "true"
        );
        assert_eq!(
            show("array_index_of([Some(1), None], Some(1), 0)").await,
            "0"
        );
        assert_eq!(
            show("to_string([Some(1), None])").await,
            r#""[Some(1),None]""#
        );
        assert_eq!(ty("None").to_string(), "Option<never>");
        assert_eq!(ty("Some(1)").to_string(), "Option<integer>");
        assert_eq!(ty("Option::Some(\"x\")"), Type::option_of(Type::String));
        assert_eq!(
            ty("[None, Some(1)]"),
            Type::array_of(Type::option_of(Type::Integer))
        );
        assert_eq!(
            type_in("if s == \"a\" then None else Some(1)"),
            Type::option_of(Type::Integer)
        );
        assert_eq!(
            type_in("if s == \"a\" then Some(1) else None"),
            Type::option_of(Type::Integer)
        );
        err("[Some(1), Some(\"x\")]", "array member must have same type").await;
        err("[Some(1), 1]", "array member must have same type").await;
        fails(
            "if s == \"a\" then Some(1) else 1",
            "Condition return type must be same",
        )
        .await;
    }

    #[tokio::test]
    async fn option_errors() {
        err("Some", "needs an argument").await;
        err("Some()", "exactly one argument").await;
        err("Some(1, 2)", "exactly one argument").await;
        err("Option::Some", "needs an argument").await;
        err("Option::None(1)", "takes no argument").await;
        err("Option::Maybe", "no variant `Maybe`").await;
        err("None(1)", "not callable").await;
        err("`${None}`", "cannot interpolate Option<never>").await;
        err("`${Some(1)}`", "use to_string").await;
        err("Some(1) + 1", "operand of `+`").await;
        err("Some(1).x", "not Tuple nor Accessible").await;
        err("Some(1) > Some(2)", "Comparison not implemented").await;
    }

    #[tokio::test]
    async fn prelude_names_can_be_shadowed_but_option_cannot() {
        assert_eq!(show("let None = 5 in None + 1").await, "6");
        assert_eq!(show("let Some(x) = x * 2 in Some(4)").await, "8");
        assert_eq!(show("let Some = 1 in Option::Some(Some)").await, "Some(1)");
        assert_eq!(show("let None = 5 in Option::None").await, "None");
        assert_eq!(
            show("let Option = 1 in Option::Some(Option)").await,
            "Some(1)"
        );
        assert_eq!(show("let f(None) = None in f(3)").await, "3");
        // a global of the same name also shadows the prelude
        let env = Env::new().with_global("None", Type::Integer);
        assert_eq!(eval_in("None + 1", &env, &[1.into()]).await, Ok(2.into()));
    }

    // ---- host enums ----

    #[tokio::test]
    async fn enum_values() {
        assert_eq!(show("Connector::Deny").await, "Connector::Deny");
        assert_eq!(
            show("Connector::Static(\"a\")").await,
            "Connector::Static(\"a\")"
        );
        assert_eq!(
            show("Connector::Pair((\"a\", 1))").await,
            "Connector::Pair((\"a\",1))"
        );
        assert_eq!(show("Connector::Deny == Connector::Deny").await, "true");
        assert_eq!(
            show("Connector::Deny != Connector::Static(\"a\")").await,
            "true"
        );
        assert_eq!(
            show("Connector::Static(\"a\") == Connector::Static(\"a\")").await,
            "true"
        );
        assert_eq!(
            show("Connector::Static(\"a\") == Connector::Static(\"b\")").await,
            "false"
        );
        assert_eq!(ty_of("Connector::Deny"), "Connector");
        assert_eq!(
            ty_of("[Connector::Deny, Connector::Static(\"a\")]"),
            "[Connector]"
        );
        assert_eq!(
            ty_of("if s == \"a\" then Connector::Deny else Connector::Static(\"x\")"),
            "Connector"
        );
        let v = run("Connector::Static(\"x\")").await.unwrap();
        let var = v.as_variant().unwrap();
        assert_eq!(var.enum_name(), "Connector");
        assert_eq!(var.tag_name(), "Static");
        assert_eq!(var.tag(), 1);
        assert_eq!(var.payload(), Some(&Value::from("x")));
        assert_eq!(var.enum_id(), connector_id());
        assert!(!var.is_option());
    }

    fn ty_of(src: &str) -> String {
        type_in(src).to_string()
    }

    fn connector_id() -> u64 {
        env().enum_def("Connector").unwrap().id
    }

    #[tokio::test]
    async fn enum_errors() {
        fails("Nope::X", "unknown enum `Nope`").await;
        fails(
            "Connector::Nope",
            "has no variant `Nope` (variants: Deny, Static, Derive, Socks, Pair)",
        )
        .await;
        fails("Connector::Deny(1)", "takes no argument").await;
        fails(
            "Connector::Pair",
            "needs an argument of type (string,integer)",
        )
        .await;
        fails(
            "Connector::Pair(1)",
            "argument of Connector::Pair: expected (string,integer), got integer",
        )
        .await;
        fails(
            "Connector::Pair((\"a\", \"b\"))",
            "expected (string,integer)",
        )
        .await;
        fails("`${Connector::Deny}`", "cannot interpolate Connector").await;
        fails("Connector::Deny + 1", "operand of `+`").await;
        fails(
            "[Connector::Deny, Option::None]",
            "array member must have same type",
        )
        .await;
        fails("Connector::Deny.x", "not Tuple nor Accessible").await;
        fails(
            "Connector::Deny > Connector::Deny",
            "Comparison not implemented",
        )
        .await;
    }

    #[tokio::test]
    async fn enum_names_are_not_shadowed_by_bindings() {
        assert_eq!(
            show("let Connector = 1 in Connector::Deny").await,
            "Connector::Deny"
        );
        assert_eq!(
            show("let f(Connector) = Connector::Deny in f(1)").await,
            "Connector::Deny"
        );
        assert_eq!(
            show("let Deny = 1 in Connector::Deny").await,
            "Connector::Deny"
        );
    }

    #[tokio::test]
    async fn enums_with_the_same_name_are_different_types() {
        let other = Arc::new(EnumDef::new("Connector").with_unit_variant("Deny"));
        let env = Env::new().with_enum(connector()).with_function(
            "take",
            vec![Type::Enum(other.clone())],
            Type::Boolean,
            Show,
        );
        let e = eval_in("take(Connector::Deny)", &env, &[])
            .await
            .unwrap_err();
        assert!(e.contains("argument 1 type mismatch"), "{e}");
        // a later registration of the same name replaces the earlier
        let env = Env::new().with_enum(connector()).with_enum(other.clone());
        let v = eval_in("Connector::Deny", &env, &[]).await.unwrap();
        assert_eq!(v.as_variant().unwrap().enum_id(), other.id);
        assert_ne!(other.id, connector_id());
        assert!(other.id >= 1);
    }

    // ---- schemas, optional fields and conform ----

    #[tokio::test]
    async fn schema_records_in_variants() {
        assert_eq!(
            show(r#"Connector::Socks({server: "a", port: 1})"#).await,
            r#"Connector::Socks({auth: None, port: 1, server: "a"})"#
        );
        assert_eq!(
            show(r#"Connector::Socks({server: s, port: n})"#).await,
            r#"Connector::Socks({auth: None, port: 7, server: "host"})"#
        );
        assert_eq!(
            show(
                r#"Connector::Socks({server: "a", port: 1, auth: {username: "u", password: "p"}})"#
            )
            .await,
            r#"Connector::Socks({auth: Some({password: "p", username: "u"}), port: 1, server: "a"})"#
        );
        assert_eq!(
            show(r#"Connector::Socks({server: "a", port: 1, auth: Some({username: "u", password: "p"})})"#)
                .await,
            r#"Connector::Socks({auth: Some({password: "p", username: "u"}), port: 1, server: "a"})"#
        );
        assert_eq!(
            show(r#"Connector::Socks({server: "a", port: 1, auth: None})"#).await,
            r#"Connector::Socks({auth: None, port: 1, server: "a"})"#
        );
        // field order and shorthand
        assert_eq!(
            show(r#"let server = "z"; port = 3 in Connector::Socks({port, server})"#).await,
            r#"Connector::Socks({auth: None, port: 3, server: "z"})"#
        );
    }

    #[tokio::test]
    async fn schema_record_errors() {
        fails(r#"Connector::Socks({server: "a"})"#, "missing field 'port'").await;
        fails(r#"Connector::Socks({port: 1})"#, "missing field 'server'").await;
        fails(
            r#"Connector::Socks({server: "a", port: 1, extra: 2})"#,
            "unknown field 'extra'",
        )
        .await;
        fails(
            r#"Connector::Socks({server: 1, port: 1})"#,
            "field 'server': expected string, got integer",
        )
        .await;
        fails(
            r#"Connector::Socks({server: "a", port: "x"})"#,
            "field 'port': expected integer, got string",
        )
        .await;
        fails(
            r#"Connector::Socks({server: "a", port: 1, auth: {username: "u"}})"#,
            "missing field 'auth.password'",
        )
        .await;
        fails(
            r#"Connector::Socks({server: "a", port: 1, auth: {username: "u", password: 1}})"#,
            "field 'auth.password': expected string, got integer",
        )
        .await;
        fails(
            r#"Connector::Socks({server: "a", port: 1, auth: {username: "u", password: "p", x: 1}})"#,
            "unknown field 'auth.x'",
        )
        .await;
        fails(
            r#"Connector::Socks({server: "a", port: 1, auth: 1})"#,
            "field 'auth': expected",
        )
        .await;
        fails(
            r#"Connector::Socks(1)"#,
            "argument of Connector::Socks: expected SocksConfig, got integer",
        )
        .await;
        fails(r#"Connector::Socks({})"#, "missing field").await;
        fails(
            r#"Connector::Socks({server: Some("a"), port: 1})"#,
            "field 'server'",
        )
        .await;
    }

    #[tokio::test]
    async fn bindings_to_a_whole_record_are_checked_by_type() {
        let ok = r#"let cfg = {server: "a", port: 1} in Connector::Socks(cfg)"#;
        assert_eq!(
            show(ok).await,
            r#"Connector::Socks({auth: None, port: 1, server: "a"})"#
        );
        fails(
            r#"let cfg = {server: "a"} in Connector::Socks(cfg)"#,
            "missing field 'port'",
        )
        .await;
        // `let` bindings keep their own type: the expectation is not pushed in
        // a bare value for an optional field is compatible and wrapped
        assert_eq!(
            show(r#"let cfg = {server: "a", port: 1, auth: {username: "u", password: "p"}} in Connector::Socks(cfg)"#).await,
            r#"Connector::Socks({auth: Some({password: "p", username: "u"}), port: 1, server: "a"})"#
        );
        fails(
            r#"let cfg = {server: "a", port: 1, auth: {username: "u"}} in Connector::Socks(cfg)"#,
            "field 'auth.password'",
        )
        .await;
    }

    #[tokio::test]
    async fn bare_values_in_optional_fields_are_wrapped_after_a_binding() {
        // a bound record with a bare value for the optional field is
        // compatible, and `conform` wraps it
        let src = r#"let auth = {username: "u", password: "p"};
                       cfg = {server: "a", port: 1, auth} in Connector::Socks(cfg)"#;
        assert_eq!(
            show(src).await,
            r#"Connector::Socks({auth: Some({password: "p", username: "u"}), port: 1, server: "a"})"#
        );
    }

    #[tokio::test]
    async fn expected_types_flow_down() {
        // both branches fit the schema although they differ in the optional field
        let src = r#"Connector::Socks(if s == "host"
            then {server: s, port: 1, auth: {username: "u", password: "p"}}
            else {server: s, port: 2})"#;
        assert_eq!(
            show(src).await,
            r#"Connector::Socks({auth: Some({password: "p", username: "u"}), port: 1, server: "host"})"#
        );
        assert_eq!(
            show(&src.replace("s == \"host\"", "s == \"other\"")).await,
            r#"Connector::Socks({auth: None, port: 2, server: "host"})"#
        );
        // ternary and nested if
        assert_eq!(
            show(r#"Connector::Socks(s == "x" ? {server: s, port: 1} : {server: "b", port: 2, auth: None})"#)
                .await,
            r#"Connector::Socks({auth: None, port: 2, server: "b"})"#
        );
        // let body
        assert_eq!(
            show(r#"Connector::Socks(let p = 5 in {server: s, port: p})"#).await,
            r#"Connector::Socks({auth: None, port: 5, server: "host"})"#
        );
        // nested record fields get the expectation of the field
        assert_eq!(
            show(
                r#"Connector::Socks({server: s, port: 1,
                auth: if n == 7 then {username: "a", password: "b"} else None})"#
            )
            .await,
            r#"Connector::Socks({auth: Some({password: "b", username: "a"}), port: 1, server: "host"})"#
        );
        assert_eq!(
            show(
                r#"Connector::Socks({server: s, port: 1,
                auth: if n == 1 then {username: "a", password: "b"} else None})"#
            )
            .await,
            r#"Connector::Socks({auth: None, port: 1, server: "host"})"#
        );
        // host function arguments
        assert_eq!(
            show(r#"show_socks(if n == 7 then {server: s, port: 1, auth: {username: "u", password: "p"}} else {server: s, port: 2})"#)
                .await,
            r#""{auth: Some({password: \"p\", username: \"u\"}), port: 1, server: \"host\"}""#
        );
        assert_eq!(
            show_str(r#"show_socks({server: "a", port: 3})"#).await,
            r#"{auth: None, port: 3, server: "a"}"#
        );
        fails("show_opt(5)", "argument 1 type mismatch").await;
        assert_eq!(show_str("show_opt(Some(5))").await, "Some(5)");
        assert_eq!(show_str("show_opt(None)").await, "None");
    }

    async fn show_str(src: &str) -> String {
        run(src).await.unwrap().as_str().unwrap().to_string()
    }

    #[tokio::test]
    async fn expected_does_not_cross_function_instantiations() {
        // the helper is checked on its own, so its `if` cannot join
        fails(
            r#"let mk(a) = if a then {server: s, port: 1, auth: {username: "u", password: "p"}} else {server: s, port: 1}
               in Connector::Socks(mk(n == 7))"#,
            "Condition return type must be same",
        )
        .await;
        // writing the constructor inside the branches works
        assert_eq!(
            show(r#"let mk(a) = if a then Connector::Socks({server: s, port: 1, auth: {username: "u", password: "p"}})
                                  else Connector::Socks({server: s, port: 1})
                    in mk(n == 7)"#)
                .await,
            r#"Connector::Socks({auth: Some({password: "p", username: "u"}), port: 1, server: "host"})"#
        );
        // so does unifying the optional fields
        assert_eq!(
            show(r#"let mk(a) = if a then {server: s, port: 1, auth: Some({username: "u", password: "p"})} else {server: s, port: 1, auth: None}
               in Connector::Socks(mk(n == 9))"#)
                .await,
            r#"Connector::Socks({auth: None, port: 1, server: "host"})"#
        );
    }

    #[tokio::test]
    async fn conform_normalizes_nested_data() {
        let nested = Arc::new(
            RecordDef::new("Nested")
                .with_field("name", Type::String)
                .with_optional_field(
                    "inner",
                    Type::Record(Arc::new(
                        RecordDef::new("Inner").with_optional_field("x", Type::Integer),
                    )),
                ),
        );
        let e = Enum::new(&nested);
        // arrays and tuples of records are normalized recursively
        let env = Env::new().with_enum(e.0.clone());
        let src = r#"Holder::Many([{name: "a"}, {name: "b", inner: {}}, {name: "c", inner: {x: 1}},
                                   {name: "d", inner: Some({x: Some(2)})}])"#;
        let v = eval_in(src, &env, &[]).await.unwrap();
        assert_eq!(
            v.to_string(),
            "Holder::Many([{inner: None, name: \"a\"},{inner: Some({x: None}), name: \"b\"},\
             {inner: Some({x: Some(1)}), name: \"c\"},{inner: Some({x: Some(2)}), name: \"d\"}])"
        );
        let src = r#"Holder::Pair(({name: "a"}, [Some({name: "b"}), None]))"#;
        let v = eval_in(src, &env, &[]).await.unwrap();
        assert_eq!(
            v.to_string(),
            "Holder::Pair(({inner: None, name: \"a\"},[Some({inner: None, name: \"b\"}),None]))"
        );
        let src = r#"Holder::Opt(Some({name: "z"}))"#;
        assert_eq!(
            eval_in(src, &env, &[]).await.unwrap().to_string(),
            "Holder::Opt(Some({inner: None, name: \"z\"}))"
        );
        // a bare value where an option is declared
        let src = r#"Holder::Opt({name: "z"})"#;
        let err = eval_in(src, &env, &[]).await;
        assert!(err.is_err(), "{err:?}");
    }

    /// An enum `Holder` with variants over a nested record type.
    struct Enum(Arc<EnumDef>);

    impl Enum {
        fn new(nested: &Arc<RecordDef>) -> Self {
            let t = Type::Record(nested.clone());
            Enum(Arc::new(
                EnumDef::new("Holder")
                    .with_variant("Many", Type::array_of(t.clone()))
                    .with_variant(
                        "Pair",
                        Type::tuple_of(vec![t.clone(), Type::array_of(Type::option_of(t.clone()))]),
                    )
                    .with_variant("Opt", Type::option_of(t)),
            ))
        }
    }

    #[tokio::test]
    async fn conform_directly() {
        use super::super::eval::Cx;

        async fn conform(v: Value, ty: &Type, keep_any: bool) -> anyhow::Result<Value> {
            let mut cx = Cx::new(EvalLimits::default(), &[]);
            super::super::eval::conform(v, ty, keep_any, &mut cx).await
        }
        let inner = Arc::new(
            RecordDef::new("R")
                .with_optional_field("x", Type::Integer)
                .with_field("y", Type::Integer),
        );
        let ty = Type::Record(inner);
        let rec = |fields: Vec<(&str, Value)>| {
            Value::record(
                fields
                    .into_iter()
                    .map(|(k, v)| (Arc::<str>::from(k), v))
                    .collect(),
            )
        };
        let v = conform(rec(vec![("y", 1.into())]), &ty, false)
            .await
            .unwrap();
        assert_eq!(v, rec(vec![("x", Value::option_none()), ("y", 1.into())]));
        let v = conform(rec(vec![("y", 1.into()), ("x", 5.into())]), &ty, false)
            .await
            .unwrap();
        assert_eq!(
            v,
            rec(vec![("x", Value::option_some(5.into())), ("y", 1.into())])
        );
        let v = conform(
            rec(vec![("y", 1.into()), ("x", Value::option_some(5.into()))]),
            &ty,
            false,
        )
        .await
        .unwrap();
        assert_eq!(
            v,
            rec(vec![("x", Value::option_some(5.into())), ("y", 1.into())])
        );
        // idempotent
        let again = conform(v.clone(), &ty, false).await.unwrap();
        assert_eq!(v, again);
        // Option<T> wraps a bare value, keeps options
        let oty = Type::option_of(Type::Integer);
        assert_eq!(
            conform(3.into(), &oty, false).await.unwrap(),
            Value::option_some(3.into())
        );
        assert_eq!(
            conform(Value::option_none(), &oty, false).await.unwrap(),
            Value::option_none()
        );
        assert_eq!(
            conform(Value::option_some(3.into()), &oty, false)
                .await
                .unwrap(),
            Value::option_some(3.into())
        );
        // through arrays and tuples
        let aty = Type::array_of(oty.clone());
        assert_eq!(
            conform(arr(vec![1.into(), Value::option_none()]), &aty, false)
                .await
                .unwrap(),
            arr(vec![Value::option_some(1.into()), Value::option_none()])
        );
        let tty = Type::tuple_of(vec![oty.clone(), Type::String]);
        assert_eq!(
            conform(Value::tuple(vec![1.into(), "a".into()]), &tty, false)
                .await
                .unwrap(),
            Value::tuple(vec![Value::option_some(1.into()), "a".into()])
        );
        // values that are not of the shape are left for `has_type`
        assert_eq!(
            conform("x".into(), &ty, false).await.unwrap(),
            Value::from("x")
        );
    }

    #[test]
    fn needs_conform_and_mentions_objects() {
        let plain = Type::record(RecordDef::new("P").with_field("a", Type::Integer));
        let opt = Type::record(RecordDef::new("O").with_optional_field("a", Type::Integer));
        let obj = Type::record(RecordDef::new("Q").with_field("a", addr_type()));
        assert!(!plain.needs_conform());
        assert!(opt.needs_conform());
        assert!(obj.needs_conform());
        assert!(obj.mentions_objects());
        assert!(!opt.mentions_objects());
        assert!(Type::array_of(opt.clone()).needs_conform());
        assert!(Type::option_of(opt.clone()).needs_conform());
        assert!(Type::tuple_of(vec![Type::Integer, opt.clone()]).needs_conform());
        assert!(!Type::option_of(Type::Integer).needs_conform());
        assert!(!Type::Integer.needs_conform());
        assert!(Type::Any.needs_conform());
        let nested = Type::record(RecordDef::new("N").with_field("o", opt));
        assert!(nested.needs_conform());
    }

    #[tokio::test]
    async fn host_objects_inside_records_are_forced() {
        let target = Type::record(
            RecordDef::new("T")
                .with_field("t", Type::String)
                .with_optional_field("u", Type::String),
        );
        let env = request_env().with_function("take", vec![target], Type::String, Show);
        let gets = Arc::new(AtomicUsize::new(0));
        let g = [request(&gets)];
        // `request.target` is an object whose value is the string
        let v = eval_in("take({t: request.target})", &env, &g)
            .await
            .unwrap();
        assert_eq!(v, Value::from("{t: \"example.com:443\", u: None}"));
        let v = eval_in("take({t: request.target, u: request.target})", &env, &g)
            .await
            .unwrap();
        assert_eq!(
            v,
            Value::from("{t: \"example.com:443\", u: Some(\"example.com:443\")}")
        );
        // the program result is forced deeply
        let v = eval_in(
            "{a: request.target, b: [request.target], c: Some(request.target)}",
            &env,
            &g,
        )
        .await
        .unwrap();
        assert_eq!(
            v.to_string(),
            "{a: \"example.com:443\", b: [\"example.com:443\"], c: Some(\"example.com:443\")}"
        );
        let p = compile("{a: request.target}", &env).unwrap();
        assert_eq!(p.output_type().to_string(), "{a: string}");
        let p = compile("Some(request.target)", &env).unwrap();
        assert_eq!(p.output_type(), &Type::option_of(Type::String));
    }

    #[tokio::test]
    async fn records_with_host_objects_compare_by_value() {
        let env = request_env();
        let gets = Arc::new(AtomicUsize::new(0));
        let g = [request(&gets)];
        for (src, want) in [
            (r#"{t: request.target} == {t: "example.com:443"}"#, true),
            (r#"{t: request.target} == {t: "other:1"}"#, false),
            (r#"Some(request.target) == Some("example.com:443")"#, true),
            (r#"[{t: request.target}] == [{t: "example.com:443"}]"#, true),
            (
                r#"{t: request.target} _: [{t: "x"}, {t: "example.com:443"}]"#,
                true,
            ),
            (r#"{t: request.target} != {t: request.target}"#, false),
        ] {
            assert_eq!(eval_in(src, &env, &g).await, Ok(want.into()), "{src}");
        }
    }

    #[tokio::test]
    async fn variant_payload_objects_are_forced() {
        let e = Arc::new(EnumDef::new("E").with_variant("V", Type::String));
        let env = request_env().with_enum(e);
        let gets = Arc::new(AtomicUsize::new(0));
        let v = eval_in("E::V(request.target)", &env, &[request(&gets)])
            .await
            .unwrap();
        assert_eq!(v.to_string(), "E::V(\"example.com:443\")");
    }

    // ---- literal-only places ----

    #[test]
    fn record_sites_report_written_keys() {
        let p = compile_in(
            r#"let mk(h) = Connector::Derive({ base: "a", server: h }) in
               if n == 1 then mk(s)
               else Connector::Derive({ base: if s == "x" then "b" else "c", tag: "t" })"#,
        )
        .unwrap();
        let sites: Vec<_> = p.record_sites("Connector", "Derive").collect();
        assert_eq!(sites.len(), 2);
        assert!(sites.iter().all(|x| !x.spread));
        let keys: Vec<Vec<&str>> = sites
            .iter()
            .map(|x| x.keys.iter().map(|k| &**k).collect())
            .collect();
        assert!(keys.contains(&vec!["base", "server"]));
        assert!(keys.contains(&vec!["base", "tag"]));
        let bases: Vec<_> = sites.iter().map(|x| x.literals["base"].clone()).collect();
        assert!(bases.contains(&set(&["a"])));
        assert!(bases.contains(&set(&["b", "c"])));
        assert_eq!(p.record_sites("Connector", "Socks").count(), 0);
        // an uncalled helper is reported too
        let p = compile_in(
            r#"let unused(h) = Connector::Derive({ base: "z", server: h }) in Connector::Deny"#,
        )
        .unwrap();
        assert_eq!(p.record_sites("Connector", "Derive").count(), 1);
    }

    #[tokio::test]
    async fn literal_variants() {
        let p = compile_in(r#"Connector::Static("tpl")"#).unwrap();
        assert_eq!(
            p.referenced_literals("Connector", "Static", None),
            Some(&set(&["tpl"]))
        );
        assert_eq!(
            p.referenced_literals("Connector", "Static", Some("x")),
            None
        );
        assert_eq!(p.referenced_literals("Connector", "Deny", None), None);
        assert_eq!(p.literal_slots().count(), 1);
        // if, ternary and constant let slots
        let p = compile_in(r#"Connector::Static(if s == "a" then "x" else "y")"#).unwrap();
        assert_eq!(
            p.referenced_literals("Connector", "Static", None),
            Some(&set(&["x", "y"]))
        );
        let p = compile_in(r#"Connector::Static(s == "a" ? "x" : (n == 1 ? "y" : "z"))"#).unwrap();
        assert_eq!(
            p.referenced_literals("Connector", "Static", None),
            Some(&set(&["x", "y", "z"]))
        );
        let p = compile_in(r#"let name = "bound"; other = if n == 1 then name else "o" in Connector::Static(other)"#).unwrap();
        assert_eq!(
            p.referenced_literals("Connector", "Static", None),
            Some(&set(&["bound", "o"]))
        );
        // several uses are merged
        let p = compile_in(
            r#"[Connector::Static("a"), Connector::Static("b"), Connector::Static("a")]"#,
        )
        .unwrap();
        assert_eq!(
            p.referenced_literals("Connector", "Static", None),
            Some(&set(&["a", "b"]))
        );
        // the value is still a normal variant
        assert_eq!(
            show(r#"Connector::Static("tpl")"#).await,
            r#"Connector::Static("tpl")"#
        );
        assert_eq!(
            show(r#"let a = "q" in Connector::Static(a)"#).await,
            r#"Connector::Static("q")"#
        );
    }

    #[tokio::test]
    async fn literal_variants_reject_non_literals() {
        let want = "must be a string literal written in the constructor";
        fails("Connector::Static(s)", want).await;
        fails("Connector::Static(s)", "a global value").await;
        fails(
            "let f(x) = Connector::Static(x) in f(\"a\")",
            "a function parameter",
        )
        .await;
        fails("Connector::Static(`a${s}`)", "a template").await;
        fails("Connector::Static(`a`)", "a template").await;
        fails("Connector::Static(to_string(1))", "a function call").await;
        fails("Connector::Static(\"a\" + \"b\")", "operand of `+`").await;
        fails("Connector::Static(if n == 1 then \"a\" else s)", want).await;
        fails("let v = s in Connector::Static(v)", want).await;
        fails("let f() = \"a\" in Connector::Static(f())", want).await;
        fails("Connector::Static(1)", "expected string, got integer").await;
        fails("Connector::Static({a: 1})", "expected string").await;
        // a function whose parameter is used is rejected even if never called
        fails("let f(x) = Connector::Static(x) in 1", want).await;
    }

    #[tokio::test]
    async fn literal_fields_in_records() {
        let p = compile_in(r#"Connector::Derive({base: "tpl", server: s})"#).unwrap();
        assert_eq!(
            p.referenced_literals("Connector", "Derive", Some("base")),
            Some(&set(&["tpl"]))
        );
        assert_eq!(
            p.referenced_literals("Connector", "Derive", Some("tag")),
            None
        );
        let p = compile_in(
            r#"Connector::Derive({base: if n == 1 then "a" else "b", tag: "t1", server: s})"#,
        )
        .unwrap();
        assert_eq!(
            p.referenced_literals("Connector", "Derive", Some("base")),
            Some(&set(&["a", "b"]))
        );
        assert_eq!(
            p.referenced_literals("Connector", "Derive", Some("tag")),
            Some(&set(&["t1"]))
        );
        // optional literal fields written as options
        let p = compile_in(r#"Connector::Derive({base: "a", tag: Some("t")})"#).unwrap();
        assert_eq!(
            p.referenced_literals("Connector", "Derive", Some("tag")),
            Some(&set(&["t"]))
        );
        compile_in(r#"Connector::Derive({base: "a", tag: None})"#).unwrap();
        // constant let slots and literals in helper functions
        let p = compile_in(r#"let b = "viaslot" in Connector::Derive({base: b})"#).unwrap();
        assert_eq!(
            p.referenced_literals("Connector", "Derive", Some("base")),
            Some(&set(&["viaslot"]))
        );
        let p = compile_in(r#"let mk(h) = Connector::Derive({base: "tpl", server: h}) in mk(s)"#)
            .unwrap();
        assert_eq!(
            p.referenced_literals("Connector", "Derive", Some("base")),
            Some(&set(&["tpl"]))
        );
        // helpers that are never called are validated and collected too
        let p =
            compile_in(r#"let mk(h) = Connector::Derive({base: "dead", server: h}) in 1"#).unwrap();
        assert_eq!(
            p.referenced_literals("Connector", "Derive", Some("base")),
            Some(&set(&["dead"]))
        );
        // repeated instantiation of one helper adds the same literals again
        let p = compile_in(r#"let mk(h) = Connector::Derive({base: "tpl", server: h}) in [mk("a"), mk("b"), mk("c")]"#).unwrap();
        assert_eq!(
            p.referenced_literals("Connector", "Derive", Some("base")),
            Some(&set(&["tpl"]))
        );
        // a recursive helper (fixpoint rounds roll back the journal, not the literals)
        let p = compile_in(
            r#"let mk(k) = if k == 0 then Connector::Derive({base: "rec"}) else mk(k - 1) in mk(3)"#,
        )
        .unwrap();
        assert_eq!(
            p.referenced_literals("Connector", "Derive", Some("base")),
            Some(&set(&["rec"]))
        );
        assert_eq!(
            show(r#"Connector::Derive({base: "a", server: s})"#).await,
            r#"Connector::Derive({base: "a", server: Some("host"), tag: None})"#
        );
    }

    #[tokio::test]
    async fn literal_fields_reject_non_literals() {
        let want =
            "field 'base' of Connector::Derive must be a string literal written in the constructor";
        fails(r#"Connector::Derive({base: s})"#, want).await;
        fails(r#"Connector::Derive({base: `a${s}`})"#, want).await;
        fails(
            r#"let mk(b) = Connector::Derive({base: b}) in mk("tpl")"#,
            want,
        )
        .await;
        fails(r#"let mk(b) = Connector::Derive({base: b}) in 1"#, want).await;
        fails(r#"Connector::Derive({base: "a" + "b"})"#, "operand of `+`").await;
        fails(r#"Connector::Derive({base: to_string(1)})"#, want).await;
        fails(
            r#"Connector::Derive({base: if n == 1 then "a" else s})"#,
            want,
        )
        .await;
        fails(
            r#"Connector::Derive({base: "a", tag: s})"#,
            "field 'tag' of Connector::Derive must be a string literal",
        )
        .await;
        // not an inline record: a bound record, a function result, a spread
        fails(
            r#"let r = {base: "a"} in Connector::Derive(r)"#,
            "can only be built by a record literal written in the constructor",
        )
        .await;
        fails(
            r#"let f() = {base: "a"} in Connector::Derive(f())"#,
            "can only be built by a record literal written in the constructor",
        )
        .await;
        fails(
            r#"Connector::Derive({..{base: "a"}})"#,
            "field 'base' of Connector::Derive must be a string literal written in the constructor, not copied by `..`",
        )
        .await;
        fails(
            r#"Connector::Derive({..{base: "a"}, base: "b", tag: "t"}).x"#,
            "not Tuple nor Accessible",
        )
        .await;
        fails(r#"Connector::Derive({server: s})"#, "missing field 'base'").await;
        fails(
            r#"Connector::Derive({base: "a", extra: 1})"#,
            "unknown field 'extra'",
        )
        .await;
        fails(
            r#"Connector::Derive({base: 1})"#,
            "field 'base': expected string",
        )
        .await;
        fails(
            r#"Connector::Derive(1)"#,
            "expected DeriveConfig, got integer",
        )
        .await;
    }

    #[tokio::test]
    async fn spread_may_supply_other_fields_of_a_literal_record() {
        assert_eq!(
            show(r#"Connector::Derive({..{server: "x"}, base: "a"})"#).await,
            r#"Connector::Derive({base: "a", server: Some("x"), tag: None})"#
        );
    }

    #[tokio::test]
    async fn literal_only_records_do_not_pass_through_types() {
        let env = env().with_function(
            "take_derive",
            vec![Type::Record(derive_def())],
            Type::String,
            Show,
        );
        let g = globals();
        // an inline literal is fine, the host function sees it normalized
        let v = eval_in(r#"take_derive({base: "a"})"#, &env, &g)
            .await
            .unwrap();
        assert_eq!(v, Value::from(r#"{base: "a", server: None, tag: None}"#));
        // a bound record is not
        let e = eval_in(r#"let r = {base: "a"} in take_derive(r)"#, &env, &g)
            .await
            .unwrap_err();
        assert!(e.contains("argument 1 type mismatch"), "{e}");
        assert!(
            e.contains("record literal written in the constructor"),
            "{e}"
        );
        let e = eval_in(r#"take_derive({base: s})"#, &env, &g)
            .await
            .unwrap_err();
        assert!(
            e.contains("field 'base' of DeriveConfig must be a string literal"),
            "{e}"
        );
        // the places of literals outside a variant have no enum
        let p = compile(r#"take_derive({base: "lit"})"#, &env).unwrap();
        assert_eq!(
            p.referenced_literals("", "DeriveConfig", Some("base")),
            Some(&set(&["lit"]))
        );
    }

    #[test]
    fn literal_keys_are_nested_by_path() {
        let inner = Arc::new(RecordDef::new("Inner").with_literal_field("name"));
        let outer = Arc::new(
            RecordDef::new("Outer")
                .with_field("inner", Type::Record(inner))
                .with_literal_field("tag"),
        );
        let e = Arc::new(EnumDef::new("E").with_variant("V", Type::Record(outer)));
        let env = Env::new().with_enum(e);
        let p = compile(r#"E::V({tag: "t", inner: {name: "n"}})"#, &env).unwrap();
        assert_eq!(
            p.referenced_literals("E", "V", Some("tag")),
            Some(&set(&["t"]))
        );
        assert_eq!(
            p.referenced_literals("E", "V", Some("inner.name")),
            Some(&set(&["n"]))
        );
        let e = compile(r#"E::V({tag: "t", inner: {name: "n" + "m"}})"#, &env).unwrap_err();
        assert!(e.message().contains("operand of `+`"), "{e}");
        let s = Env::new()
            .with_global("s", Type::String)
            .with_enum(env.enum_def("E").unwrap().clone());
        let e = compile(r#"E::V({tag: "t", inner: {name: s}})"#, &s).unwrap_err();
        assert!(
            e.message()
                .contains("field 'name' of E::V must be a string literal"),
            "{e}"
        );
    }

    // ---- types ----

    #[test]
    fn compatible_records() {
        use super::super::compile::{compatible, explain_mismatch, join};
        let anon = |fields: &[(&str, Type)]| {
            let mut d = RecordDef::anonymous();
            for (k, t) in fields {
                d = d.with_field(*k, t.clone());
            }
            Type::record(d)
        };
        let socks = Type::Record(socks_def());
        let auth = Type::Record(auth_def());
        let full = anon(&[("server", Type::String), ("port", Type::Integer)]);
        assert!(compatible(&full, &socks));
        assert!(compatible(
            &anon(&[
                ("server", Type::String),
                ("port", Type::Integer),
                ("auth", auth.clone())
            ]),
            &socks
        ));
        assert!(compatible(
            &anon(&[
                ("server", Type::String),
                ("port", Type::Integer),
                ("auth", Type::option_of(auth.clone()))
            ]),
            &socks
        ));
        assert!(compatible(
            &anon(&[
                ("server", Type::String),
                ("port", Type::Integer),
                ("auth", Type::option_of(Type::Never))
            ]),
            &socks
        ));
        assert!(compatible(
            &anon(&[
                ("server", Type::String),
                ("port", Type::Integer),
                ("auth", Type::Never)
            ]),
            &socks
        ));
        assert!(!compatible(&anon(&[("server", Type::String)]), &socks));
        assert!(!compatible(
            &anon(&[
                ("server", Type::String),
                ("port", Type::Integer),
                ("x", Type::Integer)
            ]),
            &socks
        ));
        assert!(!compatible(
            &anon(&[("server", Type::Integer), ("port", Type::Integer)]),
            &socks
        ));
        // never and any
        assert!(compatible(&Type::Never, &socks));
        assert!(compatible(&Type::Any, &socks));
        assert!(compatible(&socks, &Type::Any));
        assert!(!compatible(&Type::Integer, &socks));
        assert!(!compatible(&socks, &Type::Integer));
        assert_eq!(
            explain_mismatch(&anon(&[("server", Type::String)]), &socks),
            "missing field 'port'"
        );
        assert_eq!(
            explain_mismatch(
                &anon(&[
                    ("server", Type::String),
                    ("port", Type::Integer),
                    ("x", Type::Integer)
                ]),
                &socks
            ),
            "unknown field 'x'"
        );
        assert_eq!(
            explain_mismatch(
                &anon(&[("server", Type::Integer), ("port", Type::Integer)]),
                &socks
            ),
            "field 'server': expected string, got integer"
        );
        assert_eq!(
            explain_mismatch(
                &anon(&[
                    ("server", Type::String),
                    ("port", Type::Integer),
                    (
                        "auth",
                        anon(&[("username", Type::String), ("password", Type::Integer)])
                    )
                ]),
                &socks
            ),
            "field 'auth.password': expected string, got integer"
        );
        assert_eq!(
            explain_mismatch(&Type::Integer, &socks),
            "expected SocksConfig, got integer"
        );
        assert_eq!(explain_mismatch(&socks, &socks), "");
        // allow_unknown
        let open = Type::record(
            RecordDef::new("Open")
                .with_field("a", Type::Integer)
                .with_allow_unknown(true),
        );
        assert!(compatible(
            &anon(&[("a", Type::Integer), ("b", Type::String)]),
            &open
        ));
        assert!(!compatible(&anon(&[("b", Type::String)]), &open));
        // literal-only targets reject every pure type
        let derive = Type::Record(derive_def());
        assert!(!compatible(&anon(&[("base", Type::String)]), &derive));
        // not even the same type: it may have been copied out of a variant
        assert!(!compatible(&derive, &derive));
        assert!(
            explain_mismatch(&anon(&[("base", Type::String)]), &derive)
                .contains("record literal written")
        );
        // options and enums
        assert!(compatible(
            &Type::option_of(Type::Never),
            &Type::option_of(Type::Integer)
        ));
        assert!(compatible(
            &Type::option_of(Type::Integer),
            &Type::option_of(Type::Integer)
        ));
        assert!(!compatible(
            &Type::option_of(Type::Integer),
            &Type::option_of(Type::String)
        ));
        assert!(!compatible(&Type::Integer, &Type::option_of(Type::Integer)));
        assert!(!compatible(&Type::option_of(Type::Integer), &Type::Integer));
        let c = Type::Enum(connector());
        assert!(compatible(&c, &c));
        assert!(!compatible(
            &c,
            &Type::Enum(Arc::new(EnumDef::new("Connector")))
        ));
        // join
        assert_eq!(join(&socks, &socks), Some(socks.clone()));
        let Some(Type::Record(j)) = join(&socks, &socks) else {
            panic!()
        };
        assert_eq!(j.name.as_deref(), Some("SocksConfig"));
        assert!(j.fields["auth"].optional);
        assert_eq!(join(&full, &full), Some(full.clone()));
        let other = anon(&[("server", Type::Never), ("port", Type::Integer)]);
        assert_eq!(join(&full, &other), Some(full.clone()));
        assert_eq!(join(&full, &anon(&[("server", Type::String)])), None);
        assert_eq!(join(&full, &socks), None);
        assert_eq!(join(&c, &c), Some(c.clone()));
        assert_eq!(join(&c, &socks), None);
        assert_eq!(
            join(
                &Type::option_of(Type::Never),
                &Type::option_of(Type::Integer)
            ),
            Some(Type::option_of(Type::Integer))
        );
        assert_eq!(join(&Type::option_of(Type::Integer), &Type::Integer), None);
    }

    #[test]
    fn record_def_equality_and_fingerprint() {
        let a = RecordDef::new("A")
            .with_field("x", Type::Integer)
            .with_optional_field("y", Type::String);
        let b = RecordDef::new("A")
            .with_field("x", Type::Integer)
            .with_optional_field("y", Type::String);
        assert_eq!(a, b);
        assert_eq!(a.fingerprint, b.fingerprint);
        let c = RecordDef::new("A")
            .with_field("x", Type::Integer)
            .with_field("y", Type::String);
        assert_ne!(a, c);
        assert_ne!(a.fingerprint, c.fingerprint);
        let d = RecordDef::new("D")
            .with_field("x", Type::Integer)
            .with_optional_field("y", Type::String);
        assert_ne!(a, d);
        assert_ne!(
            RecordDef::anonymous().fingerprint,
            RecordDef::anonymous()
                .with_field("a", Type::Integer)
                .fingerprint
        );
        // optional builder wraps once
        let e = RecordDef::new("E").with_optional_field("o", Type::option_of(Type::Integer));
        assert_eq!(e.fields["o"].ty, Type::option_of(Type::Integer));
        assert!(e.fields["o"].optional && !e.fields["o"].literal_only);
        let l = RecordDef::new("L")
            .with_literal_field("l")
            .with_optional_literal_field("m");
        assert!(l.fields["l"].literal_only && !l.fields["l"].optional);
        assert_eq!(l.fields["m"].ty, Type::option_of(Type::String));
        assert!(l.fields["m"].optional && l.fields["m"].literal_only);
        // a nested record enters the parent through its fingerprint
        let mut ty = Type::record(RecordDef::anonymous().with_field("v", Type::Integer));
        for _ in 0..200 {
            ty = Type::record(
                RecordDef::anonymous()
                    .with_field("l", ty.clone())
                    .with_field("r", ty),
            );
        }
        // 2^200 nodes if expanded
        assert!(ty.exceeds_size(MAX_TYPE_SIZE));
        let again = ty.clone();
        assert_eq!(ty, again);
    }

    #[test]
    fn enum_defs() {
        let a = EnumDef::new("A")
            .with_unit_variant("X")
            .with_variant("Y", Type::Integer);
        let b = EnumDef::new("A")
            .with_unit_variant("X")
            .with_variant("Y", Type::Integer);
        assert_ne!(a.id, b.id);
        assert!(a.id >= 1 && b.id >= 1);
        assert_ne!(a, b);
        assert_eq!(a, a.clone());
        assert_eq!(a.variant_index("Y"), Some(1));
        assert_eq!(a.variant_index("Z"), None);
        assert!(!a.variants[1].literal_only);
        let c = EnumDef::new("C").with_literal_variant("L", Type::String);
        assert!(c.variants[0].literal_only);
        assert_eq!(OPTION_ENUM_ID, 0);
        assert_eq!(Type::enum_of(a.clone()), Type::enum_of(a.clone()));
        assert_ne!(Type::enum_of(a), Type::enum_of(b));
        assert_eq!(Type::enum_of(c.clone()).to_string(), "C");
    }

    #[test]
    #[should_panic(expected = "duplicate variant")]
    fn duplicate_variants_are_rejected() {
        let _ = EnumDef::new("A")
            .with_unit_variant("X")
            .with_unit_variant("X");
    }

    #[test]
    fn type_display() {
        assert_eq!(
            Type::option_of(Type::option_of(Type::String)).to_string(),
            "Option<Option<string>>"
        );
        assert_eq!(
            Type::record(
                RecordDef::anonymous()
                    .with_field("a", Type::Integer)
                    .with_optional_field("b", Type::String)
            )
            .to_string(),
            "{a: integer, b?: string}"
        );
        assert_eq!(Type::Record(socks_def()).to_string(), "SocksConfig");
        assert_eq!(Type::Enum(connector()).to_string(), "Connector");
        assert_eq!(
            Type::array_of(Type::option_of(Type::Integer)).to_string(),
            "[Option<integer>]"
        );
    }

    #[test]
    fn type_size_limits() {
        // options and records count
        let mut t = Type::Integer;
        for _ in 0..MAX_TYPE_SIZE {
            t = Type::option_of(t);
        }
        assert!(t.exceeds_size(MAX_TYPE_SIZE));
        assert!(!Type::option_of(Type::Integer).exceeds_size(2));
        assert!(Type::option_of(Type::Integer).exceeds_size(1));
        let r = Type::record(
            RecordDef::anonymous()
                .with_field("a", Type::Integer)
                .with_field("b", Type::Integer),
        );
        assert!(!r.exceeds_size(3));
        assert!(r.exceeds_size(2));
        assert!(!Type::Enum(connector()).exceeds_size(1));
        // a program building a large type of records is rejected
        let mut src = String::from("{a: 1}");
        for _ in 0..40 {
            src = format!("let r = {src} in {{x: r, y: r}}");
        }
        let e = compile_err(&src);
        assert!(e.message().contains("type too large"), "{e}");
    }

    // ---- values ----

    #[test]
    fn value_api() {
        let r = Value::record(vec![
            ("b".into(), 2.into()),
            ("a".into(), 1.into()),
            ("b".into(), 3.into()),
        ]);
        let rec = r.as_record().unwrap();
        assert_eq!(rec.len(), 2);
        assert_eq!(rec.fields()[0].0.as_ref(), "a");
        assert_eq!(rec.get("b"), Some(&Value::Integer(3)));
        assert_eq!(rec.get("z"), None);
        assert!(!rec.is_empty());
        assert_eq!(r.kind(), "record");
        assert!(Value::Integer(1).as_record().is_err());
        assert_eq!(r.to_string(), "{a: 1, b: 3}");
        assert_eq!(Value::record(vec![]).to_string(), "{}");
        assert_eq!(Value::option_none().to_string(), "None");
        assert_eq!(Value::option_some("x".into()).to_string(), "Some(\"x\")");
        assert_eq!(
            Value::option_some(Value::option_none()).to_string(),
            "Some(None)"
        );
        assert_eq!(Value::option_none().as_option().unwrap(), None);
        assert_eq!(
            Value::option_some(1.into()).as_option().unwrap(),
            Some(&Value::Integer(1))
        );
        assert!(Value::Integer(1).as_option().is_err());
        assert!(Value::option_none().as_variant().unwrap().is_option());
        assert_eq!(Value::option_none().kind(), "option");
        assert_eq!(
            Value::option_some(1.into()).as_variant().unwrap().tag(),
            OPTION_SOME_TAG
        );
        assert_eq!(
            Value::option_none().as_variant().unwrap().tag(),
            OPTION_NONE_TAG
        );
        assert_eq!(
            Value::option_none().as_variant().unwrap().enum_id(),
            OPTION_ENUM_ID
        );
        assert!(Value::Integer(1).as_variant().is_err());
        let c = connector();
        let v = Value::variant_of(&c, "Static", Some("x".into())).unwrap();
        assert_eq!(v.to_string(), "Connector::Static(\"x\")");
        assert_eq!(v.kind(), "enum");
        assert_eq!(
            Value::variant_of(&c, "Deny", None).unwrap().to_string(),
            "Connector::Deny"
        );
        assert!(Value::variant_of(&c, "Nope", None).is_err());
        assert!(Value::variant_of(&c, "Deny", Some(1.into())).is_err());
        assert!(Value::variant_of(&c, "Static", None).is_err());
        // eq and hash
        use std::hash::{DefaultHasher, Hash, Hasher};
        let h = |v: &Value| {
            let mut s = DefaultHasher::new();
            v.hash(&mut s);
            s.finish()
        };
        let a = Value::record(vec![("a".into(), 1.into()), ("b".into(), "x".into())]);
        let b = Value::record(vec![("b".into(), "x".into()), ("a".into(), 1.into())]);
        assert_eq!(a, b);
        assert_eq!(h(&a), h(&b));
        assert_ne!(a, Value::record(vec![("a".into(), 1.into())]));
        assert_ne!(
            h(&a),
            h(&Value::record(vec![
                ("a".into(), 2.into()),
                ("b".into(), "x".into())
            ]))
        );
        assert_eq!(Value::option_some(1.into()), Value::option_some(1.into()));
        assert_eq!(
            h(&Value::option_some(1.into())),
            h(&Value::option_some(1.into()))
        );
        assert_ne!(Value::option_some(1.into()), Value::option_none());
        assert_ne!(Value::option_some(1.into()), Value::option_some(2.into()));
        assert_ne!(h(&Value::option_some(1.into())), h(&Value::option_none()));
        assert_ne!(
            Value::option_none(),
            Value::variant_of(&c, "Deny", None).unwrap()
        );
        assert_eq!(
            Value::variant_of(&c, "Deny", None).unwrap(),
            Value::variant_of(&c, "Deny", None).unwrap()
        );
        assert_ne!(
            Value::variant_of(&c, "Deny", None).unwrap(),
            Value::variant_of(
                &EnumDef::new("Connector").with_unit_variant("Deny"),
                "Deny",
                None
            )
            .unwrap(),
            "different enum definitions"
        );
        // depth and size
        let nested = Value::record(vec![(
            "a".into(),
            Value::option_some(Value::array(vec![1.into(), 2.into()])),
        )]);
        assert_eq!(nested.depth(), 3);
        assert_eq!(nested.size(), 1 + (1 + 3));
    }

    #[tokio::test]
    async fn value_limits() {
        // depth
        let src = format!("{}1{}", "{a: ".repeat(200), "}".repeat(200));
        assert!(run(&src).await.is_ok());
        // `find` returns `any`, so the type does not grow while the value
        // nests 7 levels deeper on each call
        let build = "let yes(x) = true; f(n, a) = if n == 0 then a else f(n - 1, find(";
        let deep =
            format!("{build}[{{a: {{a: {{a: {{a: {{a: {{a: a}}}}}}}}}}}}], yes)) in f(100, 1)");
        let e = run(&deep).await.unwrap_err();
        assert!(e.contains("value nested too deeply"), "{e}");
        let deep = format!("{build}[Some(Some(Some(Some(Some(Some(a))))))], yes)) in f(100, 1)");
        let e = run(&deep).await.unwrap_err();
        assert!(e.contains("value nested too deeply"), "{e}");
        // size: doubling shares parts, so the size grows exponentially
        let double = |n: usize, w: &str| {
            format!(
                "let yes(x) = true; f(n, a) = if n == 0 then a else f(n - 1, find([{w}], yes)) in f({n}, 1)"
            )
        };
        let e = run(&double(30, "{l: a, r: a}")).await.unwrap_err();
        assert!(e.contains("value too large"), "{e}");
        let e = run(&double(30, "Some({l: a, r: a})")).await.unwrap_err();
        assert!(e.contains("value too large"), "{e}");
        let e = run(&double(30, "Connector::Pair((to_string(1), 1))")).await;
        assert!(e.is_ok());
        assert!(run(&double(10, "Some({l: a, r: a})")).await.is_ok());
        // a spread is charged
        let p = compile("let r = {a: 1, b: 2, c: 3} in {..r}", &Env::new()).unwrap();
        let limits = EvalLimits {
            max_depth: 256,
            max_steps: 4,
        };
        assert!(p.eval_with_limits(&[], limits).await.is_err());
        assert!(p.eval(&[]).await.is_ok());
    }

    #[tokio::test]
    async fn deep_records_are_stack_safe() {
        on_small_stack(|| {
            rt().block_on(async {
                let k = 120;
                let src = format!("{}1{}", "{a: ".repeat(k), "}".repeat(k));
                let v = eval(&src).await.unwrap();
                assert!(v.to_string().len() > k);
                let src = format!("{}1{}", "Some(".repeat(k), ")".repeat(k));
                let v = eval(&src).await.unwrap();
                assert!(v.to_string().len() > k);
                drop(v);
            });
        });
    }

    #[tokio::test]
    async fn has_type_checks_variants_and_objects() {
        use super::super::eval::has_type;
        let c = connector();
        let deny = Value::variant_of(&c, "Deny", None).unwrap();
        assert!(has_type(&deny, &Type::Enum(c.clone())));
        assert!(!has_type(
            &deny,
            &Type::Enum(Arc::new(EnumDef::new("Connector")))
        ));
        assert!(!has_type(&Value::Integer(1), &Type::Enum(c.clone())));
        let st = Value::variant_of(&c, "Static", Some("x".into())).unwrap();
        assert!(has_type(&st, &Type::Enum(c.clone())));
        // a payload that does not match its declaration
        let bad = Value::variant(c.id, "Connector".into(), 1, "Static".into(), Some(1.into()));
        assert!(!has_type(&bad, &Type::Enum(c.clone())));
        let bad = Value::variant(c.id, "Connector".into(), 1, "Static".into(), None);
        assert!(!has_type(&bad, &Type::Enum(c.clone())));
        let oi = Type::option_of(Type::Integer);
        assert!(has_type(&Value::option_none(), &oi));
        assert!(has_type(&Value::option_some(1.into()), &oi));
        assert!(!has_type(&Value::option_some("x".into()), &oi));
        assert!(!has_type(&Value::Integer(1), &oi));
        assert!(!has_type(&deny, &oi));
        let socks = Type::Record(socks_def());
        let rec = |f: Vec<(&str, Value)>| {
            Value::record(f.into_iter().map(|(k, v)| (k.into(), v)).collect())
        };
        assert!(has_type(
            &rec(vec![
                ("server", "a".into()),
                ("port", 1.into()),
                ("auth", Value::option_none())
            ]),
            &socks
        ));
        // an omitted optional field is fine, a missing required one is not
        assert!(has_type(
            &rec(vec![("server", "a".into()), ("port", 1.into())]),
            &socks
        ));
        assert!(!has_type(&rec(vec![("server", "a".into())]), &socks));
        assert!(!has_type(
            &rec(vec![
                ("server", "a".into()),
                ("port", 1.into()),
                ("zzz", 1.into())
            ]),
            &socks
        ));
        assert!(!has_type(
            &rec(vec![("server", 1.into()), ("port", 1.into())]),
            &socks
        ));
        // objects: names are compared when the object declares one
        #[derive(Debug)]
        struct Named(&'static str);
        #[async_trait]
        impl HostObject for Named {
            async fn get(&self, _: &str) -> Result<Value> {
                Ok(1.into())
            }
            fn type_name(&self) -> Option<&str> {
                Some(self.0)
            }
            fn as_any(&self) -> Option<&(dyn std::any::Any + Send + Sync)> {
                Some(self)
            }
        }
        let ot = |n: &str| Type::object(ObjectType::new(n));
        assert!(has_type(&Value::object(Named("a")), &ot("a")));
        assert!(!has_type(&Value::object(Named("a")), &ot("b")));
        assert!(has_type(&Value::object(Opaque), &ot("anything")));
        let o = Value::object(Named("a"));
        let Value::Object(o) = o else { panic!() };
        assert!(o.as_any().unwrap().downcast_ref::<Named>().is_some());
        assert!(Opaque.as_any().is_none());
        assert!(Opaque.type_name().is_none());
    }

    #[tokio::test]
    async fn host_function_arguments_are_checked_through_any() {
        // a call through an `any` value is checked when it runs
        let env = env().with_global("f", Type::Any);
        let f = Value::Function(Function::Host(
            env.functions[env
                .functions
                .iter()
                .position(|f| f.imp.name == "show_opt")
                .unwrap()]
            .imp
            .clone(),
        ));
        let g = [globals(), vec![f]].concat();
        assert_eq!(eval_in("f(5)", &env, &g).await, Ok(Value::from("Some(5)")));
        let e = eval_in("f(\"x\")", &env, &g).await.unwrap_err();
        assert!(e.contains("argument 1 of `show_opt`"), "{e}");
    }

    #[tokio::test]
    async fn builtins_with_adt_values() {
        assert_eq!(
            show("let two(r) = r.a == 2 in find([{a: 1}, {a: 2}], two)").await,
            "{a: 2}"
        );
        assert_eq!(
            show("let two(r) = r.a == 2 in find([{a: 1}], two)").await,
            "false"
        );
        assert_eq!(
            show("let none(o) = o == None in find_index([Some(1), None], none)").await,
            "1"
        );
        assert_eq!(
            show("let none(o) = o == None in map([Some(1), None], none)").await,
            "[false,true]"
        );
        assert_eq!(
            show("let some(o) = o != None in filter([Some(1), None, Some(3)], some)").await,
            "[Some(1),Some(3)]"
        );
        assert_eq!(
            show("let one(r) = r.a == 1 in for_each([{a: 1}], one)").await,
            "true"
        );
        assert_eq!(
            show("array_slice([Some(1), None, Some(3)], 1, 3)").await,
            "[None,Some(3)]"
        );
        assert_eq!(show("let pick(acc, o) = if o == None then acc else o in reduce([Some(1), None], None, pick)").await, "Some(1)");
        assert_eq!(ty_of("let a(r) = r.a in map([{a: 1}], a)"), "[integer]");
        assert_eq!(
            ty_of("let w(r) = Some(r) in map([1], w)"),
            "[Option<integer>]"
        );
        assert_eq!(
            ty_of("let w(acc, x) = Some(x) in reduce([1], None, w)"),
            "Option<integer>"
        );
        fails("strcat([Some(1)])", "type mismatch").await;
        fails("join([1], 1)", "type mismatch").await;
        fails("to_integer(Some(1))", "type mismatch").await;
        fails("split({a: 1}, \",\")", "type mismatch").await;
        fails("array_includes({a: 1}, 1, 0)", "type mismatch").await;
        fails("let id(x) = x in map({a: 1}, id)", "type mismatch").await;
        assert_eq!(
            show("to_string(Connector::Deny)").await,
            r#""Connector::Deny""#
        );
        assert_eq!(
            show("to_string(Connector::Static(\"a\"))").await,
            r#""Connector::Static(\"a\")""#
        );
    }

    #[tokio::test]
    async fn unused_helpers_with_any_arguments() {
        // never-called helpers are checked with `any`
        assert_eq!(show("let f(x) = {a: x}.a in 1").await, "1");
        assert_eq!(show("let f(x) = Some(x) in 1").await, "1");
        assert_eq!(show("let f(x) = Connector::Pair((x, 1)) in 2").await, "2");
        fails(
            "let f(x) = Connector::Socks({server: x}) in 2",
            "missing field 'port'",
        )
        .await;
        // `any` where a record is expected is accepted and checked at run time
        let env = env().with_global("a", Type::Any);
        let g = [globals(), vec![Value::Integer(0)]].concat();
        let e = eval_in("show_socks(a)", &env, &g).await.unwrap_err();
        assert!(
            e.contains("argument 1 of `show_socks`: expected SocksConfig"),
            "{e}"
        );
        let rec = Value::record(vec![
            ("server".into(), "x".into()),
            ("port".into(), 1.into()),
        ]);
        let g = [globals(), vec![rec]].concat();
        let v = eval_in("show_socks(a)", &env, &g).await.unwrap();
        assert_eq!(v, Value::from(r#"{auth: None, port: 1, server: "x"}"#));
        assert_eq!(eval_in("a.port", &env, &g).await, Ok(1.into()));
        assert!(
            eval_in("a.nope", &env, &g)
                .await
                .unwrap_err()
                .contains("no field `nope`")
        );
    }

    #[tokio::test]
    async fn record_field_access_on_schemas() {
        let env = Env::new().with_global("cfg", Type::Record(socks_def()));
        let rec = Value::record(vec![
            ("server".into(), "x".into()),
            ("port".into(), 1.into()),
            ("auth".into(), Value::option_none()),
        ]);
        assert_eq!(
            eval_in("cfg.server", &env, std::slice::from_ref(&rec)).await,
            Ok("x".into())
        );
        assert_eq!(
            eval_in("cfg.auth", &env, std::slice::from_ref(&rec)).await,
            Ok(Value::option_none())
        );
        let t = compile("cfg.auth", &env).unwrap();
        assert_eq!(t.output_type().to_string(), "Option<Auth>");
        let e = compile("cfg.nope", &env).unwrap_err();
        assert!(
            e.message()
                .contains("SocksConfig has no field `nope` (fields: auth, port, server)"),
            "{e}"
        );
        let open = Env::new().with_global(
            "o",
            Type::record(
                RecordDef::new("Open")
                    .with_field("a", Type::Integer)
                    .with_allow_unknown(true),
            ),
        );
        assert_eq!(compile("o.zzz", &open).unwrap().output_type(), &Type::Any);
    }

    #[tokio::test]
    async fn const_types_are_exhaustive() {
        // Const nodes only come from literals; each literal has its own type
        assert_eq!(ty("1"), Type::Integer);
        assert_eq!(ty("true"), Type::Boolean);
        assert_eq!(ty("\"x\""), Type::String);
        assert_eq!(ty("`x`"), Type::String);
    }
}

// ---- match, exhaustiveness and top-level types ----

mod matching {
    use std::collections::BTreeSet;

    use super::*;

    fn conn() -> Arc<EnumDef> {
        static C: std::sync::OnceLock<Arc<EnumDef>> = std::sync::OnceLock::new();
        C.get_or_init(|| {
            Arc::new(
                EnumDef::new("Connector")
                    .with_unit_variant("Deny")
                    .with_variant("Static", Type::String)
                    .with_variant("Pair", Type::tuple_of(vec![Type::String, Type::Integer])),
            )
        })
        .clone()
    }

    fn lit_enum() -> Arc<EnumDef> {
        static C: std::sync::OnceLock<Arc<EnumDef>> = std::sync::OnceLock::new();
        C.get_or_init(|| Arc::new(EnumDef::new("L").with_literal_variant("Static", Type::String)))
            .clone()
    }

    fn env() -> Env {
        Env::new()
            .with_enum(conn())
            .with_enum(lit_enum())
            .with_global("s", Type::String)
            .with_global("n", Type::Integer)
            .with_global("any", Type::Any)
            .with_global("never", Type::Never)
            .with_global("opt", Type::option_of(Type::Integer))
    }

    fn globals() -> Vec<Value> {
        vec![
            "host".into(),
            7.into(),
            Value::Integer(5),
            Value::Integer(5),
            Value::option_some(3.into()),
        ]
    }

    fn globals_with_any(v: Value) -> Vec<Value> {
        let mut g = globals();
        g[2] = v;
        g
    }

    async fn run(src: &str) -> StdResult<Value, String> {
        eval_in(src, &env(), &globals()).await
    }

    async fn show(src: &str) -> String {
        match run(src).await {
            Ok(v) => v.to_string(),
            Err(e) => panic!("`{src}` failed: {e}"),
        }
    }

    async fn fails(src: &str, want: &str) {
        match run(src).await {
            Ok(v) => panic!("`{src}`: expected an error containing {want:?}, got {v}"),
            Err(e) => assert!(
                e.contains(want),
                "`{src}`: error {e:?} does not contain {want:?}"
            ),
        }
    }

    fn type_of(src: &str) -> String {
        compile(src, &env())
            .unwrap_or_else(|e| panic!("`{src}` failed to compile: {e}"))
            .output_type()
            .to_string()
    }

    // ---- patterns and evaluation ----

    #[tokio::test]
    async fn literal_patterns() {
        assert_eq!(
            show("match 2 with | 1 -> \"a\" | 2 -> \"b\" | _ -> \"c\" end").await,
            "\"b\""
        );
        assert_eq!(
            show("match 9 with | 1 -> \"a\" | 2 -> \"b\" | _ -> \"c\" end").await,
            "\"c\""
        );
        assert_eq!(show("match -1 with | -1 -> 1 | _ -> 0 end").await, "1");
        assert_eq!(
            show("match 0 with | -1 -> 1 | 0 -> 2 | 1 -> 3 | _ -> 4 end").await,
            "2"
        );
        assert_eq!(show("match n - 8 with | -1 -> 1 | _ -> 0 end").await, "1");
        assert_eq!(show("match 0xff with | 255 -> 1 | _ -> 0 end").await, "1");
        assert_eq!(
            show("match true with | true -> 1 | false -> 0 end").await,
            "1"
        );
        assert_eq!(
            show("match n == 8 with | true -> 1 | false -> 0 end").await,
            "0"
        );
        assert_eq!(
            show("match \"x\" with | \"x\" -> 1 | \"y\" -> 2 | _ -> 3 end").await,
            "1"
        );
        assert_eq!(show("match \"\" with | \"\" -> 1 | _ -> 2 end").await, "1");
        assert_eq!(
            show("match \"é\" with | \"é\" -> 1 | _ -> 2 end").await,
            "1"
        );
        // a host global
        assert_eq!(show("match s with | \"host\" -> 1 | _ -> 2 end").await, "1");
        assert_eq!(show("match n with | 7 -> 1 | _ -> 2 end").await, "1");
        // empty arms at the end are allowed with a trailing comma
        assert_eq!(show("match 1 with | _ -> 2 end").await, "2");
    }

    #[tokio::test]
    async fn binding_and_wildcard_patterns() {
        assert_eq!(show("match 5 with | x -> x + 1 end").await, "6");
        assert_eq!(show("match 5 with | _ -> 1 end").await, "1");
        assert_eq!(
            show("match (1, 2) with | (a, b) -> a * 10 + b end").await,
            "12"
        );
        assert_eq!(show("match (1, 2) with | (_, b) -> b end").await, "2");
        assert_eq!(
            show("match (1, (2, 3)) with | (a, (b, c)) -> a + b + c end").await,
            "6"
        );
        // bindings keep the value as it is
        assert_eq!(show("match [1, 2] with | a -> a[1] end").await, "2");
        assert_eq!(show("match {a: 1} with | r -> r.a end").await, "1");
        // binding names shadow outer ones and the prelude (but None stays a constructor)
        assert_eq!(show("let x = 100 in match 5 with | x -> x end").await, "5");
        assert_eq!(show("match 5 with | Some_ -> Some_ end").await, "5");
        assert_eq!(
            show("match None with | None -> 1 | Some(_) -> 2 end").await,
            "1"
        );
        assert_eq!(
            show("let None = 5 in match Some(1) with | None -> 1 | Some(_) -> 2 end").await,
            "2"
        );
        assert_eq!(show("match 5 with | _x -> _x end").await, "5");
    }

    #[tokio::test]
    async fn option_patterns() {
        assert_eq!(
            show("match Some(4) with | Some(x) -> x | None -> 0 end").await,
            "4"
        );
        assert_eq!(
            show("match None with | Some(x) -> x | None -> 0 end").await,
            "0"
        );
        assert_eq!(
            show("match Some(4) with | Option::Some(x) -> x | Option::None -> 0 end").await,
            "4"
        );
        assert_eq!(
            show("match opt with | Some(3) -> \"three\" | Some(_) -> \"other\" | None -> \"none\" end")
                .await,
            "\"three\""
        );
        assert_eq!(
            show(
                "match Some(Some(1)) with | Some(Some(x)) -> x | Some(None) -> -1 | None -> -2 end"
            )
            .await,
            "1"
        );
        assert_eq!(
            show("match Some(None) with | Some(Some(x)) -> x | Some(None) -> -1 | None -> -2 end")
                .await,
            "-1"
        );
        assert_eq!(
            show("match Some(Some(Some(7))) with | Some(Some(Some(x))) -> x | _ -> 0 end").await,
            "7"
        );
        assert_eq!(
            show("match Some((1, \"a\")) with | Some((n, s)) -> s | None -> \"\" end").await,
            "\"a\""
        );
        assert_eq!(
            type_of("match opt with | Some(x) -> Some(x + 1) | None -> None end"),
            "Option<integer>"
        );
        assert_eq!(
            type_of("match opt with | Some(x) -> x | None -> 0 end"),
            "integer"
        );
    }

    #[tokio::test]
    async fn tuple_patterns() {
        assert_eq!(show("match () with | () -> 1 end").await, "1");
        assert_eq!(show("match (1,) with | (x,) -> x end").await, "1");
        assert_eq!(show("match (1) with | x -> x end").await, "1");
        assert_eq!(show("match (true, Some(1)) with | (true, Some(x)) -> x | (true, None) -> 0 | (false, _) -> -1 end").await, "1");
        assert_eq!(
            show(
                "match (false, None) with | (true, Some(x)) -> x | (true, None) -> 0 | (false, _) -> -1 end"
            )
            .await,
            "-1"
        );
        assert_eq!(
            show("match (1, \"b\") with | (1, \"a\") -> 1 | (1, \"b\") -> 2 | (_, _) -> 3 end")
                .await,
            "2"
        );
        assert_eq!(
            show("match ((1, 2), 3) with | ((a, _), c) -> a + c end").await,
            "4"
        );
        assert_eq!(
            show("match (1, 2, 3) with | (a, b, c,) -> a + b + c end").await,
            "6"
        );
    }

    #[tokio::test]
    async fn record_patterns() {
        assert_eq!(
            show("match {a: 1, b: \"x\"} with | {a, b} -> b end").await,
            "\"x\""
        );
        assert_eq!(
            show("match {a: 1, b: \"x\"} with | {a, ..} -> a end").await,
            "1"
        );
        assert_eq!(
            show("match {a: 1, b: \"x\"} with | {b: y, ..} -> y end").await,
            "\"x\""
        );
        assert_eq!(
            show("match {a: 1, b: \"x\"} with | {a: 2, ..} -> 0 | {a: 1, b} -> 10 | _ -> 20 end")
                .await,
            "10"
        );
        assert_eq!(
            show("match {a: 1, b: \"x\"} with | {..} -> 0 end").await,
            "0"
        );
        assert_eq!(show("match {} with | {} -> 1 end").await, "1");
        assert_eq!(
            show("match {a: {b: Some(2)}} with | {a: {b: Some(x)}} -> x | {a: {b: None}} -> 0 end")
                .await,
            "2"
        );
        assert_eq!(
            show("match {a: (1, 2)} with | {a: (x, y)} -> x + y end").await,
            "3"
        );
        assert_eq!(show("match {a: 1} with | {a: x} -> x end").await, "1");
        // keys that are reserved words
        assert_eq!(
            show("match {in: 1, match: 2} with | {in: a, match: b} -> a + b end").await,
            "3"
        );
        assert_eq!(
            type_of("match {a: 1, b: \"x\"} with | {a, b} -> b end"),
            "string"
        );
    }

    #[tokio::test]
    async fn enum_patterns() {
        let src = |v: &str| {
            format!(
                "match {v} with | Connector::Deny -> \"deny\" | Connector::Static(s) -> s \
                 | Connector::Pair((h, p)) -> h end"
            )
        };
        assert_eq!(show(&src("Connector::Deny")).await, "\"deny\"");
        assert_eq!(show(&src("Connector::Static(\"a\")")).await, "\"a\"");
        assert_eq!(show(&src("Connector::Pair((\"h\", 1))")).await, "\"h\"");
        assert_eq!(
            show("match Connector::Static(\"x\") with | Connector::Static(\"y\") -> 1 | Connector::Static(_) -> 2 | _ -> 3 end").await,
            "2"
        );
        assert_eq!(
            show(
                "match Connector::Pair((\"h\", 9)) with | Connector::Pair((_, 9)) -> 1 | _ -> 2 end"
            )
            .await,
            "1"
        );
        assert_eq!(
            show("match Some(Connector::Deny) with | Some(Connector::Deny) -> 1 | Some(_) -> 2 | None -> 3 end").await,
            "1"
        );
        assert_eq!(
            show("match (Connector::Deny, 1) with | (Connector::Deny, 1) -> 1 | (Connector::Deny, _) -> 2 | (_, _) -> 3 end").await,
            "1"
        );
        // enum names are in their own namespace
        assert_eq!(
            show("let Connector = 1 in match Connector::Deny with | Connector::Deny -> 5 | _ -> 6 end")
                .await,
            "5"
        );
    }

    #[tokio::test]
    async fn guards() {
        let size = |n: i64| {
            format!(
                "match {n} with | x if x > 100 -> \"big\" | x if x > 10 -> \"mid\" | 0 -> \"zero\" | _ -> \"small\" end"
            )
        };
        assert_eq!(show(&size(500)).await, "\"big\"");
        assert_eq!(show(&size(50)).await, "\"mid\"");
        assert_eq!(show(&size(0)).await, "\"zero\"");
        assert_eq!(show(&size(5)).await, "\"small\"");
        // the guard may use outer and bound names
        assert_eq!(
            show("let k = 3 in match (1, 5) with | (a, b) if a + b > k -> a * b | _ -> 0 end")
                .await,
            "5"
        );
        assert_eq!(show("match Some(5) with | Some(x) if x > 9 -> 1 | Some(x) if x > 3 -> 2 | Some(_) -> 3 | None -> 4 end").await, "2");
        // a guarded arm does not make the match exhaustive
        fails("match 1 with | x if x > 0 -> 1 end", "non-exhaustive match").await;
        fails(
            "match Some(1) with | Some(x) if x > 0 -> 1 | None -> 2 end",
            "missing: Some(_)",
        )
        .await;
        fails(
            "match 1 with | x if 1 -> 1 | _ -> 2 end",
            "match guard type integer is not a Boolean",
        )
        .await;
        // guards are evaluated only when the pattern matched
        assert_eq!(
            show("match None with | Some(x) if x / 0 > 1 -> 1 | _ -> 2 end").await,
            "2"
        );
        fails(
            "match Some(1) with | Some(x) if x / 0 > 1 -> 1 | _ -> 2 end",
            "division by zero",
        )
        .await;
        // a guarded arm can still be unreachable
        fails(
            "match 1 with | _ -> 1 | 2 if true -> 2 end",
            "unreachable match arm",
        )
        .await;
    }

    #[tokio::test]
    async fn arm_bodies_and_scopes() {
        assert_eq!(
            show("match 1 with | x -> match 2 with | y -> x + y end end").await,
            "3"
        );
        assert_eq!(
            show("match 1 with | x -> match 2 with | x -> x end end").await,
            "2"
        );
        assert_eq!(
            show("match (1, 2) with | (a, b) -> let c = a + b in c * 2 end").await,
            "6"
        );
        assert_eq!(
            show("let k = 100; f(a) = match a with | (x, y) -> let z = x + y + k in z end in f((1, 2))")
                .await,
            "103"
        );
        assert_eq!(
            show("let f(a) = match a with | Some(x) -> x | None -> 0 end in f(Some(4)) + f(None)")
                .await,
            "4"
        );
        // match inside arguments, templates and operators
        assert_eq!(show("1 + (match 2 with | x -> x end) * 3").await, "7");
        assert_eq!(show("`v=${match 2 with | x -> x end}`").await, "\"v=2\"");
        assert_eq!(
            show("[match 1 with | x -> x end, match 2 with | x -> x end]").await,
            "[1,2]"
        );
        assert_eq!(
            show("if match true with | true -> false | false -> true end then 1 else 2").await,
            "2"
        );
        // patterns of one arm do not leak into the next
        fails("match 1 with | x -> 1 | y -> x end", "\"x\" is undefined").await;
        // a function of the let in a guard and body
        assert_eq!(
            show("let dbl(x) = x * 2 in match 3 with | x if dbl(x) > 5 -> dbl(x) | _ -> 0 end")
                .await,
            "6"
        );
        // several variables in one arm
        assert_eq!(
            show("match (1, (2, Some(3))) with | (a, (b, Some(c))) -> a * 100 + b * 10 + c | _ -> 0 end")
                .await,
            "123"
        );
    }

    #[tokio::test]
    async fn closures_capture_pattern_variables() {
        assert_eq!(
            show("(match (10, 1) with | (x, y) -> (let add(z) = x + y + z in add) end)(5)").await,
            "16"
        );
        assert_eq!(
            show(
                "let f = match (10, 2) with | (x, y) -> (let add(z) = x + y + z in add) end in f(5)"
            )
            .await,
            "17"
        );
        assert_eq!(
            show("match 3 with | x -> (let sq() = x * x in sq()) end").await,
            "9"
        );
        assert_eq!(
            show("let mk(o) = match o with | Some(x) -> (let add(y) = x + y in add) | None -> (let loop(y) = loop(y) in loop(0)) end in mk(Some(10))(5)").await,
            "15"
        );
        // the escaped closure still sees its variables after the match is done
        assert_eq!(
            show("let adders = map([1, 2, 3], (let mk(k) = match k with | x -> (let f(y) = x * 10 + y in f) end in mk)) in map(adders, (let ap(f) = f(1) in ap))").await,
            "[11,21,31]"
        );
        // closure created in a guard
        assert_eq!(
            show("match 4 with | x if (let big(y) = y > 3 in big)(x) -> 1 | _ -> 0 end").await,
            "1"
        );
        // a closure over a variable of an outer arm
        assert_eq!(
            show("match 1 with | a -> match 2 with | b -> (let f(c) = a * 100 + b * 10 + c in f)(3) end end")
                .await,
            "123"
        );
    }

    #[test]
    fn arm_attempts_cost_steps() {
        let prog = |src: &str| compile(src, &env()).unwrap();
        let steps = |src: &str| {
            let p = prog(src);
            let (v, steps) = futures_block(p.eval_counting(&globals(), EvalLimits::default()));
            v.unwrap();
            steps
        };
        let first = steps("match 1 with | 1 -> 0 | 2 -> 0 | 3 -> 0 | 4 -> 0 | 5 -> 0 | _ -> 0 end");
        let last = steps("match 9 with | 1 -> 0 | 2 -> 0 | 3 -> 0 | 4 -> 0 | 5 -> 0 | _ -> 0 end");
        assert_eq!(last - first, 5, "{first} {last}");
        // a budget error inside the arms
        let p = prog("match 9 with | 1 -> 0 | 2 -> 0 | 3 -> 0 | 4 -> 0 | 5 -> 0 | _ -> 0 end");
        let e = futures_block(p.eval_with_limits(
            &globals(),
            EvalLimits {
                max_depth: 256,
                max_steps: 3,
            },
        ))
        .unwrap_err()
        .to_string();
        assert!(e.contains("step budget exceeded"), "{e}");
    }

    fn futures_block<F: std::future::Future>(f: F) -> F::Output {
        rt().block_on(f)
    }

    // ---- type checking ----

    #[tokio::test]
    async fn result_types() {
        assert_eq!(type_of("match 1 with | _ -> 1 end"), "integer");
        assert_eq!(type_of("match 1 with | 1 -> 1 | _ -> 2 end"), "integer");
        assert_eq!(
            type_of("match 1 with | 1 -> Some(1) | _ -> None end"),
            "Option<integer>"
        );
        assert_eq!(
            type_of("match 1 with | 1 -> None | _ -> Some(1) end"),
            "Option<integer>"
        );
        assert_eq!(
            type_of("match 1 with | 1 -> [] | _ -> [1] end"),
            "[integer]"
        );
        assert_eq!(
            type_of("match 1 with | 1 -> {a: 1} | _ -> {a: 2} end"),
            "{a: integer}"
        );
        assert_eq!(
            type_of("match Some(1) with | Some(x) -> (x, \"a\") | None -> (0, \"b\") end"),
            "(integer,string)"
        );
        assert_eq!(
            type_of("match n with | 1 -> Connector::Deny | _ -> Connector::Static(\"x\") end"),
            "Connector"
        );
        assert_eq!(
            type_of("match opt with | Some(x) -> x | None -> 0 end"),
            "integer"
        );
        // bindings keep their type, including host objects through `any`
        assert_eq!(type_of("match (1, \"a\") with | (x, y) -> y end"), "string");
        fails(
            "match 1 with | 1 -> 1 | _ -> \"a\" end",
            "match arms must have the same type: integer and string",
        )
        .await;
        fails(
            "match 1 with | 1 -> [1] | _ -> [\"a\"] end",
            "match arms must have the same type",
        )
        .await;
        fails("match 1 with | x -> x end + 1 + match", "expected").await;
    }

    #[tokio::test]
    async fn pattern_type_errors() {
        fails(
            "match 1 with | \"a\" -> 1 | _ -> 2 end",
            "a string pattern cannot match a value of type integer",
        )
        .await;
        fails(
            "match 1 with | true -> 1 | _ -> 2 end",
            "a boolean pattern cannot match a value of type integer",
        )
        .await;
        fails(
            "match \"a\" with | 1 -> 1 | _ -> 2 end",
            "an integer pattern cannot match a value of type string",
        )
        .await;
        fails(
            "match 1 with | None -> 1 | _ -> 2 end",
            "`None` cannot match a value of type integer",
        )
        .await;
        fails(
            "match 1 with | Some(x) -> 1 | _ -> 2 end",
            "`Some(..)` cannot match a value of type integer",
        )
        .await;
        fails(
            "match 1 with | (a, b) -> 1 end",
            "a tuple pattern of 2 elements cannot match a value of type integer",
        )
        .await;
        fails(
            "match (1, 2) with | (a, b, c) -> 1 end",
            "a tuple pattern of 3 elements cannot match",
        )
        .await;
        fails(
            "match (1, 2) with | (a, 1) -> 1 | (a, \"x\") -> 2 | _ -> 3 end",
            "a string pattern cannot match a value of type integer",
        )
        .await;
        fails(
            "match 1 with | {a} -> 1 end",
            "a record pattern cannot match a value of type integer",
        )
        .await;
        fails(
            "match {a: 1} with | {b, ..} -> 1 end",
            "has no field `b` (fields: a)",
        )
        .await;
        fails(
            "match {a: 1, b: 2} with | {a} -> 1 end",
            "does not list the fields b",
        )
        .await;
        fails(
            "match {a: 1, b: 2, c: 3} with | {a} -> 1 end",
            "does not list the fields b, c",
        )
        .await;
        fails(
            "match Connector::Deny with | L::Static(x) -> 1 | _ -> 2 end",
            "a pattern of enum `L` cannot match a value of type Connector",
        )
        .await;
        fails(
            "match 1 with | Connector::Deny -> 1 | _ -> 2 end",
            "pattern of enum `Connector` cannot match a value of type integer",
        )
        .await;
        fails(
            "match Connector::Deny with | Connector::Nope -> 1 | _ -> 2 end",
            "enum `Connector` has no variant `Nope`",
        )
        .await;
        fails(
            "match Connector::Deny with | Connector::Deny(x) -> 1 | _ -> 2 end",
            "`Connector::Deny` takes no payload",
        )
        .await;
        fails(
            "match Connector::Deny with | Connector::Static -> 1 | _ -> 2 end",
            "has a payload of type string; write `Connector::Static(p)`",
        )
        .await;
        fails(
            "match Connector::Deny with | Nope::X -> 1 | _ -> 2 end",
            "unknown enum `Nope`",
        )
        .await;
        fails(
            "match Connector::Static(\"a\") with | Connector::Static(1) -> 1 | _ -> 2 end",
            "an integer pattern cannot match a value of type string",
        )
        .await;
        fails(
            "match Some(1) with | Some -> 1 | _ -> 2 end",
            "`Some` is a constructor and needs an argument",
        )
        .await;
        fails(
            "match Some(1) with | None(x) -> 1 | _ -> 2 end",
            "`None` takes no argument",
        )
        .await;
        fails(
            "match Some(1) with | Option::None(x) -> 1 | _ -> 2 end",
            "`Option::None` takes no argument",
        )
        .await;
        fails(
            "match Some(1) with | Option::Some -> 1 | _ -> 2 end",
            "`Option::Some` needs an argument",
        )
        .await;
        fails(
            "match Some(1) with | Option::Other -> 1 | _ -> 2 end",
            "enum `Option` has no variant `Other`",
        )
        .await;
        fails(
            "match Some(1) with | Foo(x) -> 1 | _ -> 2 end",
            "unknown constructor `Foo`",
        )
        .await;
        fails(
            "match (1, 2) with | (x, x) -> 1 end",
            "variable `x` is bound more than once",
        )
        .await;
        fails(
            "match Some((1, 2)) with | Some((a, (b, a))) -> 1 | _ -> 2 end",
            "variable `a` is bound more than once",
        )
        .await;
        fails(
            "match {a: 1, b: 2} with | {a: x, b: x} -> 1 end",
            "variable `x` is bound more than once",
        )
        .await;
        fails(
            "match request with | r -> 1 end",
            "\"request\" is undefined",
        )
        .await;
        // the same name in different arms is fine
        assert_eq!(show("match 1 with | 1 -> 0 | x -> x end").await, "0");
        assert_eq!(
            show("match (Some(1), None) with | (Some(x), None) -> x | (None, Some(x)) -> x | _ -> 0 end")
                .await,
            "1"
        );
    }

    // ---- exhaustiveness ----

    #[tokio::test]
    async fn non_exhaustive_matches_report_a_witness() {
        fails(
            "match Connector::Deny with | Connector::Deny -> 1 | Connector::Static(_) -> 2 end",
            "non-exhaustive match, missing: Connector::Pair(_)",
        )
        .await;
        fails(
            "match Connector::Deny with | Connector::Static(_) -> 2 | Connector::Pair(_) -> 3 end",
            "missing: Connector::Deny",
        )
        .await;
        fails("match Some(1) with | Some(_) -> 1 end", "missing: None").await;
        fails("match Some(1) with | None -> 1 end", "missing: Some(_)").await;
        fails(
            "match Some(Some(1)) with | Some(Some(_)) -> 1 | None -> 2 end",
            "missing: Some(None)",
        )
        .await;
        fails("match true with | true -> 1 end", "missing: false").await;
        fails("match true with | false -> 1 end", "missing: true").await;
        fails("match 1 with | 1 -> 1 end", "missing: _").await;
        fails("match 1 with | 1 -> 1 | 2 -> 2 end", "non-exhaustive match").await;
        fails("match \"a\" with | \"a\" -> 1 end", "missing: _").await;
        fails("match 1 with end", "non-exhaustive match, missing: _").await;
        fails(
            "match (true, Some(1)) with | (true, Some(_)) -> 1 | (false, _) -> 2 end",
            "missing: (true, None)",
        )
        .await;
        fails(
            "match (true, true) with | (true, true) -> 1 | (false, false) -> 2 end",
            "missing: (true, false)",
        )
        .await;
        fails(
            "match (true, true) with | (true, _) -> 1 end",
            "missing: (false, _)",
        )
        .await;
        fails(
            "match (Some(1), Some(2)) with | (Some(_), None) -> 1 | (None, _) -> 2 end",
            "missing: (Some(_), Some(_))",
        )
        .await;
        fails(
            "match {a: true, b: 1} with | {a: true, ..} -> 1 end",
            "a: false",
        )
        .await;
        fails(
            "match {a: Some(1)} with | {a: Some(_)} -> 1 end",
            "{ a: None }",
        )
        .await;
        fails(
            "match (1, true) with | (_, true) -> 1 end",
            "missing: (_, false)",
        )
        .await;
        fails("match [1] with | x if true -> 1 end", "missing: _").await;
        // exhaustive
        assert_eq!(
            show(
                "match (true, Some(1)) with | (true, Some(_)) -> 1 | (true, None) -> 2 | (false, _) -> 3 end"
            )
            .await,
            "1"
        );
        assert_eq!(
            show("match (true, false) with | (true, true) -> 1 | (true, false) -> 2 | (false, _) -> 3 end")
                .await,
            "2"
        );
        assert_eq!(
            show("match Some(Some(1)) with | Some(Some(_)) -> 1 | Some(None) -> 2 | None -> 3 end")
                .await,
            "1"
        );
        assert_eq!(
            show("match {a: true, b: false} with | {a: true, b} -> 1 | {a: false, ..} -> 2 end")
                .await,
            "1"
        );
        assert_eq!(show("match () with | _ -> 1 end").await, "1");
        assert_eq!(show("match (1, 2) with | (_, _) -> 1 end").await, "1");
    }

    #[tokio::test]
    async fn unreachable_arms_are_errors() {
        let unreachable = "unreachable match arm";
        fails(
            "match None with | None -> 1 | None -> 2 | Some(_) -> 3 end",
            unreachable,
        )
        .await;
        fails(
            "match Some(1) with | Some(_) -> 1 | Some(1) -> 2 | None -> 3 end",
            unreachable,
        )
        .await;
        fails(
            "match (true, true) with | (true, _) -> 1 | (true, false) -> 2 | (false, _) -> 3 end",
            unreachable,
        )
        .await;
        fails(
            "match (true, Some(1)) with | (true, Some(_)) -> 1 | (true, Some(5)) -> 2 | _ -> 3 end",
            unreachable,
        )
        .await;
        fails("match 1 with | _ -> 1 | 2 -> 3 end", unreachable).await;
        fails("match 1 with | x -> 1 | 2 -> 3 end", unreachable).await;
        fails("match 1 with | 1 -> 1 | 1 -> 2 | _ -> 3 end", unreachable).await;
        fails(
            "match \"a\" with | \"a\" -> 1 | \"a\" -> 2 | _ -> 3 end",
            unreachable,
        )
        .await;
        fails(
            "match true with | true -> 1 | false -> 2 | _ -> 3 end",
            unreachable,
        )
        .await;
        fails(
            "match Some(1) with | Some(_) -> 1 | None -> 2 | _ -> 3 end",
            unreachable,
        )
        .await;
        fails(
            "match Connector::Deny with | Connector::Deny -> 1 | Connector::Deny -> 2 | _ -> 3 end",
            unreachable,
        )
        .await;
        fails("match Connector::Static(\"a\") with | Connector::Static(_) -> 1 | Connector::Static(\"a\") -> 2 | _ -> 3 end", unreachable).await;
        fails(
            "match {a: 1, b: 2} with | {a, ..} -> 1 | {a, b} -> 2 end",
            unreachable,
        )
        .await;
        fails(
            "match {a: 1, b: 2} with | {..} -> 1 | {a: 1, ..} -> 2 end",
            unreachable,
        )
        .await;
        fails(
            "match (1, 2) with | (_, _) -> 1 | (1, _) -> 2 end",
            unreachable,
        )
        .await;
        fails(
            "match Some(Some(1)) with | Some(_) -> 1 | Some(Some(_)) -> 2 | None -> 3 end",
            unreachable,
        )
        .await;
        fails("match Some(Some(1)) with | Some(Some(_)) -> 1 | Some(None) -> 2 | None -> 3 | Some(Some(1)) -> 4 end", unreachable).await;
        // a guard before makes the later arm reachable
        assert_eq!(
            show("match Some(1) with | Some(x) if x > 5 -> 1 | Some(_) -> 2 | None -> 3 end").await,
            "2"
        );
        assert_eq!(
            show("match 1 with | 1 if false -> 1 | 1 -> 2 | _ -> 3 end").await,
            "2"
        );
        // the position of the error is the pattern
        let e = compile("match 1 with | \n  _ -> 1 | \n  2 -> 3\n end", &env()).unwrap_err();
        assert_eq!((e.line(), e.column()), (3, 3), "{e}");
    }

    #[tokio::test]
    async fn exhaustiveness_work_is_bounded() {
        // many unguarded tuple arms over booleans: each row is cheap
        let cols = 16;
        let mut arms = Vec::new();
        for i in 0..cols {
            let mut t = vec!["_"; cols];
            t[i] = "true";
            arms.push(format!("| ({}) -> {i}", t.join(", ")));
        }
        arms.push(format!("| ({}) -> 99", vec!["_"; cols].join(", ")));
        let src = format!(
            "match ({}) with {} end",
            vec!["true"; cols].join(", "),
            arms.join(" ")
        );
        // exhaustive thanks to the catch-all; the analysis stays tractable
        let r = run(&src).await;
        assert!(r.is_ok() || r.unwrap_err().contains("too complex"));
        // a very wide tuple is rejected, not a stack overflow
        let wide = 3000;
        let src = format!(
            "match ({}) with | ({}) -> 1 end",
            vec!["1"; wide].join(", "),
            vec!["_"; wide].join(", ")
        );
        let r = run(&src).await;
        let msg = r.err().unwrap_or_default();
        assert!(
            msg.is_empty() || msg.contains("too complex") || msg.contains("type too large"),
            "{msg}"
        );
    }

    // ---- any and never ----

    #[tokio::test]
    async fn uncalled_functions_with_any_arguments() {
        assert_eq!(
            show("let f(o) = match o with | Some(v) -> v | None -> 0 end in 1").await,
            "1"
        );
        assert_eq!(show("let f(o) = match o with | Connector::Deny -> 1 | Connector::Static(_) -> 2 | Connector::Pair(_) -> 3 end in 1").await, "1");
        assert_eq!(
            show("let f(o) = match o with | true -> 1 | false -> 2 end in 1").await,
            "1"
        );
        assert_eq!(
            show("let f(o) = match o with | 1 -> 1 | _ -> 2 end in 1").await,
            "1"
        );
        assert_eq!(
            show("let f(o) = match o with | \"a\" -> 1 | x -> 2 end in 1").await,
            "1"
        );
        assert_eq!(show("let f(o) = match o with | x -> 1 end in 1").await, "1");
        assert_eq!(show("let f(o) = match o with | _ -> 1 end in 1").await, "1");
        assert_eq!(
            show("let f(o) = match o with | (a, b) -> a end in 1").await,
            "1"
        );
        assert_eq!(
            show("let f(o) = match o with | {a, ..} -> a end in 1").await,
            "1"
        );
        assert_eq!(show("let f(o) = match o with | Some(Some(1)) -> 1 | Some(Some(_)) -> 2 | Some(None) -> 3 | None -> 4 end in 1").await, "1");
        assert_eq!(
            show("let f(o) = match o with | Option::Some(x) -> x | Option::None -> 0 end in 1")
                .await,
            "1"
        );
        // exhaustiveness and reachability apply to `any` too
        fails(
            "let f(o) = match o with | Some(_) -> 1 end in 1",
            "missing: None",
        )
        .await;
        fails(
            "let f(o) = match o with | Connector::Deny -> 1 end in 1",
            "missing: Connector::Static(_)",
        )
        .await;
        fails(
            "let f(o) = match o with | true -> 1 end in 1",
            "missing: false",
        )
        .await;
        fails("let f(o) = match o with | 1 -> 1 end in 1", "missing: _").await;
        fails(
            "let f(o) = match o with | \"a\" -> 1 end in 1",
            "missing: _",
        )
        .await;
        fails(
            "let f(o) = match o with | None -> 1 | None -> 2 | Some(_) -> 3 end in 1",
            "unreachable match arm",
        )
        .await;
        fails(
            "let f(o) = match o with | x -> 1 | 2 -> 2 end in 1",
            "unreachable match arm",
        )
        .await;
        fails("let f(o) = match o with end in 1", "non-exhaustive match").await;
        // a function that is called is checked with its real argument types
        assert_eq!(
            show("let f(o) = match o with | Some(v) -> v | None -> 0 end in f(Some(4))").await,
            "4"
        );
        fails(
            "let f(o) = match o with | Some(v) -> v | None -> 0 end in f(5)",
            "`Some(..)` cannot match a value of type integer",
        )
        .await;
        fails(
            "let f(o) = match o with | 1 -> 1 | _ -> 2 end in f(\"a\")",
            "an integer pattern cannot match a value of type string",
        )
        .await;
        // and a function used with several argument types
        assert_eq!(
            show("let f(o) = match o with | Some(v) -> v | None -> 0 end in f(Some(1)) + f(None)")
                .await,
            "1"
        );
    }

    #[tokio::test]
    async fn mixed_constructor_families_are_errors() {
        let inc = "match patterns have incompatible types";
        fails(
            "let f(o) = match o with | Some(1) -> 1 | \"x\" -> 2 | _ -> 3 end in 1",
            inc,
        )
        .await;
        fails(
            "let f(o) = match o with | Some(1) -> 1 | 5 -> 2 | _ -> 3 end in 1",
            inc,
        )
        .await;
        fails(
            "let f(o) = match o with | true -> 1 | 5 -> 2 | _ -> 3 end in 1",
            inc,
        )
        .await;
        fails(
            "let f(o) = match o with | None -> 1 | Connector::Deny -> 2 | _ -> 3 end in 1",
            inc,
        )
        .await;
        fails(
            "let f(o) = match o with | Connector::Deny -> 1 | L::Static(_) -> 2 | _ -> 3 end in 1",
            inc,
        )
        .await;
        fails(
            "let f(o) = match o with | (a, b) -> 1 | (a, b, c) -> 2 | _ -> 3 end in 1",
            inc,
        )
        .await;
        fails(
            "let f(o) = match o with | (a, b) -> 1 | {a, ..} -> 2 | _ -> 3 end in 1",
            inc,
        )
        .await;
        fails(
            "let f(o) = match o with | (Some(1), true) -> 1 | (\"a\", false) -> 2 | _ -> 3 end in 1",
            inc,
        )
        .await;
        // mixed even when guarded
        fails(
            "let f(o) = match o with | 1 if true -> 1 | \"a\" if true -> 2 | _ -> 3 end in 1",
            inc,
        )
        .await;
        // the wildcard is compatible with everything
        assert_eq!(
            show("let f(o) = match o with | 1 -> 1 | x -> 2 end in 1").await,
            "1"
        );
    }

    #[tokio::test]
    async fn any_scrutinee_is_checked_at_run_time() {
        let env = env();
        let run_any = |src: &'static str, v: Value| {
            let env = env.clone();
            async move { eval_in(src, &env, &globals_with_any(v)).await }
        };
        let some = "match any with | Some(x) -> 1 | None -> 2 end";
        assert_eq!(
            run_any(some, Value::option_some(1.into())).await,
            Ok(1.into())
        );
        assert_eq!(run_any(some, Value::option_none()).await, Ok(2.into()));
        let e = run_any(some, 5.into()).await.unwrap_err();
        assert!(
            e.contains("match scrutinee is 5, but its patterns need a value of type Option<any>"),
            "{e}"
        );
        let e = run_any(some, "x".into()).await.unwrap_err();
        assert!(
            e.contains("patterns need a value of type Option<any>"),
            "{e}"
        );
        let ints = "match any with | 1 -> \"one\" | _ -> \"other\" end";
        assert_eq!(run_any(ints, 1.into()).await, Ok("one".into()));
        assert_eq!(run_any(ints, 2.into()).await, Ok("other".into()));
        // the wildcard arm takes a value of another type
        assert_eq!(run_any(ints, "x".into()).await, Ok("other".into()));
        let bools = "match any with | true -> 1 | false -> 2 end";
        assert_eq!(run_any(bools, true.into()).await, Ok(1.into()));
        assert!(
            run_any(bools, 1.into())
                .await
                .unwrap_err()
                .contains("type boolean")
        );
        let en = "match any with | Connector::Deny -> 1 | Connector::Static(s) -> 2 | Connector::Pair(_) -> 3 end";
        assert!(
            run_any(en, 1.into())
                .await
                .unwrap_err()
                .contains("type Connector")
        );
        let deny = Value::variant_of(&conn(), "Deny", None).unwrap();
        assert_eq!(run_any(en, deny).await, Ok(1.into()));
        let pair = Value::variant_of(
            &conn(),
            "Pair",
            Some(Value::tuple(vec!["a".into(), 1.into()])),
        )
        .unwrap();
        assert_eq!(run_any(en, pair).await, Ok(3.into()));
        let tup = "match any with | (a, b) -> a end";
        assert_eq!(
            run_any(tup, Value::tuple(vec![1.into(), 2.into()])).await,
            Ok(1.into())
        );
        assert!(
            run_any(tup, Value::tuple(vec![1.into()]))
                .await
                .unwrap_err()
                .contains("type (any,any)")
        );
        let rec = "match any with | {a, ..} -> a end";
        let r = Value::record(vec![("a".into(), 7.into())]);
        assert_eq!(run_any(rec, r).await, Ok(7.into()));
        let r = Value::record(vec![("b".into(), 7.into())]);
        assert!(run_any(rec, r).await.is_err());
        // only wildcards and bindings: no constraint
        assert_eq!(
            run_any("match any with | x -> 1 end", 5.into()).await,
            Ok(1.into())
        );
        // a nested position that is `any` is checked as it is matched
        let nested = "match any with | Some(Some(1)) -> 1 | Some(_) -> 2 | None -> 3 end";
        assert_eq!(
            run_any(nested, Value::option_some(Value::option_some(1.into()))).await,
            Ok(1.into())
        );
        assert!(
            run_any(nested, Value::option_some(5.into()))
                .await
                .unwrap_err()
                .contains("cannot match 5 against an option pattern")
        );
        // a function through `any` arguments (checked with the actual type per call)
        let f = "let f(o) = match o with | Some(v) -> v | None -> 0 end in f(any)";
        assert_eq!(run_any(f, Value::option_some(9.into())).await, Ok(9.into()));
        assert!(run_any(f, 9.into()).await.is_err());
    }

    #[tokio::test]
    async fn never_scrutinee() {
        // an expression that never produces a value: no exhaustiveness check
        assert!(compile("let f(x) = f(x) in match f(1) with end", &env()).is_ok());
        assert!(compile("let f(x) = f(x) in match f(1) with | 1 -> 1 end", &env()).is_ok());
        assert!(
            compile(
                "let f(x) = f(x) in match f(1) with | Some(x) -> x end",
                &env()
            )
            .is_ok()
        );
        assert_eq!(
            compile("let f(x) = f(x) in match f(1) with end", &env())
                .unwrap()
                .output_type(),
            &Type::Never
        );
        // arms of a `never` scrutinee are still checked inside
        fails(
            "let f(x) = f(x) in match f(1) with | x -> y end",
            "\"y\" is undefined",
        )
        .await;
        // at run time no arm matches
        let e = run("match never with end").await.unwrap_err();
        assert!(e.contains("no arm matched for 5"), "{e}");
        let e = run("match never with | 1 -> 1 end").await.unwrap_err();
        assert!(e.contains("no arm matched for 5"), "{e}");
        assert_eq!(run("match never with | 5 -> 1 end").await, Ok(1.into()));
        // an arm whose body never returns joins with any type
        assert_eq!(
            type_of("let f(x) = f(x) in match 1 with | 1 -> f(1) | _ -> 2 end"),
            "integer"
        );
    }

    #[tokio::test]
    async fn pattern_errors_are_runtime_errors_on_any() {
        let env = env();
        let run_any = |src: &'static str, v: Value| {
            let env = env.clone();
            async move { eval_in(src, &env, &globals_with_any(v)).await }
        };
        // record without the field
        let e = run_any(
            "match any with | {a: 1, b: _} -> 1 | _ -> 2 end",
            Value::record(vec![("a".into(), 1.into())]),
        )
        .await;
        assert!(e.unwrap_err().contains("record has no field `b`"));
        let e = run_any(
            "match any with | (1, x) -> 1 | _ -> 2 end",
            Value::tuple(vec!["s".into(), 1.into()]),
        )
        .await;
        assert!(
            e.unwrap_err()
                .contains("cannot match \"s\" against an integer pattern")
        );
    }

    #[tokio::test]
    async fn host_objects_as_scrutinees() {
        let env = request_env();
        let gets = Arc::new(AtomicUsize::new(0));
        let g = [request(&gets)];
        let run = |src: &'static str| {
            let env = env.clone();
            let g = g.clone();
            async move { eval_in(src, &env, &g).await }
        };
        // an object with a value matches like its value
        assert_eq!(
            run("match request.target with | \"example.com:443\" -> 1 | _ -> 2 end").await,
            Ok(1.into())
        );
        assert_eq!(
            run("match request.target with | \"x:1\" -> 1 | _ -> 2 end").await,
            Ok(2.into())
        );
        assert_eq!(
            run("match (request.target, 1) with | (\"example.com:443\", 1) -> 1 | _ -> 2 end")
                .await,
            Ok(1.into())
        );
        assert_eq!(run("match Some(request.target) with | Some(\"example.com:443\") -> 1 | Some(_) -> 2 | None -> 3 end").await, Ok(1.into()));
        // a binding keeps the object, so its fields can be read
        assert_eq!(
            run("match request.target with | t -> t.port end").await,
            Ok(443.into())
        );
        assert_eq!(
            run("match request.target with | \"example.com:443\" -> 0 | t -> t.port end").await,
            Ok(0.into())
        );
        assert_eq!(
            run("match (request.target, 1) with | (t, _) -> t.host end").await,
            Ok("example.com".into())
        );
        assert_eq!(
            run("match request with | r -> r.listener end").await,
            Ok("http".into())
        );
        assert_eq!(
            run("match request with | r if r.listener == \"http\" -> 1 | _ -> 2 end").await,
            Ok(1.into())
        );
        // an object without a value cannot be matched by a literal
        let e = compile("match request with | \"x\" -> 1 | _ -> 2 end", &env).unwrap_err();
        assert!(
            e.message()
                .contains("a string pattern cannot match a value of type request"),
            "{e}"
        );
        let e = compile("match request.target with | 1 -> 1 | _ -> 2 end", &env).unwrap_err();
        assert!(
            e.message()
                .contains("an integer pattern cannot match a value of type string"),
            "{e}"
        );
    }

    #[test]
    fn deep_patterns_are_stack_safe_at_run_time() {
        on_small_stack(|| {
            rt().block_on(async {
                let k = 200;
                let value = format!("{}1{}", "Some(".repeat(k), ")".repeat(k));
                let pat = format!("{}x{}", "Some(".repeat(k), ")".repeat(k));
                let src = format!("match {value} with | {pat} -> x | _ -> 0 end");
                assert_eq!(eval(&src).await, Ok(1.into()));
                // nested matches in the arms use as many eval frames as `if`
                let nested = format!(
                    "{}1{}",
                    "match 1 with | x -> ".repeat(MAX_EVAL_DEPTH / 2 - 10),
                    " end".repeat(MAX_EVAL_DEPTH / 2 - 10)
                );
                assert_eq!(eval(&nested).await, Ok(1.into()));
                let too_deep = format!(
                    "{}1{}",
                    "match 1 with | x -> ".repeat(MAX_EVAL_DEPTH + 10),
                    " end".repeat(MAX_EVAL_DEPTH + 10)
                );
                assert!(eval(&too_deep).await.is_err());
                // a long list of arms
                let arms: Vec<String> = (0..2000).map(|i| format!("| {i} -> {i}")).collect();
                let src = format!("match 1999 with {} | _ -> -1 end", arms.join(" "));
                assert_eq!(eval(&src).await, Ok(1999.into()));
            })
        });
    }

    // ---- reserved word and compatibility ----

    #[tokio::test]
    async fn match_as_a_field_name() {
        assert_eq!(show("{match: 1}.match").await, "1");
        assert_eq!(
            show("match {match: 1} with | {match: m} -> m end").await,
            "1"
        );
        let e = compile("{match}", &env()).unwrap_err();
        assert!(
            e.is_syntax_error() && e.message().contains("reserved word 'match'"),
            "{e}"
        );
        assert!(compile("let match = 1 in match", &env()).is_err());
    }

    // ---- literal_only through match ----

    #[tokio::test]
    async fn literal_slots_see_through_match() {
        let p = compile(
            "L::Static(match n with | 1 -> \"a\" | 2 -> (if s == \"x\" then \"b\" else \"c\") | _ -> \"d\" end)",
            &env(),
        )
        .unwrap();
        let lits = p.referenced_literals("L", "Static", None).unwrap();
        let want: BTreeSet<Arc<str>> = ["a", "b", "c", "d"]
            .iter()
            .map(|s| Arc::<str>::from(*s))
            .collect();
        assert_eq!(lits, &want);
        // through a let binding and with bindings in the arms
        let p = compile(
            "let v = match (n, 1) with | (1, _) -> \"a\" | (_, y) -> \"b\" end in L::Static(v)",
            &env(),
        )
        .unwrap();
        assert_eq!(p.referenced_literals("L", "Static", None).unwrap().len(), 2);
        // an arm that is not a literal is rejected
        fails(
            "L::Static(match n with | 1 -> \"a\" | _ -> s end)",
            "must be a string literal",
        )
        .await;
        fails(
            "L::Static(match n with | 1 -> \"a\" | _ -> `x${s}` end)",
            "must be a string literal",
        )
        .await;
        fails(
            "L::Static(match Some(\"q\") with | Some(v) -> v | None -> \"b\" end)",
            "must be a string literal",
        )
        .await;
        // an arm may use an outer let slot that is a literal
        let p = compile(
            "let k = \"z\" in L::Static(match n with | 1 -> k | _ -> \"b\" end)",
            &env(),
        )
        .unwrap();
        assert_eq!(p.referenced_literals("L", "Static", None).unwrap().len(), 2);
        // an arm that binds variables
        let p = compile("L::Static(match n with | x -> \"deep\" end)", &env()).unwrap();
        assert!(
            p.referenced_literals("L", "Static", None)
                .unwrap()
                .contains("deep")
        );
        // a never-called function with a match is checked for literals too
        let p = compile(
            "let f(o) = L::Static(match o with | true -> \"t\" | false -> \"f\" end) in 1",
            &env(),
        )
        .unwrap();
        assert_eq!(p.referenced_literals("L", "Static", None).unwrap().len(), 2);
    }
}

// ---- top-level type declarations ----

mod typedecl {
    use super::*;

    #[derive(Debug)]
    struct Show;

    #[async_trait]
    impl HostFunction for Show {
        async fn call(&self, args: Vec<Value>) -> Result<Value> {
            Ok(Value::string(args[0].to_string()))
        }
    }

    fn conn() -> Arc<EnumDef> {
        static C: std::sync::OnceLock<Arc<EnumDef>> = std::sync::OnceLock::new();
        C.get_or_init(|| {
            Arc::new(
                EnumDef::new("Connector")
                    .with_unit_variant("Deny")
                    .with_variant("Static", Type::String),
            )
        })
        .clone()
    }

    fn env() -> Env {
        Env::new()
            .with_enum(conn())
            .with_global("h", Type::String)
            .with_global("p", Type::Integer)
    }

    fn globals() -> Vec<Value> {
        vec!["example.com".into(), 8080.into()]
    }

    async fn run(src: &str) -> StdResult<Value, String> {
        eval_in(src, &env(), &globals()).await
    }

    async fn show(src: &str) -> String {
        match run(src).await {
            Ok(v) => v.to_string(),
            Err(e) => panic!("`{src}` failed: {e}"),
        }
    }

    async fn fails(src: &str, want: &str) {
        match run(src).await {
            Ok(v) => panic!("`{src}`: expected an error containing {want:?}, got {v}"),
            Err(e) => assert!(
                e.contains(want),
                "`{src}`: error {e:?} does not contain {want:?}"
            ),
        }
    }

    const ROUTE: &str = "type Proxy = { host: string, port?: integer };\n\
                         type Route = | Direct | Via(Proxy) | Both((Proxy, Proxy));\n";

    #[tokio::test]
    async fn declarations_are_optional_and_do_not_change_the_result() {
        assert_eq!(show("type A = integer; 1 + 2").await, "3");
        assert_eq!(show("type A = integer; type B = [A]; type C = | X(B); match C::X([1]) with | C::X(l) -> l[0] end").await, "1");
        assert_eq!(show("type A = | X; 1 ;;").await, "1");
    }

    #[tokio::test]
    async fn optional_fields_are_normalized_in_user_variants() {
        // an omitted optional field becomes None, a bare value is wrapped
        let src = |arg: &str| {
            format!(
                "{ROUTE}match Route::Via({arg}) with | Route::Via({{ host, port }}) -> port | _ -> None end"
            )
        };
        assert_eq!(show(&src("{ host: h }")).await, "None");
        assert_eq!(show(&src("{ host: h, port: 8080 }")).await, "Some(8080)");
        assert_eq!(show(&src("{ host: h, port: p }")).await, "Some(8080)");
        assert_eq!(show(&src("{ host: h, port: Some(1) }")).await, "Some(1)");
        assert_eq!(show(&src("{ host: h, port: None }")).await, "None");
        // the stored value has every declared field
        assert_eq!(
            show(&format!("{ROUTE}Route::Via({{ host: \"a\" }})")).await,
            "Route::Via({host: \"a\", port: None})"
        );
        assert_eq!(
            show(&format!("{ROUTE}Route::Via({{ host: \"a\", port: 1 }})")).await,
            "Route::Via({host: \"a\", port: Some(1)})"
        );
        // the type of the field read through `match` is Option<integer>
        let p = compile(&src("{ host: h }"), &env()).unwrap();
        assert_eq!(p.output_type().to_string(), "Option<integer>");
        // `..` is optional when every field is listed
        assert_eq!(
            show(&format!("{ROUTE}match Route::Via({{ host: h }}) with | Route::Via({{ host: x, port: y }}) -> x | _ -> \"\" end")).await,
            "\"example.com\""
        );
        // tuples of records are normalized as well
        assert_eq!(
            show(&format!("{ROUTE}match Route::Both(({{ host: \"a\" }}, {{ host: \"b\", port: 2 }})) with | Route::Both((_, {{ port, .. }})) -> port | _ -> None end")).await,
            "Some(2)"
        );
        // a required field cannot be omitted, and no unknown fields
        fails(
            &format!("{ROUTE}Route::Via({{ port: 1 }})"),
            "missing field 'host'",
        )
        .await;
        fails(
            &format!("{ROUTE}Route::Via({{ host: h, extra: 1 }})"),
            "unknown field 'extra'",
        )
        .await;
        fails(
            &format!("{ROUTE}Route::Via({{ host: h, port: \"x\" }})"),
            "port",
        )
        .await;
        // optional records nested in a declared type
        let nested =
            "type In = { v?: integer }; type Out = { i?: In, n: integer }; type W = | W(Out);\n";
        assert_eq!(
            show(&format!(
                "{nested}match W::W({{ n: 1 }}) with | W::W({{ i, n }}) -> i end"
            ))
            .await,
            "None"
        );
        assert_eq!(
            show(&format!("{nested}match W::W({{ n: 1, i: {{}} }}) with | W::W({{ i: Some({{ v }}), .. }}) -> v | W::W(_) -> Some(0) end")).await,
            "None"
        );
        assert_eq!(
            show(&format!("{nested}match W::W({{ n: 1, i: {{ v: 4 }} }}) with | W::W({{ i: Some({{ v }}), .. }}) -> v | W::W(_) -> Some(0) end")).await,
            "Some(4)"
        );
    }

    #[tokio::test]
    async fn required_option_fields_and_optional_fields_differ() {
        // `k: Option<T>` is required but may be None; `k?: T` may be omitted
        let t = "type R = { a: Option<integer>, b?: integer }; type W = | W(R);\n";
        assert_eq!(
            show(&format!("{t}W::W({{ a: None }})")).await,
            "W::W({a: None, b: None})"
        );
        assert_eq!(
            show(&format!("{t}W::W({{ a: Some(1), b: 2 }})")).await,
            "W::W({a: Some(1), b: Some(2)})"
        );
        fails(&format!("{t}W::W({{ b: 2 }})"), "missing field 'a'").await;
        // a bare value is not accepted for a required Option field
        fails(&format!("{t}W::W({{ a: 1 }})"), "a").await;
        // Option<Option<T>> stays two levels
        let t = "type R = | X(Option<Option<string>>);\n";
        assert_eq!(show(&format!("{t}match R::X(Some(None)) with | R::X(Some(None)) -> 1 | R::X(Some(Some(_))) -> 2 | R::X(None) -> 3 end")).await, "1");
        assert_eq!(show(&format!("{t}match R::X(Some(Some(\"a\"))) with | R::X(Some(None)) -> 1 | R::X(Some(Some(s))) -> 2 | R::X(None) -> 3 end")).await, "2");
        let t = "type R = | X(Option<Option<Option<integer>>>);\n";
        assert_eq!(show(&format!("{t}match R::X(Some(Some(Some(1)))) with | R::X(Some(Some(Some(n)))) -> n | R::X(_) -> 0 end")).await, "1");
    }

    #[tokio::test]
    async fn optional_field_errors() {
        fails(
            "type R = { a?: Option<integer> }; 1",
            "field is already optional",
        )
        .await;
        // also through an alias
        fails(
            "type O = Option<integer>; type R = { a?: O }; 1",
            "field is already optional",
        )
        .await;
        fails(
            "type R = { a: integer, a: string }; 1",
            "duplicate field `a`",
        )
        .await;
    }

    #[tokio::test]
    async fn enum_declarations_work_like_host_enums() {
        let src = "type Shape = | Dot | Circle(integer) | Rect((integer, integer));\n";
        let area = |v: &str| {
            format!(
                "{src}match {v} with | Shape::Dot -> 0 | Shape::Circle(r) -> 3 * r * r | Shape::Rect((w, h)) -> w * h end"
            )
        };
        assert_eq!(show(&area("Shape::Dot")).await, "0");
        assert_eq!(show(&area("Shape::Circle(2)")).await, "12");
        assert_eq!(show(&area("Shape::Rect((3, 4))")).await, "12");
        assert_eq!(
            show(&format!("{src}Shape::Circle(1) == Shape::Circle(1)")).await,
            "true"
        );
        assert_eq!(
            show(&format!("{src}Shape::Circle(1) == Shape::Circle(2)")).await,
            "false"
        );
        assert_eq!(
            show(&format!("{src}Shape::Dot != Shape::Circle(1)")).await,
            "true"
        );
        assert_eq!(
            show(&format!("{src}to_string(Shape::Rect((1, 2)))")).await,
            "\"Shape::Rect((1,2))\""
        );
        assert_eq!(
            show(&format!("{src}[Shape::Dot, Shape::Circle(1)]")).await,
            "[Shape::Dot,Shape::Circle(1)]"
        );
        assert_eq!(
            show(&format!(
                "{src}(match 1 with | 1 -> Shape::Dot | _ -> Shape::Circle(1) end)"
            ))
            .await,
            "Shape::Dot"
        );
        // errors read like the ones of host enums
        fails(
            &format!("{src}Shape::Nope"),
            "enum `Shape` has no variant `Nope` (variants: Dot, Circle, Rect)",
        )
        .await;
        fails(
            &format!("{src}Shape::Circle(\"a\")"),
            "argument of Shape::Circle: expected integer, got string",
        )
        .await;
        fails(&format!("{src}Shape::Dot(1)"), "takes no argument").await;
        fails(
            &format!("{src}Shape::Circle"),
            "needs an argument of type integer",
        )
        .await;
        fails(
            &format!("{src}match Shape::Dot with | Shape::Dot -> 1 end"),
            "missing: Shape::Circle(_)",
        )
        .await;
        // single variant needs the bar, and then works
        assert_eq!(
            show("type W = | Wrap(integer); match W::Wrap(3) with | W::Wrap(x) -> x end").await,
            "3"
        );
        assert_eq!(
            show("type U = | Unit; match U::Unit with | U::Unit -> 1 end").await,
            "1"
        );
        fails(
            "type W = Wrap(integer); 1",
            "single-variant enum needs a leading '|'",
        )
        .await;
        // multi-variant without leading bar
        assert_eq!(
            show("type E = A | B(integer); match E::B(2) with | E::A -> 0 | E::B(x) -> x end")
                .await,
            "2"
        );
        // user enums are different types from each other and from host enums
        fails(
            "type A = | X; type B = | X; match A::X with | B::X -> 1 end",
            "cannot match a value of type A",
        )
        .await;
        // the output type may be a user enum
        assert_eq!(
            compile("type A = | X; A::X", &env())
                .unwrap()
                .output_type()
                .to_string(),
            "A"
        );
        // user enum nested in another user type and in host function results
        assert_eq!(
            show("type A = | X(integer); type B = | Y(A) | Z((A, A)); match B::Z((A::X(1), A::X(2))) with | B::Z((A::X(a), A::X(b))) -> a + b | B::Y(_) -> 0 end").await,
            "3"
        );
        // a user type may refer to a host enum
        assert_eq!(
            show("type W = | Hold(Connector); match W::Hold(Connector::Static(\"s\")) with | W::Hold(Connector::Static(s)) -> s | W::Hold(Connector::Deny) -> \"\" end").await,
            "\"s\""
        );
    }

    #[tokio::test]
    async fn variant_names_cannot_be_type_names() {
        for name in ["string", "integer", "boolean", "Option"] {
            fails(&format!("type T = | {name}; 1"), "variant name").await;
            fails(
                &format!("type T = | A | {name}(integer); 1"),
                "variant name",
            )
            .await;
        }
        fails(
            "type T = string | integer; 1",
            "`string` cannot be used as a variant name",
        )
        .await;
        fails("type T = | A(string, integer); 1", "A((a, b))").await;
        assert_eq!(
            show("type T = | A((string, integer)); match T::A((\"a\", 1)) with | T::A((s, n)) -> n end")
                .await,
            "1"
        );
    }

    #[tokio::test]
    async fn names_cannot_clash() {
        fails("type string = integer; 1", "builtin type").await;
        fails("type integer = integer; 1", "builtin type").await;
        fails("type boolean = integer; 1", "builtin type").await;
        fails("type Option = integer; 1", "builtin type").await;
        fails(
            "type Connector = | X; 1",
            "host already registers a type of that name",
        )
        .await;
        fails(
            "type A = | X; type A = | Y; 1",
            "type `A` is declared twice",
        )
        .await;
        fails(
            "type A = integer; type A = string; 1",
            "type `A` is declared twice",
        )
        .await;
        fails(
            "type A = integer; type A = | Y; 1",
            "type `A` is declared twice",
        )
        .await;
        fails(
            "type T = | X | Y | X; 1",
            "duplicate variant `X` in enum `T`",
        )
        .await;
        // the same variant name in different enums is fine
        assert_eq!(
            show("type A = | X; type B = | X; (A::X, B::X) == (A::X, B::X)").await,
            "true"
        );
    }

    #[tokio::test]
    async fn enums_cannot_be_aliased() {
        fails("type C = Connector; 1", "alias an enum").await;
        fails("type C = (Connector); 1", "alias an enum").await;
        fails("type A = | X; type B = A; 1", "alias an enum").await;
        // but they can be used inside other types
        assert_eq!(
            show("type A = | X; type B = [A]; type C = { a: A, b?: B }; type D = | D(C); 1").await,
            "1"
        );
        assert_eq!(
            show("type B = (Connector, Connector); type D = | D(B); 1").await,
            "1"
        );
        // a record alias of a record is allowed (same type)
        assert_eq!(show("type A = { x: integer }; type B = A; type W = | W(B); match W::W({ x: 1 }) with | W::W({ x }) -> x end").await, "1");
        // scalar aliases
        assert_eq!(
            show("type Port = integer; type W = | W(Port); match W::W(80) with | W::W(x) -> x end")
                .await,
            "80"
        );
    }

    #[tokio::test]
    async fn no_recursion_and_no_forward_references() {
        fails(
            "type L = | Nil | Cons((integer, L)); 1",
            "type `L` refers to itself",
        )
        .await;
        fails(
            "type R = { next: Option<R> }; 1",
            "type `R` refers to itself",
        )
        .await;
        fails("type A = [A]; 1", "type `A` refers to itself").await;
        fails(
            "type A = | X(B); type B = | Y(A); 1",
            "type `B` is declared later",
        )
        .await;
        fails(
            "type A = { b: B }; type B = integer; 1",
            "type `B` is declared later",
        )
        .await;
        fails("type A = Nope; 1", "unknown type `Nope`").await;
        fails("type A = | X(Nope); 1", "unknown type `Nope`").await;
        fails("type A = [Option<Nope>]; 1", "unknown type `Nope`").await;
        // the names of user types are not values
        fails("type A = integer; A", "\"A\" is undefined").await;
        fails("type A = | X; A", "\"A\" is undefined").await;
        // after the declaration it is fine
        assert_eq!(show("type A = integer; type B = (A, A); type C = | C(B); match C::C((1, 2)) with | C::C((a, b)) -> a + b end").await, "3");
    }

    #[tokio::test]
    async fn type_size_is_bounded() {
        // each declaration doubles the type: a DAG that would be exponential
        let mut src = String::from("type T0 = (integer, integer); ");
        for i in 1..=12 {
            src.push_str(&format!("type T{i} = (T{}, T{}); ", i - 1, i - 1));
        }
        src.push('1');
        let e = compile(&src, &Env::new()).unwrap_err();
        assert!(
            e.message()
                .contains("type `T10` too large (more than 1024 parts)")
                || e.message().contains("too large"),
            "{e}"
        );
        // the same through arrays of tuples and enums
        let mut src = String::from("type T0 = | A((integer, integer)); ");
        src.push_str("type U0 = (T0, T0); ");
        for i in 1..=12 {
            src.push_str(&format!("type U{i} = (U{}, U{}); ", i - 1, i - 1));
        }
        src.push('1');
        assert!(
            compile(&src, &Env::new())
                .unwrap_err()
                .message()
                .contains("too large")
        );
        // a deep chain below the limit is fine
        let mut src = String::from("type T0 = (integer, integer); ");
        for i in 1..=8 {
            src.push_str(&format!("type T{i} = (T{}, T{}); ", i - 1, i - 1));
        }
        src.push('1');
        assert!(compile(&src, &Env::new()).is_ok());
        // records are shared, not expanded: a long chain of records is fine
        let mut src = String::from("type R0 = { a: integer, b: integer }; ");
        for i in 1..=200 {
            src.push_str(&format!("type R{i} = {{ x: R{}, y: R{} }}; ", i - 1, i - 1));
        }
        src.push_str("type W = | W(R200); 1");
        let p = compile(&src, &Env::new());
        assert!(p.is_ok() || p.unwrap_err().message().contains("too large"));
        // a very large flat tuple
        let big = format!("type T = ({}); 1", vec!["integer"; 1100].join(", "));
        assert!(
            compile(&big, &Env::new())
                .unwrap_err()
                .message()
                .contains("too large")
        );
    }

    #[tokio::test]
    async fn parenthesized_types_in_declarations() {
        let t = "type A = | U(()) | G((integer)) | One((integer,)) | Two((integer, string,));\n";
        assert_eq!(
            show(&format!(
                "{t}match A::U(()) with | A::U(()) -> 0 | _ -> 1 end"
            ))
            .await,
            "0"
        );
        assert_eq!(
            show(&format!(
                "{t}match A::G(5) with | A::G(n) -> n | _ -> 0 end"
            ))
            .await,
            "5"
        );
        assert_eq!(
            show(&format!(
                "{t}match A::One((5,)) with | A::One((n,)) -> n | _ -> 0 end"
            ))
            .await,
            "5"
        );
        assert_eq!(
            show(&format!(
                "{t}match A::Two((5, \"a\")) with | A::Two((n, s)) -> s | _ -> \"\" end"
            ))
            .await,
            "\"a\""
        );
        fails(&format!("{t}A::One(5)"), "expected (integer), got integer").await;
        fails(&format!("{t}A::G((5,))"), "expected integer").await;
    }

    #[tokio::test]
    async fn type_stays_usable_as_a_name() {
        let env = Env::new().with_global("type", Type::Integer);
        let g = [Value::Integer(4)];
        assert_eq!(eval_in("type + 1", &env, &g).await, Ok(5.into()));
        assert_eq!(eval_in("type == 4", &env, &g).await, Ok(true.into()));
        assert_eq!(
            eval_in("let type = 2 in type * 3", &env, &g).await,
            Ok(6.into())
        );
        assert_eq!(eval_in("{type: 1}.type", &env, &g).await, Ok(1.into()));
        assert_eq!(eval_in("{type}.type", &env, &g).await, Ok(4.into()));
        // a script can still start with a declaration, and then use `type`
        assert_eq!(
            eval_in("type A = integer; type + 1", &env, &g).await,
            Ok(5.into())
        );
        // request.target.type style access on host objects
        let o = Type::object(ObjectType::new("t").with_field("type", Type::String));
        let env = Env::new().with_global("t", o);
        let _ = compile("t.type", &env).unwrap();
    }

    #[tokio::test]
    async fn declarations_are_not_expressions() {
        fails("1; type A = integer; 2", "expected").await;
        fails("let x = 1 in type A = integer; x", "expected").await;
        fails("`${type A = integer; 1}`", "expected").await;
        fails("type A = integer", "';' after type declaration").await;
    }

    #[tokio::test]
    async fn script_apis() {
        let src = "type A = | X(integer); match A::X(2) with | A::X(n) -> n end";
        let script = crate::parser::parse_script(src).unwrap();
        assert_eq!(script.types.len(), 1);
        let p = compile_script_ast(&script, src, &Env::new()).unwrap();
        assert_eq!(p.eval(&[]).await.unwrap(), 2.into());
        // `compile_expr` still compiles an expression without declarations
        let e = crate::parser::parse("match 1 with | x -> x end").unwrap();
        let p = compile_expr(&e, "match 1 with | x -> x end", &Env::new()).unwrap();
        assert_eq!(p.eval(&[]).await.unwrap(), 1.into());
        // each compilation of the same declarations makes new types
        let a = compile("type A = | X; A::X", &Env::new()).unwrap();
        let b = compile("type A = | X; A::X", &Env::new()).unwrap();
        assert_ne!(a.output_type(), b.output_type());
        // errors in declarations are located
        let e = compile("type A = integer;\ntype B = Nope;\n1", &Env::new()).unwrap_err();
        assert_eq!((e.line(), e.column()), (2, 10), "{e}");
        assert!(!e.is_syntax_error());
        let e = compile("type A = integer\n1", &Env::new()).unwrap_err();
        assert!(e.is_syntax_error());
        let e = compile("type A = integer;\ntype A = string;\n1", &Env::new()).unwrap_err();
        assert_eq!((e.line(), e.column()), (2, 6), "{e}");
    }

    #[tokio::test]
    async fn user_types_with_host_functions_and_any() {
        // a user enum passes through functions and `any` parameters
        let env = Env::new().with_function("show", vec![Type::Any], Type::String, Show);
        let src = "type A = | X(integer); show(A::X(1))";
        assert_eq!(eval_in(src, &env, &[]).await, Ok("A::X(1)".into()));
        // a function over a user enum, called and uncalled
        assert_eq!(
            show("type A = | X(integer) | Y; let f(a) = match a with | A::X(n) -> n | A::Y -> 0 end in f(A::X(3)) + f(A::Y)").await,
            "3"
        );
        assert_eq!(
            show("type A = | X(integer) | Y; let f(a) = match a with | A::X(n) -> n | A::Y -> 0 end in 7")
                .await,
            "7"
        );
        fails(
            "type A = | X(integer) | Y; let f(a) = match a with | A::X(n) -> n end in 7",
            "missing: A::Y",
        )
        .await;
    }
}

// ---- regressions from the review of the script engine ----

mod review {
    use super::*;

    fn cfg() -> Arc<RecordDef> {
        Arc::new(RecordDef::new("Cfg").with_literal_field("base"))
    }

    fn enum_c() -> Arc<EnumDef> {
        Arc::new(
            EnumDef::new("C")
                .with_literal_variant("A", Type::Record(cfg()))
                .with_variant("B", Type::Record(cfg())),
        )
    }

    fn big_def() -> Arc<RecordDef> {
        let mut d = RecordDef::new("Big");
        for i in 0..40 {
            d = d.with_optional_field(format!("f{i}"), Type::Integer);
        }
        Arc::new(d)
    }

    fn env() -> Env {
        Env::new()
            .with_enum(Arc::new(
                EnumDef::new("L").with_literal_variant("Static", Type::String),
            ))
            .with_enum(enum_c())
            .with_enum(Arc::new(
                EnumDef::new("V").with_variant("Many", Type::array_of(Type::Record(big_def()))),
            ))
            .with_global("any", Type::Any)
    }

    async fn run_with(src: &str, any: Value) -> StdResult<Value, String> {
        eval_in(src, &env(), &[any]).await
    }

    async fn run(src: &str) -> StdResult<Value, String> {
        run_with(src, Value::Integer(0)).await
    }

    fn compile_err(src: &str) -> String {
        match compile(src, &env()) {
            Ok(_) => panic!("`{src}` compiled"),
            Err(e) => e.to_string(),
        }
    }

    // C1

    #[test]
    fn long_let_chains_of_literals_compile_at_once() {
        let n = 40;
        let mut binds = vec![r#"a0 = "x""#.to_string()];
        for i in 1..=n {
            binds.push(format!("a{i} = if true then a{} else a{}", i - 1, i - 1));
        }
        let src = format!("L::Static(let {} in a{n})", binds.join("; "));
        let t = Instant::now();
        let p = compile(&src, &env()).unwrap();
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        let lits = p.referenced_literals("L", "Static", None).unwrap();
        assert_eq!(lits.len(), 1);
        assert!(lits.contains("x"));
        // the same through a record field of a literal record
        let src = format!(
            "match 1 with | _ -> L::Static(let {} in a{n}) end",
            binds.join("; ")
        );
        assert!(compile(&src, &env()).is_ok());
    }

    // I6

    #[test]
    fn let_in_a_literal_place() {
        let p = compile(r#"L::Static(let x = "a" in x)"#, &env()).unwrap();
        let lits = p.referenced_literals("L", "Static", None).unwrap();
        assert!(lits.contains("a"));
        let p = compile(
            r#"L::Static(let x = "a"; y = if true then "b" else x in y)"#,
            &env(),
        )
        .unwrap();
        assert_eq!(p.referenced_literals("L", "Static", None).unwrap().len(), 2);
        let e = compile_err(r#"L::Static(let x = "a" in any)"#);
        assert!(e.contains("string literal"), "{e}");
    }

    // C2, I1, M11

    fn stack_safe(src: String, want: &'static str) {
        on_small_stack(move || {
            let t = Instant::now();
            let e = compile_err(&src);
            assert!(e.contains(want), "{e}");
            assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        });
    }

    fn wide(k: usize, f: impl Fn(usize) -> String) -> String {
        (0..k).map(f).collect::<Vec<_>>().join(", ")
    }

    #[test]
    fn wide_tuple_patterns_fail_cleanly_on_a_small_stack() {
        let want = "too deeply nested or too wide";
        let k = 800;
        let ints = wide(k, |_| "1".into());
        let wild = wide(k, |_| "_".into());
        // exhaustive
        stack_safe(format!("match ({ints}) with | ({wild}) -> 1 end"), want);
        // `any` scrutinee
        stack_safe(format!("match any with | ({wild}) -> 1 end"), want);
        // witness path: not exhaustive
        let bools = wide(k, |_| "true".into());
        let first = wide(k, |i| if i == 0 { "true".into() } else { "_".into() });
        stack_safe(format!("match ({bools}) with | ({first}) -> 1 end"), want);
        stack_safe(format!("match any with | ({first}) -> 1 end"), want);
    }

    #[test]
    fn one_hot_tuple_patterns_hit_the_work_budget() {
        for k in [250usize, 500] {
            let scrut = wide(k, |_| "true".into());
            let arms: Vec<String> = (0..k)
                .map(|i| {
                    let p = wide(k, |j| if i == j { "true".into() } else { "_".into() });
                    format!("| ({p}) -> {i}")
                })
                .collect();
            let src = format!("match ({scrut}) with {} end", arms.join(" "));
            let t = Instant::now();
            let e = compile_err(&src);
            assert!(e.contains("too deeply nested or too wide"), "{e}");
            assert!(
                t.elapsed() < Duration::from_secs(3),
                "{k}: {:?}",
                t.elapsed()
            );
        }
    }

    // I2

    #[tokio::test]
    async fn wildcard_arms_take_values_of_another_type_from_any() {
        let src = r#"let f(x) = x == 2 in match find([1, 2, 3], f) with | false -> "none" | v -> to_string(v) end"#;
        assert_eq!(run(src).await, Ok("2".into()));
        let src = r#"let f(x) = x == 9 in match find([1, 2, 3], f) with | false -> "none" | v -> to_string(v) end"#;
        assert_eq!(run(src).await, Ok("none".into()));
        let src = r#"let f(x) = x == 2 in match find([1, 2, 3], f) with | false -> "none" | _ -> "some" end"#;
        assert_eq!(run(src).await, Ok("some".into()));
        // without a wildcard or binding arm the type is still checked
        let src = "let f(x) = x == 2 in match find([1, 2], f) with | false -> 0 | true -> 1 end";
        let e = run(src).await.unwrap_err();
        assert!(e.contains("patterns need a value of type boolean"), "{e}");
    }

    // I3, M5

    #[test]
    fn literal_only_records_cannot_be_copied_between_variants() {
        assert!(compile(r#"C::B({base: "ok"})"#, &env()).is_ok());
        assert!(compile(r#"C::A({base: "ok"})"#, &env()).is_ok());
        assert!(compile(r#"C::B(if true then {base: "a"} else {base: "b"})"#, &env()).is_ok());
        let e = compile_err(
            r#"match C::A({base: "x"}) with | C::A(cfg) -> C::B(cfg) | _ -> C::A({base: "y"}) end"#,
        );
        assert!(e.contains("written in the constructor"), "{e}");
        let e = compile_err(
            r#"let c = C::A({base: "x"});
                   inner = match c with | C::A(cfg) -> cfg | C::B(cfg) -> cfg end
               in C::B(if true then inner else {base: "r"})"#,
        );
        assert!(
            e.contains("written in the constructor") || e.contains("in place"),
            "{e}"
        );
        // the type alone is not proof
        let t = Type::Record(cfg());
        assert!(!super::super::compile::compatible(&t, &t));
    }

    // I4, I5

    #[tokio::test]
    async fn conform_stops_before_building_a_huge_value() {
        let items: Vec<Value> = (0..100_000).map(|_| Value::record(Vec::new())).collect();
        let big = Value::array(items);
        let t = Instant::now();
        let e = run_with("V::Many(any)", big).await.unwrap_err();
        assert!(
            e.contains("value too large") || e.contains("step budget exceeded"),
            "{e}"
        );
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
        // a small one conforms
        let few = Value::array(vec![Value::record(Vec::new()); 3]);
        let v = run_with("V::Many(any)", few).await.unwrap();
        assert!(v.to_string().contains("f39: None"), "{v}");
    }

    #[test]
    fn option_names_are_shared() {
        let (a, b) = (Value::option_none(), Value::option_none());
        let (Value::Variant(a), Value::Variant(b)) = (a, b) else {
            panic!()
        };
        assert!(std::ptr::eq(a.enum_name().as_ptr(), b.enum_name().as_ptr()));
    }

    #[tokio::test]
    async fn any_scrutinee_keeps_fallback_arms_after_complete_constructor_families() {
        // `find` returns `false` when nothing matches, so `_` after a complete
        // tuple or record pattern is reachable on an `any` scrutinee.
        let tuple_find =
            "let no(x) = false in match find([(1, 2)], no) with | (_, _) -> 1 | _ -> 0 end";
        assert_eq!(run(tuple_find).await, Ok(0.into()));
        let tuple_found =
            "let yes(x) = true in match find([(1, 2)], yes) with | (a, b) -> a + b | _ -> 0 end";
        assert_eq!(run(tuple_found).await, Ok(3.into()));

        let rec_find = "let no(x) = false in match find([{a: 5}], no) with | {a} -> a | _ -> 0 end";
        assert_eq!(run(rec_find).await, Ok(0.into()));
        let rec_found =
            "let yes(x) = true in match find([{a: 5}], yes) with | {a} -> a | _ -> 0 end";
        assert_eq!(run(rec_found).await, Ok(5.into()));

        // Complete booleans and options also leave room for other runtime types on `any`.
        let bool_fallback = "match any with | true -> 1 | false -> 2 | _ -> 3 end";
        assert_eq!(
            run_with(bool_fallback, Value::Integer(9)).await,
            Ok(3.into())
        );
        assert_eq!(
            run_with(bool_fallback, Value::Boolean(false)).await,
            Ok(2.into())
        );

        let opt_fallback = "match any with | Some(_) -> 1 | None -> 2 | _ -> 3 end";
        assert_eq!(
            run_with(opt_fallback, Value::Boolean(false)).await,
            Ok(3.into())
        );
        assert_eq!(
            run_with(opt_fallback, Value::option_none()).await,
            Ok(2.into())
        );

        // A second unguarded top-level wildcard is still unreachable, as is a
        // subsumed constructor pattern, and concrete types keep strict reachability.
        assert!(
            compile_err("match any with | (_, _) -> 1 | _ -> 0 | _ -> 2 end")
                .contains("unreachable")
        );
        assert!(
            compile_err("match any with | (_, _) -> 1 | (1, 2) -> 2 | _ -> 0 end")
                .contains("unreachable")
        );
        assert!(
            compile_err("match (1, 2) with | (_, _) -> 1 | _ -> 0 end").contains("unreachable")
        );
    }

    #[tokio::test]
    async fn variant_construction_rejects_mismatched_any_payloads_at_run_time() {
        // Exact repro: `find([1], yes)` has static type `any` and evaluates to `1`,
        // which must not construct `T::B(boolean)`.
        let src = "type T = | B(boolean); let yes(x) = true in match T::B(find([1], yes)) with | T::B(x) -> x end";
        let err = run(src).await.unwrap_err();
        assert!(
            err.contains("argument of T::B: expected boolean, got integer"),
            "{err}"
        );
        // Matching runtime type still succeeds.
        let ok_src = "type T = | B(boolean); let no(x) = false in match T::B(find([1], no)) with | T::B(x) -> x end";
        assert_eq!(run(ok_src).await, Ok(false.into()));

        // Host enum + record payload: wrong runtime type or missing required field rejected.
        let err = run_with("V::Many(any)", Value::Integer(42))
            .await
            .unwrap_err();
        assert!(
            err.contains("argument of V::Many:") && err.contains("got integer"),
            "{err}"
        );
        let err = run_with(
            "type R = { a: integer }; type U = | W(R); U::W(any)",
            Value::record(vec![("a".into(), Value::from("oops"))]),
        )
        .await
        .unwrap_err();
        assert!(err.contains("argument of U::W"), "{err}");
    }
}
