# Milu

Milu is the small expression language embedded in
[redproxy](../README.md). A Milu program is a single expression; the host
compiles it once, when the configuration is loaded, and evaluates it for
every request. redproxy uses it for:

- **rule filters**: `request.target.host =~ "\\.internal$" && request.source.port > 1024`
- **access-log templates**: `` `src=${request.source} dst=${request.target} port=${request.target.port}` ``
- **load-balancer hash keys**: `request.source.host`

The full reference is [MILU_LANG_GUIDE.md](MILU_LANG_GUIDE.md).

# The language

- **Values**: integers (64-bit, overflow is an error), booleans, strings,
  arrays, tuples, functions, and host objects such as `request`, whose
  fields the host declares. Template strings (`` `a${x}b` ``) insert
  strings, integers, booleans and objects that stand for a value.
- **Operators**: arithmetic, comparison, bitwise and logical operators
  (`&&`/`||` short-circuit), regex match `=~` / `!~`, membership `_:`,
  `if c then a else b` and `c ? a : b`.
- **Bindings and functions**: `let a = 1; f(x) = x + a in f(2)`. Bindings
  are lazy and memoized, may refer to each other in any order, and
  functions may recurse and be passed around as values (closures).
- **Builtins** for strings, regexes, arrays and higher-order functions
  (`split`, `replace_regex`, `map`, `filter`, `find`, `join`, ...),
  documented in the guide's §2.9, which is generated from the builtin table.

Programs are pure: they read what the host provides and compute a value,
with no side effects.

# Compile-time checks

`compile` parses the program, resolves every name (unknown variables,
functions and host-object fields are errors), type checks it, rejects
cyclic bindings and compiles literal regexes. User functions need no type
annotations; each call is checked with its argument types. Errors carry a
line and column:

```text
(1 + )                 SyntaxError at 1:6: expected expression, found ')'
let n = 1 in n + "a"   CompileError at 1:18: operand of `+`: expected integer, got string
```

The host can ask for the program's static result type, so redproxy
rejects a rule filter that is not a `boolean` when the configuration is
loaded, not on some request later. Only values of type `any` (declared by
the host, or the result of `find`) are checked at run time.

# Limits

No input can crash or hang the host:

- parsing is linear in the input size and nesting is limited
  (`parser::MAX_DEPTH`, `parser::MAX_AST_DEPTH`);
- the type checker bounds its own recursion, work and type sizes
  (`MAX_CHECK_DEPTH`, `MAX_INSTANTIATIONS`, `MAX_TYPE_SIZE`);
- evaluation is bounded by a frame depth (`MAX_EVAL_DEPTH`, 256) and a step
  budget (`DEFAULT_EVAL_STEP_BUDGET`, 250,000 steps; configurable with
  `Program::eval_with_limits`);
- values are bounded in nesting (`MAX_VALUE_DEPTH`), size
  (`MAX_VALUE_SIZE`) and string length (`MAX_STRING_LEN`, 16 MiB).

Exceeding a limit is an ordinary error.

# Embedding

A program is compiled once against an `Env` that declares what the host
provides, then evaluated any number of times (concurrently if needed):

```rust
use milu::script::{Env, HostObject, ObjectType, Type, Value, compile};

#[derive(Debug)]
struct Request { listener: String }

#[async_trait::async_trait]
impl HostObject for Request {
    async fn get(&self, name: &str) -> anyhow::Result<Value> {
        match name {
            "listener" => Ok(self.listener.as_str().into()),
            _ => anyhow::bail!("no field {name}"),
        }
    }
}

let request = ObjectType::new("request").with_field("listener", Type::String);
let env = Env::new().with_global("request", Type::object(request));

// Parse, resolve names, type check, compile literal regexes.
let filter = compile(r#"request.listener =~ "^http""#, &env)?;
assert_eq!(filter.output_type(), &Type::Boolean);

// Per request: globals in declaration order.
let req = Value::object(Request { listener: "http-in".into() });
assert_eq!(filter.eval(&[req]).await?, Value::Boolean(true));
```

- `compile(src, &Env) -> Result<Program, CompileError>`; `CompileError`
  carries `line()`, `column()`, `message()` and displays as
  `CompileError at 1:1: "foo" is undefined` (or `SyntaxError at ...`).
- `Program::output_type()` is the static result type; `Program::eval(&[Value])`
  and `Program::eval_with_limits(&[Value], EvalLimits)` run it.
- `Env::with_global(name, Type)` declares a global, `Env::with_function(name,
  params, ret, impl HostFunction)` a host function.
- `HostObject` (`get(field)`, optional `value()` for objects that stand for a
  plain value such as an address string) and `HostFunction` (`call(args)`) are
  async traits.
- `Type` describes values: `String`, `Integer`, `Boolean`, `Array`, `Tuple`,
  `Object(ObjectType)`, `Function`, `Any`, `Never`.

# Scope and non-goals

Milu stays a language for small, pure expressions with static types and
bounded evaluation: rule filters, access-log templates and hash keys. It
does not aim to be a general-purpose language, so these are deliberately
not planned:

- statements, `do` blocks, mutation or I/O;
- pattern matching and destructuring (`let [h|t] = ...`), `[h|t]` array
  syntax;
- currying, partial application and type annotations or user-defined
  types;
- modules or imports.

New builtins and host fields are added when a configuration needs them.

# Development

- `cargo test -p milu` runs the unit, end-to-end and guide tests (every
  "evaluates to" example in the guide is executed).
- `MILU_BLESS=1 cargo test -p milu --test guide` regenerates the builtin
  reference in the guide.
- `cargo run -p milu --example repl` starts an interactive shell.
- Benchmarks are in [benches/](benches/README.md), fuzz targets in
  [fuzz/](fuzz/README.md).
