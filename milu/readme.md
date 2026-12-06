# Milu
Milu is a "[four-unlike](https://en.wikipedia.org/wiki/P%C3%A8re_David%27s_deer#Naming_and_etymology)" embeded DSL that is (or to be) 

- Statically typed
- Pure functional
- Lazy evaluated
- Heavyly over-designed
- Basicly copy-and-pasted

# Syntax

milu's syntax is like a a bit of haskell, and a bit of ocaml, some javascript, and `_:` opreator from swift. 
Each milu program is one and only one expression that evaluates into a value.

The parser is hand-written and linear-time; syntax errors look like
`SyntaxError at 1:6: expected expression, found ')'`. See
[MILU_LANG_GUIDE.md](MILU_LANG_GUIDE.md) §1.8 for the error format and the
nesting limit.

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

Evaluation is bounded (`MAX_EVAL_DEPTH` nested frames, a step budget of
`DEFAULT_EVAL_STEP_BUDGET`, `MAX_VALUE_DEPTH`, `MAX_STRING_LEN`), and the
compiler bounds its own work, so no input can crash or hang the host. See
[MILU_LANG_GUIDE.md](MILU_LANG_GUIDE.md) §1.9 for what is checked at compile
time.

## Builtin operators and precedence

|Precedence|Operator|Associativity|Syntax|
|----------|--------|-------------|-------|
|99|Grouping|n/a|`( … )`|
|8|Access|left-to-right|`… . …`|
|8|Index|left-to-right|`… [ … ]`|
|8|Call|left-to-right|`… ( … )`|
|7|Logical NOT (!)|right-to-left|`! …`|
|7|Bitwise NOT (~)|right-to-left|`~ …`|
|7|Unary negation (-)|right-to-left|`- …`|
|6|Multiplication (*)|left-to-right|`… * …`|
|6|Division (/)|left-to-right|`… / …`|
|6|Remainder (%)|left-to-right|`… % …`|
|5|Addition (+)|left-to-right|`… + …`|
|5|Subtraction (-)|left-to-right|`… - …`|
|4.1|Bitwise Left Shift (<<)|left-to-right|`… << …`|
|4.1|Bitwise Right Shift (>>)|left-to-right|`… >> …`|
|4.1|Bitwise Unsigned Right Shift (>>>)|left-to-right|`… >>> …`|
|4|Less Than (<)|left-to-right|`… < …`|
|4|Less Than Or Equal (<=)|left-to-right|`… <= …`|
|4|Greater Than (>)|left-to-right|`… > …`|
|4|Greater Than Or Equal (>=)|left-to-right|`… >= …`|
|3|Equality (==)|left-to-right|`… == …`|
|3|Inequality (!=)|left-to-right|`… != …`|
|3|Regex Match (=~)|left-to-right|`… =~ …`|
|3|Regex Not Match (!~)|left-to-right|`… !~ …`|
|3|Member Of (_:)|left-to-right|`… _: …`|
|2.5|Bitwise AND (&)|left-to-right|`… & …`|
|2.4|Bitwise XOR (^)|left-to-right|`… ^ …`|
|2.3|Bitwise OR (\|) |left-to-right|`… \| …  `|
|2|Logical AND (&&)|left-to-right|`… && …` or `… and … `|
|1.5|Logical XOR (^^)|left-to-right|`… ^^ …` or `… xor … `|
|1|Logical OR (\|\|)|left-to-right|`… \|\| …` or `… or …`|
|0|Conditional operator (?:)|right-to-left|`… ? … : …`|
|0|Conditional operator (if)|left-to-right|`if … then … else …`|
|0|Scope binding operator (let)|left-to-right|`let … = … in …`|