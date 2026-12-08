# Milu Language Guide

Milu is an embedded DSL (Domain Specific Language): statically typed, pure functional, with lazily evaluated `let` bindings. Each Milu program or script is a single expression that evaluates to a value.

A program is **compiled once** (when the configuration is loaded) and then evaluated many times (e.g. once per request). Compilation resolves every name, checks types and compiles literal regexes, so most mistakes are reported at load time with a line and column instead of failing on some request later (see §1.9).

This guide covers the syntax and standard library of the Milu language.

## Part 1: Syntax

### 1.1. Comments

Milu supports two types of comments:

-   **Line Comments**: Start with `#` and continue to the end of the line.
    ```milu
    # This is a line comment
    let a = 1 # Another comment after an expression
    ```

-   **Block Comments**: Start with `/*` and end with `*/`. These can span multiple lines.
    ```milu
    /* This is a
       multi-line
       block comment. */
    let x = /* comment inside expression */ 10
    ```

### 1.2. Data Types and Literals

Milu supports the following fundamental data types:

-   **Integer**: Represents 64-bit signed integers.
    -   **Decimal**: `123`, `0`, `-42`
    -   Arithmetic is checked: any result outside the 64-bit signed range is a runtime error (`integer overflow in Plus`, ...), never a silent wrap-around.
    -   **Hexadecimal**: `0xFF`, `0xcafe` (case-insensitive prefix)
    -   **Octal**: `0o77`, `0o123` (case-insensitive prefix)
    -   **Binary**: `0b1010`, `0b11110000` (case-insensitive prefix)
    -   Underscores can be used as visual separators: `1_000_000`, `0xFF_EC_DE`.

-   **Boolean**: Represents logical `true` or `false`.
    -   Literals: `true`, `false`.

-   **String**: Represents sequences of characters.
    -   **Standard Strings**: Enclosed in double quotes (`"`).
        -   Examples: `"hello"`, `"a line with a newline\n"`
        -   Supported escape sequences:
            -   `\n`: Newline
            -   `\r`: Carriage return
            -   `\t`: Tab
            -   `\b`: Backspace
            -   `\f`: Form feed
            -   `\\`: Backslash
            -   `\"`: Double quote
            -   `\/`: Forward slash
            -   `\u{XXXX}`: Unicode character (1 to 6 hex digits, e.g., `\u{1F602}` for 😂).
            -   `\` followed by whitespace: Consumes the backslash and all subsequent whitespace until a non-whitespace character (e.g., `"a\   b"` becomes `"ab"`).
    -   **Template Strings**: Enclosed in backticks (`` ` ``). Allow for embedding expressions.
        -   Example: `` `Hello, ${name}!` ``
        -   Embedded expressions: `${expression}`; whitespace and comments around the expression are allowed (`${ name }`). The value is converted to text:
            -   a string is inserted as is, without quotes;
            -   an integer is inserted in decimal and a boolean as `true` or `false`;
            -   a host object that stands for a value (such as `request.target`, which stands for its `"host:port"` string) is inserted as that value.
            -   Anything else is a compile error: arrays (``cannot interpolate [string] into a template; use join(...) or to_string(...)``), tuples, functions and host objects without a value (`request`). Use `join` or `to_string` to print an array or tuple; note that `to_string` quotes strings.
            -   A value of type `any` (such as the result of `find`) is checked when the program runs, with the same rules; an array, tuple or function there is an evaluation error.
        -   Examples (with `request.target` being `example.com:443`): `` `a${"b"}c` `` evaluates to `"abc"`, `` `1 + 1 = ${1 + 1}` `` evaluates to `"1 + 1 = 2"`, `` `secure: ${request.target.port == 443}` `` evaluates to `"secure: true"`, `` `dst=${request.target} port=${request.target.port}` `` evaluates to `"dst=example.com:443 port=443"`, and `` `cost: \$5, ${ "ok" /* note */ }` `` evaluates to `"cost: $5, ok"`.
        -   Errors: `` `${["a", "b"]}` `` fails with `cannot interpolate [string] into a template; use join(...) or to_string(...)`, `` `${(1, "a")}` `` fails with `cannot interpolate (integer,string) into a template; use to_string(...)`, `` `${request}` `` fails with `cannot interpolate request into a template: the object has no value`, and `` `${join(["a", "b"], ",")}` `` evaluates to `"a,b"`.
        -   With `any`: `` let big(x) = x > 5 in `found: ${find([1, 9], big)}` `` evaluates to `"found: 9"`, `` let big(x) = x > 9 in `found: ${find([1, 9], big)}` `` evaluates to `"found: false"`, and `` let two(a) = a[0] == 2 in `${find([[1], [2, 3]], two)}` `` fails with `cannot interpolate array into a template`.
        -   Escape sequences within template strings:
            -   Same as standard strings (`\n`, `\t`, `\u{XXXX}`, etc.).
            -   Additionally: `\\`` (for a literal backtick), `\$` (for a literal dollar sign not starting an expression).
        -   A `$` not followed by `{` is a literal dollar sign.

-   **Array**: Represents ordered, homogeneous collections of values (all elements must be of the same type).
    -   Literal: `[element1, element2, ...]`
    -   Examples: `[1, 2, 3]`, `["a", "b", "c"]`, `[]` (empty array; it fits any array type).
    -   Elements of different types are a compile error (e.g., `[1, "a"]`: `array member must have same type`).

-   **Tuple**: Represents ordered, heterogeneous collections of values (elements can be of different types).
    -   Literal: `(element1, element2, ...)`
    -   Examples: `(1, "hello", true)`, `(1, 2)`, `(1, "a")`, `()` (empty tuple).

-   **Record**: named fields, `{host: "a", port: 1}` (§1.10).

-   **Option**: `Some(x)` or `None`, type `Option<T>` (§1.11).

-   **Enum**: a value that is one variant of a declared enum, `Shape::Circle(2)` (§1.12).

-   **Host objects**: objects provided by the host (e.g. the `request` object in filter rules). Their fields, and the fields' types, are declared by the host, so `request.target.hots` is a compile error. Some host objects also stand for a plain value: `request.target` is usable as its `"host:port"` string (`request.target =~ "google"`, `` `dst=${request.target}` ``) and also has fields (`request.target.host`, `request.target.port`).

-   **Functions**: builtins, host functions and functions defined with `let name(args) = body in ...`. Functions are values: they can be bound, passed to `map`/`filter`/..., returned and called later (closures, §1.6).

*(Note: There is no `Null` or `undefined` value in Milu. Absence is written with `Option<T>` (`None`); fields like `request.connector` return an empty string if not set.)*

#### Identifiers and Reserved Words

Identifiers start with a letter or `_` and continue with letters, digits or `_` (`[A-Za-z_][A-Za-z0-9_]*`).

The following words are reserved and cannot be used as variable, function or parameter names:

-   `if`, `then`, `else`, `let`, `in`, `match`, `with`, `end`, `true`, `false` (case-sensitive: `True` is an ordinary identifier)
-   `and`, `or`, `xor` in **any** letter case (`AND`, `Or`, ...), because the operator words are matched case-insensitively

Keywords only match as whole words, so identifiers that merely *start* with a keyword are fine: `true_flag`, `iffy`, `letter`, `index`, `order`, `android`, `inside` are all valid names. Reserved words are allowed after `.` in member access (e.g. `obj.in`) and as explicit record keys (`{in: 1}`, §1.10). `type` is **not** reserved: it starts a type declaration only at the very start of a program, where it reads `type NAME =` (§1.14). Names such as `Some`, `None`, `Option` and the enum names registered by the host are constructors, not reserved words (§1.11, §1.12).

### 1.3. Operators

Milu supports a rich set of operators with defined precedence and associativity.

| Precedence | Operator             | Associativity | Syntax Example(s)        | Notes                                      |
|------------|----------------------|---------------|--------------------------|--------------------------------------------|
| 99         | Grouping             | N/A           | `(expression)`           | Used to control evaluation order.          |
| 8          | Member Access        | left-to-right | `object.property`        | Field of a host object.                    |
| 8          | Tuple Index          | left-to-right | `my_tuple.0`, `my_tuple.1` | Accesses element at 0-based index N. e.g., `(10, "hi").0` is `10`, `(10, "hi").1` is `"hi"`. |
| 8          | Array/Index Access   | left-to-right | `array[index]`           | Element of an array. 0-based; negative counts from the end. Only arrays can be indexed. |
| 8          | Function Call        | left-to-right | `func(arg1, arg2)`       | Calls a function.                          |
| 7          | Logical NOT          | right-to-left | `!condition`             |                                            |
| 7          | Bitwise NOT          | right-to-left | `~integer`               |                                            |
| 7          | Unary Negation       | right-to-left | `-number`                |                                            |
| 6          | Multiplication       | left-to-right | `a * b`                  |                                            |
| 6          | Division             | left-to-right | `a / b`                  | Error on division by zero.                 |
| 6          | Remainder            | left-to-right | `a % b`                  | Error on division by zero.                 |
| 5          | Addition             | left-to-right | `a + b`                  |                                            |
| 5          | Subtraction          | left-to-right | `a - b`                  |                                            |
| 4.1        | Bitwise Left Shift   | left-to-right | `a << b`                 |                                            |
| 4.1        | Bitwise Right Shift  | left-to-right | `a >> b`                 | Arithmetic shift.                          |
| 4.1        | Bitwise Unsigned R.S.| left-to-right | `a >>> b`                | Logical shift.                             |
| 4          | Less Than            | left-to-right | `a < b`                  |                                            |
| 4          | Less Than Or Equal   | left-to-right | `a <= b`                 |                                            |
| 4          | Greater Than         | left-to-right | `a > b`                  |                                            |
| 4          | Greater Than Or Equal| left-to-right | `a >= b`                 |                                            |
| 3          | Equality             | left-to-right | `a == b`                 | Returns `false` for different types.       |
| 3          | Inequality           | left-to-right | `a != b`                 | Returns `true` for different types.        |
| 3          | Regex Match          | left-to-right | `string =~ regex_string` | `regex_string` is the pattern.             |
| 3          | Regex Not Match      | left-to-right | `string !~ regex_string` |                                            |
| 3          | Member Of            | left-to-right | `element _: array`       | Checks if `element` is in `array`.         |
| 2.5        | Bitwise AND          | left-to-right | `a & b`                  |                                            |
| 2.4        | Bitwise XOR          | left-to-right | `a ^ b`                  |                                            |
| 2.3        | Bitwise OR           | left-to-right | `a \| b`                | (escaped pipe for table)                   |
| 2          | Logical AND          | left-to-right | `a && b`, `a and b`      | `and` is an alias. Short-circuits.         |
| 1.5        | Logical XOR          | left-to-right | `a ^^ b`, `a xor b`      | `xor` is an alias.                         |
| 1          | Logical OR           | left-to-right | `a \|\| b`, `a or b`     | `or` is an alias. Short-circuits.          |
| 0          | Conditional (ternary)| right-to-left | `cond ? expr_if_true : expr_if_false` |      |
| 0          | Conditional (if-then-else) | left-to-right | `if cond then expr_if_true else expr_if_false` | |
| 0          | Scope Binding        | left-to-right | `let var = val in expr`  | See Variable Bindings.                     |

### 1.4. Variable Bindings (`let ... in ...`)

Milu uses `let ... in ...` expressions to introduce local bindings (variables or functions) that are available within a specific scope.

-   **Syntax**:
    ```milu
    let
        name1 = value1;
        name2 = value2;
        # ... more bindings
    in
        expression_using_bindings
    ```
-   Bindings are immutable. Once a name is bound to a value, it cannot be reassigned within the same `let` block's immediate scope.
-   Multiple bindings are separated by semicolons (`;`). A trailing semicolon after the last binding is optional.
-   The `in` keyword separates the binding declarations from the main expression of the `let` block. This main expression is what the entire `let ... in ...` construct evaluates to.
-   **Shadowing**: A binding inside a `let` expression can shadow a name from an outer scope.
    ```milu
    let x = 10 in (let x = 20 in x) # Evaluates to 20
    ```
-   Bindings in the same `let` block may refer to each other in any order (`let a = b; b = 1 in a` is `1`).
-   Bindings are **lazy and memoized**: a binding is evaluated the first time it is used, at most once per evaluation of the `let`. A binding that is never used is never evaluated, so it cannot fail the program: `let x = 1 / 0 in 2` is `2`.
-   A value binding that (directly, through other bindings, or through functions it calls) needs its own value is a **compile error** naming the cycle: `let a = a in a` fails with `cyclic binding: a -> a`, `let a = b; b = a in a` with `cyclic binding: a -> b -> a`. Recursive *functions* are fine.
-   If a name is bound twice in the same block, the last binding wins (`let a = 1; a = 2 in a` is `2`).
-   Bindings are resolved lexically: the right-hand side sees the other bindings of the same block and the enclosing scopes.
    *Example:*
    ```milu
    let x = 5
    in
        let
            a = x + 1;  # 'x' is 5 from outer scope
            b = a * 2   # 'a' is (5+1)=6 from the binding above
        in
            a + b       # (6) + (12) = 18
    ```

### 1.5. Control Flow

Milu provides conditional evaluation through `if-then-else` expressions.

-   **`if ... then ... else ...`**:
    -   Syntax: `if condition then expression1 else expression2`
    -   The `condition` must evaluate to a Boolean.
    -   If `true`, `expression1` is evaluated and its result is returned.
    -   If `false`, `expression2` is evaluated and its result is returned.
    -   Both `expression1` and `expression2` must evaluate to the same type.
    -   Example: `if x > 10 then "large" else "small"`

-   **Ternary Conditional Operator `? :`**:
    -   Syntax: `condition ? expression1 : expression2`
    -   This is an alternative syntax for `if-then-else`.
    -   Example: `x > 10 ? "large" : "small"`

*(Note: Milu does not have traditional loop constructs like `for` or `while` as it emphasizes a functional, expression-based style. Iteration is typically achieved through built-in functions that operate on arrays or through recursion in user-defined functions.)*

### 1.6. Function Definition and Calls

-   **Function Definition (within `let` blocks)**:
    -   Functions are defined using a `let` binding syntax:
        ```milu
        let function_name(param1, param2, ...) = body_expression
        in
            # ... expression using function_name ...
        ```
    -   Example:
        ```milu
        let add(x, y) = x + y
        in
            add(5, 3) # Evaluates to 8
        ```
    -   Functions are first-class values and capture their lexical environment (closures), so they can be returned and called later:
        ```milu
        let adder(n) = (let add(x) = x + n in add)
        in
            adder(1)(41) # Evaluates to 42
        ```
    -   Name resolution is lexical: a function sees the names visible where it is defined, not where it is called (`let n = 1; f(x) = x + n in (let n = 100 in f(0))` is `1`).
    -   Recursive functions are supported:
        ```milu
        let factorial(n) = if n == 0 then 1 else n * factorial(n - 1)
        in
            factorial(5) # Evaluates to 120
        ```
    -   **Recursion limit**: evaluation is bounded to 256 nested evaluation frames per script (`MAX_EVAL_DEPTH`). Each level of user recursion typically uses about two frames (the call plus the `if`), so recursion depth tops out around 120. Exceeding the limit is a runtime error (`recursion limit exceeded: evaluation depth reached 256`) rather than a crash.
    -   **Step budget**: the total amount of work per evaluation is bounded as well. Every evaluation frame entered (compound expression, let-binding evaluation, structural comparison of compound values) counts as one step, and an evaluation may take at most 250,000 steps (`DEFAULT_EVAL_STEP_BUDGET`). This stops shallow but exponential programs such as `let f(n) = if n == 0 then 0 else f(n-1) + f(n-1) in f(54)` within milliseconds with the error `evaluation step budget exceeded: 250000 steps`. Typical rule filters need fewer than 50 steps and `fib(15)` about 9,000. Every evaluation starts with a fresh budget. Embedders can choose other limits with `Program::eval_with_limits(globals, EvalLimits { max_depth, max_steps })`.
    -   **Value limits**: values may nest at most 512 levels (`[[[...]]]`, closures capturing closures; `value nested too deeply`) and strings built by a program are limited to 16 MiB (`string too long`).
    -   There are no type annotations; parameter and result types are inferred. A function is type checked for the argument types of each call (so `let id(x) = x in (id(1), id("a"))` is fine), and a function that is never called is checked with arguments of unknown type (`any`).

-   **Function Calls**:
    -   Syntax: `function_name(argument1, argument2, ...)`
    -   Arguments are evaluated before the function call.
    -   Example: `split("a,b,c", ",")`

### 1.7. Accessors

-   **Array Element Access**:
    -   Syntax: `my_array[index]`
    -   `index` is 0-based.
    -   Negative indices are supported: `-1` refers to the last element, `-2` to the second last, and so on.
    -   Accessing an out-of-bounds index results in a runtime error.
    -   Examples: `let arr = [10, 20, 30] in arr[1]` evaluates to `20`, and `let arr = [10, 20, 30] in arr[-1]` evaluates to `30`.

-   **Tuple Element Access**:
    -   Syntax: `my_tuple.N` (e.g., `my_tuple.0`, `my_tuple.1`)
    -   Description: Accesses the element at the 0-based position `N` in the tuple.
    -   Examples: `let t = (10, "x", true) in t.0` evaluates to `10`, and `let t = (10, "x", true) in t.1` evaluates to `"x"`.

-   **Host Object Field Access**:
    -   Syntax: `my_object.property_name`
    -   Example: `request.source.host`

### 1.8. Program Structure, Syntax Errors and Limits

-   A program is zero or more top-level `type` declarations (§1.14) followed by one expression, optionally followed by `;;`. Whitespace and comments are allowed between any two tokens, including after the final `;;` and before the `}` that closes a template `${...}`.
-   `(a)` is grouping, `()` is the empty tuple and a one-element tuple needs a trailing comma: `(a,)`. Arrays allow a trailing comma (`[1, 2,]`); function call arguments and parameter lists do not.
-   Syntax errors report the 1-based line and column, what was expected and what was found:
    ```text
    SyntaxError at 1:6: expected expression, found ')'
    SyntaxError at 2:3: expected expression, found '*'
    SyntaxError at 1:12: expected 'else', found end of input
    ```
    A binding outside `let ... in` is a syntax error: `x = 1` (and `a = 1; b = 2`) fails with ``unexpected assignment `x = ...`: bindings are only allowed between `let` and `in`, as in `let x = ... in ...` ``.
    Unterminated strings, templates, block comments and brackets are reported at the position where they were opened:
    ```text
    SyntaxError at 1:1: unterminated template literal
    SyntaxError at 1:2: unclosed '(': expected ',' or ')', found end of input
    ```
-   Parsing takes time linear in the input size. Nesting (brackets, record literals, `match` arms and patterns, template `${}`, `if`/`let`/`?:` operands, binding values and unary operators) is limited to 256 levels (`parser::MAX_DEPTH`); deeper input is the error `expression nested too deeply (limit 256)`.
-   Chains of the associative operators `&&`, `||`, `^^`, `+`, `*`, `&`, `|` and `^` are flattened into one n-ary node and evaluated iteratively, left to right, so they can be arbitrarily long: a filter of 1000 `... || ...` alternatives is fine and `&&`/`||` stop at the first operand that decides the result. Other operators (`-`, `/`, `==`, `<`, ...) nest one level per operator; the expression tree is limited to 320 levels (`parser::MAX_AST_DEPTH`), so a chain like `a - b - c - ...` with more than ~320 operators is rejected with `expression nested too deeply (limit 320)`. For long lists of alternatives, `host _: ["a", "b", ...]` is still the most readable.

### 1.9. Compile-Time Checks

Before a program runs it is compiled against the names its host provides (for redproxy: the `request` object and `cidr_match`). These are compile errors, reported as `CompileError at line:column: message`:

-   **Unknown names**: `CompileError at 2:3: "foo" is undefined`; unknown fields of host objects, e.g. ``address has no field `hots` `` for `request.target.hots`.
-   **Type errors**, e.g. `if 1 then 2 else 3` (`Condition type integer is not a Boolean`), `[1, "a"]`, `1 + "a"` (``operand of `+`: expected integer, got string``), `1 < "a"` (`Comparison not implemented for these types: ...`), calling a non-function (`integer is not callable`) or a function with the wrong number of arguments (`expected 1 arguments, got 2`; for builtins `missing argument: ...` and ``too many arguments for `split` ``), passing a non-array to `map`, a callback to `filter`/`find`/`find_index` that does not return a boolean.
-   **Cyclic value bindings**: `cyclic binding: a -> b -> a` (§1.4).
-   **Records, enums and `match`**: duplicate record keys, unknown fields and variants, spreading a non-record, non-exhaustive and unreachable `match` arms, patterns that do not fit the scrutinee's type, and invalid `type` declarations (§1.10 to §1.14).
-   **Invalid literal regexes** in `=~`, `!~`, `like`, `not_like`, `match_str` and `replace_regex`: `invalid regex: ...`. Literal patterns are compiled once; patterns computed at run time are compiled when used (with a small cache) and an invalid one is a runtime error.

Syntax errors keep their own prefix: `SyntaxError at 1:6: ...`.

The types are `integer`, `boolean`, `string`, arrays `[T]`, tuples `(T, U, ...)`, records `{a: T, ...}`, options `Option<T>`, enums, host object types, function types and `any` (a value whose type is only known at run time, such as the result of `find` on a non-boolean array, which is the found element or `false`). The host can ask for the result type of a program: rule filters must be `boolean` (an `any` result is rejected), access-log formats and load-balancer `hashBy` scripts must be `string`, and a rule's `targetScript` must be a `Connector`.

Runtime errors that remain are those that depend on values: division by zero, integer overflow, index out of bounds, `to_integer` of a non-number, invalid computed regexes, and the limits in §1.6.

### 1.10. Records

A record is a set of named fields written `{ key: value, ... }`. It is a plain value, like a tuple with names.

-   **Literal**: `{a: 1, b: "x"}`, `{}` (the empty record) and a trailing comma (`{a: 1,}`) are valid. A record is an expression, so it can be nested, put in arrays and passed to functions.
-   **Field access** uses `.`: `{a: 1, b: "x"}.b` evaluates to `"x"`, and `{a: {b: 5}}.a.b` evaluates to `5`. A field the type does not have is a compile error: `{a: 1}.b` fails with `has no field`. Records cannot be indexed (`{a: 1}[0]` fails with `does not implement Indexable`).
-   **Field shorthand**: `{a}` stands for `{a: a}`. `let a = 1; b = true in {a, b} == {a: 1, b: true}` evaluates to `true`. The name must be a plain identifier: a reserved word (`{ if }`) is a syntax error.
-   **Keys** may be reserved words when written with an explicit value, as with `.field`: `{in: 1, if: 2}.if` evaluates to `2`.
-   **Spread** `..expr` copies the fields of another record. Later entries override earlier ones, whether they come from a spread or are written out: `{..{a: 1, b: 2}, a: 9}.a` evaluates to `9`, `{..{a: 1, b: 2}, a: 9}.b` evaluates to `2`, and `{a: 0, ..{a: 1}}.a` evaluates to `1`. An override may change the type of the field. The source must be an anonymous record (a record literal, or a value whose type is the type of such a literal) without optional fields: `{..1}` fails with `cannot spread integer`. A record of a named type cannot be spread, whether the host declared it with a schema or a script declared it with `type` (see §1.14 and §1.15); copy its fields one by one instead. A named record and an anonymous record are different types even when their fields are the same, so the two branches of an `if` that mix them only type check where the expected type is known and is pushed down to both branches (for example as the argument of a variant or a host function, or as a field of such a record literal).
-   **Duplicate keys** written in the same literal are a compile error, even beside a spread: `{a: 1, a: 2}` fails with `duplicate field`, and so does `{a, a}`.
-   **Equality**: `==` and `!=` compare records field by field and ignore the order the fields were written in: `{b: 2, a: 1} == {a: 1, b: 2}` evaluates to `true`, `{a: 1} == {a: 2}` evaluates to `false`, and `{} == {}` evaluates to `true`. Records have no ordering (`<`) and no arithmetic.
-   **Types**: `{a: 1, b: "x"}` has the type `{a: integer, b: string}`. The two branches of an `if` (or the elements of an array) need records with the same keys and field types: `[{a: 1}, {b: 1}]` fails with `array member must have same type`.
-   **Text**: a record cannot be interpolated into a template (`` `${ {a: 1} }` `` fails with `cannot interpolate`); `to_string({a: 1})` evaluates to `"{a: 1}"`.

```milu
let user = {name: "alice", port: 8080}
in {..user, port: 9090, tls: true}.port
# Evaluates to 9090
```

### 1.11. Optional values: `Option<T>`

`Option<T>` is a built-in type for a value that may be absent. It has two constructors:

| Value          | Meaning                    | Type              |
| :------------- | :------------------------- | :---------------- |
| `Some(x)`      | a value `x` is present     | `Option<T>`       |
| `None`         | no value                   | `Option<never>`, which fits every `Option<T>` |

-   `Option::Some(x)` and `Option::None` are the same constructors written with their qualified names. The qualified names cannot be hidden by a `let`; the bare `Some` and `None` can (`let None = 5 in None + 1` evaluates to `6`), but a pattern `None` always means the constructor (§1.13).
-   `Some` takes exactly one argument and `None` none: `Some(1, 2)` fails with `exactly one argument`, and `None(1)` fails with `not callable`.
-   Options compare by value: `Some(1) == Option::Some(1)` evaluates to `true`, `None == Option::None` evaluates to `true`, `Some(1) == Some(2)` evaluates to `false` and `Some(1) == None` evaluates to `false`. There is no ordering: `Some(1) > Some(2)` fails with `Comparison not implemented`.
-   Options nest: `Some(None)` and `Some(Some(1))` are different from `None` and from each other.
-   An option is not text: `` `${Some(1)}` `` fails with `use to_string`, while `to_string(Some(1))` evaluates to `"Some(1)"`.
-   The two branches of an `if` may be `Some(...)` and `None`: `if true then Some(1) else None` has type `Option<integer>`. Mixing an option and a plain value (`if true then Some(1) else 1`) is an error.
-   You take an option apart with `match` (§1.13). Host functions use options for lookups that may find nothing, such as `extra(request, key)` and `env(key)` (§2.9, host-provided functions).

### 1.12. Enums

An enum (algebraic data type) is a value that is exactly one of several named variants, each with an optional payload. Hosts register enums (redproxy registers `Connector` and `HttpProtocol` for `targetScript`), and a script declares its own with a `type` declaration (§1.14).

-   A variant is built with its **qualified name**: `Shape::Dot` for a variant without payload and `Shape::Circle(3)` for one with a payload. The payload is exactly one expression; use a tuple (`Shape::Rect((3, 4))`) or a record for several values. Enum names live in their own namespace, so `let Shape = 1 in Shape::Dot` still works.
-   Errors are reported when the program is compiled: an unknown variant (``enum `Shape` has no variant `Nope` `` with the list of variants), a missing payload (`needs an argument of type integer`), an extra payload (`takes no argument`) and a payload of the wrong type (`argument of Shape::Circle: expected integer, got string`).
-   Variants compare by value: `type Shape = | Dot | Circle(integer); Shape::Circle(1) == Shape::Circle(1)` evaluates to `true`, `type Shape = | Dot | Circle(integer); Shape::Circle(1) == Shape::Circle(2)` evaluates to `false` and `type Shape = | Dot | Circle(integer); Shape::Dot != Shape::Circle(1)` evaluates to `true`. They have no ordering, and cannot be interpolated into a template (`to_string` prints `Shape::Circle(1)`).
-   Two enums are different types even when they have the same name and variants; values of different enums are never compared or mixed in an `if` or array.
-   The only ways to look inside a variant are `match` (§1.13) and, for a record payload, passing it on. Builtin enums: `Option` (§1.11).

### 1.13. Pattern matching: `match`

```text
match scrutinee with
| pattern -> expression
| pattern if guard -> expression
...
end
```

`match` evaluates the scrutinee, takes the first arm whose pattern fits (and whose optional guard is true) and evaluates its expression. Like `if` and `let`, `match` is an expression of its own: as an operand it needs parentheses (it can also stand inside brackets, call arguments and templates), e.g. `1 + (match 2 with | x -> x end) * 3` evaluates to `7`. Arms are separated by `|` (a leading `|` before the first arm is optional, just like in `type` declarations) and closed by `end`, so nested `match` expressions need no extra parentheses. Inside an arm body, a bare top-level `|` starts the next arm (`||` is still logical OR); wrap a bitwise OR in parentheses, e.g. `(a | b)`. `match`, `with` and `end` are reserved words (still allowed as explicit record keys and after `.`).

**Patterns**

| Pattern | Matches | Example |
| :------ | :------ | :------ |
| `_` | anything, binds nothing | `\| _ -> 0` |
| literal | an equal integer (negative numbers included), boolean or string | `\| -1 -> "minus one"`, `\| true -> 1`, `\| "a" -> 2` |
| name | anything, and binds the value to the name in the arm | `\| x -> x + 1` |
| `None`, `Some(p)` | an option; `p` matches the value inside (`Option::None` and `Option::Some(p)` also work) | `\| Some(n) -> n`, `\| None -> 0` |
| `Enum::Variant`, `Enum::Variant(p)` | that variant of the enum; `p` matches the payload | `\| Shape::Circle(r) -> r` |
| `{ key: p, key, .. }` | a record; each listed key must match its pattern; `key` alone binds a variable of that name; `..` allows other keys | `\| {a, ..} -> a`, `\| {b: Some(y), ..} -> y` |
| `(p1, p2, ...)` | a tuple of the same length | `\| (a, _) -> a`, `\| (x,) -> x` |

-   A bare `None` is always the constructor, never a variable; any other bare name is a binding. A name may be bound only once per arm (a pattern such as `(a, a)` is a compile error, ``variable `a` is bound more than once``), different arms may reuse names, and bindings are visible in the guard and the arm's expression only. Binding shorthand in a record pattern (`{a}`) cannot be a reserved word; explicit keys (`{in: x}`) can.
-   A record pattern without `..` has to list every field of the record type.
-   **Guards**: `pattern if cond -> body` takes the arm only when `cond` (a boolean that may use the bound names) is true; it is evaluated only after the pattern matched. A guarded arm does not count for exhaustiveness.
-   All arms must produce the same type, like the branches of an `if`.

```milu
let describe(o) = match o with
| Some(n) if n > 100 -> "big"
| Some(0) -> "zero"
| Some(-1) -> "minus one"
| Some(_) -> "some"
| None -> "none"
end in describe(Some(500))
# Evaluates to "big"
```

Examples: `match 5 with | x -> x + 1 end` evaluates to `6`, `match Some(4) with Some(x) -> x | None -> 0 end` evaluates to `4`, `match (1, 2) with | (a, b) -> a * 10 + b end` evaluates to `12`, `match {a: 1, b: "x"} with | {a: 1, b} -> b | _ -> "other" end` evaluates to `"x"`, `match -1 with | -1 -> "neg" | _ -> "other" end` evaluates to `"neg"`, `match Some(5) with | Some(x) if x > 9 -> 1 | Some(x) if x > 3 -> 2 | Some(_) -> 3 | None -> 4 end` evaluates to `2`, and `match Some(Some(1)) with | Some(Some(x)) -> x | Some(None) -> -1 | None -> -2 end` evaluates to `1`.

**Exhaustiveness and unreachable arms** are checked when the program is compiled (a Maranget-style usefulness analysis over enums, options, booleans, tuples and records):

-   A match that can miss a value is rejected with a witness of what is missing: `match Some(1) with | Some(_) -> 1 end` fails with `non-exhaustive match, missing: None`, `match true with | true -> 1 end` fails with `missing: false`, `match 1 with | 1 -> 1 end` fails with `missing: _` (an integer or string match needs a catch-all arm), and `match (true, Some(1)) with | (true, Some(_)) -> 1 | (false, _) -> 2 end` fails with `missing: (true, None)`.
-   An arm that can never be reached is rejected: `match 1 with | _ -> 1 | 2 -> 3 end` fails with `unreachable match arm`, and so does a repeated pattern. An arm after a guarded arm is reachable. `match 1 with | x if x > 0 -> 1 end` fails with `non-exhaustive match`.
-   When the scrutinee's type is only known at run time (`any`), the patterns decide the type to check: a value of another type is a runtime error (`match scrutinee is ..., but its patterns need a value of type ...`), and patterns of different families (`Some(1) -> ... | "x" -> ...`) are a compile error (`match patterns have incompatible types`). An arm list that cannot match at run time ends with the error `no arm matched`.
-   Analysis of very wide patterns is bounded: a too complex match is rejected rather than slowing compilation.

### 1.14. Type declarations: `type`

A program may start with `type` declarations, each ending with `;`, followed by the expression:

```text
type_decl := "type" NAME "=" type_rhs ";"
type_rhs  := "|"? variant ("|" variant)*      # enum
           | type_expr                         # alias
variant   := NAME | NAME "(" type_expr ")"
type_expr := "string" | "integer" | "boolean"
           | "Option" "<" type_expr ">"
           | "[" type_expr "]"                 # array
           | "(" ")" | "(" type_expr ")" | "(" type_expr "," ... ")"   # tuple / grouping
           | "{" (key "?"? ":" type_expr),* "}"                       # record
           | NAME                                                      # a host or earlier user type
```

`type` is not a reserved word: a declaration is recognized only at the start of the program (and not inside `${...}`) when it reads `type NAME =`, so `type` is still a valid variable name and record key.

-   **Enums**: `type Route = | Direct | Via(string) | Both((string, string));`. Each variant has at most one payload type; a variant with several values takes a tuple (`V((string, integer))`; `V(string, integer)` is rejected). A leading `|` is optional with two or more variants and required for one: `type W = | Wrap(integer);`, while `type W = Wrap(integer);` fails with `single-variant enum needs a leading '|'`. Variant names cannot be `string`, `integer`, `boolean` or `Option`, so `type T = string | integer;` is an error rather than a union.
-   **Record aliases**: `type Proxy = { host: string, port?: integer };`. A field written `key?: T` may be left out when building a value; it has type `Option<T>` inside (§1.15). `key: Option<T>` is different: the field is required but may hold `None`. `key?: Option<T>` is an error (`field is already optional`). Inside a type, `Option<Option<T>>` is allowed and stays two levels deep.
-   **Other aliases** name a scalar, array or tuple type: `type Port = integer;`.
-   **Order and scope**: a declaration can refer to host types and to the types declared **before** it. Recursion and forward references are errors (``type `L` refers to itself``, ``type `B` is declared later``), and so are unknown names (``unknown type `Nope` ``) and declaring the same name twice, or the name of a host type or of `string`, `integer`, `boolean`, `Option`.
-   **No enum aliases**: `type C = Connector;` and `type B = A;` (with `A` an enum) fail with `alias an enum`; use the enum inside another type instead (`type W = | Hold(Connector);`).
-   **No generics** and no local `let type`. Declaring a type does not change what the program computes: `type A = integer; 1 + 2` evaluates to `3`.
-   Size is bounded: a declaration whose type has more than 1024 parts is rejected (``type `T10` too large``).
-   A user type may be the type of the program's result inside the script, but hosts may require a specific result type (rule filters need `boolean`, `targetScript` needs `Connector`), and a user type is not accepted there.

Example with a user enum and a record whose optional field is left out:

```milu
type Proxy = { host: string, port?: integer };
type Route = | Direct | Via(Proxy);
match Route::Via({host: "a.example"}) with
| Route::Direct -> 0
| Route::Via({port: Some(p), ..}) -> p
| Route::Via({port: None, ..}) -> 3128
end
# Evaluates to 3128
```

### 1.15. Host schemas and optional fields

A host can declare records and enums with a schema: named record types with required fields, optional fields (`k?: T`) and constraints. redproxy declares `Connector` and `HttpProtocol` this way (see the CONFIG_GUIDE.md). User `type` declarations follow the same rules.

-   **Normalization of optional fields**: a record that is passed to a variant constructor, a host function or returned as the program result is normalized against the declared type, recursively through options, arrays, tuples and nested records. A left-out optional field becomes `None`; a plain value `x` for an optional field of type `T` becomes `Some(x)`; an explicit `Option<T>` is kept. So the host (and `match` patterns over the value) always see every declared field, and reading it gives an `Option<T>`.
-   **No unknown fields**, and every required field must be present: the errors read ``missing field 'host' `` and ``unknown field 'extra' `` with the path of the field (for example `auth.username`) for nested records.
-   **Literal-only fields**: some fields (such as `base` or `tag` of `Connector::Derive`, `tlsProfile` or the name in `Connector::Static`) must be a string literal written in the constructor itself, because the host checks them when the configuration is loaded. A string literal, an `if`/`match` whose branches are all literals and a `let` binding of such a value (also directly in the constructor, as in `Connector::Static(let x = "a" in x)`) qualify; a function parameter, a call, a template or a value taken from a variable that is not a literal does not (``field 'base' of Connector::Derive must be a string literal written in the constructor``). The record has to be written inline in the constructor, or in the branches of an `if`/`let`/`match` that sits there, for the same reason: not bound earlier, not coming from a spread, and not taken out of another variant (``match c with | C::A(cfg) -> C::B(cfg) | _ -> ... end`` is rejected even if both variants carry the same record type).
-   Records declared by the host cannot be spread (`..`).

## Part 2: Standard Library and Operators

Milu provides a set of built-in operators and functions for common operations. Operators are syntax, not functions: they cannot be passed as values (use a `let`-defined function such as `let add(a, b) = a + b in ...`). Some runtime error messages name the operation (`integer overflow in Plus`, `Shift amount for ShiftLeft ...`).

### 2.1. Unary Operators

-   **Logical NOT (`!`)**
    -   Syntax: `!condition`
    -   Operand: `condition` must be a Boolean.
    -   Description: Returns the logical negation of the `condition`.
    -   Example: `!true` evaluates to `false`.

-   **Bitwise NOT (`~`)**
    -   Syntax: `~integer`
    -   Operand: `integer` must be an Integer.
    -   Description: Returns the bitwise complement of the `integer`.
    -   Example: `~0` evaluates to `-1`.

-   **Unary Negation (`-`)**
    -   Syntax: `-number`
    -   Operand: `number` must be an Integer.
    -   Description: Returns the negation of the `number`.
    -   Example: `-5` evaluates to `-5`; `-(-5)` evaluates to `5`.

### 2.2. Arithmetic Operators

These operators work on Integer operands.

-   **Multiplication (`*`)**: `a * b`
-   **Division (`/`)**: `a / b` (Error on division by zero)
-   **Remainder (`%`)**: `a % b` (Error on division by zero)
-   **Addition (`+`)**: `a + b`
-   **Subtraction (`-`)**: `a - b`
    -   Operands: `a` and `b` must be Integers.
    -   Return Type: Integer.
    -   Examples:
        -   `5 * 3` evaluates to `15`.
        -   `15 / 3` evaluates to `5`.
        -   `15 % 4` evaluates to `3`.
        -   `5 + 3` evaluates to `8`.
        -   `5 - 3` evaluates to `2`.
    -   Errors: division or remainder by zero, and any result that does not fit in a signed 64-bit integer (e.g. `9223372036854775807 + 1`, `(-9223372036854775807 - 1) / -1`, `-(-9223372036854775807 - 1)`), are runtime errors such as `integer overflow in Plus`. Unary negation is checked the same way.

### 2.3. Bitwise Shift Operators

These operators work on Integer operands.

-   **Bitwise Left Shift (`<<`)**: `a << b`
-   **Bitwise Right Shift (`>>`)**: `a >> b` (Arithmetic shift)
-   **Bitwise Unsigned Right Shift (`>>>`)**: `a >>> b` (Logical shift, treats `a` as unsigned)
    -   Operands: `a` (value to shift) and `b` (number of positions) must be Integers.
    -   Return Type: Integer.
    -   Examples:
        -   `1 << 2` evaluates to `4`.
        -   `-8 >> 1` evaluates to `-4`.
        -   `-8 >>> 1` evaluates to `9223372036854775804` (`(-8 as u64) >> 1`).
        -   `8 >>> 1` evaluates to `4`. (Same as `8 >> 1` for positive numbers).
    -   Errors: a shift amount outside `0..=63` is a runtime error (`Shift amount for ShiftLeft ...`). Shifting bits out of the value is not an overflow error.

### 2.4. Comparison Operators

These operators compare two values. For `==` and `!=`, if types are different, they return `false` and `true` respectively. Arrays and tuples compare structurally (element by element, recursively): `[1, 2] == [1, 2]` and `(1, "a") == (1, "a")` are `true`, `[1, 2] == [2, 1]` is `false`. A host object that stands for a value compares as that value (`request.target == "example.com:443"`); comparing a host object that has no value with a non-object (`request == "x"`) is a compile error. `<`, `<=`, `>`, `>=` need two integers, two strings or two booleans; other operand types are a compile error.

-   **Less Than (`<`)**: `a < b`
-   **Less Than Or Equal (`<=`)**: `a <= b`
-   **Greater Than (`>`)**: `a > b`
-   **Greater Than Or Equal (`>=`)**: `a >= b`
-   **Equality (`==`)**: `a == b`
-   **Inequality (`!=`)**: `a != b`
    -   Operands: `a` and `b` can be of type Any.
    -   Return Type: Boolean.
    -   Examples:
        -   `5 > 3` evaluates to `true`.
        -   `3 >= 3` evaluates to `true`; `3 <= 2` evaluates to `false`.
        -   `"apple" < "banana"` evaluates to `true` (strings compare by Unicode code points); `false < true` evaluates to `true`.
        -   `"apple" == "apple"` evaluates to `true`.
        -   `5 == "5"` evaluates to `false` (different types).
        -   `5 != "5"` evaluates to `true`.

### 2.5. Regex Operators

-   **Regex Match (`=~`)**: `text =~ pattern`
    -   Operands: `text` (String) and `pattern` (String, a valid regex).
    -   Description: Returns `true` if `text` matches the regex `pattern`.
    -   Error: If `pattern` is an invalid regex (a compile error for a literal pattern, a runtime error for a computed one).
    -   A literal pattern is compiled once, when the program is compiled; a computed pattern (`text =~ p` where `p` is built at run time) is compiled on use and kept in a small per-program cache (16 patterns).
    -   Example: `"hello" =~ "^h"` evaluates to `true`.

-   **Regex Not Match (`!~`)**: `text !~ pattern`
    -   Operands: `text` (String) and `pattern` (String, a valid regex).
    -   Description: Returns `true` if `text` does not match the regex `pattern`.
    -   Error: If `pattern` is an invalid regex.
    -   Example: `"hello" !~ "^h"` evaluates to `false`.

### 2.6. Membership Operator

-   **Member Of (`_:`)**: `element _: list`
    -   Operands: `element` (Any) and `list` (Array).
    -   Description: Checks if `element` is present in the `list`. Requires `element` to be of the same type as the elements in `list`.
    -   Example: `2 _: [1, 2, 3]` evaluates to `true`.
    -   Membership uses the same structural equality as `==`, so `[1, 2] _: [[0], [1, 2]]` and `(1, 2) _: [(3, 4), (1, 2)]` are `true`.

### 2.7. Bitwise Logical Operators

These operators work on Integer operands.

-   **Bitwise AND (`&`)**: `a & b`
-   **Bitwise XOR (`^`)**: `a ^ b`
-   **Bitwise OR (`|`)**: `a | b`
    -   Operands: `a` and `b` must be Integers.
    -   Return Type: Integer.
    -   Examples:
        -   `5 & 3` (binary `101 & 011`) evaluates to `1`.
        -   `5 ^ 3` (binary `101 ^ 011`) evaluates to `6`.
        -   `5 | 3` (binary `101 | 011`) evaluates to `7`.

### 2.8. Logical Operators

These operators work on Boolean operands. They also have keyword aliases (`and`, `or`, `xor`).
`&&` and `||` short-circuit: operands are evaluated left to right and evaluation stops at the first `false` (for `&&`) or `true` (for `||`), so `false && 1 / 0 == 1` is `false`. `^^` evaluates all operands.

-   **Logical AND (`&&` or `and`)**: `a && b` or `a and b`
-   **Logical XOR (`^^` or `xor`)**: `a ^^ b` or `a xor b`
-   **Logical OR (`||` or `or`)**: `a || b` or `a or b`
    -   Operands: `a` and `b` must be Booleans.
    -   Return Type: Boolean.
    -   Examples:
        -   `true && false` evaluates to `false`.
        -   `true or false` evaluates to `true`.

### 2.9. Built-in Functions

These functions are called by their names and do not have operator syntax. The reference below is generated from the builtin table in `milu/src/script/builtins.rs`, and every example in it is run by the tests.

<!-- BEGIN GENERATED: builtins -->
<!-- Rendered from milu/src/script/builtins.rs by milu::script::builtin_reference_markdown(). Do not edit by hand: run `MILU_BLESS=1 cargo test -p milu --test guide` to update. -->

All parameters are required. In signatures, `T` and `U` stand for any type, `[T]` is an array of `T`, and `T => U` is a function taking a `T` and returning a `U` (a builtin, a host function or a function defined with `let`; builtins are values too, e.g. `map(xs, to_string)`). Indices count from 0, and positions in strings count Unicode characters, not bytes. Besides the errors listed, every builtin that builds a string or an array fails when the result exceeds the value limits (§1.6). A `let` binding with the name of a builtin shadows it.

#### Conversion

-   **`to_string(value: any) => string`**
    -   Prints `value` as text: integers and booleans as written, strings quoted and escaped, arrays as `[a,b]` and tuples as `(a,b)` without spaces, printing nested values the same way. A host object that stands for a value is printed as that value. Note that a string is quoted too; strings can be concatenated with templates, `strcat` or `join` instead.
    -   Examples:
        -   `to_string(123)` evaluates to `"123"`.
        -   `to_string("a")` evaluates to `"\"a\""`.
        -   `to_string([(1, "a")])` evaluates to `"[(1,\"a\")]"`.

-   **`to_integer(text: string) => integer`**
    -   Parses `text` as a decimal integer with an optional `+` or `-` sign. Whitespace, `_` separators and `0x`/`0o`/`0b` prefixes are not accepted.
    -   Errors: `text` is not a decimal integer or does not fit in 64 bits: `failed to parse integer: <text>`.
    -   Examples:
        -   `to_integer("123")` evaluates to `123`.
        -   `to_integer("-42")` evaluates to `-42`.
        -   `to_integer("0x10")` fails with `failed to parse integer: 0x10`.

#### Strings

-   **`split(text: string, separator: string) => [string]`**
    -   Splits `text` at every occurrence of `separator`. Adjacent separators give empty strings, and an empty `text` gives `[""]`. An empty `separator` splits between all characters and adds an empty string at both ends.
    -   Examples:
        -   `split("a,b,c", ",")` evaluates to `["a", "b", "c"]`.
        -   `split("a,,b", ",")` evaluates to `["a", "", "b"]`.
        -   `split("ab", "")` evaluates to `["", "a", "b", ""]`.

-   **`strcat(parts: [string]) => string`**
    -   Concatenates the strings in `parts` without a separator. Use `join` for a separator or for elements that are not strings.
    -   Examples:
        -   `strcat(["hello", " ", "world"])` evaluates to `"hello world"`.
        -   `strcat([])` evaluates to `""`.

-   **`char_at(text: string, index: integer) => string`**
    -   The character at position `index` of `text`, as a one-character string. Positions count Unicode characters (not bytes) from 0. An index past the end gives `""`.
    -   Errors: A negative `index`: `Index out of bounds: index cannot be negative`.
    -   Examples:
        -   `char_at("héllo", 1)` evaluates to `"é"`.
        -   `char_at("abc", 5)` evaluates to `""`.
        -   `char_at("abc", -1)` fails with `index cannot be negative`.

-   **`char_code_at(text: string, index: integer) => integer`**
    -   The Unicode code point of the character at position `index` of `text` (counting characters from 0), or `-1` if `index` is past the end.
    -   Errors: A negative `index`: `Index out of bounds: index cannot be negative`.
    -   Examples:
        -   `char_code_at("abc", 0)` evaluates to `97`.
        -   `char_code_at("😂", 0)` evaluates to `128514`.
        -   `char_code_at("abc", 3)` evaluates to `-1`.

-   **`ends_with(text: string, search: string, length: integer) => boolean`**
    -   True if the first `length` characters of `text` end with `search`. A negative `length` counts as 0 and one past the end as the length of `text`, so a large `length` tests the whole string.
    -   Examples:
        -   `ends_with("hello", "lo", 5)` evaluates to `true`.
        -   `ends_with("hello", "ll", 4)` evaluates to `true`.
        -   `ends_with("hello", "lo", 3)` evaluates to `false`.

-   **`includes(text: string, search: string, position: integer) => boolean`**
    -   True if `search` occurs in `text` at or after character `position`. A negative `position` counts as 0.
    -   Examples:
        -   `includes("hello", "ell", 0)` evaluates to `true`.
        -   `includes("hello", "ell", 2)` evaluates to `false`.

-   **`index_of(text: string, search: string, from_index: integer) => integer`**
    -   The character position of the first occurrence of `search` in `text` at or after `from_index`, or `-1` if there is none. A negative `from_index` counts as 0. An empty `search` is found at `from_index`, or at the end of `text` if `from_index` is past it.
    -   Examples:
        -   `index_of("hello", "l", 0)` evaluates to `2`.
        -   `index_of("hello", "l", 3)` evaluates to `3`.
        -   `index_of("hello", "x", 0)` evaluates to `-1`.

-   **`replace(text: string, pattern: string, replacement: string) => string`**
    -   Replaces the first occurrence of the plain string `pattern` (not a regex) in `text` with `replacement`. An empty `pattern` returns `text` unchanged. `replacement` is inserted literally: unlike in `replace_regex`, `$` has no special meaning.
    -   Examples:
        -   `replace("a.b.c", ".", "-")` evaluates to `"a-b.c"`.
        -   `replace("abc", "b", "[$0]")` evaluates to `"a[$0]c"`.

-   **`slice(text: string, begin_index: integer, end_index: integer) => string`**
    -   The characters of `text` from `begin_index` up to, not including, `end_index`. Negative indices count from the end of `text`; the indices are then clamped to the length, and `begin_index >= end_index` gives `""`.
    -   Examples:
        -   `slice("hello", 1, 3)` evaluates to `"el"`.
        -   `slice("hello", -3, -1)` evaluates to `"ll"`.
        -   `slice("hello", 3, 1)` evaluates to `""`.

-   **`starts_with(text: string, search: string, position: integer) => boolean`**
    -   True if `search` occurs in `text` starting at character `position`. A negative `position` counts as 0.
    -   Examples:
        -   `starts_with("hello", "he", 0)` evaluates to `true`.
        -   `starts_with("hello", "ll", 2)` evaluates to `true`.
        -   `starts_with("hello", "ll", 0)` evaluates to `false`.

-   **`substring(text: string, index_start: integer, index_end: integer) => string`**
    -   The characters of `text` between `index_start` and `index_end`. Unlike `slice`, negative indices count as 0, and the indices are swapped if `index_start` is greater than `index_end`.
    -   Examples:
        -   `substring("hello", 1, 3)` evaluates to `"el"`.
        -   `substring("hello", 3, 1)` evaluates to `"el"`.
        -   `substring("hello", -2, 2)` evaluates to `"he"`.

-   **`lower_case(text: string) => string`**
    -   `text` in lower case, using the Unicode case mapping.
    -   Examples:
        -   `lower_case("HeLLo")` evaluates to `"hello"`.

-   **`upper_case(text: string) => string`**
    -   `text` in upper case, using the Unicode case mapping (which can change the length).
    -   Examples:
        -   `upper_case("Hello")` evaluates to `"HELLO"`.
        -   `upper_case("straße")` evaluates to `"STRASSE"`.

-   **`trim(text: string) => string`**
    -   `text` without leading and trailing whitespace (Unicode white space, including tabs and newlines).
    -   Examples:
        -   `trim("  hi \n")` evaluates to `"hi"`.

#### Regular expressions

-   **`like(text: string, pattern: string) => boolean`**
    -   True if the regular expression `pattern` matches anywhere in `text`; anchor it with `^` and `$` to match the whole string. The same as `text =~ pattern`. Patterns use the syntax of the Rust `regex` crate (no look-around or backreferences).
    -   Errors: An invalid `pattern` is a compile error (`invalid regex: ...`) when it is a literal, and a runtime error when it is computed.
    -   Examples:
        -   `like("hello", "^h")` evaluates to `true`.
        -   `like("hello", "^e")` evaluates to `false`.
        -   `like("hello", "(")` fails with `invalid regex`.

-   **`not_like(text: string, pattern: string) => boolean`**
    -   True if the regular expression `pattern` matches nowhere in `text`. The same as `text !~ pattern`.
    -   Errors: An invalid `pattern` is a compile error (`invalid regex: ...`) when it is a literal, and a runtime error when it is computed.
    -   Examples:
        -   `not_like("hello", "x")` evaluates to `true`.
        -   `not_like("hello", "^h")` evaluates to `false`.

-   **`match_str(text: string, pattern: string) => [string]`**
    -   Searches `text` for the first match of `pattern`. Returns the matched text followed by one element per capture group (`""` for a group that did not take part in the match), or `[]` if `pattern` does not match.
    -   Errors: An invalid `pattern` is a compile error (`invalid regex: ...`) when it is a literal, and a runtime error when it is computed.
    -   Examples:
        -   `match_str("key=val", "(\\w+)=(\\w+)")` evaluates to `["key=val", "key", "val"]`.
        -   `match_str("ab", "a(x)?")` evaluates to `["a", ""]`.
        -   `match_str("abc", "x")` evaluates to `[]`.

-   **`replace_regex(text: string, pattern: string, replacement: string) => string`**
    -   Replaces every match of `pattern` in `text` with `replacement`. In `replacement`, `$0` is the matched text, `$1`, `$2`, ... and `$name` are capture groups (write `${1}` when a letter, digit or `_` follows), and `$$` is a literal `$`. A group that does not exist or did not take part in the match is replaced by `""`. (`replace` inserts its replacement literally.)
    -   Errors: An invalid `pattern` is a compile error (`invalid regex: ...`) when it is a literal, and a runtime error when it is computed.
    -   Examples:
        -   `replace_regex("a1b22", "[0-9]+", "#")` evaluates to `"a#b#"`.
        -   `replace_regex("john smith", "(\\w+) (\\w+)", "$2 $1")` evaluates to `"smith john"`.

#### Arrays and higher-order functions

-   **`map(array: [T], f: T => U) => [U]`**
    -   Calls `f` on every element of `array`, in order, and returns the results.
    -   Examples:
        -   `let double(x) = x * 2 in map([1, 2, 3], double)` evaluates to `[2, 4, 6]`.
        -   `map([1, 2], to_string)` evaluates to `["1", "2"]`.

-   **`filter(array: [T], f: T => boolean) => [T]`**
    -   The elements of `array` for which `f` returns `true`, in order.
    -   Errors: `f` does not return a boolean: `filter function must return a boolean` (a compile error).
    -   Examples:
        -   `let even(x) = x % 2 == 0 in filter([1, 2, 3, 4], even)` evaluates to `[2, 4]`.

-   **`reduce(array: [T], initial_value: U, f: (U, T) => U) => U`**
    -   Folds `array` from the left: the accumulator starts as `initial_value` and becomes `f(accumulator, element)` for each element in order. Returns the final accumulator, which is `initial_value` for an empty array.
    -   Errors: `f` returns a type that does not fit the accumulator: `reduce function returns ..., but the accumulator is ...` (a compile error).
    -   Examples:
        -   `let add(a, b) = a + b in reduce([1, 2, 3], 0, add)` evaluates to `6`.
        -   `let count(n, s) = n + 1 in reduce(["a", "b"], 0, count)` evaluates to `2`.

-   **`find(array: [T], f: T => boolean) => T | false`**
    -   The first element of `array` for which `f` returns `true`, or `false` if there is none. Because the result is an element or `false`, its static type is `boolean` for a `[boolean]` array and `any` otherwise, and an `any` result cannot be used where a typed value is required (a rule filter, for example). Use `find_index` or `filter` to get a typed result.
    -   Errors: `f` does not return a boolean: `find function must return a boolean` (a compile error).
    -   Examples:
        -   `let big(x) = x > 1 in find([1, 2, 3], big)` evaluates to `2`.
        -   `let big(x) = x > 5 in find([1, 2, 3], big)` evaluates to `false`.

-   **`find_index(array: [T], f: T => boolean) => integer`**
    -   The index of the first element of `array` for which `f` returns `true`, or `-1` if there is none.
    -   Errors: `f` does not return a boolean: `find_index function must return a boolean` (a compile error).
    -   Examples:
        -   `let big(x) = x > 1 in find_index([1, 2, 3], big)` evaluates to `1`.
        -   `let big(x) = x > 5 in find_index([1, 2, 3], big)` evaluates to `-1`.

-   **`for_each(array: [T], f: T => U) => boolean`**
    -   Calls `f` on every element of `array`, in order, discards the results and returns `true`. Milu functions have no side effects, so this only checks that `f` succeeds for every element.
    -   Examples:
        -   `let f(x) = x * 2 in for_each([1, 2], f)` evaluates to `true`.

-   **`array_index_of(array: [T], value: any, from_index: integer) => integer`**
    -   The index of the first element of `array`, at or after `from_index`, that is equal to `value` (compared like `==`), or `-1` if there is none. A negative `from_index` counts from the end of the array (`-1` is the last element). `value` is not required to have the element type; a value of another type is never found.
    -   Examples:
        -   `array_index_of([1, 2, 1], 1, 1)` evaluates to `2`.
        -   `array_index_of([1, 2, 1], 1, -1)` evaluates to `2`.
        -   `array_index_of([1, 2], 3, 0)` evaluates to `-1`.

-   **`array_includes(array: [T], value: any, from_index: integer) => boolean`**
    -   True if an element of `array` at or after `from_index` is equal to `value` (compared like `==`). `from_index` is used like in `array_index_of`. Unlike `value _: array`, a `value` of another type than the elements is not a compile error; it is never found.
    -   Examples:
        -   `array_includes([1, 2, 3], 2, 0)` evaluates to `true`.
        -   `array_includes([1, 2, 3], 1, 1)` evaluates to `false`.
        -   `array_includes([[1], [2]], [2], 0)` evaluates to `true`.

-   **`join(array: [T], separator: string) => string`**
    -   Concatenates the elements of `array` with `separator` between them. String elements are inserted as they are; other elements are printed like `to_string` does (so strings inside arrays or tuples are quoted).
    -   Examples:
        -   `join(["a", "b"], ", ")` evaluates to `"a, b"`.
        -   `join([1, 2, 3], "-")` evaluates to `"1-2-3"`.
        -   `join([(1, "a")], ";")` evaluates to `"(1,\"a\")"`.

-   **`array_slice(array: [T], begin_index: integer, end_index: integer) => [T]`**
    -   The elements of `array` from `begin_index` up to, not including, `end_index`, with the same index rules as `slice`.
    -   Examples:
        -   `array_slice([1, 2, 3, 4], 1, 3)` evaluates to `[2, 3]`.
        -   `array_slice([1, 2, 3, 4], -2, 4)` evaluates to `[3, 4]`.
<!-- END GENERATED: builtins -->

#### Host-provided functions (redproxy)

These are not Milu builtins: the host program declares them, so they exist only where it does (in redproxy: rule filters, access-log formats, load-balancer `hashBy` scripts and rule `targetScript`s).

-   **`cidr_match(ip_address: string, cidr_pattern: string) => boolean`**
    -   True if `ip_address` (IPv4 or IPv6) falls within `cidr_pattern` (e.g. `"192.168.1.0/24"`). Returns `false`, and logs a warning, if the IP address or the CIDR pattern does not parse.
    -   Examples: `cidr_match(request.source.host, "192.168.0.0/16")`; `cidr_match("192.168.1.10", "192.168.0.0/16")` evaluates to `true`, and `cidr_match("nope", "10.0.0.0/8")` evaluates to `false`.

-   **`extra(request: request, key: string) => Option<string>`**
    -   The request metadata `key`, or `None` when the request has none. The SOCKS listener sets `user` to the name the client authenticated with (an unauthenticated SOCKS connection has no `user`, not an empty one). Other metadata keys are set by listeners and connectors for their own use; use only keys you know exist.
    -   `match extra(request, "user") with | Some(u) -> u | None -> "anonymous" end` gives the SOCKS user name, or `"anonymous"`.
    -   The first argument has to be `request` itself.

-   **`env(key: string) => Option<string>`**
    -   The value of the environment variable `key` of the redproxy process, or `None` when it is not set (or not valid text). Meant for credentials that should not sit in the configuration file, e.g. `env("EGRESS_PASSWORD")`. The value is read when the script runs.
    -   `match env("EGRESS_PASSWORD") with | Some(p) -> p | None -> "" end`

Both functions can be used in every script kind: filters, access-log formats, `hashBy` and `targetScript`.

#### The `request` object (redproxy)

| Field | Type | Meaning |
| :---- | :--- | :------ |
| `request.listener` | string | name of the listener that accepted the request |
| `request.source` | address | client address (`.host`, `.port`, `.type`; also usable as the `"host:port"` string) |
| `request.target` | address | requested destination (`.host`, `.port`, `.type`; also usable as `"host:port"`) |
| `request.feature` | string | `TcpForward`, `UdpForward`, `TcpBind` or `UdpBind` |
| `request.connector` | string | the connector label the request uses, or `""` while rules run. For a request routed by a `targetScript` this is a **low-cardinality label** (the connector `tag`, the rule `name`, or `dynamic:<kind>` / `dynamic:derive:<base>`), the same value metrics use. Meaningful in access-log formats |
| `request.connector_detail` | string | the real upstream of a dynamic connector, such as `socks://egress-alice.internal:1080`, without credentials. `""` for static connectors and while rules run. Meaningful in access-log formats; high cardinality, so it is never a metrics label |

#### Dynamic connectors: `Connector` and `HttpProtocol` (rule `targetScript` only)

A rule's `targetScript` is compiled with two more enums and must return a `Connector`. The variants and their fields are listed in CONFIG_GUIDE.md (section 6.2). The shape, for a script author:

-   `Connector::Deny`, `Connector::Static("name")`, `Connector::Derive({ base: "template", ... })`, and one constructor per connector type: `Connector::Direct`, `Socks`, `Http`, `Httpx`, `Quic` and `Ssh`, each taking a record.
-   `HttpProtocol::Http1({ keepAlive? })`, `HttpProtocol::H2({ maxConcurrentStreams? })` and `HttpProtocol::H3({})` select the protocol of `Connector::Httpx` through its `protocol` field.
-   Fields marked optional in the table of CONFIG_GUIDE.md can be left out or given a plain value (§1.15). A few fields (`Static` name, `base`, `tag`, `tlsProfile`) must be string literals.

```milu
# the user comes from the SOCKS client; everyone else goes through "direct"
match extra(request, "user") with
| Some(u) -> Connector::Derive({
    base: "corp_socks",
    server: `egress-${u}.internal`,
    port: 1080,
    auth: { username: u, password: match env("EGRESS_PASSWORD") with | Some(p) -> p | None -> "" end }
  })
| None -> Connector::Static("direct")
end
```

```milu
Connector::Httpx({
  server: "proxy.example.com",
  port: 443,
  protocol: HttpProtocol::H2({ maxConcurrentStreams: 50 }),
  tlsProfile: "corp"
})
```

## Part 3: Practical Examples

This section provides examples of how Milu can be used, particularly in the context of this proxy (e.g., for rule filters or custom log formats).

### 3.1. Rule Filter Examples

Rule filters determine if a rule should be applied to a request. They must evaluate to a Boolean.

1.  **Block requests from a specific IP address:**
    ```milu
    request.source.host == "192.168.1.100"
    ```
    *Usage in `config.yaml` rule:*
    ```yaml
    # rules:
    #   - filter: request.source.host == "192.168.1.100"
    #     target: deny
    ```

2.  **Allow only requests to a specific domain:**
    ```milu
    request.target.host == "example.com"
    ```

3.  **Block requests to any `.internal` TLD:**
    ```milu
    request.target.host =~ "\\.internal$"
    ```
    *Explanation: `request.target.host =~ "\\.internal$"` uses the regex match operator `=~`. The pattern `\\.internal$` matches any host ending with `.internal`. Note the double backslash `\\` to ensure a literal backslash is passed to the regex engine for the dot `.`.*

4.  **Route traffic based on listener name and target port:**
    ```milu
    request.listener == "http_proxy" && request.target.port == 8080
    ```

5.  **Using `let` for complex conditions:**
    ```milu
    let
        is_local_subnet = cidr_match(request.source.host, "192.168.1.0/24");
        is_admin_user = request.source.host == "10.0.0.1"; # Assuming admin has a static IP
    in
        is_local_subnet && !is_admin_user # Allow local subnet but not if it's the admin
    ```

6.  **Deny requests to common local/private CIDR blocks if not coming from localhost:**
    ```milu
    let
        target_ip = request.target.host; # Assuming target.host is an IP string
        is_private_target = cidr_match(target_ip, "10.0.0.0/8") ||
                            cidr_match(target_ip, "172.16.0.0/12") ||
                            cidr_match(target_ip, "192.168.0.0/16") ||
                            cidr_match(target_ip, "127.0.0.0/8") ||
                            target_ip == "localhost";
        is_from_localhost = request.source.host == "127.0.0.1";
    in
        is_private_target && !is_from_localhost
    ```
    *Usage in `config.yaml` rule (to deny such requests):*
    ```yaml
    # rules:
    #   - filter: |
    #       let
    #           target_ip = request.target.host;
    #           is_private_target = cidr_match(target_ip, "10.0.0.0/8") ||
    #                               cidr_match(target_ip, "172.16.0.0/12") ||
    #                               cidr_match(target_ip, "192.168.0.0/16") ||
    #                               cidr_match(target_ip, "127.0.0.0/8") ||
    #                               target_ip == "localhost";
    #           is_from_localhost = request.source.host == "127.0.0.1";
    #       in
    #           is_private_target && !is_from_localhost
    #     target: deny
    ```

### 3.2. Access Log Formatting Examples

If using `format: {script: "..."}` for `accessLog` in `config.yaml`.

1.  **Simple space-separated log:**
    ```milu
    # Milu script for accessLog format:
    `src=${request.source} dst=${request.target} listener=${request.listener} connector=${request.connector}`
    ```
    *Output Example:*
    `src=192.168.1.50:12345 dst=example.com:80 listener=http_listener connector=direct_connector`

2.  **Integers, booleans and optional parts:**
    ```milu
    # Milu script for accessLog format:
    let
        via = if request.connector != "" then ` via ${request.connector}` else ""
    in
        `${request.source.host} -> ${request.target.host}:${request.target.port} tls=${request.target.port == 443}${via}`
    ```
    *Output Example (if `request.connector` is set):*
    `10.1.1.10 -> api.example.com:443 tls=true via upstream_proxy`

    *Output Example (if `request.connector` is empty):*
    `10.1.1.10 -> api.example.com:443 tls=true`

3.  **Concatenating parts with `strcat`:**
    ```milu
    strcat(["Source: ", request.source, ", Target: ", request.target, ", TargetType: ", request.target.type])
    ```
    *Output Example:*
    `Source: 10.1.1.10:54321, Target: api.example.com:443, TargetType: domain`

*(Note: The availability of specific fields like `request.connector` might depend on when the log entry is generated in the proxy's lifecycle.)*
