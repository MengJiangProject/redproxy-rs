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
        -   Embedded expressions: `${expression}`. The `expression` is any valid Milu expression; whitespace and comments around it are allowed (`${ name }`).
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

-   **Host objects**: objects provided by the host (e.g. the `request` object in filter rules). Their fields, and the fields' types, are declared by the host, so `request.target.hots` is a compile error. Some host objects also stand for a plain value: `request.target` is usable as its `"host:port"` string (`request.target =~ "google"`, `` `dst=${request.target}` ``) and also has fields (`request.target.host`, `request.target.port`).

-   **Functions**: builtins, host functions and functions defined with `let name(args) = body in ...`. Functions are values: they can be bound, passed to `map`/`filter`/..., returned and called later (closures, §1.6).

*(Note: There is no explicit `Null` or `undefined` type in Milu. Fields like `request.connector` might return an empty string if not set.)*

#### Identifiers and Reserved Words

Identifiers start with a letter or `_` and continue with letters, digits or `_` (`[A-Za-z_][A-Za-z0-9_]*`).

The following words are reserved and cannot be used as variable, function or parameter names:

-   `if`, `then`, `else`, `let`, `in`, `true`, `false` (case-sensitive: `True` is an ordinary identifier)
-   `and`, `or`, `xor` in **any** letter case (`AND`, `Or`, ...), because the operator words are matched case-insensitively

Keywords only match as whole words, so identifiers that merely *start* with a keyword are fine: `true_flag`, `iffy`, `letter`, `index`, `order`, `android`, `inside` are all valid names. Reserved words are allowed after `.` in member access (e.g. `obj.in`).

### 1.3. Operators

Milu supports a rich set of operators with defined precedence and associativity.

| Precedence | Operator             | Associativity | Syntax Example(s)        | Notes                                      |
|------------|----------------------|---------------|--------------------------|--------------------------------------------|
| 99         | Grouping             | N/A           | `(expression)`           | Used to control evaluation order.          |
| 8          | Member Access        | left-to-right | `object.property`        | Access property of NativeObject.           |
| 8          | Tuple Index          | left-to-right | `my_tuple.0`, `my_tuple.1` | Accesses element at 0-based index N. e.g., `(10, "hi").0` is `10`, `(10, "hi").1` is `"hi"`. |
| 8          | Array/Index Access   | left-to-right | `array[index]`           | Access element of Array or Indexable NativeObject. 0-based index. |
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
    -   Example: `let arr = [10, 20, 30] in arr[1]` (evaluates to `20`), `arr[-1]` (evaluates to `30`).

-   **Tuple Element Access**:
    -   Syntax: `my_tuple.N` (e.g., `my_tuple.0`, `my_tuple.1`)
    -   Description: Accesses the element at the 0-based position `N` in the tuple.
    -   Example: `let t = (10, "x", true) in t.0` (evaluates to `10`), `t.1` (evaluates to `"x"`).

-   **Native Object Property Access**:
    -   Syntax: `my_object.property_name`
    -   Example: `request.source.host`

### 1.8. Program Structure, Syntax Errors and Limits

-   A program is one expression, optionally followed by `;;`. Whitespace and comments are allowed between any two tokens, including after the final `;;` and before the `}` that closes a template `${...}`.
-   `(a)` is grouping, `()` is the empty tuple and a one-element tuple needs a trailing comma: `(a,)`. Arrays allow a trailing comma (`[1, 2,]`); function call arguments and parameter lists do not.
-   Syntax errors report the 1-based line and column, what was expected and what was found:
    ```text
    SyntaxError at 1:6: expected expression, found ')'
    SyntaxError at 2:3: expected expression, found '*'
    SyntaxError at 1:12: expected 'else', found end of input
    ```
    Unterminated strings, templates, block comments and brackets are reported at the position where they were opened:
    ```text
    SyntaxError at 1:1: unterminated template literal
    SyntaxError at 1:2: unclosed '(': expected ',' or ')', found end of input
    ```
-   Parsing takes time linear in the input size. Nesting (brackets, template `${}`, `if`/`let`/`?:` operands, assignments and unary operators) is limited to 256 levels (`parser::MAX_DEPTH`); deeper input is the error `expression nested too deeply (limit 256)`.
-   Chains of the associative operators `&&`, `||`, `^^`, `+`, `*`, `&`, `|` and `^` are flattened into one n-ary node and evaluated iteratively, left to right, so they can be arbitrarily long: a filter of 1000 `... || ...` alternatives is fine and `&&`/`||` stop at the first operand that decides the result. Other operators (`-`, `/`, `==`, `<`, ...) nest one level per operator; the expression tree is limited to 320 levels (`parser::MAX_AST_DEPTH`), so a chain like `a - b - c - ...` with more than ~320 operators is rejected with `expression nested too deeply (limit 320)`. For long lists of alternatives, `host _: ["a", "b", ...]` is still the most readable.

### 1.9. Compile-Time Checks

Before a program runs it is compiled against the names its host provides (for redproxy: the `request` object and `cidr_match`). These are compile errors, reported as `CompileError at line:column: message`:

-   **Unknown names**: `CompileError at 2:3: "foo" is undefined`; unknown fields of host objects, e.g. ``address has no field `hots` `` for `request.target.hots`.
-   **Type errors**, e.g. `if 1 then 2 else 3` (`Condition type integer is not a Boolean`), `[1, "a"]`, `1 + "a"` (``operand of `+`: expected integer, got string``), `1 < "a"` (`Comparison not implemented for these types: ...`), calling a non-function (`integer is not callable`) or a function with the wrong number of arguments (`expected 1 arguments, got 2`; for builtins `missing argument: ...` and ``too many arguments for `split` ``), passing a non-array to `map`, a callback to `filter`/`find`/`find_index` that does not return a boolean.
-   **Cyclic value bindings**: `cyclic binding: a -> b -> a` (§1.4).
-   **Invalid literal regexes** in `=~`, `!~`, `like`, `not_like`, `match_str` and `replace_regex`: `invalid regex: ...`. Literal patterns are compiled once; patterns computed at run time are compiled when used (with a small cache) and an invalid one is a runtime error.
-   **Assignments outside `let`**: ``binding `a` is only allowed between `let` and `in` ``.

Syntax errors keep their own prefix: `SyntaxError at 1:6: ...`.

The types are `integer`, `boolean`, `string`, arrays `[T]`, tuples `(T, U, ...)`, host object types, function types and `any` (a value whose type is only known at run time, such as the result of `find` on a non-boolean array, which is the found element or `false`). The host can ask for the result type of a program: rule filters must be `boolean` (an `any` result is rejected), access-log formats and load-balancer `hashBy` scripts must be `string`.

Runtime errors that remain are those that depend on values: division by zero, integer overflow, index out of bounds, `to_integer` of a non-number, invalid computed regexes, and the limits in §1.6.

## Part 2: Standard Library and Operators

Milu provides a set of built-in operators and functions for common operations. Operators are the primary way to perform these actions. Underlying functions (like `Plus`, `Not`, etc.) implement these operators but are not typically called directly by name.

### 2.1. Unary Operators

-   **Logical NOT (`!`)**
    -   Syntax: `!condition`
    -   Operand: `condition` must be a Boolean.
    -   Description: Returns the logical negation of the `condition`.
    -   Example: `!true` evaluates to `false`.
    -   *(Internal function: `Not`)*

-   **Bitwise NOT (`~`)**
    -   Syntax: `~integer`
    -   Operand: `integer` must be an Integer.
    -   Description: Returns the bitwise complement of the `integer`.
    -   Example: `~0` evaluates to `-1`.
    -   *(Internal function: `BitNot`)*

-   **Unary Negation (`-`)**
    -   Syntax: `-number`
    -   Operand: `number` must be an Integer.
    -   Description: Returns the negation of the `number`.
    -   Example: `-5` evaluates to `-5`; `-(-5)` evaluates to `5`.
    -   *(Internal function: `Negative`)*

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
    -   *(Internal functions: `Multiply`, `Divide`, `Mod`, `Plus`, `Minus`)*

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
    -   *(Internal functions: `ShiftLeft`, `ShiftRight`, `ShiftRightUnsigned`)*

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
        -   `"apple" == "apple"` evaluates to `true`.
        -   `5 == "5"` evaluates to `false` (different types).
        -   `5 != "5"` evaluates to `true`.
    -   *(Internal functions: `Lesser`, `LesserOrEqual`, `Greater`, `GreaterOrEqual`, `Equal`, `NotEqual`)*

### 2.5. Regex Operators

-   **Regex Match (`=~`)**: `text =~ pattern`
    -   Operands: `text` (String) and `pattern` (String, a valid regex).
    -   Description: Returns `true` if `text` matches the regex `pattern`.
    -   Error: If `pattern` is an invalid regex (a compile error for a literal pattern, a runtime error for a computed one).
    -   A literal pattern is compiled once, when the program is compiled; a computed pattern (`text =~ p` where `p` is built at run time) is compiled on use and kept in a small per-program cache (16 patterns).
    -   Example: `"hello" =~ "^h"` evaluates to `true`.
    -   *(Internal function: `Like`)*

-   **Regex Not Match (`!~`)**: `text !~ pattern`
    -   Operands: `text` (String) and `pattern` (String, a valid regex).
    -   Description: Returns `true` if `text` does not match the regex `pattern`.
    -   Error: If `pattern` is an invalid regex.
    -   Example: `"hello" !~ "^h"` evaluates to `false`.
    -   *(Internal function: `NotLike`)*

### 2.6. Membership Operator

-   **Member Of (`_:`)**: `element _: list`
    -   Operands: `element` (Any) and `list` (Array).
    -   Description: Checks if `element` is present in the `list`. Requires `element` to be of the same type as the elements in `list`.
    -   Example: `2 _: [1, 2, 3]` evaluates to `true`.
    -   Membership uses the same structural equality as `==`, so `[1, 2] _: [[0], [1, 2]]` and `(1, 2) _: [(3, 4), (1, 2)]` are `true`.
    -   *(Internal function: `IsMemberOf`)*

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
    -   *(Internal functions: `BitAnd`, `BitXor`, `BitOr`)*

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
    -   *(Internal functions: `And`, `Xor`, `Or`)*

### 2.9. Built-in Functions

These functions are called by their names and do not have direct operator syntax.

-   **`to_string(value: Any) => String`**
    -   Description: Converts any Milu value to its string representation.
    -   Examples:
        -   `to_string(123)` evaluates to `"123"`.
        -   `to_string(true)` evaluates to `"true"`.
        -   `to_string([1, 2])` evaluates to `"[1,2]"`.
        -   `to_string((1, "a"))` evaluates to `"(1,"a")"`.

-   **`to_integer(value: String) => Integer`**
    -   Description: Converts a string representation of an integer to an Integer type.
    -   Error: If the string cannot be parsed into an integer.
    -   Example: `to_integer("123")` evaluates to `123`.

-   **`split(text: String, delimiter: String) => Array[String]`**
    -   Description: Splits the `text` string by the `delimiter` string and returns an array of substrings.
    -   Examples:
        -   `split("a,b,c", ",")` evaluates to `["a", "b", "c"]`.
        -   `split("apple", "")` evaluates to `["", "a", "p", "p", "l", "e", ""]`.

-   **`strcat(parts: Array[String]) => String`**
    -   Description: Concatenates an array of strings into a single string. Useful with template strings or `Split`.
    -   Example: `strcat(["hello", " ", "world"])` evaluates to `"hello world"`.

-   **String functions** (all arguments are required):
    -   `char_at(text, index) => String`, `char_code_at(text, index) => Integer`
    -   `ends_with(text, search_string, length) => Boolean`, `starts_with(text, search_string, position) => Boolean`, `includes(text, search_string, position) => Boolean`, `index_of(text, search_value, from_index) => Integer`
    -   `like(text, regex) => Boolean`, `not_like(text, regex) => Boolean` (same as `=~` / `!~`), `match_str(text, regex) => Array[String]` (the first match followed by its capture groups, or `[]`), `replace(text, pattern, replacement) => String`, `replace_regex(text, regex, replacement) => String`
    -   `slice(text, begin_index, end_index) => String`, `substring(text, index_start, index_end) => String`, `lower_case(text)`, `upper_case(text)`, `trim(text) => String`

-   **Array functions** (`f` is any function value: a builtin, a host function or a user function):
    -   `map(array, f) => Array`, `filter(array, f) => Array` (`f` returns a Boolean), `reduce(array, initial_value, f)`, `for_each(array, f) => Boolean`
    -   `find(array, f)` (the first element for which `f` is true, or `false`; its type is `boolean` for boolean arrays and `any` otherwise), `find_index(array, f) => Integer` (`-1` if none)
    -   `array_index_of(array, value, from_index) => Integer`, `array_includes(array, value, from_index) => Boolean`, `join(array, separator) => String`, `array_slice(array, begin_index, end_index) => Array`
    -   Example: `let double(x) = x * 2 in map([1, 2, 3], double)` evaluates to `[2, 4, 6]`.

-   **`cidr_match(ip_address: String, cidr_pattern: String) => Boolean`**
    -   Description: (Context-Specific, e.g., for Rule Filters) Checks if the given `ip_address` (string) falls within the specified `cidr_pattern` (string, e.g., "192.168.1.0/24").
    -   Returns `false` if IP address or CIDR pattern is invalid.
    -   Example: `cidr_match(request.source.host, "192.168.0.0/16")`

*(Note: Some internal stdlib function names like `Index`, `Access`, `If`, `Scope` correspond to syntactic constructs (`[]`, `.`, `if/?:`, `let in`) and are not called directly by these names.)*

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

2.  **Custom structured log using `strcat`:**
    ```milu
    # Milu script for accessLog format:
    let
        timestamp_placeholder = "TODO_GET_TIMESTAMP_FUNCTION"; # Assuming a timestamp function isn't available yet
        log_parts = [
            "[", timestamp_placeholder, "] ",
            "Source: ", request.source, ", ",
            "Target: ", request.target, ", ",
            "TargetType: ", request.target.type, ", ",
            "Listener: ", request.listener,
            if request.connector != "" then `, Connector: ${request.connector}` else ""
        ]
    in
        strcat(log_parts)
    ```
    *Output Example (if `request.connector` is set):*
    `[TODO_GET_TIMESTAMP_FUNCTION] Source: 10.1.1.10:54321, Target: api.example.com:443, TargetType: domain, Listener: https_listener, Connector: upstream_proxy`

    *Output Example (if `request.connector` is empty):*
    `[TODO_GET_TIMESTAMP_FUNCTION] Source: 10.1.1.10:54321, Target: api.example.com:443, TargetType: domain, Listener: https_listener`

*(Note: The availability of specific fields like `request.connector` might depend on when the log entry is generated in the proxy's lifecycle.)*
