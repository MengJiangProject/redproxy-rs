# milu benchmarks

Criterion baseline for the Milu parser and tree-walking interpreter (BEA-17).
Use it to judge the parser rewrite (BEA-15) and the compile stage / AST split
(BEA-13/14).

```sh
cargo bench -p milu                    # full run (~3 min)
cargo bench -p milu -- eval_filter     # one group
cargo bench -p milu -- --test          # smoke-run every bench once
```

`milu.rs` defines a request object that mirrors redproxy's
`src/rules/script_ext.rs` (`request.listener`, `request.connector`,
`request.feature`, `request.source{,.host,.port,.type}`,
`request.target{,.host,.port,.type}`) and a `create_context` that builds the
context the same way redproxy does per request: a fresh
`ScriptContext::default()` (all stdlib stubs) as parent plus `request`.

Groups:

| group | what it measures |
|---|---|
| `parse/*` | `parser::parse` on typical filters, the access-log template and a 2000-term sum |
| `parse_nested/{parens,arrays}/N` | `((((1))))` / `[[[[1]]]]` at depth N; parsing is exponential in nesting today |
| `context/*` | building `ScriptContext::default()` and redproxy-style `create_context` |
| `eval_filter/shared_ctx/*` | parse once, evaluate many against one reused context |
| `eval_filter/fresh_ctx/*` | redproxy's per-connection path: `create_context` + evaluate |
| `eval_template/*` | access-log template (7 interpolated fields) |
| `regex/*` | `=~` as evaluated today vs the same expression with `==`, and raw `regex` crate compile+match vs precompiled match |

Evaluation goes through `Value::real_value_of` driven by a current-thread
tokio runtime with one `block_on` per iteration, so eval numbers include that
overhead.

Filters used:

- `eq`: `request.target.host == "example.com" && request.target.port == 443`
- `regex`: `request.target.host =~ "^(.*\\.)?google\\.com$" || request.source.host =~ "^192\\.168\\."` (first arm matches, so one regex compile per eval)
- `in_list20`: `request.target.host _: ["host0.com", ..., "host19.com"]` (miss: scans all 20)
- `let_fn`: `let is_google(h) = h =~ "google\\.com$"; port_ok = request.target.port == 443 in is_google(request.target.host) && port_ok`

## Baseline

- Date: 2026-12-06
- Commit: `8c5e8c2` (master after #729)
- Machine: Apple M5 MacBook, 32 GB, macOS (Darwin 27.2), `rustc 1.98.0`, `cargo bench` (release profile)
- Criterion 0.7, default settings (`parse_nested`: 10 samples, 5 s)

Median of the criterion estimate. Other build/agent workloads were running on
the machine; µs-scale regex-heavy numbers varied up to ~2x between runs
(e.g. `regex/milu_like` 42 µs vs 26 µs, `eval_filter/fresh_ctx/regex` 27 µs vs
47 µs), so compare against a fresh run on a quiet machine before drawing
conclusions from small deltas.

| benchmark | median |
|---|---:|
| parse/filter_eq | 26.1 µs |
| parse/filter_regex | 26.1 µs |
| parse/filter_in_list20 | 235 µs |
| parse/filter_let_fn | 62.2 µs |
| parse/access_log_template | 213 µs |
| parse/sum_2000_terms | 10.3 ms |
| parse_nested/parens/4 | 185 µs |
| parse_nested/parens/6 | 748 µs |
| parse_nested/parens/8 | 3.06 ms |
| parse_nested/arrays/4 | 216 µs |
| parse_nested/arrays/6 | 1.11 ms |
| parse_nested/arrays/8 | 3.64 ms |
| context/default_stdlib | 2.53 µs |
| context/create_context | 2.67 µs |
| eval_filter/shared_ctx/eq | 0.60 µs |
| eval_filter/fresh_ctx/eq | 3.32 µs |
| eval_filter/shared_ctx/regex | 21.4 µs |
| eval_filter/fresh_ctx/regex | 27.5 µs |
| eval_filter/shared_ctx/in_list20 | 1.91 µs |
| eval_filter/fresh_ctx/in_list20 | 4.73 µs |
| eval_filter/shared_ctx/let_fn | 9.46 µs |
| eval_filter/fresh_ctx/let_fn | 11.6 µs |
| eval_template/shared_ctx | 2.67 µs |
| eval_template/fresh_ctx | 5.31 µs |
| regex/milu_like | 42.4 µs (26.1 µs on rerun) |
| regex/milu_eq_same_shape | 0.42 µs |
| regex/regex_compile_and_match | 24.4 µs |
| regex/regex_precompiled_match | 48 ns (11 ns on rerun) |

## Hotspots observed

1. **Regex compile on every `=~`.** Compiling `^(.*\.)?google\.com$` costs
   ~20-24 µs, while matching with a precompiled regex costs ~10-50 ns. Any
   filter that reaches a `=~` costs ~20 µs+ per evaluation (`eval_filter/*/regex`
   ~21 µs vs ~0.6 µs for the `==` filter; `let_fn` ~9.5 µs is also mostly its
   one regex compile). Caching the compiled regex (or compiling at parse/compile
   time for literal patterns) would remove ~97% of that cost.
2. **Per-request context construction.** `create_context` takes ~2.7 µs,
   almost all of it `ScriptContext::default()` re-inserting every stdlib stub
   into a fresh `HashMap`. That is ~80% of the per-connection cost of a simple
   filter (`eq`: 0.6 µs shared vs 3.3 µs fresh) and ~50% of an access-log line
   (2.7 µs vs 5.3 µs). A shared, immutable stdlib parent context would remove
   it.
3. **Parser cost.** Parsing is slow in absolute terms (~26 µs for a
   two-comparison filter, ~235 µs for a 20-item list, ~10 ms for 2000 terms)
   and grows ~4x per two extra nesting levels (parens: 185 µs -> 748 µs ->
   3.06 ms at depth 4/6/8). It only runs at config load, so this matters for
   startup/validation and for adversarial inputs, not the per-connection path.
