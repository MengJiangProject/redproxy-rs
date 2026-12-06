# milu benchmarks

Criterion benchmarks for the Milu parser, compiler and evaluator (BEA-17).
Used to judge the parser rewrite (BEA-15) and the compile stage / AST split
(BEA-13/14/24); results of each are recorded below.

```sh
cargo bench -p milu                    # full run (~3 min)
cargo bench -p milu -- eval_filter     # one group
cargo bench -p milu -- --test          # smoke-run every bench once
```

`milu.rs` defines host objects that mirror redproxy's
`src/rules/script_ext.rs` (`request.listener`, `request.connector`,
`request.feature`, `request.source{,.host,.port,.type}`,
`request.target{,.host,.port,.type}`) and the same `Env` redproxy compiles
rules against. Per request, redproxy only wraps the request in a host object
(`Value::object(...)`) and calls `Program::eval`.

Groups (current):

| group | what it measures |
|---|---|
| `parse/*` | `parser::parse` on typical filters, the access-log template and a 300-term sum |
| `parse_nested/{parens,arrays}/N` | `((((1))))` / `[[[[1]]]]` at depth N (4, 6, 8, 64, 200) |
| `compile/*` | `script::compile` (parse + resolve + type check + regex compile) of the filters, the template and a 1000-term `\|\|` chain |
| `eval_filter/*` | redproxy's per-request path: wrap the request, evaluate the compiled filter |
| `eval_template/access_log` | access-log template (7 interpolated fields), per request |
| `regex/*` | `=~` with a literal pattern, with a computed pattern (LRU cache), the same expression with `==`, and raw `regex` crate compile+match vs precompiled match |

Evaluation is driven by a current-thread tokio runtime with one `block_on`
per iteration, so eval numbers include that overhead. Before the compile
stage the groups were `context/*` and `eval_filter/{shared,fresh}_ctx/*`
(see the tables below).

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

## Parser after BEA-15 (hand-written Pratt parser)

Same machine, release build, measured after merging BEA-15 (the nom parser is
gone, so these cannot be re-run against the old parser; compare with the
baseline table above). `sum_2000_terms` became `sum_300_terms` because chains
deeper than `parser::MAX_AST_DEPTH` (320) are now a syntax error.

| benchmark | baseline (nom) | Pratt | speedup |
|---|---:|---:|---:|
| parse/filter_eq | 26.1 µs | 872 ns | ~30x |
| parse/filter_regex | 26.1 µs | 871 ns | ~30x |
| parse/filter_in_list20 | 235 µs | 2.01 µs | ~117x |
| parse/filter_let_fn | 62.2 µs | 1.48 µs | ~42x |
| parse/access_log_template | 213 µs | 1.89 µs | ~113x |
| parse/sum_300_terms | (2000 terms: 10.3 ms) | 31.4 µs | n/a |
| parse_nested/parens/4 / 6 / 8 | 185 µs / 748 µs / 3.06 ms | 225 ns / 331 ns / 413 ns | ~800x / ~2300x / ~7400x |
| parse_nested/arrays/4 / 6 / 8 | 216 µs / 1.11 ms / 3.64 ms | 338 ns / 504 ns / 636 ns | ~640x / ~2200x / ~5700x |
| parse_nested/parens/64 / 200 | (not measurable) | 2.91 µs / 9.24 µs | linear |
| parse_nested/arrays/64 / 200 | (not measurable) | 5.04 µs / 16.2 µs | linear |

Parsing is now linear in input size and nesting depth. Hotspot 3 below no
longer applies; hotspots 1 and 2 (per-evaluation regex compile and per-request
stdlib context construction) are untouched and are the targets of BEA-14.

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

## Compile stage (BEA-13/14/24)

- Date: 2026-12-06, same machine, `rustc 1.98.0`, release profile.
- Before: `00ea872` (master, Pratt parser, tree-walking `Value` AST), re-run
  in the same session. After: this branch.
- Before, redproxy built a fresh stdlib context per request (`fresh_ctx`)
  and evaluated the parsed AST, compiling regexes on every `=~`. After, a
  filter is compiled once at config load and each request only evaluates it.
  So the comparable per-request numbers are `fresh_ctx` before vs
  `eval_filter/*` after.

| benchmark | before (`00ea872`) | after | change |
|---|---:|---:|---:|
| eval_filter/eq (per request) | 3.97 µs (`fresh_ctx`; 0.88 µs `shared_ctx`) | 310 ns | ~13x |
| eval_filter/regex | 24.9 µs (20.7 µs `shared_ctx`) | 313 ns | ~80x |
| eval_filter/in_list20 | 4.70 µs (1.98 µs `shared_ctx`) | 782 ns | ~6x |
| eval_filter/let_fn | 12.3 µs (9.30 µs `shared_ctx`) | 766 ns | ~16x |
| eval_filter/or_1000 (1000-term `\|\|`, BEA-24) | rejected at parse (>320 levels) | 175 µs | n/a |
| eval_template/access_log | 5.61 µs (2.63 µs `shared_ctx`) | 1.52 µs | ~3.7x |
| regex/milu_like (literal pattern) | 23.0 µs | 121 ns | ~190x |
| regex/milu_like_dynamic (computed pattern, cached) | (same as above) | 541 ns | ~40x |
| regex/milu_eq_same_shape | 271 ns | 121 ns | ~2.2x |
| context/create_context | 6.68 µs | (gone: no per-request context) | n/a |
| parse/filter_eq | 860 ns | 469 ns | ~1.8x |
| parse/filter_in_list20 | 4.09 µs | 1.91 µs | ~2.1x |
| parse/filter_let_fn | 1.47 µs | 999 ns | ~1.5x |
| parse/access_log_template | 1.89 µs | 1.44 µs | ~1.3x |
| parse/sum_300_terms | 31.7 µs | 16.8 µs | ~1.9x (flat chain) |
| parse_nested/parens/200 | 11.3 µs | 10.7 µs | ~same |
| parse_nested/arrays/200 | 17.1 µs | 14.7 µs | ~same |

One-time compile cost (config load), new in this stage:

| benchmark | time |
|---|---:|
| compile/filter_eq | 977 ns |
| compile/filter_regex | 22.6 µs (two regex compiles) |
| compile/filter_in_list20 | 2.88 µs |
| compile/filter_let_fn | 7.11 µs (one regex compile) |
| compile/access_log_template | 2.25 µs |
| compile/or_1000_terms | 323 µs |

Hotspots 1 and 2 above are gone: literal regexes are compiled by `compile`
(computed patterns hit a 16-entry LRU cache), and there is no per-request
context — the stdlib is a static table and names are resolved at compile
time. The remaining per-request cost is mostly host-object field access and
the `block_on` round trip. Short-lived parse numbers (sub-µs) are noisy on
this machine; treat ±20% as noise.
