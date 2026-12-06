# milu fuzzing

cargo-fuzz targets for the Milu DSL (BEA-12). This crate has its own
`[workspace]` and is excluded from the root workspace, so it only builds on
nightly with `cargo fuzz`.

| target | what it does |
|--------|--------------|
| `parse` | `parser::parse` on arbitrary UTF-8 |
| `eval`  | parse, then `real_type_of` + `real_value_of` on a fresh `ScriptContext::default()` |

Any panic, abort or stack overflow is a bug (the proxy builds with
`panic = 'abort'`). Errors are fine.

```sh
cd milu
mkdir -p fuzz/corpus/eval
cargo +nightly fuzz run eval fuzz/corpus/eval fuzz/seeds -- \
  -fork=1 -ignore_timeouts=1 -max_total_time=120 -timeout=10 -dict=fuzz/milu.dict
```

Notes:

- `seeds/` is generated from the e2e test table:
  `cargo test -p milu --test e2e dump_fuzz_seeds -- --ignored`.
- Inputs longer than 512 bytes are skipped (`fuzz_targets/common.rs`).
  Parsing is linear since BEA-15, so `parse` needs no timeout flags; the
  parser rejects nesting deeper than `parser::MAX_DEPTH` (256).
- Evaluation has a depth limit but no step budget, so exponential user
  programs (`let f(n) = ... f(n-1) + f(n-1) in f(54)`) run "forever". Use fork
  mode with `-ignore_timeouts=1` so such inputs do not stop the run.
