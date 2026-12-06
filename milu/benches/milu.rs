//! Criterion baseline for the Milu parser and interpreter (BEA-17).
//!
//! The request object below mirrors the shape redproxy exposes in
//! `src/rules/script_ext.rs` (`request.listener`, `request.target.host`,
//! `request.source.host`, ...). milu cannot depend on redproxy, so the
//! adaptors are re-implemented here with the same trait wiring: the
//! top-level adaptor is `Accessible` only, the address objects are both
//! `Accessible` and `Evaluatable` (so `request.target =~ "..."` works).
//!
//! Async evaluation is driven by a current-thread tokio runtime with
//! `block_on` per iteration, so every eval number includes one `block_on`
//! round trip (tens of nanoseconds).
//!
//! See `README.md` next to this file for the recorded baseline.

use std::hint::black_box;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail};
use async_trait::async_trait;
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use milu::parser::parse;
use milu::script::{
    Accessible, Evaluatable, NativeObject, ScriptContext, ScriptContextRef, Type, Value,
};
use regex::Regex;
use tokio::runtime::{Builder, Runtime};

// ---------------------------------------------------------------------------
// Request-like native objects (mirror of redproxy's script_ext.rs)
// ---------------------------------------------------------------------------

#[derive(Debug, Hash)]
struct Props {
    id: u64,
    listener: String,
    connector: Option<String>,
    source: SocketAddr,
    target_host: String,
    target_port: u16,
    feature: String,
}

impl Default for Props {
    fn default() -> Self {
        Self {
            id: 42,
            listener: "http-in".to_string(),
            connector: Some("direct".to_string()),
            source: "192.168.1.23:51234".parse().unwrap(),
            target_host: "www.google.com".to_string(),
            target_port: 443,
            feature: "TcpForward".to_string(),
        }
    }
}

#[derive(Debug, Clone, Hash)]
struct ContextAdaptor {
    req: Arc<Props>,
}

#[async_trait]
impl Accessible for ContextAdaptor {
    fn names(&self) -> Vec<&str> {
        vec!["listener", "connector", "source", "target", "feature"]
    }

    fn get(&self, name: &str) -> Result<Value> {
        match name {
            "listener" => Ok(self.req.listener.clone().into()),
            "connector" => Ok(self.req.connector.as_deref().unwrap_or("").into()),
            "target" => Ok(TargetAddress {
                host: self.req.target_host.clone(),
                port: self.req.target_port,
            }
            .into()),
            "source" => Ok(SocketAddress(self.req.source).into()),
            "feature" => Ok(self.req.feature.clone().into()),
            _ => bail!("property undefined: {}", name),
        }
    }

    async fn type_of(&self, name: &str, ctx: ScriptContextRef) -> Result<Type> {
        match name {
            "listener" | "connector" | "feature" => Ok(Type::String),
            "target" | "source" => self.get(name)?.type_of(ctx).await,
            _ => bail!("undefined field: {}", name),
        }
    }
}

impl NativeObject for ContextAdaptor {
    fn as_accessible(&self) -> Option<&dyn Accessible> {
        Some(self)
    }
}

#[derive(Debug, Hash)]
struct TargetAddress {
    host: String,
    port: u16,
}

impl NativeObject for TargetAddress {
    fn as_evaluatable(&self) -> Option<&dyn Evaluatable> {
        Some(self)
    }
    fn as_accessible(&self) -> Option<&dyn Accessible> {
        Some(self)
    }
}

#[async_trait]
impl Evaluatable for TargetAddress {
    async fn type_of(&self, _ctx: ScriptContextRef) -> Result<Type> {
        Ok(Type::String)
    }

    async fn value_of(&self, _ctx: ScriptContextRef) -> Result<Value> {
        Ok(format!("{}:{}", self.host, self.port).into())
    }
}

#[async_trait]
impl Accessible for TargetAddress {
    fn names(&self) -> Vec<&str> {
        vec!["host", "port", "type"]
    }

    fn get(&self, name: &str) -> Result<Value> {
        match name {
            "host" => Ok(self.host.clone().into()),
            "port" => Ok(self.port.into()),
            "type" => Ok("domain".into()),
            _ => bail!("property undefined: {}", name),
        }
    }

    async fn type_of(&self, name: &str, _ctx: ScriptContextRef) -> Result<Type> {
        match name {
            "host" | "type" => Ok(Type::String),
            "port" => Ok(Type::Integer),
            _ => bail!("undefined"),
        }
    }
}

#[derive(Debug, Hash)]
struct SocketAddress(SocketAddr);

impl NativeObject for SocketAddress {
    fn as_evaluatable(&self) -> Option<&dyn Evaluatable> {
        Some(self)
    }
    fn as_accessible(&self) -> Option<&dyn Accessible> {
        Some(self)
    }
}

#[async_trait]
impl Evaluatable for SocketAddress {
    async fn type_of(&self, _ctx: ScriptContextRef) -> Result<Type> {
        Ok(Type::String)
    }

    async fn value_of(&self, _ctx: ScriptContextRef) -> Result<Value> {
        Ok(self.0.to_string().into())
    }
}

#[async_trait]
impl Accessible for SocketAddress {
    fn names(&self) -> Vec<&str> {
        vec!["host", "port", "type"]
    }

    fn get(&self, name: &str) -> Result<Value> {
        match name {
            "host" => Ok(self.0.ip().to_string().into()),
            "port" => Ok(self.0.port().into()),
            "type" => Ok(if self.0.is_ipv4() { "ipv4" } else { "ipv6" }.into()),
            _ => bail!("property undefined: {}", name),
        }
    }

    async fn type_of(&self, name: &str, _ctx: ScriptContextRef) -> Result<Type> {
        match name {
            "host" | "type" => Ok(Type::String),
            "port" => Ok(Type::Integer),
            _ => bail!("undefined"),
        }
    }
}

/// Same construction as redproxy's `create_context`: a fresh default
/// (stdlib) context as parent plus the `request` adaptor.
fn create_context(props: Arc<Props>) -> ScriptContext {
    let mut ctx = ScriptContext::new(Some(Default::default()));
    ctx.set("request".to_string(), ContextAdaptor { req: props }.into());
    ctx
}

// ---------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------

const FILTER_EQ: &str = r#"request.target.host == "example.com" && request.target.port == 443"#;
const FILTER_REGEX: &str =
    r#"request.target.host =~ "^(.*\\.)?google\\.com$" || request.source.host =~ "^192\\.168\\.""#;
const FILTER_LET: &str = r#"let is_google(h) = h =~ "google\\.com$"; port_ok = request.target.port == 443 in is_google(request.target.host) && port_ok"#;
const TEMPLATE: &str = "`src=${request.source} dst=${request.target} host=${request.target.host} port=${to_string(request.target.port)} listener=${request.listener} connector=${request.connector} feature=${request.feature}`";

fn filter_in_list() -> String {
    let items: Vec<String> = (0..20).map(|i| format!("\"host{i}.com\"")).collect();
    format!("request.target.host _: [{}]", items.join(", "))
}

fn long_sum(terms: usize) -> String {
    (1..=terms)
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(" + ")
}

fn nested_parens(depth: usize) -> String {
    format!("{}1{}", "(".repeat(depth), ")".repeat(depth))
}

fn nested_arrays(depth: usize) -> String {
    format!("{}1{}", "[".repeat(depth), "]".repeat(depth))
}

fn runtime() -> Runtime {
    Builder::new_current_thread().build().unwrap()
}

fn eval_bool(rt: &Runtime, ast: &Value, ctx: ScriptContextRef) -> bool {
    rt.block_on(ast.real_value_of(ctx))
        .unwrap()
        .try_into()
        .unwrap()
}

// ---------------------------------------------------------------------------
// Benchmarks
// ---------------------------------------------------------------------------

fn bench_parse(c: &mut Criterion) {
    let mut g = c.benchmark_group("parse");
    let in_list = filter_in_list();
    // Must stay below parser::MAX_AST_DEPTH (320); longer chains are rejected at parse time.
    let sum = long_sum(300);
    for (name, src) in [
        ("filter_eq", FILTER_EQ),
        ("filter_regex", FILTER_REGEX),
        ("filter_in_list20", in_list.as_str()),
        ("filter_let_fn", FILTER_LET),
        ("access_log_template", TEMPLATE),
        ("sum_300_terms", sum.as_str()),
    ] {
        parse(src).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        g.bench_function(name, |b| b.iter(|| parse(black_box(src)).ok().unwrap()));
    }
    g.finish();

    // The Pratt parser (BEA-15) is linear in nesting depth; depths 4-8 are kept for
    // comparison with the nom-based baseline, 64 and 200 exercise deep nesting.
    let mut g = c.benchmark_group("parse_nested");
    g.sample_size(10);
    g.measurement_time(Duration::from_secs(5));
    for depth in [4usize, 6, 8, 64, 200] {
        let parens = nested_parens(depth);
        let arrays = nested_arrays(depth);
        g.bench_with_input(BenchmarkId::new("parens", depth), &parens, |b, s| {
            b.iter(|| parse(black_box(s)).ok().unwrap())
        });
        g.bench_with_input(BenchmarkId::new("arrays", depth), &arrays, |b, s| {
            b.iter(|| parse(black_box(s)).ok().unwrap())
        });
    }
    g.finish();
}

fn bench_context(c: &mut Criterion) {
    let props = Arc::new(Props::default());
    let mut g = c.benchmark_group("context");
    g.bench_function("default_stdlib", |b| b.iter(ScriptContext::default));
    g.bench_function("create_context", |b| {
        b.iter(|| Arc::new(create_context(black_box(props.clone()))))
    });
    g.finish();
}

fn bench_eval_filters(c: &mut Criterion) {
    let rt = runtime();
    let props = Arc::new(Props::default());
    let shared: ScriptContextRef = Arc::new(create_context(props.clone()));
    let in_list = filter_in_list();

    let mut g = c.benchmark_group("eval_filter");
    for (name, src, expect) in [
        ("eq", FILTER_EQ, false),
        ("regex", FILTER_REGEX, true),
        ("in_list20", in_list.as_str(), false),
        ("let_fn", FILTER_LET, true),
    ] {
        let ast = parse(src).ok().unwrap();
        assert_eq!(eval_bool(&rt, &ast, shared.clone()), expect, "{name}");

        // Parse once, evaluate many against a reused context.
        g.bench_function(BenchmarkId::new("shared_ctx", name), |b| {
            b.iter(|| eval_bool(&rt, black_box(&ast), shared.clone()))
        });
        // redproxy's per-request path: build a fresh context, then evaluate.
        g.bench_function(BenchmarkId::new("fresh_ctx", name), |b| {
            b.iter(|| {
                let ctx: ScriptContextRef = Arc::new(create_context(props.clone()));
                eval_bool(&rt, black_box(&ast), ctx)
            })
        });
    }
    g.finish();
}

fn bench_eval_template(c: &mut Criterion) {
    let rt = runtime();
    let props = Arc::new(Props::default());
    let shared: ScriptContextRef = Arc::new(create_context(props.clone()));
    let ast = parse(TEMPLATE).ok().unwrap();
    let eval = |ctx: ScriptContextRef| -> String {
        rt.block_on(ast.real_value_of(ctx))
            .unwrap()
            .try_into()
            .unwrap()
    };
    assert!(eval(shared.clone()).starts_with("src=192.168.1.23:51234 dst=www.google.com:443"));

    let mut g = c.benchmark_group("eval_template");
    g.bench_function("shared_ctx", |b| b.iter(|| eval(shared.clone())));
    g.bench_function("fresh_ctx", |b| {
        b.iter(|| eval(Arc::new(create_context(props.clone()))))
    });
    g.finish();
}

fn bench_regex(c: &mut Criterion) {
    let rt = runtime();
    let ctx: ScriptContextRef = Arc::new(ScriptContext::default());
    let pattern = r"^(.*\.)?google\.com$";
    let like = parse(r#""www.google.com" =~ "^(.*\\.)?google\\.com$""#)
        .ok()
        .unwrap();
    let eq = parse(r#""www.google.com" == "^(.*\\.)?google\\.com$""#)
        .ok()
        .unwrap();
    assert!(eval_bool(&rt, &like, ctx.clone()));

    let mut g = c.benchmark_group("regex");
    // `=~` as evaluated today (compiles the pattern every time).
    g.bench_function("milu_like", |b| {
        b.iter(|| eval_bool(&rt, black_box(&like), ctx.clone()))
    });
    // Same shape with `==`: interpreter overhead without the regex.
    g.bench_function("milu_eq_same_shape", |b| {
        b.iter(|| eval_bool(&rt, black_box(&eq), ctx.clone()))
    });
    // Raw regex crate costs, for attributing the `=~` time.
    g.bench_function("regex_compile_and_match", |b| {
        b.iter(|| {
            Regex::new(black_box(pattern))
                .unwrap()
                .is_match(black_box("www.google.com"))
        })
    });
    let re = Regex::new(pattern).unwrap();
    g.bench_function("regex_precompiled_match", |b| {
        b.iter(|| re.is_match(black_box("www.google.com")))
    });
    g.finish();
}

criterion_group!(
    benches,
    bench_parse,
    bench_context,
    bench_eval_filters,
    bench_eval_template,
    bench_regex
);
criterion_main!(benches);
