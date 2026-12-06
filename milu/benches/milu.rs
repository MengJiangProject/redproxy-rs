//! Criterion benchmarks for the Milu parser, compiler and evaluator
//! (BEA-17, updated for the compile stage in BEA-13/14).
//!
//! The request object below mirrors the shape redproxy exposes in
//! `src/rules/script_ext.rs` (`request.listener`, `request.target.host`,
//! `request.source.host`, ...). milu cannot depend on redproxy, so the host
//! objects are re-implemented here the same way: `request` is an object with
//! fields, the address objects also have a value (so `request.target =~ "..."`
//! works).
//!
//! Async evaluation is driven by a current-thread tokio runtime with
//! `block_on` per iteration, so every eval number includes one `block_on`
//! round trip (tens of nanoseconds).
//!
//! See `README.md` next to this file for the recorded numbers.

use std::hint::black_box;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail};
use async_trait::async_trait;
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use milu::parser::parse;
use milu::script::{Env, HostObject, ObjectType, Program, Type, Value, compile};
use regex::Regex;
use tokio::runtime::{Builder, Runtime};

// ---------------------------------------------------------------------------
// Request-like host objects (mirror of redproxy's script_ext.rs)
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

#[derive(Debug)]
struct Request {
    req: Arc<Props>,
}

#[async_trait]
impl HostObject for Request {
    async fn get(&self, name: &str) -> Result<Value> {
        Ok(match name {
            "listener" => self.req.listener.as_str().into(),
            "connector" => self.req.connector.as_deref().unwrap_or("").into(),
            "target" => Value::object(TargetAddress {
                host: self.req.target_host.clone(),
                port: self.req.target_port,
            }),
            "source" => Value::object(SocketAddress(self.req.source)),
            "feature" => self.req.feature.as_str().into(),
            _ => bail!("property undefined: {}", name),
        })
    }
}

#[derive(Debug)]
struct TargetAddress {
    host: String,
    port: u16,
}

#[async_trait]
impl HostObject for TargetAddress {
    async fn get(&self, name: &str) -> Result<Value> {
        Ok(match name {
            "host" => self.host.as_str().into(),
            "port" => self.port.into(),
            "type" => "domain".into(),
            _ => bail!("property undefined: {}", name),
        })
    }

    async fn value(&self) -> Result<Value> {
        Ok(format!("{}:{}", self.host, self.port).into())
    }
}

#[derive(Debug)]
struct SocketAddress(SocketAddr);

#[async_trait]
impl HostObject for SocketAddress {
    async fn get(&self, name: &str) -> Result<Value> {
        Ok(match name {
            "host" => self.0.ip().to_string().into(),
            "port" => self.0.port().into(),
            "type" => if self.0.is_ipv4() { "ipv4" } else { "ipv6" }.into(),
            _ => bail!("property undefined: {}", name),
        })
    }

    async fn value(&self) -> Result<Value> {
        Ok(self.0.to_string().into())
    }
}

/// The declarations redproxy compiles rules against.
fn env() -> Env {
    let address = Type::object(
        ObjectType::new("address")
            .with_field("host", Type::String)
            .with_field("port", Type::Integer)
            .with_field("type", Type::String)
            .with_value(Type::String),
    );
    let request = ObjectType::new("request")
        .with_field("listener", Type::String)
        .with_field("connector", Type::String)
        .with_field("feature", Type::String)
        .with_field("source", address.clone())
        .with_field("target", address);
    Env::new().with_global("request", Type::object(request))
}

/// What redproxy does per request: wrap the request in a host object.
fn request(props: &Arc<Props>) -> [Value; 1] {
    [Value::object(Request { req: props.clone() })]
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

fn compiled(src: &str) -> Program {
    compile(src, &env()).unwrap_or_else(|e| panic!("{src}: {e}"))
}

fn eval_bool(rt: &Runtime, prog: &Program, globals: &[Value]) -> bool {
    rt.block_on(prog.eval(globals)).unwrap().try_into().unwrap()
}

fn long_or(terms: usize) -> String {
    (0..terms)
        .map(|i| format!("request.target.port == {}", 10_000 + i))
        .collect::<Vec<_>>()
        .join(" || ")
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

fn bench_compile(c: &mut Criterion) {
    let env = env();
    let in_list = filter_in_list();
    let or_1000 = long_or(1000);
    let mut g = c.benchmark_group("compile");
    for (name, src) in [
        ("filter_eq", FILTER_EQ),
        ("filter_regex", FILTER_REGEX),
        ("filter_in_list20", in_list.as_str()),
        ("filter_let_fn", FILTER_LET),
        ("access_log_template", TEMPLATE),
        ("or_1000_terms", or_1000.as_str()),
    ] {
        compiled(src);
        g.bench_function(name, |b| b.iter(|| compile(black_box(src), &env).unwrap()));
    }
    g.finish();
}

fn bench_eval_filters(c: &mut Criterion) {
    let rt = runtime();
    let props = Arc::new(Props::default());
    let in_list = filter_in_list();
    let or_1000 = long_or(1000);

    let mut g = c.benchmark_group("eval_filter");
    for (name, src, expect) in [
        ("eq", FILTER_EQ, false),
        ("regex", FILTER_REGEX, true),
        ("in_list20", in_list.as_str(), false),
        ("let_fn", FILTER_LET, true),
        ("or_1000", or_1000.as_str(), false),
    ] {
        let prog = compiled(src);
        assert_eq!(eval_bool(&rt, &prog, &request(&props)), expect, "{name}");
        // redproxy's per-request path: wrap the request, evaluate.
        g.bench_function(name, |b| {
            b.iter(|| eval_bool(&rt, black_box(&prog), &request(&props)))
        });
    }
    g.finish();
}

fn bench_eval_template(c: &mut Criterion) {
    let rt = runtime();
    let props = Arc::new(Props::default());
    let prog = compiled(TEMPLATE);
    assert_eq!(prog.output_type(), &Type::String);
    let eval = |globals: &[Value]| -> String {
        rt.block_on(prog.eval(globals)).unwrap().try_into().unwrap()
    };
    assert!(eval(&request(&props)).starts_with("src=192.168.1.23:51234 dst=www.google.com:443"));

    let mut g = c.benchmark_group("eval_template");
    g.bench_function("access_log", |b| b.iter(|| eval(&request(&props))));
    g.finish();
}

fn bench_regex(c: &mut Criterion) {
    let rt = runtime();
    let pattern = r"^(.*\.)?google\.com$";
    let like = compiled(r#""www.google.com" =~ "^(.*\\.)?google\\.com$""#);
    let like_dynamic =
        compiled(r#"let p = `^(.*\\.)?${"google"}\\.com$` in "www.google.com" =~ p"#);
    let eq = compiled(r#""www.google.com" == "^(.*\\.)?google\\.com$""#);
    let none: [Value; 1] = [Value::object(Request {
        req: Arc::new(Props::default()),
    })];
    assert!(eval_bool(&rt, &like, &none));
    assert!(eval_bool(&rt, &like_dynamic, &none));

    let mut g = c.benchmark_group("regex");
    // Literal pattern: compiled once by `compile`.
    g.bench_function("milu_like", |b| {
        b.iter(|| eval_bool(&rt, black_box(&like), &none))
    });
    // Computed pattern: built per evaluation, regex from the LRU cache.
    g.bench_function("milu_like_dynamic", |b| {
        b.iter(|| eval_bool(&rt, black_box(&like_dynamic), &none))
    });
    // Same shape with `==`: evaluator overhead without the regex.
    g.bench_function("milu_eq_same_shape", |b| {
        b.iter(|| eval_bool(&rt, black_box(&eq), &none))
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
    bench_compile,
    bench_eval_filters,
    bench_eval_template,
    bench_regex
);
criterion_main!(benches);
