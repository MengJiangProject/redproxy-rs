//! Keeps `MILU_LANG_GUIDE.md` honest.
//!
//! - The builtin function reference between the `GENERATED: builtins`
//!   markers is rendered from the builtin table and must match it. Run
//!   `MILU_BLESS=1 cargo test -p milu --test guide` to rewrite it.
//! - Every example of the form `` `EXPR` evaluates to `VALUE` `` in the
//!   guide (also `is`, `are`, `fails with`, and fenced `milu` blocks whose
//!   last line ends in `# Evaluates to VALUE`) is compiled and evaluated,
//!   with a sample `request` object like redproxy's (see [`sample_env`]).

use std::env;
use std::fs;
use std::path::PathBuf;

use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use regex::Regex;

use milu::script::{Env, HostObject, ObjectType, Type, Value, builtin_reference_markdown, compile};

const BEGIN: &str = "<!-- BEGIN GENERATED: builtins -->";
const END: &str = "<!-- END GENERATED: builtins -->";
const NOTE: &str = "<!-- Rendered from milu/src/script/builtins.rs by \
                    milu::script::builtin_reference_markdown(). Do not edit by hand: run \
                    `MILU_BLESS=1 cargo test -p milu --test guide` to update. -->";

/// Examples in the guide that are not checked, with the reason.
const SKIP: &[(&str, &str)] = &[
    (
        r#"cidr_match("192.168.1.10", "192.168.0.0/16")"#,
        "`cidr_match` is a redproxy host function (tested in src/rules/script_ext.rs)",
    ),
    (
        r#"cidr_match("nope", "10.0.0.0/8")"#,
        "`cidr_match` is a redproxy host function (tested in src/rules/script_ext.rs)",
    ),
];

fn guide_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("MILU_LANG_GUIDE.md")
}

fn read_guide() -> String {
    fs::read_to_string(guide_path()).expect("read MILU_LANG_GUIDE.md")
}

/// The text the guide must hold between the markers.
fn generated() -> String {
    format!("\n{NOTE}\n\n{}", builtin_reference_markdown())
}

#[test]
fn builtin_reference_is_up_to_date() {
    let guide = read_guide();
    let start = guide
        .find(BEGIN)
        .expect("BEGIN GENERATED marker in the guide")
        + BEGIN.len();
    let end = start
        + guide[start..]
            .find(END)
            .expect("END GENERATED marker in the guide");
    let want = generated();
    if guide[start..end] == want {
        return;
    }
    if env::var_os("MILU_BLESS").is_some_and(|v| v == "1") {
        let updated = format!("{}{want}{}", &guide[..start], &guide[end..]);
        fs::write(guide_path(), updated).expect("write MILU_LANG_GUIDE.md");
        return;
    }
    let first = guide[start..end]
        .lines()
        .zip(want.lines())
        .position(|(a, b)| a != b)
        .unwrap_or_else(|| guide[start..end].lines().count().min(want.lines().count()));
    panic!(
        "the builtin reference in milu/MILU_LANG_GUIDE.md is out of date (first difference \
         at line {} of the generated section). Regenerate it with:\n\n    \
         MILU_BLESS=1 cargo test -p milu --test guide\n",
        first + 1
    );
}

/// An example found in the guide.
struct Claim {
    line: usize,
    src: String,
    want: Want,
}

#[derive(Clone)]
enum Want {
    Value(String),
    Error(String),
}

/// Finds every checkable example in the guide.
fn claims(guide: &str) -> Vec<Claim> {
    let span = r"(?:``\s(.+?)\s``|`([^`\n]+)`)";
    let inline = Regex::new(&format!(
        r"{span}(?: and {span})? \(?(evaluates to|is|are|fails with) {span}"
    ))
    .unwrap();
    let block_result = Regex::new(r"#\s*Evaluates to (\S+)\s*$").unwrap();

    let mut out = Vec::new();
    // inside a fenced block: `Some((first line, lines))` for a `milu`
    // block, `Some((0, _))` for any other
    let mut block: Option<(usize, Vec<&str>)> = None;
    for (i, line) in guide.lines().enumerate() {
        let n = i + 1;
        let fence = line.trim_start().strip_prefix("```");
        match (&mut block, fence) {
            (Some((_, body)), None) => body.push(line),
            (Some((start, body)), Some(_)) => {
                // end of a block: check a `milu` block whose last line says
                // what it evaluates to
                let last = body.iter().rev().find(|l| !l.trim().is_empty());
                if let Some(c) = last.and_then(|l| block_result.captures(l))
                    && *start > 0
                {
                    out.push(Claim {
                        line: *start,
                        src: body.join("\n"),
                        want: Want::Value(c[1].to_string()),
                    });
                }
                block = None;
            }
            (None, Some(lang)) => {
                let start = if lang.trim() == "milu" { n } else { 0 };
                block = Some((start, Vec::new()));
            }
            (None, None) => {}
        }
        if block.is_some() || fence.is_some() {
            continue;
        }
        for c in inline.captures_iter(line) {
            let pick = |a: usize, b: usize| {
                c.get(a)
                    .or_else(|| c.get(b))
                    .map(|m| m.as_str().to_string())
            };
            let want = pick(6, 7).unwrap();
            let want = if &c[5] == "fails with" {
                Want::Error(want)
            } else {
                Want::Value(want)
            };
            for src in [pick(1, 2), pick(3, 4)].into_iter().flatten() {
                out.push(Claim {
                    line: n,
                    src,
                    want: want.clone(),
                });
            }
        }
    }
    out
}

/// A `host:port` address like redproxy's `request.target`: fields `host`
/// and `port`, and the value `"host:port"`.
#[derive(Debug)]
struct Address {
    host: &'static str,
    port: i64,
}

#[async_trait]
impl HostObject for Address {
    async fn get(&self, name: &str) -> Result<Value> {
        match name {
            "host" => Ok(self.host.into()),
            "port" => Ok(Value::Integer(self.port)),
            _ => bail!("no field {name}"),
        }
    }

    async fn value(&self) -> Result<Value> {
        Ok(format!("{}:{}", self.host, self.port).into())
    }
}

/// A request like redproxy's: `listener`, `source` and `target`; it has
/// no value of its own.
#[derive(Debug)]
struct Request;

#[async_trait]
impl HostObject for Request {
    async fn get(&self, name: &str) -> Result<Value> {
        match name {
            "listener" => Ok("http_proxy".into()),
            "source" => Ok(Value::object(Address {
                host: "192.168.1.10",
                port: 51000,
            })),
            "target" => Ok(Value::object(Address {
                host: "example.com",
                port: 443,
            })),
            _ => bail!("no field {name}"),
        }
    }
}

/// The names guide examples may use: a `request` whose target is
/// `example.com:443`, source `192.168.1.10:51000` and listener
/// `"http_proxy"`.
fn sample_env() -> Env {
    let address = Type::object(
        ObjectType::new("address")
            .with_field("host", Type::String)
            .with_field("port", Type::Integer)
            .with_value(Type::String),
    );
    let request = ObjectType::new("request")
        .with_field("listener", Type::String)
        .with_field("source", address.clone())
        .with_field("target", address);
    Env::new().with_global("request", Type::object(request))
}

async fn run(src: &str) -> Result<Value> {
    let program = compile(src, &sample_env()).map_err(|e| anyhow!("{e}"))?;
    program.eval(&[Value::object(Request)]).await
}

/// Every example in the guide evaluates to what the guide says.
#[tokio::test]
async fn guide_examples_evaluate_as_documented() {
    let guide = read_guide();
    let claims = claims(&guide);
    assert!(claims.len() > 100, "only {} examples found", claims.len());
    let mut skipped = Vec::new();
    let mut failures = Vec::new();
    for c in &claims {
        if SKIP.iter().any(|(s, _)| *s == c.src) {
            skipped.push(c.src.as_str());
            continue;
        }
        let at = format!("MILU_LANG_GUIDE.md:{}: `{}`", c.line, c.src);
        match &c.want {
            Want::Value(want) => {
                let want_v = match run(want).await {
                    Ok(v) => v,
                    Err(e) => {
                        failures.push(format!("{at}: expected value `{want}` fails: {e:#}"));
                        continue;
                    }
                };
                match run(&c.src).await {
                    Ok(got) if got == want_v => {}
                    Ok(got) => failures.push(format!("{at} is {got}, documented `{want}`")),
                    Err(e) => failures.push(format!("{at} fails: {e:#}")),
                }
            }
            Want::Error(needle) => match run(&c.src).await {
                Ok(got) => failures.push(format!("{at} is {got}, documented to fail")),
                Err(e) if format!("{e:#}").contains(needle.as_str()) => {}
                Err(e) => failures.push(format!("{at} fails with `{e:#}`, documented `{needle}`")),
            },
        }
    }
    for (s, reason) in SKIP {
        if !skipped.contains(s) {
            failures.push(format!(
                "skip list entry `{s}` ({reason}) no longer appears in the guide"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
