//! Differential test: the hand-written parser against the previous nom
//! parser (`legacy`). Inputs are every string literal in the parser,
//! script and e2e tests, the fuzz seed corpus, and generated programs plus
//! mutations of them.
//!
//! Required: `pratt::parse_strict` accepts exactly what the old parser
//! accepts, with an identical `Value`; the default `parse` accepts a superset
//! of strict mode (blanks after `;;` and before a template's `}`) and agrees
//! with it wherever strict mode accepts.

use std::fmt::Write as _;

use super::legacy;
use super::parse;
use super::pratt::parse_strict;

/// Extracts string literals (plain and raw) from Rust source, crudely.
fn rust_string_literals(src: &str) -> Vec<String> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'\'' => {
                // char literal like '"' or '\"'; lifetimes just skip one byte
                if b.get(i + 2) == Some(&b'\'') {
                    i += 3;
                } else if b.get(i + 1) == Some(&b'\\') && b.get(i + 3) == Some(&b'\'') {
                    i += 4;
                } else {
                    i += 1;
                }
            }
            b'r' if (b.get(i + 1) == Some(&b'"') || b.get(i + 1) == Some(&b'#'))
                && (i == 0 || !b[i - 1].is_ascii_alphanumeric() && b[i - 1] != b'_') =>
            {
                let mut j = i + 1;
                let mut hashes = 0;
                while b.get(j) == Some(&b'#') {
                    hashes += 1;
                    j += 1;
                }
                if b.get(j) != Some(&b'"') {
                    i += 1;
                    continue;
                }
                let close = format!("\"{}", "#".repeat(hashes));
                let body_start = j + 1;
                match src[body_start..].find(&close) {
                    Some(end) => {
                        out.push(src[body_start..body_start + end].to_string());
                        i = body_start + end + close.len();
                    }
                    None => break,
                }
            }
            b'"' => {
                let mut s = String::new();
                let mut j = i + 1;
                let chars: Vec<char> = src[j..].chars().collect();
                let mut k = 0;
                while k < chars.len() {
                    let c = chars[k];
                    if c == '"' {
                        break;
                    }
                    if c == '\\' {
                        k += 1;
                        match chars.get(k) {
                            Some('n') => s.push('\n'),
                            Some('t') => s.push('\t'),
                            Some('r') => s.push('\r'),
                            Some('0') => s.push('\0'),
                            Some('\\') => s.push('\\'),
                            Some('"') => s.push('"'),
                            Some('\'') => s.push('\''),
                            Some('\n') => {
                                while chars.get(k + 1).is_some_and(|c| c.is_whitespace()) {
                                    k += 1;
                                }
                            }
                            Some('u') => {
                                // \u{XXXX}
                                let rest: String = chars[k + 1..].iter().take(10).collect();
                                if let Some(end) = rest.find('}') {
                                    let hex = &rest[1..end];
                                    if let Some(c) =
                                        u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
                                    {
                                        s.push(c);
                                    }
                                    k += end + 1;
                                }
                            }
                            Some(&c) => s.push(c),
                            None => break,
                        }
                    } else {
                        s.push(c);
                    }
                    k += 1;
                }
                j += chars[..k.min(chars.len())]
                    .iter()
                    .map(|c| c.len_utf8())
                    .sum::<usize>();
                out.push(s);
                i = j + 1;
            }
            _ => i += 1,
        }
    }
    out
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn n(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<'x>(&mut self, xs: &[&'x str]) -> &'x str {
        xs[self.n(xs.len())]
    }
}

const BINOPS: &[&str] = &[
    "*", "/", "%", "+", "-", "<<", ">>", ">>>", ">", ">=", "<", "<=", "==", "!=", "=~", "!~", "_:",
    "&", "^", "|", "&&", "and", "AND", "^^", "xor", "Xor", "||", "or", "OR",
];
const ATOMS: &[&str] = &[
    "1",
    "0",
    "42",
    "1_000",
    "0x1F",
    "0Xff_",
    "0b101",
    "0B1_1",
    "0o17",
    "0O7",
    "9223372036854775807",
    "99999999999999999999",
    "0xFFFFFFFFFFFFFFFFF",
    "\"\"",
    "\"abc\"",
    "\"a\\nb\\t\\\"\\\\\\/\"",
    "\"\\u{41}\\u{1F602}\"",
    "\"a\\  \n b\"",
    "\"\\x\"",
    "\"é\"",
    "true",
    "false",
    "true_x",
    "False",
    "iffy",
    "_",
    "_x",
    "x",
    "y",
    "f",
    "letx",
    "inx",
    "AND",
    "then",
    "``",
    "`abc`",
    "`$`",
    "`a$b`",
    "`\\${x}`",
    "`\\``",
    "`a\\  b`",
    "`\\u{41}`",
];
const IDENTS: &[&str] = &["x", "y", "f", "g", "_", "a_b", "x1"];

fn sp(r: &mut Rng, s: &mut String) {
    match r.n(12) {
        0..=4 => {}
        5..=7 => s.push(' '),
        8 => s.push('\n'),
        9 => s.push_str("/*c*/"),
        10 => s.push_str(" # c\n"),
        _ => s.push('\t'),
    }
}

fn gen_list(r: &mut Rng, s: &mut String, d: usize, open: &str, close: &str) {
    s.push_str(open);
    sp(r, s);
    let n = r.n(4);
    for k in 0..n {
        if k > 0 {
            s.push(',');
            sp(r, s);
        }
        gen_expr(r, s, d);
        sp(r, s);
    }
    if r.n(4) == 0 {
        s.push(',');
        sp(r, s);
    }
    s.push_str(close);
}

fn gen_assign(r: &mut Rng, s: &mut String, d: usize) {
    s.push_str(r.pick(IDENTS));
    sp(r, s);
    if r.n(2) == 0 {
        s.push('(');
        let n = r.n(3);
        for k in 0..n {
            if k > 0 {
                s.push(',');
                sp(r, s);
            }
            s.push_str(r.pick(IDENTS));
        }
        s.push(')');
        sp(r, s);
    }
    s.push('=');
    sp(r, s);
    gen_expr(r, s, d);
}

fn gen_expr(r: &mut Rng, s: &mut String, d: usize) {
    if d == 0 {
        s.push_str(r.pick(ATOMS));
        return;
    }
    let d = d - 1;
    match r.n(17) {
        0 | 1 => s.push_str(r.pick(ATOMS)),
        2 => {
            s.push_str(r.pick(&["!", "~", "-", "!~", "--"]));
            sp(r, s);
            gen_expr(r, s, d);
        }
        3..=5 => {
            gen_expr(r, s, d);
            sp(r, s);
            let op = r.pick(BINOPS);
            s.push_str(op);
            if op.chars().all(|c| c.is_ascii_alphabetic()) || r.n(2) == 0 {
                s.push(' ');
            }
            gen_expr(r, s, d);
        }
        6 => {
            gen_expr(r, s, d);
            sp(r, s);
            s.push('[');
            gen_expr(r, s, d);
            sp(r, s);
            s.push(']');
        }
        7 => {
            gen_expr(r, s, d);
            sp(r, s);
            s.push('.');
            sp(r, s);
            s.push_str(r.pick(&[
                "x", "0", "1", "-1", "in", "true", "1_0", "- 1", "_", "12x", "1.2",
            ]));
        }
        8 => {
            gen_expr(r, s, d);
            sp(r, s);
            gen_list(r, s, d, "(", ")");
        }
        9 => {
            s.push('(');
            sp(r, s);
            gen_expr(r, s, d);
            sp(r, s);
            s.push(')');
        }
        10 => gen_list(r, s, d, "(", ")"),
        11 => {
            if r.n(5) == 0 {
                s.push_str(r.pick(&["[,]", "[ , ]", "[]", "[,1]"]));
            } else {
                gen_list(r, s, d, "[", "]");
            }
        }
        12 => {
            s.push_str("if");
            s.push(' ');
            gen_expr(r, s, d);
            s.push(' ');
            s.push_str(r.pick(&["then", "then", "THEN"]));
            s.push(' ');
            gen_expr(r, s, d);
            s.push(' ');
            s.push_str("else ");
            gen_expr(r, s, d);
        }
        13 => {
            gen_expr(r, s, d);
            sp(r, s);
            s.push('?');
            sp(r, s);
            gen_expr(r, s, d);
            sp(r, s);
            s.push(':');
            sp(r, s);
            gen_expr(r, s, d);
        }
        14 => {
            s.push_str("let ");
            let n = r.n(3);
            for k in 0..n {
                if k > 0 {
                    s.push(';');
                    sp(r, s);
                }
                gen_assign(r, s, d);
            }
            if r.n(3) == 0 {
                s.push(';');
            }
            s.push_str(" in ");
            gen_expr(r, s, d);
        }
        15 => gen_assign(r, s, d),
        _ => {
            s.push('`');
            for _ in 0..r.n(3) {
                match r.n(4) {
                    0 => s.push_str("txt "),
                    1 => s.push_str(r.pick(&["\\n", "\\$", "\\`", "$", "\\ \n "])),
                    _ => {
                        s.push_str("${");
                        sp(r, s);
                        gen_expr(r, s, d);
                        if r.n(4) == 0 {
                            sp(r, s);
                        }
                        s.push('}');
                    }
                }
            }
            s.push('`');
        }
    }
}

fn mutate(r: &mut Rng, src: &str) -> String {
    let chars: Vec<char> = src.chars().collect();
    if chars.is_empty() {
        return String::new();
    }
    let i = r.n(chars.len());
    let mut c = chars.clone();
    match r.n(4) {
        0 => {
            c.remove(i);
        }
        1 => {
            let pool: Vec<char> = "()[]{},;:?=!~-+*/<>&|^_.`\"$\\ #ab01xi".chars().collect();
            c.insert(i, pool[r.n(pool.len())]);
        }
        2 => c.truncate(i),
        _ => {
            let j = r.n(chars.len());
            c.swap(i, j);
        }
    }
    c.into_iter().collect()
}

fn corpus() -> Vec<String> {
    let mut inputs = Vec::new();
    for src in [
        include_str!("tests.rs"),
        include_str!("legacy/template.rs"),
        include_str!("legacy/string.rs"),
        include_str!("../script/tests.rs"),
        include_str!("../../tests/e2e.rs"),
    ] {
        inputs.extend(rust_string_literals(src));
    }
    let seeds = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds");
    if let Ok(dir) = std::fs::read_dir(seeds) {
        let mut files: Vec<_> = dir.flatten().map(|e| e.path()).collect();
        files.sort();
        for f in files {
            if let Ok(s) = std::fs::read_to_string(f) {
                inputs.push(s);
            }
        }
    }
    let fixed = inputs.len();
    let mut r;
    let mut generated = Vec::new();
    // MILU_DIFF_N / MILU_DIFF_SEED allow longer local runs.
    let n: usize = std::env::var("MILU_DIFF_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4000);
    let seed: u64 = std::env::var("MILU_DIFF_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    r = Rng(seed | 1);
    for k in 0..n {
        let mut s = String::new();
        sp(&mut r, &mut s);
        gen_expr(&mut r, &mut s, 1 + k % 4);
        sp(&mut r, &mut s);
        if r.n(8) == 0 {
            s.push_str(";;");
        }
        generated.push(s);
    }
    for k in 0..fixed + generated.len() {
        let base = if k < fixed {
            inputs[k].clone()
        } else {
            generated[k - fixed].clone()
        };
        for _ in 0..2 {
            let m = mutate(&mut r, &base);
            inputs.push(m);
        }
    }
    inputs.extend(generated);
    // short random strings over the characters that matter to the grammar
    let pool: Vec<char> = "()[],;:?=!~-+*/<>&|^_.`\"$\\{} #\n01xabinorf"
        .chars()
        .collect();
    for _ in 0..n / 2 {
        let len = 1 + r.n(10);
        inputs.push((0..len).map(|_| pool[r.n(pool.len())]).collect());
    }
    inputs
}

#[test]
fn new_parser_matches_legacy() {
    // The legacy parser recurses deeply; give it room.
    let handle = std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(run_diff)
        .unwrap();
    handle.join().unwrap();
}

fn max_nesting(src: &str) -> usize {
    let (mut depth, mut max) = (0usize, 0usize);
    for c in src.chars() {
        match c {
            '(' | '[' | '{' => {
                depth += 1;
                max = max.max(depth);
            }
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    max
}

fn run_diff() {
    let inputs = corpus();
    let mut both_ok = 0;
    let mut both_err = 0;
    let mut improvements = Vec::new();
    let mut failures = String::new();
    let mut skipped = 0;
    for src in &inputs {
        // the legacy parser is exponential in bracket nesting (BEA-15)
        if max_nesting(src) > 5 {
            skipped += 1;
            continue;
        }
        let old = legacy::parse(src);
        let strict = parse_strict(src);
        let new = parse(src);
        // strict mode must agree with the old parser exactly
        match (&old, &strict) {
            (Ok(o), Ok(n)) if o == n => both_ok += 1,
            (Ok(o), Ok(n)) => {
                let _ = writeln!(failures, "DIFFERENT AST {src:?}\n  old={o:?}\n  new={n:?}");
            }
            (Ok(o), Err(e)) => {
                let _ = writeln!(failures, "NEW REJECTS {src:?}\n  old={o:?}\n  err={e}");
            }
            (Err(_), Ok(n)) => {
                let _ = writeln!(failures, "NEW ACCEPTS {src:?}\n  new={n:?}");
            }
            (Err(_), Err(_)) => both_err += 1,
        }
        // default mode only adds inputs on top of strict mode
        match (&strict, &new) {
            (Ok(s), Ok(n)) if s == n => {}
            (Ok(_), _) => {
                let _ = writeln!(failures, "STRICT/DEFAULT MISMATCH {src:?}");
            }
            (Err(_), Ok(_)) => improvements.push(src.clone()),
            (Err(_), Err(_)) => {}
        }
    }
    println!(
        "differential: {} inputs ({skipped} skipped, nested too deep for the legacy parser), {both_ok} accepted by both with equal AST, {both_err} rejected by both, {} accepted only outside strict mode (blank after `;;` / before template `}}`)",
        inputs.len(),
        improvements.len()
    );
    for s in improvements.iter().take(10) {
        println!("  improvement: {s:?}");
    }
    assert!(failures.is_empty(), "parser differences:\n{failures}");
}

#[test]
#[ignore = "manual: prints timings and error messages"]
fn print_timings_and_errors() {
    use std::time::Instant;
    for d in [8usize, 12, 14, 200] {
        let src = format!("{}1{}", "(".repeat(d), ")".repeat(d));
        let t = Instant::now();
        let r = parse(&src).is_ok();
        let new_t = t.elapsed();
        let old_t = if d <= 14 {
            let t = Instant::now();
            let _ = legacy::parse(&src);
            format!("{:?}", t.elapsed())
        } else {
            "-".into()
        };
        println!("parens depth {d}: new {new_t:?} ok={r}, old {old_t}");
    }
    for d in [5usize, 6, 200] {
        let src = format!("{}x)", "(".repeat(d));
        let t = Instant::now();
        let r = parse(&src);
        let new_t = t.elapsed();
        let old_t = if d <= 6 {
            let t = Instant::now();
            let _ = legacy::parse(&src);
            format!("{:?}", t.elapsed())
        } else {
            "-".into()
        };
        println!("unclosed depth {d}: new {new_t:?} {r:?}, old {old_t}");
    }
    for src in [
        "(1 + )",
        "f(a, b",
        "\"abc",
        "`a ${x",
        "/* x",
        "[1, 2 3]",
        "if a then b",
        "a ? b",
        "let x = 1 in",
        "let x in y",
        "1 2",
        "\"\\q\"",
        "\"\\u{110000}\"",
        "0x1FFFFFFFFFFFFFFFF",
        "a.",
        "x = then",
        "(((((i((((if)f)))",
    ] {
        println!("{src:?} => {}", parse(src).unwrap_err());
    }
}
