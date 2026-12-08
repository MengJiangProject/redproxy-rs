//! What Milu scripts (rule filters, access-log formats, load-balancer hash
//! keys) can see of a request.
//!
//! Scripts are compiled once against [`script_env`] and evaluated per
//! request with the globals from [`script_globals`].

use std::any::Any;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock};

use anyhow::{Result, bail};
use async_trait::async_trait;
use cidr::AnyIpCidr;
use milu::script::{
    CompileError, Env, HostFunction, HostObject, ObjectType, Program, Type, Value, compile,
};
use tracing::warn;

use crate::context::{ContextProps, TargetAddress};

/// The type of the `request` global.
fn request_type() -> Type {
    // `request.source` and `request.target`: usable as their `host:port`
    // string, with fields.
    let address = Type::object(
        ObjectType::new("address")
            .with_field("host", Type::String)
            .with_field("port", Type::Integer)
            .with_field("type", Type::String)
            .with_value(Type::String),
    );
    Type::object(
        ObjectType::new("request")
            .with_field("listener", Type::String)
            .with_field("connector", Type::String)
            .with_field("connector_detail", Type::String)
            .with_field("feature", Type::String)
            .with_field("source", address.clone())
            .with_field("target", address),
    )
}

/// The declarations shared by every script kind (`filter`, `accessLog`,
/// `loadbalance.hashBy`, `targetScript`): the `request` global and the
/// functions `cidr_match`, `extra` and `env`.
fn base_env() -> Env {
    let request = request_type();
    Env::new()
        .with_global("request", request.clone())
        .with_function(
            "cidr_match",
            vec![Type::String, Type::String],
            Type::Boolean,
            CidrMatch,
        )
        .with_function(
            "extra",
            vec![request, Type::String],
            Type::option_of(Type::String),
            Extra,
        )
        .with_function(
            "env",
            vec![Type::String],
            Type::option_of(Type::String),
            EnvVar,
        )
}

static ENV: LazyLock<Env> = LazyLock::new(base_env);

static ROUTING_ENV: LazyLock<Env> = LazyLock::new(|| {
    base_env()
        .with_enum(crate::connectors::script_schema::http_protocol_enum())
        .with_enum(crate::connectors::script_schema::connector_enum())
});

/// The declarations scripts are compiled against: the `request` global and
/// the `cidr_match(ip, cidr)` function.
pub fn script_env() -> &'static Env {
    &ENV
}

/// Compiles `src` against [`script_env`].
pub fn compile_script(src: &str) -> Result<Program, CompileError> {
    compile(src, script_env())
}

/// [`script_env`] plus the `Connector` and `HttpProtocol` enums: what a rule's `targetScript`
/// is compiled against.
pub fn routing_env() -> &'static Env {
    &ROUTING_ENV
}

/// Compiles a `targetScript` against [`routing_env`].
pub fn compile_routing_script(src: &str) -> Result<Program, CompileError> {
    compile(src, routing_env())
}

/// The global values for evaluating a compiled script on one request.
pub fn script_globals(props: Arc<ContextProps>) -> [Value; 1] {
    [Value::object(ContextAdaptor { req: props })]
}

struct ContextAdaptor {
    req: Arc<ContextProps>,
}

impl fmt::Debug for ContextAdaptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ContextAdaptor(id={})", self.req.id)
    }
}

#[async_trait]
impl HostObject for ContextAdaptor {
    async fn get(&self, name: &str) -> Result<Value> {
        Ok(match name {
            "listener" => self.req.listener.as_str().into(),
            "connector" => self.req.connector.as_deref().unwrap_or("").into(),
            "connector_detail" => self.req.connector_detail.as_deref().unwrap_or("").into(),
            "target" => Value::object(self.req.target.clone()),
            "source" => Value::object(SocketAddress(self.req.source)),
            "feature" => self.req.request_feature.to_string().into(),
            _ => bail!("property undefined: {}", name),
        })
    }

    fn type_name(&self) -> Option<&str> {
        Some("request")
    }

    fn as_any(&self) -> Option<&(dyn Any + Send + Sync)> {
        Some(self)
    }
}

#[async_trait]
impl HostObject for TargetAddress {
    async fn get(&self, name: &str) -> Result<Value> {
        Ok(match name {
            "host" => self.host().into(),
            "port" => self.port().into(),
            "type" => self.r#type().into(),
            _ => bail!("property undefined: {}", name),
        })
    }

    async fn value(&self) -> Result<Value> {
        Ok(self.to_string().into())
    }
}

#[derive(Debug)]
struct SocketAddress(SocketAddr);

impl SocketAddress {
    fn r#type(&self) -> &str {
        if self.0.is_ipv4() { "ipv4" } else { "ipv6" }
    }
}

#[async_trait]
impl HostObject for SocketAddress {
    async fn get(&self, name: &str) -> Result<Value> {
        Ok(match name {
            "host" => self.0.ip().to_string().into(),
            "port" => self.0.port().into(),
            "type" => self.r#type().into(),
            _ => bail!("property undefined: {}", name),
        })
    }

    async fn value(&self) -> Result<Value> {
        Ok(self.0.to_string().into())
    }
}

/// `extra(request, key)`: the listener-provided value `key` of the request
/// (e.g. the authenticated `user`), or `None`.
struct Extra;

#[async_trait]
impl HostFunction for Extra {
    async fn call(&self, args: Vec<Value>) -> Result<Value> {
        let [req, key] = args.as_slice() else {
            bail!("`extra` expects 2 arguments, got {}", args.len());
        };
        let Value::Object(obj) = req else {
            bail!("`extra` expects the request as its first argument");
        };
        let Some(adaptor) = obj
            .as_any()
            .and_then(|a| a.downcast_ref::<ContextAdaptor>())
        else {
            bail!("`extra` expects the request as its first argument");
        };
        Ok(match adaptor.req.extra.get(key.as_str()?) {
            Some(v) => Value::option_some(v.as_str().into()),
            None => Value::option_none(),
        })
    }
}

/// `env(key)`: the value of the environment variable `key`, or `None`.
struct EnvVar;

#[async_trait]
impl HostFunction for EnvVar {
    async fn call(&self, args: Vec<Value>) -> Result<Value> {
        let [key] = args.as_slice() else {
            bail!("`env` expects 1 argument, got {}", args.len());
        };
        Ok(match std::env::var(key.as_str()?) {
            Ok(v) => Value::option_some(v.into()),
            Err(_) => Value::option_none(),
        })
    }
}

/// `cidr_match(ip, cidr)`: whether `ip` is in `cidr`; `false` (with a
/// warning) if either does not parse.
struct CidrMatch;

#[async_trait]
impl HostFunction for CidrMatch {
    async fn call(&self, args: Vec<Value>) -> Result<Value> {
        let [ip, cidr] = args.as_slice() else {
            bail!("`cidr_match` expects 2 arguments, got {}", args.len());
        };
        let (s_ip, s_cidr) = (ip.as_str()?, cidr.as_str()?);
        let Ok(ip) = s_ip.parse::<IpAddr>() else {
            warn!("can not parse ip: {}", s_ip);
            return Ok(false.into());
        };
        let Ok(cidr) = s_cidr.parse::<AnyIpCidr>() else {
            warn!("can not parse cidr: {}", s_cidr);
            return Ok(false.into());
        };
        Ok(cidr.contains(&ip).into())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    use super::*;

    fn props() -> Arc<ContextProps> {
        Arc::new(ContextProps {
            listener: "http".to_string(),
            source: "192.168.1.23:51234".parse().unwrap(),
            target: TargetAddress::DomainPort("example.com".to_string(), 443),
            ..Default::default()
        })
    }

    async fn eval(src: &str) -> Value {
        let prog = compile_script(src).unwrap_or_else(|e| panic!("{src}: {e}"));
        prog.eval(&script_globals(props()))
            .await
            .unwrap_or_else(|e| panic!("{src}: {e}"))
    }

    #[tokio::test]
    async fn request_fields() {
        assert_eq!(eval("request.listener").await, "http".into());
        assert_eq!(eval("request.connector").await, "".into());
        assert_eq!(eval("request.target").await, "example.com:443".into());
        assert_eq!(eval("request.target.host").await, "example.com".into());
        assert_eq!(eval("request.target.type").await, "domain".into());
        assert_eq!(eval("request.source.host").await, "192.168.1.23".into());
        assert_eq!(eval("request.source.type").await, "ipv4".into());
        assert_eq!(eval("request.source").await, "192.168.1.23:51234".into());
    }

    #[tokio::test]
    async fn port_is_an_integer() {
        let prog = compile_script("request.target.port").unwrap();
        assert_eq!(prog.output_type(), &Type::Integer);
        assert_eq!(eval("request.target.port").await, 443.into());
        assert_eq!(eval("request.source.port > 1024").await, true.into());
    }

    #[tokio::test]
    async fn cidr_match() {
        assert_eq!(
            eval(r#"cidr_match(request.source.host, "192.168.0.0/16")"#).await,
            true.into()
        );
        assert_eq!(
            eval(r#"cidr_match(request.source.host, "10.0.0.0/8")"#).await,
            false.into()
        );
        assert_eq!(
            eval(r#"cidr_match("nope", "10.0.0.0/8")"#).await,
            false.into()
        );
        assert!(compile_script("cidr_match(1, \"10.0.0.0/8\")").is_err());
    }

    #[test]
    fn unknown_names_are_compile_errors() {
        let e = compile_script("request.nope").unwrap_err();
        assert!(e.message().contains("has no field `nope`"), "{e}");
        let e = compile_script("requests.listener").unwrap_err();
        assert!(e.message().contains("is undefined"), "{e}");
    }

    fn hash_of(v: &Value) -> u64 {
        let mut h = DefaultHasher::new();
        v.hash(&mut h);
        h.finish()
    }

    /// A value object that went through an `if`/array join with its value
    /// type is still returned as its value.
    #[tokio::test]
    async fn joined_objects_are_returned_as_values() {
        // access-log format
        let log = compile_script(r#"`dst=${if true then request.target else ""}`"#).unwrap();
        assert_eq!(log.output_type(), &Type::String);
        let v = log.eval(&script_globals(props())).await.unwrap();
        assert_eq!(v, "dst=example.com:443".into());
        let log = compile_script(r#"if true then request.target else """#).unwrap();
        assert_eq!(log.output_type(), &Type::String);
        let v = log.eval(&script_globals(props())).await.unwrap();
        assert_eq!(String::try_from(v).unwrap(), "example.com:443");
        // hashBy: hashes like `request.target` used directly
        let joined = eval(r#"if request.listener == "http" then request.target else """#).await;
        let direct = eval("request.target").await;
        assert_eq!(joined, Value::from("example.com:443"));
        assert_eq!(hash_of(&joined), hash_of(&direct));
        let arr = eval(r#"[if true then request.target else "", "x"]"#).await;
        assert_eq!(
            arr,
            Value::array(vec!["example.com:443".into(), "x".into()])
        );
        let tup = eval(r#"(1, if true then request.source else "")"#).await;
        assert_eq!(
            tup,
            Value::tuple(vec![1.into(), "192.168.1.23:51234".into()])
        );
        // comparisons and builtins see the value as well
        assert_eq!(
            eval(r#"[if true then request.target else ""] == ["example.com:443"]"#).await,
            true.into()
        );
        assert_eq!(
            eval(r#""example.com:443" _: [if true then request.target else ""]"#).await,
            true.into()
        );
        assert_eq!(
            eval(r#"join([if true then request.target else ""], ",")"#).await,
            "example.com:443".into()
        );
        assert_eq!(
            eval(r#"to_string([if true then request.target else ""])"#).await,
            r#"["example.com:443"]"#.into()
        );
    }

    /// A host function called through an `any` value with the wrong
    /// arguments is an evaluation error, not a panic.
    #[tokio::test]
    async fn dynamic_host_calls_are_checked() {
        let prog =
            compile_script("let yes(f) = true in find([cidr_match], yes)() == true").unwrap();
        assert_eq!(prog.output_type(), &Type::Boolean);
        let e = prog.eval(&script_globals(props())).await.unwrap_err();
        assert!(e.to_string().contains("expects 2 arguments, got 0"), "{e}");
        let prog =
            compile_script("let yes(f) = true in find([cidr_match], yes)(1, 2) == true").unwrap();
        let e = prog.eval(&script_globals(props())).await.unwrap_err();
        assert!(e.to_string().contains("argument 1 of `cidr_match`"), "{e}");
        // the implementation itself does not index blindly
        assert!(CidrMatch.call(vec![]).await.is_err());
        assert!(CidrMatch.call(vec![1.into(), 2.into()]).await.is_err());
    }

    /// Array builtins keep object element types, so callbacks and results
    /// can read fields.
    #[tokio::test]
    async fn array_builtins_keep_object_elements() {
        for (src, want) in [
            (
                "let port(x) = x.port in map([request.target], port)",
                Value::array(vec![443.into()]),
            ),
            (
                "let p(x) = x.port == 443 in filter([request.target], p)[0].host",
                "example.com".into(),
            ),
            ("array_slice([request.target], 0, 1)[0].port", 443.into()),
            (
                "let p(x) = x.port == 443 in find([request.target, request.source], p) == request.target",
                true.into(),
            ),
            (
                "let s(acc, x) = acc + x.port in reduce([request.target, request.source], 0, s)",
                (443 + 51234).into(),
            ),
            (
                "let s(acc, x) = acc in reduce([1], request.target, s).port",
                443.into(),
            ),
            (
                "let h(x) = x.host in map(filter([request.target], (let t(x) = true in t)), h)",
                Value::array(vec!["example.com".into()]),
            ),
        ] {
            assert_eq!(eval(src).await, want, "{src}");
        }
    }

    #[tokio::test]
    async fn access_log_template_interpolates_scalars_and_objects() {
        let src = "`src=${request.source} dst=${request.target} port=${request.target.port} \
                   tls=${request.target.port == 443} listener=${request.listener}`";
        let prog = compile_script(src).unwrap_or_else(|e| panic!("{src}: {e}"));
        assert_eq!(prog.output_type(), &Type::String);
        assert_eq!(
            eval(src).await,
            "src=192.168.1.23:51234 dst=example.com:443 port=443 tls=true listener=http".into()
        );
        // The source port and a default (empty) request work too.
        assert_eq!(
            eval("`${request.source.host}:${request.source.port}`").await,
            "192.168.1.23:51234".into()
        );
        let v = prog
            .eval(&script_globals(Default::default()))
            .await
            .unwrap();
        assert!(matches!(v, Value::String(_)), "{v:?}");
    }

    #[test]
    fn access_log_template_rejects_values_without_text() {
        for (src, want) in [
            (
                "`${request}`",
                "cannot interpolate request into a template: the object has no value",
            ),
            (
                "`${[request.target.host]}`",
                "cannot interpolate [string] into a template; use join(...) or to_string(...)",
            ),
            (
                "`${cidr_match}`",
                "cannot interpolate fn(string, string) -> boolean",
            ),
        ] {
            let e = compile_script(src).unwrap_err();
            assert!(e.message().contains(want), "{src}: {e}");
        }
    }

    /// The access-log examples of MILU_LANG_GUIDE.md §3.2.
    #[tokio::test]
    async fn guide_access_log_examples() {
        let via = "let via = if request.connector != \"\" then ` via ${request.connector}` else \"\" in \
                   `${request.source.host} -> ${request.target.host}:${request.target.port} \
                   tls=${request.target.port == 443}${via}`";
        assert_eq!(
            eval(via).await,
            "192.168.1.23 -> example.com:443 tls=true".into()
        );
        let parts = r#"strcat(["Source: ", request.source, ", Target: ", request.target, ", TargetType: ", request.target.type])"#;
        assert_eq!(
            eval(parts).await,
            "Source: 192.168.1.23:51234, Target: example.com:443, TargetType: domain".into()
        );
    }

    fn props_with(extra: &[(&str, &str)], detail: Option<&str>) -> Arc<ContextProps> {
        let mut p = (*props()).clone();
        for (k, v) in extra {
            p.extra.insert((*k).to_owned(), (*v).to_owned());
        }
        p.connector = Some("low".to_owned());
        p.connector_detail = detail.map(str::to_owned);
        Arc::new(p)
    }

    async fn eval_with(src: &str, p: Arc<ContextProps>) -> Value {
        let prog = compile_script(src).unwrap_or_else(|e| panic!("{src}: {e}"));
        prog.eval(&script_globals(p))
            .await
            .unwrap_or_else(|e| panic!("{src}: {e}"))
    }

    #[tokio::test]
    async fn extra_reads_request_extras() {
        let src = r#"match extra(request, "user") with | Some(u) -> `hello ${u}` | None -> "anonymous" end"#;
        assert_eq!(
            eval_with(src, props_with(&[("user", "alice")], None)).await,
            "hello alice".into()
        );
        assert_eq!(eval_with(src, props()).await, "anonymous".into());
        // other keys do not leak into `user`
        assert_eq!(
            eval_with(src, props_with(&[("other", "x")], None)).await,
            "anonymous".into()
        );
        let prog = compile_script(r#"extra(request, "user")"#).unwrap();
        assert_eq!(prog.output_type(), &Type::option_of(Type::String));
        // wrong argument types are compile errors
        assert!(compile_script(r#"extra("user", "user")"#).is_err());
        assert!(compile_script(r#"extra(request, 1)"#).is_err());
        assert!(compile_script(r#"extra(request)"#).is_err());
    }

    #[tokio::test]
    async fn env_reads_environment_variables() {
        // SAFETY: variables only this test uses
        unsafe { std::env::set_var("REDPROXY_TEST_SCRIPT_ENV", "from-env") };
        unsafe { std::env::remove_var("REDPROXY_TEST_SCRIPT_ENV_MISSING") };
        assert_eq!(
            eval(
                r#"match env("REDPROXY_TEST_SCRIPT_ENV") with | Some(v) -> v | None -> "unset" end"#
            )
            .await,
            "from-env".into()
        );
        assert_eq!(
            eval(
                r#"match env("REDPROXY_TEST_SCRIPT_ENV_MISSING") with | Some(v) -> v | None -> "unset" end"#
            )
            .await,
            "unset".into()
        );
        let prog = compile_script(r#"env("X")"#).unwrap();
        assert_eq!(prog.output_type(), &Type::option_of(Type::String));
        assert!(compile_script("env(1)").is_err());
    }

    #[tokio::test]
    async fn extra_and_env_are_available_in_every_script_kind() {
        // filter / access log / hashBy all compile against the base env
        let p = props_with(&[("user", "bob")], None);
        let filter =
            r#"match extra(request, "user") with | Some(u) -> u == "bob" | None -> false end"#;
        assert_eq!(eval_with(filter, p.clone()).await, true.into());
        let log = r#"`user=${match extra(request, "user") with | Some(u) -> u | None -> "-" end}`"#;
        assert_eq!(eval_with(log, p).await, "user=bob".into());
    }

    #[tokio::test]
    async fn connector_detail_defaults_to_empty() {
        assert_eq!(eval("request.connector_detail").await, "".into());
        let p = props_with(&[], Some("socks://10.0.0.5:1080"));
        assert_eq!(
            eval_with("request.connector_detail", p.clone()).await,
            "socks://10.0.0.5:1080".into()
        );
        assert_eq!(
            eval_with("request.connector", p.clone()).await,
            "low".into()
        );
        assert_eq!(
            eval_with("`${request.connector} -> ${request.connector_detail}`", p).await,
            "low -> socks://10.0.0.5:1080".into()
        );
    }

    #[test]
    fn request_adaptor_names_its_type_and_downcasts() {
        let a = ContextAdaptor { req: props() };
        assert_eq!(HostObject::type_name(&a), Some("request"));
        assert!(
            a.as_any()
                .unwrap()
                .downcast_ref::<ContextAdaptor>()
                .is_some()
        );
    }

    #[test]
    fn routing_env_adds_the_connector_enum_to_the_base_env() {
        // only the routing env knows `Connector`
        assert!(compile_script("Connector::Deny").is_err());
        let p = compile_routing_script("Connector::Deny").unwrap();
        assert_eq!(
            p.output_type(),
            &Type::Enum(crate::connectors::script_schema::connector_enum())
        );
        // and still has the base declarations
        assert!(compile_routing_script(
            r#"match extra(request, "u") with | Some(_) -> Connector::Deny | None -> Connector::Static("x") end"#
        )
        .is_ok());
    }

    #[test]
    fn derive_schema_checks_types_and_literals() {
        for (src, want) in [
            (r#"Connector::Derive({ base: "t", port: "x" })"#, "port"),
            (r#"Connector::Derive({ base: "t", nope: 1 })"#, "nope"),
            (r#"Connector::Derive({ port: 1 })"#, "base"),
            (
                r#"Connector::Derive({ base: request.listener })"#,
                "string literal",
            ),
            (r#"Connector::Static(request.listener)"#, "string literal"),
            (
                r#"Connector::Derive({ base: "t", tag: request.listener })"#,
                "string literal",
            ),
        ] {
            let e = compile_routing_script(src).unwrap_err();
            assert!(e.message().contains(want), "{src}: {e}");
        }
        compile_routing_script(
            r#"Connector::Derive({ base: "t", server: "h", port: 1, bind: "1.2.3.4",
                overrideBindAddress: "1.2.3.5", fwmark: 1, keepalive: true,
                auth: { username: "u", password: "p" }, username: "u", password: "p",
                forceConnect: false, version: 5, fingerprint: "f", tag: "x" })"#,
        )
        .unwrap();
    }
}
