//! What Milu scripts (rule filters, access-log formats, load-balancer hash
//! keys) can see of a request.
//!
//! Scripts are compiled once against [`script_env`] and evaluated per
//! request with the globals from [`script_globals`].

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

static ENV: LazyLock<Env> = LazyLock::new(|| {
    // `request.source` and `request.target`: usable as their `host:port`
    // string, with fields.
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
    Env::new()
        .with_global("request", Type::object(request))
        .with_function(
            "cidr_match",
            vec![Type::String, Type::String],
            Type::Boolean,
            CidrMatch,
        )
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
            "target" => Value::object(self.req.target.clone()),
            "source" => Value::object(SocketAddress(self.req.source)),
            "feature" => self.req.request_feature.to_string().into(),
            _ => bail!("property undefined: {}", name),
        })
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

/// `cidr_match(ip, cidr)`: whether `ip` is in `cidr`; `false` (with a
/// warning) if either does not parse.
struct CidrMatch;

#[async_trait]
impl HostFunction for CidrMatch {
    async fn call(&self, args: Vec<Value>) -> Result<Value> {
        let (s_ip, s_cidr) = (args[0].as_str()?, args[1].as_str()?);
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
}
