use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};

pub mod auth;
pub mod connection_pool;
pub mod dns;
pub mod fragment;
pub mod frames;
pub mod http;
pub mod http_proxy;
pub mod socket_ops;
pub mod socks;
pub mod tls;
pub mod udp;

#[cfg(test)]
mod rfc9298_tests;

#[cfg(feature = "quic")]
pub mod quic;

#[cfg(windows)]
pub mod windows;

#[cfg(target_os = "linux")]
pub mod splice;

// map v6 socket addr into v4 if possible
pub fn try_map_v4_addr(addr: SocketAddr) -> SocketAddr {
    if let SocketAddr::V6(v6) = addr {
        if let Some(v4a) = v6.ip().to_ipv4() {
            SocketAddr::V4(SocketAddrV4::new(v4a, v6.port()))
        } else {
            addr
        }
    } else {
        addr
    }
}

pub fn into_unspecified(source: SocketAddr) -> SocketAddr {
    if source.is_ipv4() {
        SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0)
    } else {
        SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0)
    }
}

/// Parse a duration such as `500ms`, `30s`, `5m`, `1h`, or a plain number of seconds
pub fn parse_duration(text: &str) -> anyhow::Result<std::time::Duration> {
    let text = text.trim();
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let number: u64 = number
        .parse()
        .map_err(|_| anyhow::anyhow!("expected a number followed by ms, s, m or h"))?;
    let duration = match unit.trim() {
        "ms" => std::time::Duration::from_millis(number),
        "" | "s" => std::time::Duration::from_secs(number),
        "m" => std::time::Duration::from_secs(number * 60),
        "h" => std::time::Duration::from_secs(number * 3600),
        other => anyhow::bail!("unknown unit '{}'; use ms, s, m or h", other),
    };
    Ok(duration)
}
