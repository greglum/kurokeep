//! Egress policy for connection endpoints. A connection URL must be https unless the operator
//! set `allow_private_network`, and a connection that sends a credential must use https whatever
//! the flag, except to a loopback IP literal, where the credential never crosses a network. Link-local (which holds the cloud metadata service), unspecified,
//! multicast and broadcast addresses are always refused; private, loopback and shared ranges are
//! refused unless `allow_private_network` is set. IPv6 transition ranges (6to4, Teredo,
//! IPv4-compatible, SIIT, local-use NAT64) and site-local are always refused; IPv4-mapped and
//! well-known NAT64 addresses are checked as the IPv4 address they carry.
//!
//! Hostnames are checked when a connection is opened, not when it is saved: the HTTP client
//! resolves through [`Pinned`], which checks every resolved address and hands only those
//! addresses to the connector. The checked address is the one connected to, so a DNS answer
//! that changes between check and connect (rebinding) cannot reach a refused address. An IP
//! literal skips resolution, so [`check_url`] checks literals itself. A call admitted under the
//! pricing exemption resolves with [`Reach::private_only`], so a name that starts answering with
//! a public address between admission and connect is refused at connect too.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use url::{Host, Url};

/// Why an address or URL was refused. Fixed text: safe to log and to show an operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused(pub &'static str);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Refused {}

/// AWS instance metadata over IPv6. Inside fc00::/7, but refused even on private networks.
const IMDS_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

pub fn check_addr(ip: IpAddr, allow_private: bool) -> Result<(), Refused> {
    match ip.to_canonical() {
        IpAddr::V4(v4) => check_v4(v4, allow_private),
        IpAddr::V6(v6) => check_v6(v6, allow_private),
    }
}

fn check_v4(ip: Ipv4Addr, allow_private: bool) -> Result<(), Refused> {
    let [a, b, ..] = ip.octets();
    if a == 0 || ip.is_link_local() || ip.is_multicast() || a >= 240 {
        return Err(Refused("address is link-local, unspecified or reserved"));
    }
    let shared = a == 100 && (64..128).contains(&b);
    if !allow_private && (ip.is_private() || ip.is_loopback() || shared) {
        return Err(Refused("address is private or loopback"));
    }
    Ok(())
}

fn check_v6(ip: Ipv6Addr, allow_private: bool) -> Result<(), Refused> {
    if ip.is_unspecified() || ip.is_unicast_link_local() || ip.is_multicast() || ip == IMDS_V6 {
        return Err(Refused("address is link-local, unspecified or reserved"));
    }
    let s = ip.segments();
    // Transition and deprecated ranges that tunnel or translate to an address this check would
    // not see: refused outright rather than decoded.
    let transition = s[0] == 0x2002 // 6to4, 2002::/16
        || (s[0] == 0x2001 && s[1] == 0) // Teredo, 2001::/32
        || (s[..6] == [0; 6] && !ip.is_loopback()) // IPv4-compatible, ::/96
        || s[..6] == [0, 0, 0, 0, 0xffff, 0] // SIIT IPv4-translated, ::ffff:0:0:0/96
        || s[..3] == [0x64, 0xff9b, 1] // local-use NAT64, 64:ff9b:1::/48
        || s[0] & 0xffc0 == 0xfec0; // site-local, fec0::/10
    if transition {
        return Err(Refused("address is a transition or deprecated IPv6 range"));
    }
    // NAT64 (64:ff9b::/96) carries an IPv4 address that the gateway connects to.
    if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        let [a, b, c, d] = ip.octets()[12..] else {
            return Err(Refused("address is malformed"));
        };
        return check_v4(Ipv4Addr::new(a, b, c, d), allow_private);
    }
    if !allow_private && (ip.is_loopback() || ip.is_unique_local()) {
        return Err(Refused("address is private or loopback"));
    }
    Ok(())
}

/// Check a connection base URL as saved and again at admission: scheme, no credentials, query
/// or fragment, and any IP literal host. `credential`: the connection sends a key, so plain
/// http is refused unless the host is a loopback IP literal. Hostnames are checked again at
/// connect time by [`Pinned`].
pub fn check_url(raw: &str, allow_private: bool, credential: bool) -> Result<Url, Refused> {
    let url = Url::parse(raw).map_err(|_| Refused("base_url must be an absolute URL"))?;
    check_parsed(url, allow_private, credential)
}

/// [`check_url`] for a Redis endpoint: `rediss://host[:port]` stands for https and
/// `redis://host[:port]` for http, under the same rules; no path, database number or user.
/// Hostnames are checked at connect time by the Redis adapter, which resolves through
/// [`Reach::check_all`] and connects only to a checked address.
pub fn check_redis_url(raw: &str, allow_private: bool, credential: bool) -> Result<Url, Refused> {
    let url = Url::parse(raw).map_err(|_| Refused("base_url must be an absolute URL"))?;
    let scheme = match url.scheme() {
        "rediss" => "https",
        "redis" => "http",
        _ => return Err(Refused("a redis base_url is redis:// or rediss://")),
    };
    if !matches!(url.path(), "" | "/") {
        return Err(Refused("a redis base_url has no path or database number"));
    }
    // `url` parses the host of a non-special scheme such as `redis://` as an opaque domain, even
    // `127.0.0.1` or `169.254.169.254`. Moving the host into an `http` URL parses IP literals as
    // addresses, so `check_parsed` checks them; do not check `url`'s host directly.
    let mut as_http =
        Url::parse("http://placeholder/").map_err(|_| Refused("base_url must be an absolute URL"))?;
    as_http
        .set_scheme(scheme)
        .and_then(|()| as_http.set_host(url.host_str()).map_err(|_| ()))
        .map_err(|()| Refused("base_url needs a host"))?;
    let _ = as_http.set_username(url.username());
    let _ = as_http.set_password(url.password());
    as_http.set_query(url.query());
    as_http.set_fragment(url.fragment());
    // The adapter connects to `url`'s host as written. A host the `http` parser reads as an IP
    // literal but that is not written in that literal's own form (`127.0.0.1.`, `0x7f.1`,
    // `2130706433`) would pass the checks as that address, then go to the resolver as a name;
    // refuse it.
    if matches!(as_http.host(), Some(Host::Ipv4(_) | Host::Ipv6(_))) && as_http.host_str() != url.host_str() {
        return Err(Refused(
            "a redis base_url IP address must be written as a plain literal (no trailing dot or other form)",
        ));
    }
    check_parsed(as_http, allow_private, credential)?;
    Ok(url)
}

/// Whether `url`'s host is a loopback IP literal (`127.0.0.0/8`, `::1`).
pub fn is_loopback_literal(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.to_canonical().is_loopback(),
        _ => false,
    }
}

fn check_parsed(url: Url, allow_private: bool, credential: bool) -> Result<Url, Refused> {
    let loopback = is_loopback_literal(&url);
    match url.scheme() {
        "https" => {}
        "http" if credential && !loopback => {
            return Err(Refused(
                "base_url must use https when the connection sends a credential (loopback IP literals excepted)",
            ));
        }
        "http" if allow_private => {}
        "http" => {
            return Err(Refused(
                "base_url must use https unless allow_private_network is set",
            ));
        }
        _ => return Err(Refused("base_url must be http or https")),
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(Refused("base_url must not contain credentials"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(Refused("base_url must not have a query or fragment"));
    }
    match url.host() {
        Some(Host::Ipv4(ip)) => check_addr(IpAddr::V4(ip), allow_private)?,
        Some(Host::Ipv6(ip)) => check_addr(IpAddr::V6(ip), allow_private)?,
        Some(Host::Domain(d)) if !d.is_empty() => {}
        _ => return Err(Refused("base_url needs a host")),
    }
    Ok(url)
}

/// An address the policy allows only with `allow_private_network`: private, loopback or shared.
pub fn is_private(ip: IpAddr) -> bool {
    check_addr(ip, false).is_err() && check_addr(ip, true).is_ok()
}

/// How long [`private_only`] waits for DNS. It runs inside the transactions that save a
/// resource or connection; paid admission runs it before its transaction opens.
const LOOKUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Whether `raw`'s host is a private IP literal or a name that resolves, now, only to private
/// addresses. Any public address, an unparsable URL, a DNS failure or a lookup slower than
/// [`LOOKUP_TIMEOUT`] is `false`: the answer fails closed.
pub async fn private_only(raw: &str) -> bool {
    let Ok(url) = Url::parse(raw) else {
        return false;
    };
    let host = match url.host() {
        Some(Host::Ipv4(ip)) => return is_private(IpAddr::V4(ip)),
        Some(Host::Ipv6(ip)) => return is_private(IpAddr::V6(ip)),
        Some(Host::Domain(d)) if !d.is_empty() => d.to_owned(),
        _ => return false,
    };
    let lookup = tokio::net::lookup_host((host.as_str(), 0));
    match tokio::time::timeout(LOOKUP_TIMEOUT, lookup).await {
        Ok(Ok(addrs)) => {
            let addrs: Vec<SocketAddr> = addrs.collect();
            !addrs.is_empty() && addrs.iter().all(|a| is_private(a.ip()))
        }
        _ => false,
    }
}

/// What one client may connect to. Part of the wire, so clients with different reach are never
/// shared from the cache.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Reach {
    /// The connection's `allow_private_network`.
    pub allow_private: bool,
    /// Every address must be private: the call was admitted under the pricing exemption, which
    /// holds only while the endpoint reaches private addresses alone.
    pub private_only: bool,
}

impl Reach {
    /// Check every resolved address. Any refusal refuses the whole answer.
    pub fn check_all(self, addrs: &[SocketAddr]) -> Result<(), Refused> {
        if addrs.is_empty() {
            return Err(Refused("name resolved to no addresses"));
        }
        for a in addrs {
            check_addr(a.ip(), self.allow_private)?;
            if self.private_only && !is_private(a.ip()) {
                return Err(Refused("an exempt connection reached a public address"));
            }
        }
        Ok(())
    }
}

/// DNS resolver that refuses the whole answer when any resolved address breaks the policy.
/// A mixed public and private answer is the shape of a rebinding attempt, so it fails closed.
pub struct Pinned {
    pub reach: Reach,
}

impl reqwest::dns::Resolve for Pinned {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        let reach = self.reach;
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|_| Box::new(Refused("name did not resolve")))?
                .collect();
            reach.check_all(&addrs).map_err(Box::new)?;
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

#[cfg(test)]
mod tests;
