use super::*;

fn ip(s: &str) -> IpAddr {
    s.parse().expect("test address")
}

#[test]
fn always_refused_even_on_private_networks() {
    for a in [
        "169.254.169.254",
        "169.254.1.1",
        "0.0.0.0",
        "0.1.2.3",
        "240.0.0.1",
        "255.255.255.255",
        "224.0.0.1",
        "::",
        "fe80::1",
        "ff02::1",
        "fd00:ec2::254",
        "::ffff:169.254.169.254",
        "64:ff9b::a9fe:a9fe",
        // Transition and deprecated ranges, whatever they embed.
        "2002:a9fe:a9fe::1",
        "2002:808:808::1",
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",
        "::a9fe:a9fe",
        "::808:808",
        "::ffff:0:a9fe:a9fe",
        "64:ff9b:1::a9fe:a9fe",
        "fec0::1",
        "feff::1",
    ] {
        assert!(check_addr(ip(a), true).is_err(), "{a} must always be refused");
    }
}

#[test]
fn private_ranges_need_the_flag() {
    for a in [
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "127.0.0.1",
        "100.64.0.1",
        "::1",
        "fd12::1",
        "::ffff:10.0.0.1",
        "64:ff9b::7f00:1",
    ] {
        assert!(check_addr(ip(a), false).is_err(), "{a} refused without the flag");
        assert!(check_addr(ip(a), true).is_ok(), "{a} allowed with the flag");
    }
    for a in [
        "8.8.8.8",
        "2606:4700::1111",
        "2001:4860:4860::8888",
        "64:ff9b::808:808",
    ] {
        assert!(check_addr(ip(a), false).is_ok(), "{a} is public");
    }
}

#[tokio::test]
async fn the_resolver_applies_the_policy_to_resolved_addresses() {
    use reqwest::dns::Resolve;
    let name = |s: &str| s.parse::<reqwest::dns::Name>().expect("name");
    let pinned = |allow_private, private_only| Pinned {
        reach: Reach {
            allow_private,
            private_only,
        },
    };
    let refused = pinned(false, false).resolve(name("localhost")).await;
    assert!(refused.is_err(), "localhost resolves to loopback");
    let allowed = pinned(true, false)
        .resolve(name("localhost"))
        .await
        .expect("allowed with the flag");
    assert!(allowed.into_iter().all(|a| a.ip().is_loopback()));
    let exempt = pinned(true, true).resolve(name("localhost")).await;
    assert!(exempt.is_ok(), "an exempt client still reaches a private name");
}

#[test]
fn an_exempt_client_refuses_public_addresses() {
    let addr = |s: &str| SocketAddr::new(ip(s), 443);
    let exempt = Reach {
        allow_private: true,
        private_only: true,
    };
    assert!(exempt.check_all(&[addr("127.0.0.1"), addr("10.0.0.2")]).is_ok());
    assert!(exempt.check_all(&[addr("8.8.8.8")]).is_err(), "public");
    assert!(
        exempt.check_all(&[addr("10.0.0.2"), addr("8.8.8.8")]).is_err(),
        "mixed answer"
    );
    assert!(exempt.check_all(&[]).is_err(), "empty answer");
    let paid = Reach {
        allow_private: true,
        private_only: false,
    };
    assert!(
        paid.check_all(&[addr("8.8.8.8")]).is_ok(),
        "a priced client may reach public"
    );
}

#[tokio::test]
async fn only_private_literals_and_names_are_private_only() {
    for url in [
        "http://127.0.0.1:11434/v1",
        "http://10.1.2.3/v1",
        "http://[::1]:8080/",
        "http://localhost:9/v1",
    ] {
        assert!(private_only(url).await, "{url}");
    }
    for url in [
        "http://8.8.8.8:1/v1",
        "http://[2606:4700::1111]/",
        "http://169.254.169.254/",
        "http://mw-catalog-test.invalid/v1",
        "not a url",
    ] {
        assert!(!private_only(url).await, "{url}");
    }
}

#[test]
fn urls_need_https_and_a_permitted_literal() {
    assert!(check_url("https://api.example.com/v1", false, false).is_ok());
    assert!(check_url("http://api.example.com/v1", false, false).is_err());
    assert!(check_url("http://127.0.0.1:11434/v1", true, false).is_ok());
    assert!(check_url("https://127.0.0.1/v1", false, false).is_err());
    assert!(check_url("https://[::1]/v1", false, false).is_err());
    assert!(check_url("https://169.254.169.254/latest", true, false).is_err());
    assert!(check_url("https://[fd00:ec2::254]/", true, false).is_err());
    assert!(check_url("https://user:pw@api.example.com/", false, false).is_err());
    assert!(check_url("https://api.example.com/v1?x=1", false, false).is_err());
    assert!(check_url("ftp://api.example.com/", true, false).is_err());
}

#[test]
fn redis_urls_follow_the_same_rules() {
    assert!(check_redis_url("rediss://cache.example.com:6380", false, true).is_ok());
    assert!(check_redis_url("redis://10.0.0.5:6379", true, false).is_ok());
    assert!(
        check_redis_url("redis://127.0.0.1:6379", true, true).is_ok(),
        "loopback literal"
    );
    for bad in [
        "redis://10.0.0.5:6379/2",
        "rediss://user:pw@cache.example.com",
        "rediss://169.254.169.254:6379",
        "https://cache.example.com",
    ] {
        assert!(check_redis_url(bad, true, false).is_err(), "{bad}");
    }
    assert!(check_redis_url("redis://cache.example.com:6379", false, false).is_err());
    assert!(
        check_redis_url("redis://cache.internal:6379", true, true).is_err(),
        "AUTH needs TLS"
    );
    // Not loopback literals as written: the adapter would resolve them as names.
    for odd in [
        "redis://127.0.0.1.:6379",
        "redis://0x7f.1:6379",
        "redis://2130706433:6379",
    ] {
        assert!(check_redis_url(odd, true, true).is_err(), "{odd}");
    }
}

#[test]
fn a_credential_needs_https_except_to_a_loopback_literal() {
    assert!(check_url("https://llm.example.com/v1", false, true).is_ok());
    assert!(check_url("https://10.0.0.5/v1", true, true).is_ok());
    for refused in [
        "http://10.0.0.5/v1",
        "http://llm.internal/v1",
        "http://localhost:11434/v1",
    ] {
        assert!(check_url(refused, true, true).is_err(), "{refused}");
    }
    assert!(check_url("http://127.0.0.1:11434/v1", true, true).is_ok());
    assert!(check_url("http://[::1]:8080/v1", true, true).is_ok());
}
