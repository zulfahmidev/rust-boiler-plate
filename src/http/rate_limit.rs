//! Limits on the endpoints that accept credentials. Counters live in memory, so each instance
//! enforces its own limit.

use std::{
    hash::Hash,
    net::{IpAddr, Ipv6Addr, SocketAddr},
};

use anyhow::anyhow;
use axum::{
    extract::{ConnectInfo, Request, State},
    http::HeaderMap,
    middleware::Next,
    response::Response,
};
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter, clock::Clock};
use uuid::Uuid;

use crate::{config::RateLimitConfig, error::AppError, state::AppState};

pub struct AuthLimiter {
    by_ip: DefaultKeyedRateLimiter<IpAddr>,
    by_email: DefaultKeyedRateLimiter<String>,
    by_user: DefaultKeyedRateLimiter<Uuid>,
}

impl AuthLimiter {
    pub fn new(config: &RateLimitConfig) -> Self {
        let quota = Quota::per_minute(config.per_minute);
        Self {
            by_ip: RateLimiter::keyed(quota),
            by_email: RateLimiter::keyed(quota),
            by_user: RateLimiter::keyed(quota),
        }
    }

    pub fn check_ip(&self, ip: IpAddr) -> Result<(), AppError> {
        check(&self.by_ip, &bucket(ip))
    }

    /// Slows down attacks on one account that are spread over many addresses.
    pub fn check_email(&self, email: &str) -> Result<(), AppError> {
        check(&self.by_email, &email.to_owned())
    }

    /// For signed-in callers who submit a password, which costs a hash and allows guessing.
    pub fn check_user(&self, user_id: Uuid) -> Result<(), AppError> {
        check(&self.by_user, &user_id)
    }

    /// Frees entries that are back at full quota; otherwise memory grows with every new key.
    pub fn evict_stale(&self) {
        self.by_ip.retain_recent();
        self.by_ip.shrink_to_fit();
        self.by_email.retain_recent();
        self.by_email.shrink_to_fit();
        self.by_user.retain_recent();
        self.by_user.shrink_to_fit();
    }
}

fn check<K: Hash + Eq + Clone>(
    limiter: &DefaultKeyedRateLimiter<K>,
    key: &K,
) -> Result<(), AppError> {
    limiter.check_key(key).map_err(|rejected| {
        let wait = rejected.wait_time_from(limiter.clock().now());
        AppError::RateLimited {
            retry_after_secs: wait.as_secs() + 1,
        }
    })
}

/// An IPv6 client usually controls a whole /64, so it counts as one address.
fn bucket(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 64)).into(),
        v4 => v4,
    }
}

/// Each proxy appends the address it saw, so only entries counted from the right can be trusted;
/// everything further left was supplied by the client.
pub fn client_ip(peer: IpAddr, headers: &HeaderMap, config: &RateLimitConfig) -> IpAddr {
    if !config.trust_proxy_headers {
        return peer;
    }
    let entries: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .collect();
    entries
        .iter()
        .rev()
        .nth(config.trusted_proxy_hops - 1)
        .and_then(|entry| entry.trim().parse().ok())
        .unwrap_or(peer)
}

/// Runs before the body is read, so rejected requests stay cheap.
pub async fn limit_by_ip(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, AppError> {
    let ConnectInfo(peer) = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .ok_or_else(|| anyhow!("the server must provide connection info"))?;
    state.auth_limiter.check_ip(client_ip(
        peer.ip(),
        request.headers(),
        &state.config.rate_limit,
    ))?;
    Ok(next.run(request).await)
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use super::*;

    const PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1));

    fn ip(forwarded: &[&str], trust: bool, hops: usize) -> String {
        let config = RateLimitConfig {
            per_minute: NonZeroU32::MIN,
            trust_proxy_headers: trust,
            trusted_proxy_hops: hops,
        };
        let mut headers = HeaderMap::new();
        for value in forwarded {
            headers.append("x-forwarded-for", value.parse().unwrap());
        }
        client_ip(PEER, &headers, &config).to_string()
    }

    #[test]
    fn forwarded_header_needs_trust() {
        assert_eq!(ip(&["1.1.1.1"], false, 1), "10.0.0.1");
        assert_eq!(ip(&["1.1.1.1"], true, 1), "1.1.1.1");
    }

    #[test]
    fn hop_count_selects_from_right() {
        assert_eq!(ip(&["6.6.6.6, 1.1.1.1", "2.2.2.2"], true, 1), "2.2.2.2");
        assert_eq!(ip(&["6.6.6.6, 1.1.1.1", "2.2.2.2"], true, 2), "1.1.1.1");
    }

    #[test]
    fn missing_or_invalid_entries_fall_back_to_peer() {
        assert_eq!(ip(&[], true, 1), "10.0.0.1");
        assert_eq!(ip(&["unknown"], true, 1), "10.0.0.1");
        assert_eq!(ip(&["1.1.1.1"], true, 2), "10.0.0.1");
    }

    #[test]
    fn ipv6_same_64_shares_limit() {
        let config = RateLimitConfig {
            per_minute: NonZeroU32::MIN,
            trust_proxy_headers: false,
            trusted_proxy_hops: 1,
        };
        let limiter = AuthLimiter::new(&config);
        assert!(limiter.check_ip("2001:db8:0:1::1".parse().unwrap()).is_ok());
        assert!(
            limiter
                .check_ip("2001:db8:0:1:ffff::2".parse().unwrap())
                .is_err()
        );
        assert!(limiter.check_ip("2001:db8:0:2::1".parse().unwrap()).is_ok());
        assert!(limiter.check_ip("::ffff:1.1.1.1".parse().unwrap()).is_ok());
        assert!(limiter.check_ip("1.1.1.1".parse().unwrap()).is_err());
        assert!(limiter.check_ip("1.1.1.2".parse().unwrap()).is_ok());
    }

    #[test]
    fn eviction_keeps_exhausted_keys() {
        let config = RateLimitConfig {
            per_minute: NonZeroU32::MIN,
            trust_proxy_headers: false,
            trusted_proxy_hops: 1,
        };
        let limiter = AuthLimiter::new(&config);
        assert!(limiter.check_email("ann@example.com").is_ok());
        limiter.evict_stale();
        assert!(limiter.check_email("ann@example.com").is_err());
    }
}
