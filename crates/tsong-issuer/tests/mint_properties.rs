//! What a minted token carries, over generated subject tokens and
//! requests: its scopes against the `billing` route, which allows
//! orders.read, orders.write and billing.read and requires orders.read and
//! billing.read; its audiences and scopes against the `policy` route's
//! policies; and its claims against the config's claim mapping. Each
//! run tries `PROPTEST_CASES` cases, 256 unless set; the weekly workflow
//! sets more.

mod common;

use std::collections::BTreeSet;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use proptest::prelude::*;
use proptest::test_runner::FileFailurePersistence;
use serde_json::{Map, Value, json};
use tsong_issuer::{ExchangeError, TokenResponse};

const HELD: [&str; 4] = ["orders.read", "orders.write", "billing.read", "admin"];
const ALLOWED: [&str; 3] = ["orders.read", "orders.write", "billing.read"];
const REQUIRED: [&str; 2] = ["orders.read", "billing.read"];

/// Marks a value as the subject token's. No base64url string, such as a
/// random `jti`, holds a colon, so none passes for one.
const INBOUND: &str = "in:";

fn config() -> ProptestConfig {
    ProptestConfig {
        failure_persistence: Some(Box::new(FileFailurePersistence::Direct(
            "tests/mint_properties.proptest-regressions",
        ))),
        ..ProptestConfig::default()
    }
}

/// Lists of scopes drawn from `pool`, with repeats, from none up to as
/// many as `pool` holds.
fn scopes_from(pool: &'static [&'static str]) -> impl Strategy<Value = Vec<&'static str>> {
    prop::collection::vec(prop::sample::select(pool), 0..=pool.len())
}

/// Exchanges a subject token with `changes` made to its claims for a token
/// for the route at `host`, requesting `scope`, and returns the response
/// or the refusal.
fn exchange(
    host: &str,
    changes: Value,
    scope: Option<String>,
) -> Result<Result<TokenResponse, ExchangeError>, TestCaseError> {
    let fail =
        |error: Box<dyn std::error::Error + Send + Sync>| TestCaseError::fail(error.to_string());
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    let h = harness().map_err(fail)?;
    let mut token = request(&h, host, subject(changes)).map_err(fail)?;
    token.scope = scope;
    Ok(runtime.block_on(h.issuer.exchange(token)))
}

/// Exchanges a subject token holding `held` for a token for the route at
/// `host`, requesting `requested`, and returns the minted token's scopes
/// or the refusal.
fn exchange_scopes(
    host: &str,
    held: &[&str],
    requested: Option<&[&str]>,
) -> Result<Result<BTreeSet<String>, ExchangeError>, TestCaseError> {
    let scope = if held.is_empty() {
        json!(null)
    } else {
        json!(held.join(" "))
    };
    let requested = requested.map(|requested| requested.join(" "));
    Ok(
        exchange(host, json!({ "scope": scope }), requested)?.map(|response| {
            response
                .scope
                .unwrap_or_default()
                .split_whitespace()
                .map(str::to_owned)
                .collect()
        }),
    )
}

/// The scopes the minted token must carry, or `None` when the exchange
/// must be refused.
fn expected(held: &BTreeSet<&str>, requested: Option<&[&str]>) -> Option<BTreeSet<String>> {
    if !held.iter().all(|scope| ALLOWED.contains(scope)) {
        return None;
    }
    // An empty request scope counts as omitted.
    let granted: BTreeSet<&str> = match requested.filter(|requested| !requested.is_empty()) {
        None => held.clone(),
        Some(requested) => {
            if !requested.iter().all(|scope| held.contains(scope)) {
                return None;
            }
            requested.iter().copied().collect()
        }
    };
    if !REQUIRED.iter().all(|scope| granted.contains(scope)) {
        return None;
    }
    Some(granted.into_iter().map(str::to_owned).collect())
}

proptest! {
    #![proptest_config(config())]

    /// A minted token holds exactly the scopes the route allows, the
    /// subject token holds and the request asks for, and always the ones
    /// the route requires; any other exchange is refused.
    #[test]
    fn a_minted_token_holds_only_scopes_it_may(
        held in scopes_from(&HELD),
        requested in prop::option::of(scopes_from(&HELD)),
    ) {
        let held_set: BTreeSet<&str> = held.iter().copied().collect();
        let result = exchange_scopes("billing.test", &held, requested.as_deref())?;
        match (expected(&held_set, requested.as_deref()), result) {
            (Some(expected), Ok(minted)) => prop_assert_eq!(minted, expected),
            (None, Err(error)) => prop_assert_eq!(error.code(), "invalid_scope"),
            (expected, result) => {
                prop_assert!(false, "expected {expected:?}, got {result:?}");
            }
        }
    }
}

/// Claims a subject token might carry beyond the ones it needs: reserved
/// claims an attacker would like to set, claims the config copies or
/// renames, and claims it doesn't mention.
const EXTRA: [&str; 10] = [
    "act", "cnf", "sub_id", "jti", "iat", "email", "groups", "uid", "user", "secret",
];

/// The claims a token minted for the `orders` route may carry: the ones
/// Tsong sets, the copied `email` and `groups`, and `uid` renamed to
/// `user`. Reserved claims Tsong doesn't set, such as `scp`, are left out,
/// so a minted token carrying one fails.
fn may_carry(name: &str) -> bool {
    [
        "iss", "aud", "exp", "iat", "jti", "scope", "sub", "sub_id", "email", "groups", "user",
    ]
    .contains(&name)
}

/// The payload of a JWT, unverified: the signature is tested elsewhere.
fn payload(token: &str) -> Result<Map<String, Value>, TestCaseError> {
    let fail = |error: String| TestCaseError::fail(error);
    let body = token
        .split('.')
        .nth(1)
        .ok_or_else(|| fail("no payload".into()))?;
    let bytes = URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|error| fail(error.to_string()))?;
    serde_json::from_slice(&bytes).map_err(|error| fail(error.to_string()))
}

proptest! {
    #![proptest_config(config())]

    /// A minted token carries the copied and renamed claims with the
    /// subject token's values, and nothing else from it: no reserved claim
    /// and no claim the config doesn't name passes through.
    #[test]
    fn a_minted_token_carries_only_mapped_claims(
        extra in prop::collection::btree_map(prop::sample::select(&EXTRA[..]), "[a-z]{1,6}", 0..10),
    ) {
        let mut changes = Map::new();
        for name in ["email", "groups", "uid", "secret"] {
            changes.insert(name.into(), Value::Null);
        }
        for (name, value) in &extra {
            changes.insert((*name).into(), json!(format!("{INBOUND}{value}")));
        }
        let response = exchange("orders.test", Value::Object(changes), None)?
            .map_err(|error| TestCaseError::fail(error.to_string()))?;
        let minted = payload(&response.access_token)?;
        for (name, value) in &minted {
            prop_assert!(may_carry(name), "minted {name}");
            let from_subject = value.as_str().is_some_and(|text| text.starts_with(INBOUND));
            let mapped = ["email", "groups", "user"].contains(&name.as_str());
            prop_assert!(!from_subject || mapped, "{name} = {value} came from the subject token");
        }
        for (copied, from) in [("email", "email"), ("groups", "groups"), ("user", "uid")] {
            let inbound = extra.get(from).map(|value| json!(format!("{INBOUND}{value}")));
            prop_assert_eq!(minted.get(copied).cloned(), inbound);
        }
    }
}

/// Audiences a subject token might carry: the trusted issuer accepts
/// `tsong` and `api`, the `policy` route requires `tsong` and denies
/// `admin`.
const AUDIENCES: [&str; 4] = ["tsong", "api", "admin", "other"];

proptest! {
    #![proptest_config(config())]

    /// The `policy` route, which allows any audience, requires `tsong` and
    /// denies `admin`, accepts a subject token exactly when it carries
    /// `tsong` and not `admin`. A token it accepts is minted with the
    /// subject token's audiences, once each, and the route's
    /// `append_audience`; one it refuses is `invalid_target`, or a failed
    /// validation when no audience is one the trusted issuer accepts.
    #[test]
    fn a_route_s_audience_policy_decides_the_exchange(
        held in prop::collection::vec(prop::sample::select(&AUDIENCES[..]), 1..5),
    ) {
        let result = exchange("policy.test", json!({ "aud": held }), None)?;
        let accepted = held.contains(&"tsong") && !held.contains(&"admin");
        match result {
            Ok(response) => {
                prop_assert!(accepted, "accepted {held:?}");
                let minted = payload(&response.access_token)?;
                let mut expected: Vec<&str> = Vec::new();
                for aud in held.iter().copied().chain(["policy.test"]) {
                    if !expected.contains(&aud) {
                        expected.push(aud);
                    }
                }
                prop_assert_eq!(minted.get("aud").cloned(), Some(json!(expected)));
            }
            Err(error) => {
                prop_assert!(!accepted, "refused {held:?}: {error}");
                let validated = held.iter().any(|aud| ["tsong", "api"].contains(aud));
                let code = if validated { "invalid_target" } else { "invalid_request" };
                prop_assert_eq!(error.code(), code);
            }
        }
    }
}

/// Scopes a subject token might carry: the `policy` route allows any scope
/// and denies `admin`.
const POLICY_SCOPES: [&str; 3] = ["orders.read", "root", "admin"];

proptest! {
    #![proptest_config(config())]

    /// The `policy` route, which allows any scope and denies `admin`,
    /// accepts a subject token exactly when it doesn't carry `admin` and
    /// the request asks for no scope it doesn't hold. A token it accepts is
    /// minted with the requested scopes, or the subject token's when the
    /// request names none; one it refuses is `invalid_scope`.
    #[test]
    fn a_route_s_scope_policy_decides_the_exchange(
        held in scopes_from(&POLICY_SCOPES),
        requested in prop::option::of(scopes_from(&POLICY_SCOPES)),
    ) {
        let result = exchange_scopes("policy.test", &held, requested.as_deref())?;
        let held_set: BTreeSet<&str> = held.iter().copied().collect();
        let granted: BTreeSet<&str> = requested
            .as_ref()
            .filter(|requested| !requested.is_empty())
            .map_or_else(|| held_set.clone(), |requested| requested.iter().copied().collect());
        let accepted = !held_set.contains("admin")
            && granted.is_subset(&held_set);
        match result {
            Ok(minted) => {
                prop_assert!(accepted, "accepted {held:?} for {requested:?}");
                let granted: BTreeSet<String> = granted.into_iter().map(str::to_owned).collect();
                prop_assert_eq!(minted, granted);
            }
            Err(error) => {
                prop_assert!(!accepted, "refused {held:?} for {requested:?}: {error}");
                prop_assert_eq!(error.code(), "invalid_scope");
            }
        }
    }
}
