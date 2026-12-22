use std::error::Error;
use std::path::Path;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tsong_config::{
    ANY, Config, ConfigError, ConfigStore, FileStore, InboundAlgorithm, KeyProvider, KeyState,
    Policy, Refusal, Route, RouteTable, Scheme, SecretRef, SecretRefError, SigningAlgorithm,
    TokenType, TrustedIssuer, Validation, Warnings, hex,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const SAMPLE: &str = include_str!("../../../examples/tsong.toml");

const ISSUER: &str = r#"
[issuer]
url = "https://tsong.example.com"
listen = "127.0.0.1:8444"
token_lifetime = "00:15:00"
clock_skew = "00:00:30"

[issuer.signing]
provider = "file"
"#;

const ACTIVE_KEY: &str = r#"
[[issuer.signing.keys]]
kid = "k1"
private_key = { file = "k1.pem" }
state = "active"
"#;

const GATEWAY: &str = r#"
[gateway]
listen = "127.0.0.1:8443"
allow = ["10.0.0.0/8"]

[gateway.cache]
max_entries = 10
"#;

const OKTA: &str = r#"
[trusted_issuers.okta]
sub_prefix = "okta"
issuer = "https://okta.example.com"
audiences = ["api"]
algorithms = ["RS256"]
"#;

fn minimal() -> String {
    format!("{ISSUER}{ACTIVE_KEY}{GATEWAY}")
}

/// The problems validation finds in `text`, or a test failure when it
/// loads or fails some other way.
fn problems(text: &str) -> TestResult<Vec<String>> {
    match Config::from_toml(text) {
        Err(ConfigError::Invalid(problems)) => Ok(problems.0),
        other => Err(format!("expected an invalid config, got {other:?}").into()),
    }
}

/// The parse error for `text`, or a test failure when it parses.
fn parse_error(text: &str) -> TestResult<String> {
    match Config::from_toml(text) {
        Err(ConfigError::Parse(error)) => Ok(error.to_string()),
        other => Err(format!("expected a parse error, got {other:?}").into()),
    }
}

fn trusted<'a>(config: &'a Config, name: &str) -> TestResult<&'a TrustedIssuer> {
    Ok(config
        .trusted_issuers
        .get(name)
        .ok_or(format!("no trusted issuer {name}"))?)
}

fn route(config: &Config, index: usize) -> TestResult<&Route> {
    Ok(config
        .routes
        .get(index)
        .ok_or(format!("no route {index}"))?)
}

#[test]
fn sample_loads() -> TestResult {
    let config = Config::from_toml(SAMPLE)?;
    assert_eq!(config.issuer.token_lifetime, Duration::from_secs(15 * 60));
    assert_eq!(config.issuer.clock_skew, Duration::from_secs(30));
    assert_eq!(config.issuer.signing.provider, KeyProvider::File);
    assert_eq!(
        config
            .active_key(SigningAlgorithm::ES256)
            .map(|key| key.kid.as_str()),
        Some("2026-11")
    );
    let states: Vec<_> = config.issuer.signing.keys.iter().map(|k| k.state).collect();
    assert_eq!(
        states,
        [KeyState::Active, KeyState::Active, KeyState::Retiring]
    );
    assert_eq!(
        config
            .active_key(SigningAlgorithm::RS256)
            .map(|key| key.kid.as_str()),
        Some("2026-11-rsa")
    );
    assert_eq!(config.gateway.cache.max_entries, 100_000);
    assert_eq!(config.gateway.trusted_proxies.len(), 1);
    assert_eq!(config.trusted_issuers.len(), 3);
    let okta = trusted(&config, "okta")?;
    assert_eq!(okta.validation, Validation::Jwt);
    assert_eq!(okta.algorithms, [InboundAlgorithm::RS256]);
    assert_eq!(okta.jwks_refetch, Duration::from_secs(30));
    assert!(okta.jwks_url.is_none());
    assert_eq!(
        trusted(&config, "gitlab")?.validation,
        Validation::Introspection
    );
    assert_eq!(
        config
            .claims
            .rename
            .get("entra")
            .and_then(|renames| renames.get("oid"))
            .map(String::as_str),
        Some("sub")
    );
    assert_eq!(config.routes.len(), 2);
    let orders = route(&config, 0)?;
    assert_eq!(orders.host, "orders.example.com");
    assert_eq!(orders.append_audience, "orders.example.com");
    assert_eq!(orders.audiences.allow, ["api://default", "api://tsong"]);
    assert_eq!(orders.scopes.allow, ["orders.read", "orders.write"]);
    assert_eq!(orders.scopes.require, ["orders.read"]);
    assert!(orders.scopes.deny.is_empty());
    assert!(orders.allow.is_none());
    assert_eq!(route(&config, 1)?.allow.as_ref().map(Vec::len), Some(1));
    assert_eq!(config.warnings(), Warnings::default());
    Ok(())
}

#[test]
fn minimal_loads() -> TestResult {
    let config = Config::from_toml(&minimal())?;
    assert!(config.trusted_issuers.is_empty());
    assert!(config.routes.is_empty());
    assert_eq!(config.gateway.allow.len(), 1);
    Ok(())
}

#[test]
fn load_reads_a_file() -> TestResult {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/tsong.toml");
    assert_eq!(Config::load(&path)?.routes.len(), 2);
    Ok(())
}

#[test]
fn load_takes_relative_key_paths_from_the_config_directory() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("tsong.toml");
    std::fs::write(&path, minimal())?;
    let config = Config::load(&path)?;
    assert_eq!(
        private_key(&config),
        Some(file_ref(&dir.path().join("k1.pem"))?)
    );
    Ok(())
}

/// The active ES256 key's private_key reference, as written.
fn private_key(config: &Config) -> Option<String> {
    config
        .active_key(SigningAlgorithm::ES256)
        .and_then(|key| key.private_key.as_ref())
        .map(ToString::to_string)
}

/// The error for a secret field that holds anything but a reference.
const NOT_A_REFERENCE: &str = r#"a secret must be a reference, such as { env = "NAME" } or { file = "path" }, never the secret"#;

/// A `file` reference to `path`, as a config writes it.
fn file_ref(path: &Path) -> TestResult<String> {
    Ok(SecretRef::new(Scheme::File, path.display().to_string())?.to_string())
}

#[test]
fn a_reference_displays_as_toml_that_reads_back() -> TestResult {
    for id in [
        "NAME",
        r"C:\keys\k1.pem",
        r#"a "b" c"#,
        "tab\there",
        "e\u{301}",
        "esc\u{1b}",
    ] {
        let reference = SecretRef::new(Scheme::File, id)?;
        let text = format!("x = {reference}");
        let table: toml::Table = toml::from_str(&text)?;
        let read = table
            .get("x")
            .and_then(|x| x.get("file"))
            .and_then(toml::Value::as_str);
        assert_eq!(read, Some(id), "{text}");
    }
    assert_eq!(
        SecretRef::new(Scheme::Env, "A")?.to_string(),
        r#"{ env = "A" }"#
    );
    Ok(())
}

#[test]
fn load_reports_a_missing_file() {
    let result = Config::load(Path::new("no-such-file.toml"));
    assert!(matches!(result, Err(ConfigError::Read { .. })));
    assert!(
        result.is_err_and(|error| error.to_string().starts_with("reading no-such-file.toml: "))
    );
}

#[test]
fn unknown_fields_are_rejected() -> TestResult {
    let text = minimal().replace("clock_skew", "clock_skw");
    assert!(parse_error(&text)?.contains("unknown field `clock_skw`"));
    Ok(())
}

#[test]
fn durations_must_parse() -> TestResult {
    let text = minimal().replace("\"00:00:30\"", "\"soon\"");
    parse_error(&text)?;
    Ok(())
}

#[test]
fn none_and_hmac_are_not_inbound_algorithms() -> TestResult {
    for algorithm in ["none", "HS256"] {
        let text = format!("{}{}", minimal(), OKTA.replace("RS256", algorithm));
        parse_error(&text)?;
    }
    Ok(())
}

#[test]
fn issuer_url_must_be_https() -> TestResult {
    let text = minimal().replace("https://tsong", "http://tsong");
    assert_eq!(problems(&text)?, ["issuer.url must be https"]);
    Ok(())
}

#[test]
fn clock_skew_must_be_shorter_than_token_lifetime() -> TestResult {
    let text = minimal().replace("\"00:00:30\"", "\"00:15:00\"");
    assert_eq!(
        problems(&text)?,
        ["issuer.clock_skew must be shorter than issuer.token_lifetime"]
    );
    Ok(())
}

#[test]
fn one_key_per_algorithm_is_active() -> TestResult {
    let none = format!(
        "{ISSUER}{}{GATEWAY}",
        ACTIVE_KEY.replace("active", "retiring")
    );
    assert_eq!(problems(&none)?, ["issuer.signing.keys has no active key"]);
    let routed = format!(
        "{ISSUER}{}{GATEWAY}{OKTA}{ROUTE}",
        ACTIVE_KEY.replace("active", "retiring")
    );
    assert_eq!(
        problems(&routed)?,
        ["issuer.signing.keys has no active key"],
        "the routes add nothing to the missing key"
    );
    let two = format!(
        "{ISSUER}{ACTIVE_KEY}{}{GATEWAY}",
        ACTIVE_KEY.replace("k1", "k2")
    );
    assert_eq!(
        problems(&two)?,
        ["issuer.signing.keys has more than one active ES256 key"]
    );
    let three = format!(
        "{ISSUER}{ACTIVE_KEY}{}{}{GATEWAY}",
        ACTIVE_KEY.replace("k1", "k2"),
        ACTIVE_KEY.replace("k1", "k3")
    );
    assert_eq!(
        problems(&three)?,
        ["issuer.signing.keys has more than one active ES256 key"],
        "reported once per algorithm"
    );
    let rsa = ACTIVE_KEY
        .replace("k1", "k2")
        .replace("state", "algorithm = \"RS256\"\nstate");
    let config = Config::from_toml(&format!("{ISSUER}{ACTIVE_KEY}{rsa}{GATEWAY}"))?;
    let algorithms: Vec<_> = config
        .issuer
        .signing
        .keys
        .iter()
        .map(|key| key.algorithm)
        .collect();
    assert_eq!(
        algorithms,
        [SigningAlgorithm::ES256, SigningAlgorithm::RS256],
        "a key without an algorithm signs ES256"
    );
    assert_eq!(
        config
            .active_key(SigningAlgorithm::RS256)
            .map(|key| key.kid.as_str()),
        Some("k2")
    );
    assert!(config.active_key(SigningAlgorithm::PS256).is_none());
    Ok(())
}

#[test]
fn a_route_signs_es256_unless_it_names_an_algorithm() -> TestResult {
    let config = Config::from_toml(&with_route(ROUTE))?;
    assert_eq!(
        route(&config, 0)?.signing_algorithm,
        SigningAlgorithm::ES256
    );
    let rsa = ACTIVE_KEY
        .replace("k1", "k2")
        .replace("state", "algorithm = \"RS256\"\nstate");
    let text = format!(
        "{}{rsa}",
        route_with("scopes = {", "signing_algorithm = \"RS256\"\nscopes = {")
    );
    let config = Config::from_toml(&text)?;
    assert_eq!(
        route(&config, 0)?.signing_algorithm,
        SigningAlgorithm::RS256
    );
    Ok(())
}

#[test]
fn a_route_s_algorithm_needs_an_active_key() -> TestResult {
    let text = route_with("scopes = {", "signing_algorithm = \"EdDSA\"\nscopes = {");
    assert_eq!(
        problems(&text)?,
        [r#"route "orders" signs with EdDSA, which no active key in issuer.signing.keys does"#]
    );
    let retiring = format!(
        "{text}{}",
        ACTIVE_KEY
            .replace("k1", "k2")
            .replace("active", "retiring")
            .replace("state", "algorithm = \"EdDSA\"\nstate")
    );
    assert_eq!(
        problems(&retiring)?,
        [r#"route "orders" signs with EdDSA, which no active key in issuer.signing.keys does"#],
        "a retiring key doesn't sign"
    );
    Ok(())
}

#[test]
fn every_signing_algorithm_parses_by_its_jws_name() -> TestResult {
    for name in [
        "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA",
    ] {
        let key = ACTIVE_KEY.replace("state", &format!("algorithm = \"{name}\"\nstate"));
        let config = Config::from_toml(&format!("{ISSUER}{key}{GATEWAY}"))?;
        let parsed = config
            .issuer
            .signing
            .keys
            .first()
            .map(|key| key.algorithm)
            .ok_or("no key")?;
        assert_eq!(parsed.name(), name);
        assert_eq!(parsed.to_string(), name);
    }
    let none = ACTIVE_KEY.replace("state", "algorithm = \"none\"\nstate");
    assert!(Config::from_toml(&format!("{ISSUER}{none}{GATEWAY}")).is_err());
    let hmac = ACTIVE_KEY.replace("state", "algorithm = \"HS256\"\nstate");
    assert!(Config::from_toml(&format!("{ISSUER}{hmac}{GATEWAY}")).is_err());
    Ok(())
}

#[test]
fn the_retired_signing_algorithm_field_is_refused() {
    let old = ISSUER.replace(
        "provider = \"file\"",
        "provider = \"file\"\nalgorithm = \"ES256\"",
    );
    assert!(Config::from_toml(&format!("{old}{ACTIVE_KEY}{GATEWAY}")).is_err());
}

#[test]
fn kids_are_unique_and_not_empty() -> TestResult {
    let repeated = format!(
        "{ISSUER}{ACTIVE_KEY}{}{GATEWAY}",
        ACTIVE_KEY.replace("active", "retiring")
    );
    assert_eq!(
        problems(&repeated)?,
        [r#"issuer.signing.keys repeats kid "k1""#]
    );
    let empty = minimal().replace(r#"kid = "k1""#, r#"kid = """#);
    assert_eq!(
        problems(&empty)?,
        ["issuer.signing.keys has a key with an empty kid"]
    );
    Ok(())
}

#[test]
fn file_keys_need_a_private_key() -> TestResult {
    let text = minimal().replace("private_key = { file = \"k1.pem\" }\n", "");
    assert_eq!(
        problems(&text)?,
        [r#"issuer.signing.keys "k1" needs a private_key for the file provider"#]
    );
    Ok(())
}

#[test]
fn cache_needs_room() -> TestResult {
    let text = minimal().replace("max_entries = 10", "max_entries = 0");
    assert_eq!(
        problems(&text)?,
        ["gateway.cache.max_entries must be above zero"]
    );
    Ok(())
}

#[test]
fn trusted_issuers_are_https() -> TestResult {
    let text = format!(
        "{}{}",
        minimal(),
        OKTA.replace("https://okta", "http://okta")
    );
    assert_eq!(
        problems(&text)?,
        ["trusted_issuers.okta.issuer must be https"]
    );
    Ok(())
}

#[test]
fn introspection_urls_are_https() -> TestResult {
    let text = format!(
        "{}{}",
        minimal(),
        OKTA.replace(
            "algorithms",
            "validation = \"introspection\"
introspection_url = \"http://okta.example.com/introspect\"
client_id = \"tsong\"
client_secret = { env = \"SECRET\" }
algorithms"
        )
    );
    assert_eq!(
        problems(&text)?,
        ["trusted_issuers.okta.introspection_url must be https"]
    );
    Ok(())
}

#[test]
fn jwks_urls_are_https() -> TestResult {
    let text = format!(
        "{}{}",
        minimal(),
        OKTA.replace(
            "algorithms",
            "jwks_url = \"http://okta.example.com/keys\"
algorithms"
        )
    );
    assert_eq!(
        problems(&text)?,
        ["trusted_issuers.okta.jwks_url must be https"]
    );
    let https = text.replace(
        "http://okta.example.com/keys",
        "https://okta.example.com/keys",
    );
    let config = Config::from_toml(&https)?;
    assert_eq!(
        trusted(&config, "okta")?
            .jwks_url
            .as_ref()
            .map(|url| url.as_str()),
        Some("https://okta.example.com/keys")
    );
    Ok(())
}

#[test]
fn issuers_are_kept_exactly_as_written() -> TestResult {
    let text = format!("{}{OKTA}", minimal());
    let config = Config::from_toml(&text)?;
    assert_eq!(config.issuer.url, "https://tsong.example.com");
    assert_eq!(trusted(&config, "okta")?.issuer, "https://okta.example.com");
    Ok(())
}

#[test]
fn issuer_urls_must_parse() -> TestResult {
    let text = minimal().replace("https://tsong.example.com", "not a url");
    assert_eq!(problems(&text)?, ["issuer.url must be https"]);
    Ok(())
}

#[test]
fn jwks_refetch_is_configurable() -> TestResult {
    let text = format!(
        "{}{}",
        minimal(),
        OKTA.replace(
            "algorithms",
            "jwks_refetch = \"00:05:00\"
algorithms"
        )
    );
    let config = Config::from_toml(&text)?;
    assert_eq!(
        trusted(&config, "okta")?.jwks_refetch,
        Duration::from_secs(300)
    );
    Ok(())
}

/// The okta issuer with `lines` added.
fn okta_with(lines: &str) -> String {
    format!(
        "{}{}",
        minimal(),
        OKTA.replace("algorithms", &format!("{lines}\nalgorithms"))
    )
}

#[test]
fn key_timing_has_defaults_and_is_configurable() -> TestResult {
    let config = Config::from_toml(&okta_with(""))?;
    let okta = trusted(&config, "okta")?;
    assert_eq!(
        (
            okta.jwks_max_age,
            okta.jwks_retry,
            okta.jwks_refetch,
            okta.jwks_timeout
        ),
        (
            Duration::from_secs(3600),
            Duration::from_secs(10),
            Duration::from_secs(30),
            Duration::from_secs(10)
        )
    );
    let config = Config::from_toml(&okta_with(
        "jwks_max_age = \"02:00:00\"\njwks_retry = \"00:00:05\"\njwks_timeout = \"00:00:03\"",
    ))?;
    let okta = trusted(&config, "okta")?;
    assert_eq!(
        (okta.jwks_max_age, okta.jwks_retry, okta.jwks_timeout),
        (
            Duration::from_secs(7200),
            Duration::from_secs(5),
            Duration::from_secs(3)
        )
    );
    Ok(())
}

#[test]
fn key_timing_is_above_zero() -> TestResult {
    for field in ["jwks_max_age", "jwks_retry", "jwks_refetch", "jwks_timeout"] {
        assert_eq!(
            problems(&okta_with(&format!("{field} = \"00:00:00\"")))?,
            [format!("trusted_issuers.okta.{field} must be above zero")]
        );
    }
    Ok(())
}

#[test]
fn a_discovery_url_is_https() -> TestResult {
    let http = okta_with(
        "discovery_url = \"http://okta.example.com/tenant/.well-known/openid-configuration\"",
    );
    assert_eq!(
        problems(&http)?,
        ["trusted_issuers.okta.discovery_url must be https"]
    );
    let config = Config::from_toml(&http.replace("http://", "https://"))?;
    assert_eq!(
        trusted(&config, "okta")?
            .discovery_url
            .as_ref()
            .map(|url| url.as_str()),
        Some("https://okta.example.com/tenant/.well-known/openid-configuration")
    );
    Ok(())
}

#[test]
fn a_discovery_url_and_a_jwks_url_are_not_both_set() -> TestResult {
    let both = okta_with(
        "discovery_url = \"https://okta.example.com/d\"\njwks_url = \"https://okta.example.com/k\"",
    );
    assert_eq!(
        problems(&both)?,
        [
            "trusted_issuers.okta sets both discovery_url and jwks_url; jwks_url skips discovery, so set one"
        ]
    );
    Ok(())
}

#[test]
fn keys_trusted_for_more_than_a_day_warn() -> TestResult {
    let warning = "trusted_issuers.okta.jwks_max_age is over a day, 1.00:00:00; a key the issuer withdraws stays trusted that long".to_owned();
    let day = Config::from_toml(&okta_with("jwks_max_age = \"1.00:00:00\""))?;
    assert!(!day.warnings().0.contains(&warning), "{}", day.warnings());
    let longer = Config::from_toml(&okta_with("jwks_max_age = \"1.01:00:00\""))?;
    assert!(
        longer.warnings().0.contains(&warning),
        "{}",
        longer.warnings()
    );
    let introspected = Config::from_toml(&okta_with(
        "jwks_max_age = \"1.01:00:00\"\nvalidation = \"introspection\"\nintrospection_url = \"https://okta.example.com/introspect\"\nclient_id = \"tsong\"\nclient_secret = { env = \"SECRET\" }",
    ))?;
    assert!(
        !introspected.warnings().0.contains(&warning),
        "{}",
        introspected.warnings()
    );
    Ok(())
}

#[test]
fn claim_mapping_may_not_write_reserved_claims() -> TestResult {
    let text = format!(
        "{}{OKTA}[claims]
copy = [\"email\", \"aud\", \"scp\"]
[claims.rename.okta]
uid = \"sub\"
x = \"exp\"
y = \"sub_id\"
z = \"scp\"
",
        minimal()
    );
    assert_eq!(
        problems(&text)?,
        [
            r#"claims.copy may not copy reserved claim "aud""#,
            r#"claims.copy may not copy reserved claim "scp""#,
            r#"claims.rename.okta may not write reserved claim "exp""#,
            r#"claims.rename.okta may not write reserved claim "sub_id""#,
            r#"claims.rename.okta may not write reserved claim "scp""#,
        ]
    );
    Ok(())
}

#[test]
fn claim_mapping_may_not_rename_the_subject_s_scopes() -> TestResult {
    let text = format!(
        "{}{OKTA}[claims]
copy = [\"scope\"]
[claims.rename.okta]
scp = \"roles\"
scope = \"perms\"
",
        minimal()
    );
    let why = "scopes reach the minted token only through \"scope\", after the route's scope policy and narrowing";
    assert_eq!(
        problems(&text)?,
        [
            r#"claims.copy may not copy reserved claim "scope""#.to_owned(),
            format!(r#"claims.rename.okta may not rename "scope": {why}"#),
            format!(r#"claims.rename.okta may not rename "scp": {why}"#),
        ]
    );
    Ok(())
}

#[test]
fn a_rename_writes_each_claim_from_one_claim() -> TestResult {
    let text = format!(
        "{}{OKTA}[claims.rename.okta]
oid = \"sub\"
upn = \"sub\"
uid = \"user\"
",
        minimal()
    );
    assert_eq!(
        problems(&text)?,
        [r#"claims.rename.okta writes claim "sub" from more than one claim"#]
    );
    Ok(())
}

#[test]
fn a_sub_prefix_is_required() -> TestResult {
    let text = format!(
        "{}{}",
        minimal(),
        OKTA.replace("sub_prefix = \"okta\"\n", "")
    );
    assert!(parse_error(&text)?.contains("missing field `sub_prefix`"));
    Ok(())
}

#[test]
fn sub_prefixes_are_lowercase_letters_digits_and_dashes() -> TestResult {
    for good in ["okta", "okta-2", "0"] {
        let text = format!(
            "{}{}",
            minimal(),
            OKTA.replace("\"okta\"\n", &format!("{good:?}\n"))
        );
        Config::from_toml(&text)?;
    }
    for bad in [
        "", "Okta", "ok:ta", "ok ta", "ok_ta", "ok.ta", "okta/", "ökta",
    ] {
        let text = format!(
            "{}{}",
            minimal(),
            OKTA.replace("\"okta\"\n", &format!("{bad:?}\n"))
        );
        assert_eq!(
            problems(&text)?,
            [format!(
                "trusted_issuers.okta.sub_prefix must be lowercase letters, digits and -, not {bad:?}"
            )]
        );
    }
    Ok(())
}

#[test]
fn sub_prefixes_are_unique() -> TestResult {
    let other = OKTA
        .replace("trusted_issuers.okta", "trusted_issuers.other")
        .replace("okta.example.com", "other.example.com");
    let text = format!("{}{OKTA}{other}", minimal());
    assert_eq!(
        problems(&text)?,
        [r#"trusted_issuers.other.sub_prefix "okta" is used by another trusted issuer"#]
    );
    Ok(())
}

#[test]
fn trusted_issuers_need_audiences() -> TestResult {
    let text = format!("{}{}", minimal(), OKTA.replace(r#"["api"]"#, "[]"));
    assert_eq!(
        problems(&text)?,
        ["trusted_issuers.okta.audiences is empty"]
    );
    Ok(())
}

#[test]
fn jwt_validation_needs_algorithms() -> TestResult {
    let text = format!("{}{}", minimal(), OKTA.replace(r#"["RS256"]"#, "[]"));
    assert_eq!(
        problems(&text)?,
        ["trusted_issuers.okta.algorithms is empty, and jwt validation needs at least one"]
    );
    Ok(())
}

#[test]
fn token_types_default_to_access_tokens_and_are_held_short() -> TestResult {
    for (lines, held) in [
        ("", &["at+jwt"][..]),
        (
            r#"token_types = ["Application/AT+JWT", "JWT", "Text/Plain"]"#,
            &["at+jwt", "jwt", "text/plain"][..],
        ),
    ] {
        let config = Config::from_toml(&okta_with(lines))?;
        let held = held
            .iter()
            .map(|typ| TokenType::try_from((*typ).to_owned()))
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(trusted(&config, "okta")?.token_types, held, "{lines}");
    }
    Ok(())
}

#[test]
fn token_types_match_as_media_types() -> TestResult {
    let types = Config::from_toml(&okta_with(r#"token_types = ["application/at+jwt"]"#))?;
    let accepted = &trusted(&types, "okta")?.token_types;
    let matches = |typ: &str| accepted.iter().any(|accepted| accepted.matches(typ));
    for typ in [
        "at+jwt",
        "AT+JWT",
        "application/at+jwt",
        "APPLICATION/at+JWT",
    ] {
        assert!(matches(typ), "{typ}");
    }
    for typ in [
        "JWT",
        "",
        "application/",
        "text/at+jwt",
        "application/x/at+jwt",
        " at+jwt",
        // Twelve characters that aren't `application/`, before a bare type.
        "applicationXat+jwt",
    ] {
        assert!(!matches(typ), "{typ}");
    }
    Ok(())
}

#[test]
fn an_empty_token_types_list_is_refused() -> TestResult {
    assert_eq!(
        problems(&okta_with("token_types = []"))?,
        [
            r#"trusted_issuers.okta.token_types is empty, which refuses every token; leave it unset for ["at+jwt"]"#
        ]
    );
    // An introspected issuer's tokens have no header to check.
    Config::from_toml(&okta_with(
        r#"validation = "introspection"
introspection_url = "https://okta.example.com/introspect"
client_id = "tsong"
client_secret = { env = "SECRET" }
token_types = []"#,
    ))?;
    Ok(())
}

#[test]
fn token_type_is_required_unless_turned_off() -> TestResult {
    for (lines, required) in [
        ("", true),
        ("require_token_type = true", true),
        ("require_token_type = false", false),
    ] {
        let config = Config::from_toml(&okta_with(lines))?;
        assert_eq!(
            trusted(&config, "okta")?.require_token_type,
            required,
            "{lines}"
        );
    }
    Ok(())
}

#[test]
fn token_types_must_be_media_types() -> TestResult {
    for typ in [
        "",
        " ",
        "at+jwt ",
        "at jwt",
        "application/",
        "/at+jwt",
        "a/b/c",
        "at+jwt,JWT",
        "+jwt",
        "\u{e9}t+jwt",
    ] {
        let error = parse_error(&okta_with(&format!("token_types = [{typ:?}]")))?;
        assert!(
            error.contains(&format!("token type {typ:?} is not a media type")),
            "{typ:?}: {error}"
        );
    }
    Ok(())
}

#[test]
fn introspection_needs_its_endpoint_and_credentials() -> TestResult {
    let text = format!(
        "{}{}",
        minimal(),
        OKTA.replace("algorithms", "validation = \"introspection\"\nalgorithms")
    );
    assert_eq!(
        problems(&text)?,
        [
            "trusted_issuers.okta.introspection_url is required for introspection",
            "trusted_issuers.okta.client_id is required for introspection",
            "trusted_issuers.okta.client_secret is required for introspection",
        ]
    );
    Ok(())
}

#[test]
fn claim_renames_name_trusted_issuers() -> TestResult {
    let text = format!("{}{OKTA}[claims.rename.entra]\noid = \"sub\"\n", minimal());
    assert_eq!(
        problems(&text)?,
        ["claims.rename.entra names no trusted issuer"]
    );
    Ok(())
}

const ROUTE: &str = r#"
[[routes]]
name = "orders"
host = "orders.example.com"
downstream = "https://orders-lb.example.com"
append_audience = "orders.example.com"
audiences = { allow = ["api"] }
scopes = { allow = ["orders.read"] }
"#;

fn with_route(route: &str) -> String {
    format!("{}{OKTA}{route}", minimal())
}

/// The route with one line of `ROUTE` replaced.
fn route_with(from: &str, to: &str) -> String {
    with_route(&ROUTE.replace(from, to))
}

#[test]
fn a_valid_route_loads() -> TestResult {
    let config = Config::from_toml(&with_route(ROUTE))?;
    let orders = route(&config, 0)?;
    assert_eq!(orders.append_audience, "orders.example.com");
    assert_eq!(orders.audiences.allow, ["api"]);
    assert!(orders.audiences.require.is_empty());
    assert!(orders.audiences.deny.is_empty());
    assert!(orders.allow.is_none());
    Ok(())
}

#[test]
fn a_config_without_an_active_key_has_none() -> TestResult {
    let mut config = Config::from_toml(&minimal())?;
    config.issuer.signing.keys.clear();
    assert!(config.active_key(SigningAlgorithm::ES256).is_none());
    Ok(())
}

#[tokio::test]
async fn a_file_store_loads_its_file() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("tsong.toml");
    std::fs::write(&path, minimal())?;
    let store: Box<dyn ConfigStore> = Box::new(FileStore::new(&path));
    let fetched = store.load().await?;
    assert_eq!(fetched.text, minimal());
    assert_eq!(fetched.revision, hex(&Sha256::digest(minimal().as_bytes())));
    assert_eq!(fetched.content, fetched.revision);
    assert_eq!(fetched.revision.len(), 64);
    assert_eq!(fetched.author, None);
    assert_eq!(fetched.base_dir.as_deref(), Some(dir.path()));
    let snapshot = fetched.parse()?;
    assert_eq!(snapshot.config.issuer.listen.port(), 8444);
    assert_eq!(snapshot.content, snapshot.revision);
    assert_eq!(snapshot.author, None);
    assert_eq!(
        private_key(&snapshot.config),
        Some(file_ref(&dir.path().join("k1.pem"))?)
    );
    std::fs::write(
        &path,
        minimal().replace("max_entries = 10", "max_entries = 11"),
    )?;
    assert_ne!(store.load().await?.revision, snapshot.revision);
    let missing = FileStore::new(dir.path().join("missing.toml"));
    assert!(matches!(
        missing.load().await,
        Err(ConfigError::Read { .. })
    ));
    Ok(())
}

#[test]
fn the_gateway_allow_list_is_required() -> TestResult {
    let text = minimal().replace("allow = [\"10.0.0.0/8\"]\n", "");
    assert!(parse_error(&text)?.contains("missing field `allow`"));
    Ok(())
}

#[test]
fn route_fields_are_required() -> TestResult {
    for field in [
        "host",
        "downstream",
        "append_audience",
        "audiences",
        "scopes",
    ] {
        let line = ROUTE
            .lines()
            .find(|line| line.starts_with(field))
            .ok_or(format!("no {field} line"))?;
        let text = route_with(line, "");
        assert!(
            parse_error(&text)?.contains(&format!("missing field `{field}`")),
            "{field}"
        );
    }
    Ok(())
}

#[test]
fn route_names_are_unique() -> TestResult {
    let second = ROUTE.replace(
        r#"host = "orders.example.com""#,
        r#"host = "other.example.com""#,
    );
    let text = with_route(&format!("{ROUTE}{second}"));
    assert_eq!(problems(&text)?, [r#"routes repeats name "orders""#]);
    Ok(())
}

#[test]
fn route_hosts_are_unique_without_regard_to_case() -> TestResult {
    let second = ROUTE
        .replace(r#"name = "orders""#, r#"name = "orders-2""#)
        .replace(
            r#"host = "orders.example.com""#,
            r#"host = "Orders.Example.COM""#,
        );
    let text = with_route(&format!("{ROUTE}{second}"));
    assert_eq!(
        problems(&text)?,
        [r#"routes repeats host "Orders.Example.COM""#]
    );
    Ok(())
}

#[test]
fn route_hosts_are_bare_host_names() -> TestResult {
    for host in [
        "",
        "orders.example.com:443",
        "orders.example.com/orders",
        "https://orders.example.com",
        "user@orders.example.com",
        "orders example.com",
    ] {
        let text = route_with(
            r#"host = "orders.example.com""#,
            &format!("host = {host:?}"),
        );
        assert_eq!(
            problems(&text)?,
            [r#"route "orders" host must be a host name, without a scheme, port or path"#],
            "{host}"
        );
    }
    for host in ["Orders.Example.com", "10.1.2.3", "[::1]", "localhost"] {
        let text = route_with(
            r#"host = "orders.example.com""#,
            &format!("host = {host:?}"),
        );
        Config::from_toml(&text).map_err(|error| format!("{host}: {error}"))?;
    }
    Ok(())
}

#[test]
fn downstreams_are_https_origins() -> TestResult {
    for downstream in [
        "http://orders-lb.example.com",
        "https://orders-lb.example.com/api",
        "https://orders-lb.example.com/?x=1",
        "https://orders-lb.example.com/#top",
        "https://user@orders-lb.example.com",
        "https://:pass@orders-lb.example.com",
        "unix:/run/orders.sock",
    ] {
        let text = route_with(
            r#"downstream = "https://orders-lb.example.com""#,
            &format!("downstream = {downstream:?}"),
        );
        assert_eq!(
            problems(&text)?,
            [
                r#"route "orders" downstream must be an https origin, without a path, query or credentials"#
            ],
            "{downstream}"
        );
    }
    for downstream in [
        "https://orders-lb.example.com/",
        "https://orders-lb.example.com:8443",
    ] {
        let text = route_with(
            r#"downstream = "https://orders-lb.example.com""#,
            &format!("downstream = {downstream:?}"),
        );
        Config::from_toml(&text).map_err(|error| format!("{downstream}: {error}"))?;
    }
    Ok(())
}

#[test]
fn the_route_table_finds_routes_by_host_without_regard_to_case() -> TestResult {
    let second = ROUTE
        .replace(r#"name = "orders""#, r#"name = "builds""#)
        .replace(
            r#"host = "orders.example.com""#,
            r#"host = "Builds.Example.com""#,
        );
    let config = Config::from_toml(&with_route(&format!("{ROUTE}{second}")))?;
    let table = RouteTable::new(&config.routes);
    let name = |host: &str| table.get(host).map(|route| route.name.clone());
    assert_eq!(name("orders.example.com").as_deref(), Some("orders"));
    assert_eq!(name("ORDERS.example.com").as_deref(), Some("orders"));
    assert_eq!(name("builds.example.com").as_deref(), Some("builds"));
    assert_eq!(name("example.com"), None);
    assert!(RouteTable::default().get("orders.example.com").is_none());
    Ok(())
}

#[test]
fn the_route_table_keeps_the_first_of_a_repeated_host() -> TestResult {
    let config = Config::from_toml(&with_route(ROUTE))?;
    let first = route(&config, 0)?.clone();
    let mut second = first.clone();
    second.name = "second".into();
    second.host = "ORDERS.example.com".into();
    let table = RouteTable::new(&[first, second]);
    let found = table
        .get("orders.example.com")
        .map(|route| route.name.as_str());
    assert_eq!(found, Some("orders"));
    Ok(())
}

fn names(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

/// The orders route with these allowed audiences and scopes.
fn orders(audiences: &[&str], scopes: &[&str]) -> TestResult<Route> {
    let config = Config::from_toml(&with_route(ROUTE))?;
    let mut route = route(&config, 0)?.clone();
    route.audiences.allow = names(audiences);
    route.scopes.allow = names(scopes);
    Ok(route)
}

#[test]
fn a_route_s_audiences_must_all_be_allowed() -> TestResult {
    let route = orders(&["a", "b"], &[])?;
    assert_eq!(route.audiences.refusal(&["b"]), None);
    assert_eq!(route.audiences.refusal(&["a", "b"]), None);
    assert_eq!(
        route.audiences.refusal(&["x", "y"]),
        Some(Refusal::Outside("x"))
    );
    assert_eq!(
        route.audiences.refusal(&[]),
        None,
        "no audience is within any allow"
    );
    assert_eq!(
        route.audiences.refusal(&["b", "x", "y"]),
        Some(Refusal::Outside("x"))
    );
    Ok(())
}

#[test]
fn a_default_policy_accepts_any_value() {
    let policy = Policy::default();
    assert_eq!(policy.allow, [ANY]);
    assert_eq!(policy.refusal(&["a", "b"]), None);
    assert_eq!(policy.refusal(&[]), None);
}

#[test]
fn only_a_require_refuses_a_token_with_no_audience() -> TestResult {
    let mut route = orders(&[ANY], &[])?;
    route.audiences.require = names(&["a"]);
    assert_eq!(route.audiences.refusal(&[]), Some(Refusal::Missing("a")));
    route.audiences.allow = names(&["a", "b"]);
    assert_eq!(route.audiences.refusal(&[]), Some(Refusal::Missing("a")));
    route.audiences.require.clear();
    assert_eq!(route.audiences.refusal(&[]), None);
    Ok(())
}

#[test]
fn a_route_needs_every_required_audience() -> TestResult {
    let mut route = orders(&["a", "b", "c"], &[])?;
    route.audiences.require = names(&["b", "c"]);
    assert_eq!(route.audiences.refusal(&["a", "b", "c"]), None);
    assert_eq!(
        route.audiences.refusal(&["a", "b"]),
        Some(Refusal::Missing("c"))
    );
    assert_eq!(route.audiences.refusal(&["a"]), Some(Refusal::Missing("b")));
    Ok(())
}

#[test]
fn a_route_refuses_a_denied_audience() -> TestResult {
    let mut route = orders(&[ANY], &[])?;
    route.audiences.deny = names(&["admin", "root"]);
    assert_eq!(route.audiences.refusal(&["a", "b"]), None);
    assert_eq!(
        route.audiences.refusal(&["a", "root", "admin"]),
        Some(Refusal::Denied("root"))
    );
    Ok(())
}

#[test]
fn audience_checks_run_in_order() -> TestResult {
    let mut route = orders(&["a", "b", "c"], &[])?;
    route.audiences.require = names(&["b"]);
    route.audiences.deny = names(&["c"]);
    // Outside comes before missing, and missing before denied.
    assert_eq!(
        route.audiences.refusal(&["c", "x"]),
        Some(Refusal::Outside("x"))
    );
    assert_eq!(
        route.audiences.refusal(&["a", "c"]),
        Some(Refusal::Missing("b"))
    );
    assert_eq!(
        route.audiences.refusal(&["b", "c"]),
        Some(Refusal::Denied("c"))
    );
    Ok(())
}

#[test]
fn an_audience_table_loads_with_require_and_deny() -> TestResult {
    let table = ROUTE.replace("audiences = { allow = [\"api\"] }\n", "")
        + "\n[routes.audiences]\nallow = [\"*\"]\nrequire = [\"api\"]\ndeny = [\"admin\"]\n";
    let config = Config::from_toml(&with_route(&table))?;
    let audiences = &route(&config, 0)?.audiences;
    assert_eq!(audiences.allow, [ANY]);
    assert_eq!(audiences.require, ["api"]);
    assert_eq!(audiences.deny, ["admin"]);
    Ok(())
}

#[test]
fn an_audience_table_refuses_unknown_keys() -> TestResult {
    let text = route_with(
        r#"audiences = { allow = ["api"] }"#,
        r#"audiences = { allow = ["api"], allowed = ["api"] }"#,
    );
    assert!(parse_error(&text)?.contains("unknown field `allowed`"));
    Ok(())
}

/// The orders route with `policy` as its `list` policy, `audiences` or
/// `scopes`.
fn route_with_policy(list: &str, policy: &str) -> TestResult<String> {
    let from = match list {
        "audiences" => r#"audiences = { allow = ["api"] }"#,
        "scopes" => r#"scopes = { allow = ["orders.read"] }"#,
        _ => return Err(format!("the orders route has no {list:?} policy").into()),
    };
    Ok(route_with(from, &format!("{list} = {policy}")))
}

/// The problems the orders route has with `policy` as its `list` policy.
fn policy_problems(list: &str, policy: &str) -> TestResult<Vec<String>> {
    problems(&route_with_policy(list, policy)?)
}

/// The warnings the orders route raises with `policy` as its `list`
/// policy.
fn policy_warnings(list: &str, policy: &str) -> TestResult<Vec<String>> {
    Ok(Config::from_toml(&route_with_policy(list, policy)?)?
        .warnings()
        .0)
}

/// The route keys of the two policies.
const POLICIES: [&str; 2] = ["audiences", "scopes"];

/// Checks that the orders route, with `policy` as each of its policies,
/// has the `expected` problems, written for `audiences` and renamed for
/// the other.
fn assert_problems(policy: &str, expected: &[&str]) -> TestResult {
    for list in POLICIES {
        let noun = list.trim_end_matches('s');
        let expected: Vec<String> = expected
            .iter()
            .map(|problem| problem.replace("audience", noun))
            .collect();
        assert_eq!(
            policy_problems(list, policy)?,
            expected,
            "{list} = {policy}"
        );
    }
    Ok(())
}

/// Checks that the orders route, with `policy` as each of its policies,
/// loads.
fn assert_loads(policy: &str) -> TestResult {
    for list in POLICIES {
        Config::from_toml(&route_with_policy(list, policy)?)?;
    }
    Ok(())
}

#[test]
fn policy_values_are_named() -> TestResult {
    assert_problems(
        r#"{ allow = ["api", ""], require = [""] }"#,
        &[
            r#"route "orders" audiences.allow has an empty value; name each audience"#,
            r#"route "orders" audiences.require has an empty value; name each audience"#,
        ],
    )?;
    assert_problems(
        r#"{ allow = ["*"], deny = [""] }"#,
        &[r#"route "orders" audiences.deny has an empty value; name each audience"#],
    )
}

#[test]
fn a_star_stands_alone_in_allow_and_nowhere_else() -> TestResult {
    assert_problems(
        r#"{ allow = ["api", "*"] }"#,
        &[
            r#"route "orders" audiences.allow has "*" with other values; "*" allows any audience, so it stands alone"#,
        ],
    )?;
    assert_problems(
        r#"{ allow = ["*"], require = ["*"], deny = ["*"] }"#,
        &[
            r#"route "orders" audiences.require may not hold "*"; name each audience"#,
            r#"route "orders" audiences.deny may not hold "*"; name each audience"#,
        ],
    )
}

#[test]
fn a_value_is_not_both_required_and_denied() -> TestResult {
    assert_problems(
        r#"{ allow = ["*"], require = ["api"], deny = ["api"] }"#,
        &[r#"route "orders" both requires and denies audience "api""#],
    )?;
    // Reported once, however often it repeats.
    assert_problems(
        r#"{ allow = ["*"], require = ["api", "api"], deny = ["api", "api"] }"#,
        &[
            r#"route "orders" both requires and denies audience "api""#,
            r#"route "orders" audiences.require repeats audience "api""#,
            r#"route "orders" audiences.deny repeats audience "api""#,
        ],
    )
}

#[test]
fn policy_lists_repeat_no_value() -> TestResult {
    assert_problems(
        r#"{ allow = ["api", "other", "api", "other", "api"], require = ["api", "api"] }"#,
        &[
            r#"route "orders" audiences.allow repeats audience "api""#,
            r#"route "orders" audiences.allow repeats audience "other""#,
            r#"route "orders" audiences.require repeats audience "api""#,
        ],
    )?;
    assert_problems(
        r#"{ allow = ["*", "*"] }"#,
        &[r#"route "orders" audiences.allow repeats audience "*""#],
    )?;
    assert_problems(
        r#"{ allow = ["*"], deny = ["admin", "admin"] }"#,
        &[r#"route "orders" audiences.deny repeats audience "admin""#],
    )
}

#[test]
fn audiences_hold_no_whitespace() -> TestResult {
    let problems = |policy| policy_problems("audiences", policy);
    assert_eq!(
        problems(r#"{ allow = ["api", "a b"], require = ["api\t"] }"#)?,
        [
            r#"route "orders" audiences.allow has audience "a b", which holds whitespace"#,
            r#"route "orders" audiences.require has audience "api\t", which holds whitespace"#,
        ]
    );
    // Under "*" every value is allowed, so only the shape check stands
    // between a required "a b" and a route that refuses every token.
    assert_eq!(
        problems(
            r#"{ allow = ["*"], require = ["orders.read billing.read"], deny = ["\tadmin"] }"#
        )?,
        [
            r#"route "orders" audiences.require has audience "orders.read billing.read", which holds whitespace"#,
            r#"route "orders" audiences.deny has audience "\tadmin", which holds whitespace"#,
        ]
    );
    // An audience is a URI or any other string, not a scope token.
    Config::from_toml(&route_with_policy(
        "audiences",
        r#"{ allow = ["*"], require = ["commandes.écrire", "a\\b", "say\"hi\""] }"#,
    )?)?;
    Ok(())
}

#[test]
fn scopes_are_rfc_6749_scope_tokens() -> TestResult {
    let problems = |policy| policy_problems("scopes", policy);
    let refused = |field: &str, scope: &str| {
        format!(
            r#"route "orders" scopes.{field} has scope {scope:?}, which is not an RFC 6749 scope token: printable ASCII except space, '"' and '\'"#
        )
    };
    assert_eq!(
        problems(r#"{ allow = ["api", "a b"], require = ["api\t"] }"#)?,
        [refused("allow", "a b"), refused("require", "api\t")]
    );
    // Under "*" every value is allowed, so only the shape check stands
    // between a required scope no token can carry and a route that
    // refuses every token.
    assert_eq!(
        problems(
            r#"{ allow = ["*"], require = ["commandes.écrire", "a\\b", "say\"hi\"", "x y"], deny = ["\tadmin"] }"#
        )?,
        [
            refused("require", "commandes.\u{e9}crire"),
            refused("require", r"a\b"),
            refused("require", r#"say"hi""#),
            refused("require", "x\u{a0}y"),
            refused("deny", "\tadmin"),
        ]
    );
    Config::from_toml(&route_with_policy(
        "scopes",
        r#"{ allow = ["*"], require = ["https://api.example/orders.read", "a!#[]~"] }"#,
    )?)?;
    Ok(())
}

#[test]
fn required_values_must_be_allowed() -> TestResult {
    assert_problems(
        r#"{ allow = ["api"], require = ["api", "other"] }"#,
        &[r#"route "orders" requires audience "other", which its audiences.allow doesn't admit"#],
    )?;
    assert_loads(r#"{ allow = ["*"], require = ["other"], deny = ["root"] }"#)
}

#[test]
fn deny_applies_only_when_allow_is_a_star() -> TestResult {
    let refused = r#"route "orders" audiences.deny applies only when audiences.allow is "*" or omitted; remove the denied audiences from allow instead"#;
    for policy in [
        r#"{ allow = ["api", "other"], deny = ["other"] }"#,
        r#"{ allow = ["api"], deny = ["admin"] }"#,
        r#"{ allow = ["api"], require = ["api"], deny = ["api"] }"#,
    ] {
        assert_problems(policy, &[refused])?;
    }
    for policy in [
        r#"{ allow = ["api"], deny = [] }"#,
        r#"{ allow = ["*"], deny = ["admin"] }"#,
        r#"{ deny = ["admin"] }"#,
    ] {
        assert_loads(policy)?;
    }
    Ok(())
}

#[test]
fn a_route_s_scopes_pass_the_same_checks_as_its_audiences() -> TestResult {
    let mut route = orders(&[ANY], &["read", "write", "admin"])?;
    route.scopes.require = names(&["read"]);
    assert_eq!(route.scopes.refusal(&["read", "write"]), None);
    assert_eq!(route.scopes.refusal(&[]), Some(Refusal::Missing("read")));
    assert_eq!(route.scopes.refusal(&["x"]), Some(Refusal::Outside("x")));
    assert_eq!(
        route.scopes.refusal(&["read", "x"]),
        Some(Refusal::Outside("x"))
    );
    assert_eq!(
        route.scopes.refusal(&["write"]),
        Some(Refusal::Missing("read"))
    );
    route.scopes.allow = names(&[ANY]);
    route.scopes.deny = names(&["admin"]);
    assert_eq!(
        route.scopes.refusal(&["read", "admin"]),
        Some(Refusal::Denied("admin"))
    );
    Ok(())
}

#[test]
fn a_scope_table_loads_with_require_and_deny() -> TestResult {
    let table = ROUTE.replace("scopes = { allow = [\"orders.read\"] }\n", "")
        + "\n[routes.scopes]\nallow = [\"*\"]\nrequire = [\"orders.read\"]\ndeny = [\"admin\"]\n";
    let config = Config::from_toml(&with_route(&table))?;
    let scopes = &route(&config, 0)?.scopes;
    assert_eq!(scopes.allow, [ANY]);
    assert_eq!(scopes.require, ["orders.read"]);
    assert_eq!(scopes.deny, ["admin"]);
    let config = Config::from_toml(&with_route(ROUTE))?;
    let scopes = &route(&config, 0)?.scopes;
    assert!(scopes.require.is_empty(), "require defaults to none");
    assert!(scopes.deny.is_empty(), "deny defaults to none");
    Ok(())
}

#[test]
fn a_scope_table_refuses_unknown_keys() -> TestResult {
    let text = route_with(
        r#"scopes = { allow = ["orders.read"] }"#,
        r#"scopes = { allow = ["orders.read"], required = ["orders.read"] }"#,
    );
    assert!(parse_error(&text)?.contains("unknown field `required`"));
    Ok(())
}

/// The route keys a policy table replaced.
const REMOVED_KEYS: [&str; 3] = ["allowed_audiences", "allowed_scopes", "required_scopes"];

/// Checks that the orders route with `line` added is refused at `column`
/// of that line with `message`.
fn refused_key(line: &str, column: usize, message: &str) -> TestResult {
    let text = route_with(
        r#"scopes = { allow = ["orders.read"] }"#,
        &format!("scopes = {{ allow = [\"orders.read\"] }}\n{line}"),
    );
    let number = text
        .lines()
        .position(|text| text == line)
        .ok_or("no refused line")?
        + 1;
    assert_eq!(
        parse_error(&text)?,
        format!("line {number}, column {column}: {message}")
    );
    Ok(())
}

#[test]
fn allowed_audiences_is_refused_naming_its_replacement() -> TestResult {
    refused_key(
        r#"allowed_audiences = ["api"]"#,
        21,
        "allowed_audiences is replaced by [routes.audiences]; move its values to audiences.allow, which also refuses a token carrying any audience outside it. An empty allowed_audiences refused every token; to keep that, remove the route",
    )
}

#[test]
fn allowed_scopes_is_refused_naming_its_replacement() -> TestResult {
    refused_key(
        r#"allowed_scopes = ["orders.read"]"#,
        18,
        "allowed_scopes is replaced by [routes.scopes]; move its values to scopes.allow, where an omitted allow means \"*\" and an empty one is refused. An empty allowed_scopes refused every token; to keep that, remove the route",
    )
}

/// An empty `allowed_scopes` refused every token. Moving it to an empty
/// `scopes.allow` is refused too, so the guidance says to remove the route
/// instead.
#[test]
fn an_empty_allowed_scopes_is_told_to_remove_the_route() -> TestResult {
    refused_key(
        "allowed_scopes = []",
        18,
        "allowed_scopes is replaced by [routes.scopes]; move its values to scopes.allow, where an omitted allow means \"*\" and an empty one is refused. An empty allowed_scopes refused every token; to keep that, remove the route",
    )
}

#[test]
fn an_empty_allowed_audiences_is_told_to_remove_the_route() -> TestResult {
    refused_key(
        "allowed_audiences = []",
        21,
        "allowed_audiences is replaced by [routes.audiences]; move its values to audiences.allow, which also refuses a token carrying any audience outside it. An empty allowed_audiences refused every token; to keep that, remove the route",
    )
}

#[test]
fn required_scopes_is_refused_naming_its_replacement() -> TestResult {
    refused_key(
        r#"required_scopes = ["orders.read"]"#,
        19,
        "required_scopes is replaced by [routes.scopes]; move its values to scopes.require",
    )
}

#[test]
fn a_route_shows_no_trace_of_the_removed_keys() -> TestResult {
    let config = Config::from_toml(&with_route(ROUTE))?;
    let shown = format!("{:?}", route(&config, 0)?);
    for key in REMOVED_KEYS {
        assert!(!shown.contains(key), "{key}: {shown}");
    }
    Ok(())
}

#[test]
fn removed_keys_outside_a_route_are_unknown_fields() -> TestResult {
    for key in REMOVED_KEYS {
        let error = parse_error(&okta_with(&format!("{key} = [\"api\"]")))?;
        assert!(
            error.contains(&format!("unknown field `{key}`, expected")),
            "{error}"
        );
    }
    Ok(())
}

#[test]
fn an_omitted_allow_admits_any_value() -> TestResult {
    for list in POLICIES {
        for policy in ["{}", r#"{ require = ["api"] }"#, r#"{ deny = ["admin"] }"#] {
            let config = Config::from_toml(&route_with_policy(list, policy)?)?;
            for (kind, policy_of) in route(&config, 0)?.policies() {
                if kind.key() == list {
                    assert_eq!(policy_of.allow, [ANY], "{list} = {policy}");
                }
            }
            assert!(config.warnings().0.is_empty(), "{list} = {policy}");
        }
    }
    let config = Config::from_toml(&route_with_policy("scopes", r#"{ deny = ["admin"] }"#)?)?;
    let scopes = &route(&config, 0)?.scopes;
    assert_eq!(scopes.refusal(&["read"]), None);
    assert_eq!(scopes.refusal(&[]), None);
    assert_eq!(scopes.refusal(&["admin"]), Some(Refusal::Denied("admin")));
    Ok(())
}

#[test]
fn an_empty_allow_is_refused_naming_both_ways_out() -> TestResult {
    assert_problems(
        "{ allow = [] }",
        &[
            r#"route "orders" audiences.allow is empty; omit allow to admit any audience, or remove the route to refuse every token"#,
        ],
    )
}

#[test]
fn a_star_allow_raises_no_warning() -> TestResult {
    for list in ["audiences", "scopes"] {
        for policy in [
            r#"{ allow = ["*"] }"#,
            r#"{ allow = ["*"], require = ["api"] }"#,
        ] {
            assert!(
                policy_warnings(list, policy)?.is_empty(),
                "{list} = {policy}"
            );
        }
    }
    Ok(())
}

#[test]
fn a_clean_config_has_no_warnings() -> TestResult {
    let config = Config::from_toml(&with_route(ROUTE))?;
    assert_eq!(config.warnings(), Warnings::default());
    assert_eq!(config.warnings().to_string(), "");
    Ok(())
}

#[test]
fn empty_lists_warn_as_omissions() -> TestResult {
    let route = ROUTE.replace(
        r#"scopes = { allow = ["orders.read"] }"#,
        "scopes = { allow = [\"orders.read\"] }\nallow = []",
    );
    let text = with_route(&route).replace(r#"allow = ["10.0.0.0/8"]"#, "allow = []");
    let warnings = Config::from_toml(&text)?.warnings();
    assert_eq!(
        warnings.0,
        [
            "gateway.allow is empty; every client will be denied",
            r#"route "orders": allow is empty; every client will be denied"#,
        ]
    );
    assert_eq!(
        warnings.to_string().lines().next(),
        Some("warning: gateway.allow is empty; every client will be denied")
    );
    Ok(())
}

#[test]
fn accept_anything_entries_warn_as_decisions() -> TestResult {
    let route = ROUTE.replace(
        r#"scopes = { allow = ["orders.read"] }"#,
        "scopes = { allow = [\"orders.read\"] }
allow = [\"::/0\"]",
    );
    let text = with_route(&route).replace(
        r#"allow = ["10.0.0.0/8"]"#,
        r#"allow = ["0.0.0.0/0", "10.0.0.0/8", "::/0"]"#,
    );
    let warnings = Config::from_toml(&text)?.warnings();
    assert_eq!(
        warnings.0,
        [
            "gateway.allow has 0.0.0.0/0; every address is allowed",
            "gateway.allow has ::/0; every address is allowed",
            r#"route "orders": allow has ::/0; every address is allowed"#,
        ]
    );
    Ok(())
}

/// A second trusted issuer, validated by introspection, that accepts
/// `other`.
const INTROSPECTED: &str = r#"
[trusted_issuers.corp]
sub_prefix = "corp"
issuer = "https://corp.example.com"
audiences = ["other"]
validation = "introspection"
introspection_url = "https://corp.example.com/introspect"
client_id = "tsong"
client_secret = { env = "SECRET" }
"#;

const UNSERVED: &str = r#"route "orders": audiences admits no audience a trusted issuer accepts; every token will be refused"#;

#[test]
fn a_route_no_trusted_issuer_can_serve_warns() -> TestResult {
    for policy in [
        r#"{ allow = ["other"] }"#,
        r#"{ allow = ["a", "b"] }"#,
        r#"{ allow = ["*"], deny = ["api"] }"#,
    ] {
        let text = route_with(
            r#"audiences = { allow = ["api"] }"#,
            &format!("audiences = {policy}"),
        );
        assert_eq!(
            Config::from_toml(&text)?.warnings().0,
            [UNSERVED],
            "{policy}"
        );
    }
    for policy in [
        r#"{ allow = ["other", "api"] }"#,
        r#"{ allow = ["*"], deny = ["other"] }"#,
    ] {
        let text = route_with(
            r#"audiences = { allow = ["api"] }"#,
            &format!("audiences = {policy}"),
        );
        assert_eq!(
            Config::from_toml(&text)?.warnings(),
            Warnings::default(),
            "{policy}"
        );
    }
    Ok(())
}

#[test]
fn a_star_route_denying_every_issuer_audience_warns() -> TestResult {
    let text = route_with(
        r#"audiences = { allow = ["api"] }"#,
        r#"audiences = { allow = ["*"], deny = ["api", "web"] }"#,
    )
    .replace(r#"audiences = ["api"]"#, r#"audiences = ["api", "web"]"#);
    assert_eq!(Config::from_toml(&text)?.warnings().0, [UNSERVED]);
    let text = text.replace(r#"deny = ["api", "web"]"#, r#"deny = ["api"]"#);
    assert_eq!(Config::from_toml(&text)?.warnings(), Warnings::default());
    Ok(())
}

#[test]
fn audiences_only_an_introspected_issuer_accepts_do_not_serve_a_route() -> TestResult {
    let route = ROUTE.replace(
        r#"audiences = { allow = ["api"] }"#,
        r#"audiences = { allow = ["other"] }"#,
    );
    let text = format!("{}{OKTA}{INTROSPECTED}{route}", minimal());
    assert_eq!(Config::from_toml(&text)?.warnings().0, [UNSERVED]);
    Ok(())
}

#[test]
fn a_route_does_not_warn_when_no_trusted_issuer_validates_jwts() -> TestResult {
    for issuers in ["", INTROSPECTED] {
        let route = ROUTE.replace(
            r#"audiences = { allow = ["api"] }"#,
            r#"audiences = { allow = ["missing"] }"#,
        );
        let text = format!("{}{issuers}{route}", minimal());
        assert_eq!(
            Config::from_toml(&text)?.warnings(),
            Warnings::default(),
            "{issuers}"
        );
    }
    Ok(())
}

#[test]
fn a_route_may_deny_its_append_audience() -> TestResult {
    // deny refuses an inbound token already minted for the route;
    // append_audience adds to the minted one.
    let text = route_with(
        r#"audiences = { allow = ["api"] }"#,
        r#"audiences = { allow = ["*"], deny = ["orders.example.com"] }"#,
    );
    let config = Config::from_toml(&text)?;
    assert_eq!(route(&config, 0)?.audiences.deny, ["orders.example.com"]);
    assert_eq!(config.warnings(), Warnings::default());
    Ok(())
}

#[test]
fn the_read_timeout_defaults_to_a_minute_and_a_route_may_override_it() -> TestResult {
    let second = ROUTE
        .replace(r#"name = "orders""#, r#"name = "slow""#)
        .replace(
            r#"host = "orders.example.com""#,
            r#"host = "slow.example.com""#,
        )
        .replace(
            r#"scopes = { allow = ["orders.read"] }"#,
            "scopes = { allow = [\"orders.read\"] }\nread_timeout = \"00:05:00\"",
        );
    let config = Config::from_toml(&with_route(&format!("{ROUTE}{second}")))?;
    assert_eq!(config.gateway.read_timeout, Duration::from_secs(60));
    assert_eq!(
        route(&config, 0)?.read_timeout(&config.gateway),
        Duration::from_secs(60)
    );
    assert_eq!(
        route(&config, 1)?.read_timeout(&config.gateway),
        Duration::from_secs(300)
    );
    let text = with_route(ROUTE).replace(
        "[gateway.cache]",
        "read_timeout = \"00:01:30\"\n\n[gateway.cache]",
    );
    let config = Config::from_toml(&text)?;
    assert_eq!(
        route(&config, 0)?.read_timeout(&config.gateway),
        Duration::from_secs(90)
    );
    Ok(())
}

#[test]
fn read_timeouts_are_above_zero() -> TestResult {
    let text = route_with(
        r#"scopes = { allow = ["orders.read"] }"#,
        "scopes = { allow = [\"orders.read\"] }\nread_timeout = \"00:00:00\"",
    )
    .replace(
        "[gateway.cache]",
        "read_timeout = \"00:00:00\"\n\n[gateway.cache]",
    );
    assert_eq!(
        problems(&text)?,
        [
            r#"route "orders" read_timeout must be above zero"#,
            "gateway.read_timeout must be above zero",
        ]
    );
    let bad = route_with(
        r#"scopes = { allow = ["orders.read"] }"#,
        "scopes = { allow = [\"orders.read\"] }\nread_timeout = \"soon\"",
    );
    parse_error(&bad)?;
    Ok(())
}

#[test]
fn every_problem_is_reported() {
    let text = minimal()
        .replace("https://tsong", "http://tsong")
        .replace("max_entries = 10", "max_entries = 0");
    let message = Config::from_toml(&text).map_err(|error| error.to_string());
    assert_eq!(
        message.err().as_deref(),
        Some(
            "invalid config:\n- issuer.url must be https\n- gateway.cache.max_entries must be above zero\n"
        )
    );
}

#[test]
fn without_a_directory_key_paths_must_be_absolute() -> TestResult {
    match Config::from_text(&minimal(), None) {
        Err(ConfigError::Invalid(problems)) => assert_eq!(
            problems.0,
            [
                r#"issuer.signing.keys "k1" private_key must be an absolute path, since the config has no directory"#
            ]
        ),
        other => return Err(format!("expected invalid, got {other:?}").into()),
    }
    let absolute = std::env::temp_dir().join("k1.pem");
    let text = minimal().replace(
        r#"private_key = { file = "k1.pem" }"#,
        &format!("private_key = {}", file_ref(&absolute)?),
    );
    let config = Config::from_text(&text, None)?;
    assert_eq!(private_key(&config), Some(file_ref(&absolute)?));
    Ok(())
}

#[test]
fn a_directory_resolves_relative_key_paths() -> TestResult {
    let dir = std::env::temp_dir();
    let config = Config::from_text(&minimal(), Some(&dir))?;
    assert_eq!(private_key(&config), Some(file_ref(&dir.join("k1.pem"))?));
    Ok(())
}

#[test]
fn hex_is_lowercase_and_two_digits_a_byte() {
    assert_eq!(hex(&[0x00, 0x0f, 0xa0, 0xff]), "000fa0ff");
    assert_eq!(hex(&[]), "");
}

#[test]
fn the_retired_secret_fields_are_refused() {
    let path = minimal().replace("private_key = { file = \"k1.pem\" }", "path = \"k1.pem\"");
    assert!(Config::from_toml(&path).is_err());
    let env = okta_with("client_secret_env = \"SECRET\"");
    assert!(Config::from_toml(&env).is_err());
}

#[test]
fn a_secret_field_takes_only_a_reference() -> TestResult {
    let not_a_table = NOT_A_REFERENCE;
    let not_one = "a secret reference must have exactly one key, env or file";
    for (written, expected) in [
        ("\"hunter2\"", not_a_table),
        ("\"env:SECRET\"", not_a_table),
        ("1234", not_a_table),
        ("true", not_a_table),
        ("[\"hunter2\"]", not_a_table),
        ("2026-11-18", not_a_table),
        ("2026-11-18T10:00:00Z", not_a_table),
        (
            "{ env = 2026-11-18 }",
            "a secret reference's id must be a string",
        ),
        ("{}", not_one),
        ("{ env = \"A\", file = \"b\" }", not_one),
        (
            "{ aws-sm = \"arn\" }",
            "a secret reference's key must be env or file",
        ),
        ("{ env = 1234 }", "a secret reference's id must be a string"),
        (
            "{ env = [\"x\"] }",
            "a secret reference's id must be a string",
        ),
        (
            "{ env = { a = \"x\" } }",
            "a secret reference's id must be a string",
        ),
        (
            "{ file = \"\" }",
            "a secret reference's id must not be empty",
        ),
    ] {
        let text = okta_with(&format!("client_secret = {written}"));
        let error = Config::from_toml(&text)
            .err()
            .ok_or("a bad reference was accepted")?
            .to_string();
        assert!(error.contains(expected), "{written}: {error}");
    }
    Ok(())
}

#[test]
fn a_client_secret_file_is_taken_from_the_config_directory() -> TestResult {
    let dir = std::env::temp_dir();
    let text = okta_with("client_secret = { file = \"okta.secret\" }");
    let config = Config::from_text(&text, Some(&dir))?;
    let secret = trusted(&config, "okta")?.client_secret.as_ref();
    assert_eq!(
        secret.map(ToString::to_string),
        Some(file_ref(&dir.join("okta.secret"))?)
    );
    match Config::from_text(&text, None) {
        Err(ConfigError::Invalid(problems)) => assert_eq!(
            problems.0,
            [
                r#"issuer.signing.keys "k1" private_key must be an absolute path, since the config has no directory"#,
                "trusted_issuers.okta.client_secret must be an absolute path, since the config has no directory",
            ]
        ),
        other => return Err(format!("expected invalid, got {other:?}").into()),
    }
    let env = okta_with("client_secret = { env = \"OKTA\" }");
    let config = Config::from_text(&env, Some(&dir))?;
    assert_eq!(
        trusted(&config, "okta")?
            .client_secret
            .as_ref()
            .map(ToString::to_string),
        Some(r#"{ env = "OKTA" }"#.to_owned())
    );
    Ok(())
}

#[test]
fn a_secret_written_in_by_mistake_is_never_quoted() -> TestResult {
    let text = okta_with("client_secret = \"hunter2\"");
    let error = Config::from_toml(&text)
        .err()
        .ok_or("a raw secret was accepted")?
        .to_string();
    assert!(!error.contains("hunter2"), "{error}");
    assert!(error.contains("a secret must be a reference"), "{error}");
    assert!(error.contains("line 27"), "{error}");
    Ok(())
}

#[test]
fn a_reference_is_its_scheme_and_id() -> TestResult {
    let text = okta_with(r#"client_secret = { file = 'C:\keys\k1.pem' }"#);
    let config = Config::from_toml(&text)?;
    let reference = trusted(&config, "okta")?
        .client_secret
        .as_ref()
        .ok_or("no client_secret")?;
    assert_eq!(reference.scheme(), Scheme::File);
    assert_eq!(reference.id(), r"C:\keys\k1.pem");
    assert_eq!(reference.to_string(), r#"{ file = "C:\\keys\\k1.pem" }"#);
    let reference = SecretRef::new(Scheme::Env, "A:B")?;
    assert_eq!(reference.scheme(), Scheme::Env);
    assert_eq!(reference.id(), "A:B");
    assert_eq!(reference.to_string(), r#"{ env = "A:B" }"#);
    assert_eq!(
        SecretRef::new(Scheme::Env, "").err(),
        Some(SecretRefError::NoId)
    );
    Ok(())
}

#[test]
fn a_reference_from_another_format_is_refused_by_shape() {
    use serde::Deserialize;
    use serde::de::value::{Error, MapDeserializer, UnitDeserializer};
    let unit = SecretRef::deserialize(UnitDeserializer::<Error>::new());
    assert_eq!(
        unit.err().map(|error| error.to_string()),
        Some(NOT_A_REFERENCE.into())
    );
    let map = MapDeserializer::<_, Error>::new([("env", ())].into_iter());
    assert_eq!(
        SecretRef::deserialize(map)
            .err()
            .map(|error| error.to_string()),
        Some(NOT_A_REFERENCE.into())
    );
}

#[test]
fn a_long_number_written_in_by_mistake_is_never_quoted() -> TestResult {
    for written in [
        "99999999999999999999",
        "-99999999999999999999",
        "{ env = 99999999999999999999 }",
        "{ env = -99999999999999999999 }",
    ] {
        let text = okta_with(&format!("client_secret = {written}"));
        let error = Config::from_toml(&text)
            .err()
            .ok_or("a raw secret was accepted")?
            .to_string();
        assert!(!error.contains("99999"), "{written}: {error}");
    }
    Ok(())
}

/// Every shape a secret written in by mistake might take. The secret is
/// `SEKRET`, and no error may quote it.
const MISTAKES: [&str; 16] = [
    r#"client_secret = "SEKRET""#,
    r#"client_secret = "SEK\qRET""#,
    "client_secret = SEKRET",
    "client_secret = -SEKRET",
    "client_secret = 0xSEKRET",
    "client_secret = '''SEKRET\nmore'''\nclient_secret = 1",
    r#"client_secret = [ "SEKRET" ]"#,
    r#"client_secret = { SEKRET = "x" }"#,
    r#"client_secret = { env = "x", env = "SEKRET" }"#,
    r#"client_secret = { env = "x", SEKRET }"#,
    r#"client_secret = { env = { SEKRET = 1 } }"#,
    r#"client_secret = { "$__toml_private_datetime" = "SEKRET" }"#,
    "client_secret = 9999999999999999999999SEKRET",
    "client_secret = 1.5e300",
    "client_secret = 1979-05-27T07:32:00Z",
    "client_secret = { env = 1979-05-27 }",
];

#[test]
fn no_mistaken_secret_reaches_an_error() -> TestResult {
    for mistake in MISTAKES {
        let text = okta_with(mistake);
        let error = Config::from_toml(&text)
            .err()
            .ok_or("a mistaken secret was accepted")?
            .to_string();
        assert!(!error.contains("SEKRET"), "{mistake}\n{error}");
        assert!(!error.contains("1979"), "{mistake}\n{error}");
        assert!(!error.contains("1.5e300"), "{mistake}\n{error}");
    }
    Ok(())
}

#[test]
fn a_literal_star_in_a_token_is_never_admitted() -> TestResult {
    let config = Config::from_toml(&route_with_policy("scopes", r#"{ deny = ["admin"] }"#)?)?;
    let scopes = &route(&config, 0)?.scopes;
    assert_eq!(scopes.refusal(&["orders.read", ANY]), Some(Refusal::Any));
    let route = orders(&[ANY], &[ANY])?;
    assert_eq!(route.audiences.refusal(&[ANY]), Some(Refusal::Any));
    assert_eq!(route.scopes.refusal(&[ANY]), Some(Refusal::Any));
    assert_eq!(Policy::default().refusal(&["a", ANY]), Some(Refusal::Any));
    Ok(())
}

#[test]
fn credential_names_default_and_may_be_set() -> TestResult {
    let config = Config::from_toml(&minimal())?;
    assert_eq!(
        config.gateway.refused_query_params,
        ["private_token", "job_token", "api_key"]
    );
    assert_eq!(
        config.gateway.refused_headers,
        ["PRIVATE-TOKEN", "JOB-TOKEN", "X-API-Key"]
    );
    let text = minimal().replace(
        "[gateway.cache]",
        "refused_query_params = [\"sig\"]\nrefused_headers = [\"X-Session\"]\n\n[gateway.cache]",
    );
    let config = Config::from_toml(&text)?;
    assert_eq!(config.gateway.refused_query_params, ["sig"]);
    assert_eq!(config.gateway.refused_headers, ["X-Session"]);
    // With access_token always refused, an empty list only drops the rest.
    let text = minimal().replace(
        "[gateway.cache]",
        "refused_query_params = []\n\n[gateway.cache]",
    );
    assert!(
        Config::from_toml(&text)?
            .gateway
            .refused_query_params
            .is_empty()
    );
    Ok(())
}

#[test]
fn credential_names_that_would_turn_the_check_off_or_never_match_are_refused() -> TestResult {
    for (lists, problem) in [
        (
            "refused_query_params = [\"__\"]",
            "gateway.refused_query_params has \"__\", which has no letters or digits",
        ),
        (
            "refused_headers = []",
            "gateway.refused_headers is empty; leave it unset for the defaults",
        ),
        (
            "refused_headers = [\"X API Key\"]",
            "gateway.refused_headers has \"X API Key\", which isn't a header name",
        ),
        (
            "refused_headers = [\"\"]",
            "gateway.refused_headers has \"\", which isn't a header name",
        ),
        (
            "refused_headers = [\"Authorization\"]",
            "gateway.refused_headers may not hold Authorization, which the gateway reads, sets or strips itself",
        ),
        (
            "refused_headers = [\"proxy-authorization\"]",
            "gateway.refused_headers may not hold proxy-authorization, which the gateway reads, sets or strips itself",
        ),
        (
            "refused_headers = [\"Proxy_Authorization\"]",
            "gateway.refused_headers may not hold Proxy_Authorization, which the gateway reads, sets or strips itself",
        ),
        (
            "refused_headers = [\"AUTHORIZATION\"]",
            "gateway.refused_headers may not hold AUTHORIZATION, which the gateway reads, sets or strips itself",
        ),
        (
            "refused_headers = [\"host\"]",
            "gateway.refused_headers may not hold host, which the gateway reads, sets or strips itself",
        ),
        (
            "refused_headers = [\"X_Request_Id\"]",
            "gateway.refused_headers may not hold X_Request_Id, which the gateway reads, sets or strips itself",
        ),
        (
            "refused_headers = [\"traceparent\"]",
            "gateway.refused_headers may not hold traceparent, which the gateway reads, sets or strips itself",
        ),
        (
            "refused_headers = [\"Forwarded\"]",
            "gateway.refused_headers may not hold Forwarded, which the gateway reads, sets or strips itself",
        ),
        (
            "refused_headers = [\"X_Forwarded_Host\"]",
            "gateway.refused_headers may not hold X_Forwarded_Host, which the gateway reads, sets or strips itself",
        ),
        (
            "refused_headers = [\"--\"]",
            "gateway.refused_headers has \"--\", which has no letters or digits",
        ),
    ] {
        let text = minimal().replace("[gateway.cache]", &format!("{lists}\n\n[gateway.cache]"));
        assert_eq!(problems(&text)?, [problem], "{lists}");
    }
    Ok(())
}

#[test]
fn names_normalize_as_the_gateway_reads_them() {
    use tsong_config::normalize_name;
    for (name, normalized) in [
        ("access_token", "accesstoken"),
        ("ACCESS.Token", "accesstoken"),
        ("acce\u{17F}s-to\u{212A}en", "accesstoken"),
        ("\u{FF21}ccess\u{FF3F}token", "accesstoken"),
        ("pr\u{131}vate_token", "privatetoken"),
        ("PR\u{130}VATE_TOKEN", "privatetoken"),
        ("acce\u{DF}_token", "accesstoken"),
        ("\u{FB01}le\u{FB00}", "fileff"),
        ("\u{FB02}\u{FB03}\u{FB04}", "flffiffl"),
        ("\u{FB05}\u{FB06}", "stst"),
        (
            "\u{149}\u{1F0}\u{1E96}\u{1E97}\u{1E98}\u{1E99}\u{1E9A}",
            "njhtwya",
        ),
        (
            "\u{1D41A}\u{24B6}\u{AA}\u{BA}\u{1D43}\u{2090}\u{2075}",
            "aaaoaa5",
        ),
        ("\u{1E9E}\u{1D6A4}\u{1F133}\u{33AF}", "ssidrads2"),
        ("\u{1C4}\u{2163}\u{FF10}", "dziv0"),
        ("api key 2", "apikey2"),
        ("__", ""),
    ] {
        assert_eq!(normalize_name(name), normalized, "{name}");
    }
}

#[test]
fn a_nul_or_bracket_ends_a_name_however_written() {
    use tsong_config::ends_name;
    for c in ['\0', '[', '\u{FF3B}', '\u{FE47}'] {
        assert!(ends_name(c), "{}", c.escape_unicode());
    }
    for c in ['a', ']', '_', '\u{FF3D}', '\u{2045}'] {
        assert!(!ends_name(c), "{}", c.escape_unicode());
    }
}

/// Every character, read by each case mapping or compatibility
/// normalization a downstream could apply, or two of them in turn,
/// folds to the ASCII letters and digits that reading gives, and ends a
/// name when its decomposition holds a NUL or `[`.
#[test]
fn every_reading_of_a_character_as_ascii_is_its_fold() {
    use icu_normalizer::DecomposingNormalizerBorrowed;
    use tsong_config::{compatible_ascii, ends_name, normalize_name};
    let nfkd = DecomposingNormalizerBorrowed::new_nfkd();
    let mappings: [&dyn Fn(&str) -> String; 3] =
        [&|s| s.to_lowercase(), &|s| s.to_uppercase(), &|s| {
            nfkd.normalize(s).into_owned()
        }];
    let then: [&dyn Fn(&str) -> String; 4] =
        [&|s| s.to_owned(), mappings[0], mappings[1], mappings[2]];
    let ascii = |s: &str| -> String {
        s.chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_lowercase())
            .collect()
    };
    for c in (char::MIN..=char::MAX).filter(|c| !c.is_ascii()) {
        let code = c.escape_unicode();
        let text = c.to_string();
        assert_eq!(
            ends_name(c),
            nfkd.normalize(&text).contains(['\0', '[']),
            "{code}"
        );
        let decomposed = nfkd.normalize(&text);
        assert_eq!(
            compatible_ascii(c).as_deref(),
            Some(&*decomposed).filter(|ascii| ascii.is_ascii()),
            "{code}"
        );
        let folded = normalize_name(&text);
        let mut agrees = folded.is_empty();
        for first in mappings {
            let once = first(&text);
            for second in then {
                let reading = ascii(&second(&once));
                if !reading.is_empty() {
                    assert_eq!(folded, reading, "{code}");
                    agrees = true;
                }
            }
        }
        assert!(agrees, "{code} folds to {folded}, which no reading gives");
    }
}
