//! Tsong's configuration: the issuer, the gateway, the trusted inbound
//! issuers, claim mapping and routes.
//!
//! [`Config::from_toml`] parses a document and validates it as a whole, so
//! a config either loads with every reference resolved or fails with every
//! problem listed. Unknown fields are errors: a misspelled security setting
//! must not fall back to its default.

mod bootstrap;
mod duration;
mod lint;
mod names;
mod network;
mod parse;
mod secret;
mod store;
mod token_type;
mod validate;

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ipnet::IpNet;
use serde::Deserialize;
use serde::de::IgnoredAny;
use url::Url;

pub use bootstrap::{
    Admin, AuditWriter, Bootstrap, BootstrapError, Health, MAX_AUDIT_QUEUE, MAX_AUDIT_SHUTDOWN,
    Source,
};
pub use lint::Warnings;
pub use names::{compatible_ascii, ends_name, fold_name_char, normalize_name};
pub use network::{allowed, client_ip};
pub use parse::ParseError;
pub use secret::{Scheme, SecretRef, SecretRefError};
pub use store::{ConfigStore, Fetched, FileStore, LoadFuture, Snapshot, hex};
pub use token_type::TokenType;
pub use validate::{Problems, RESERVED_CLAIMS};

/// A whole Tsong configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub issuer: Issuer,
    pub gateway: Gateway,
    #[serde(default)]
    pub trusted_issuers: BTreeMap<String, TrustedIssuer>,
    #[serde(default)]
    pub claims: Claims,
    #[serde(default)]
    pub routes: Vec<Route>,
}

/// The token exchange issuer Tsong hosts.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Issuer {
    /// The `iss` of every token Tsong signs, exactly as written, and the
    /// base of its discovery document. An https URL.
    pub url: String,
    /// Where the issuer serves the token endpoint, JWKS and discovery.
    pub listen: SocketAddr,
    /// The longest lifetime of a token Tsong signs.
    #[serde(with = "duration")]
    pub token_lifetime: Duration,
    /// Allowance for clocks that disagree: added to inbound `exp` and taken
    /// off inbound `nbf`, and taken off every cache lifetime.
    #[serde(with = "duration")]
    pub clock_skew: Duration,
    pub signing: Signing,
}

/// Where the issuer's signing keys come from.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signing {
    pub provider: KeyProvider,
    pub keys: Vec<KeyEntry>,
}

/// A source of signing keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyProvider {
    /// A PKCS#8 PEM private key, read through its secret reference and
    /// signing in process.
    File,
}

/// An algorithm Tsong signs with: the asymmetric JWS algorithms, as
/// inbound validation accepts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
pub enum SigningAlgorithm {
    RS256,
    RS384,
    RS512,
    PS256,
    PS384,
    PS512,
    #[default]
    ES256,
    ES384,
    EdDSA,
}

impl SigningAlgorithm {
    /// The JWS `alg` name.
    pub fn name(self) -> &'static str {
        match self {
            Self::RS256 => "RS256",
            Self::RS384 => "RS384",
            Self::RS512 => "RS512",
            Self::PS256 => "PS256",
            Self::PS384 => "PS384",
            Self::PS512 => "PS512",
            Self::ES256 => "ES256",
            Self::ES384 => "ES384",
            Self::EdDSA => "EdDSA",
        }
    }
}

impl std::fmt::Display for SigningAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// One signing key.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyEntry {
    pub kid: String,
    /// The algorithm the key signs with. Unset, ES256.
    #[serde(default)]
    pub algorithm: SigningAlgorithm,
    pub state: KeyState,
    /// The PKCS#8 PEM private key, for the file provider.
    pub private_key: Option<SecretRef>,
}

/// Whether a key signs, or is only published.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyState {
    /// Signs new tokens. At most one key per algorithm is active.
    Active,
    /// Published in JWKS until the tokens it signed expire; never signs.
    Retiring,
}

/// The reverse proxy.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gateway {
    pub listen: SocketAddr,
    /// Proxies whose `X-Forwarded-For` hops are believed.
    #[serde(default)]
    pub trusted_proxies: Vec<IpNet>,
    /// Client ranges allowed through. Empty denies every client;
    /// `["0.0.0.0/0", "::/0"]` allows every client.
    pub allow: Vec<IpNet>,
    /// The longest the gateway waits on a downstream between reads, before
    /// answering 504. A route may set its own.
    #[serde(default = "default_read_timeout", with = "duration")]
    pub read_timeout: Duration,
    /// Query parameter names that carry a credential, refused beside
    /// `access_token`, which is always refused. A request whose query has
    /// one, read as a downstream could read it, is refused, bearer token or
    /// not. Unset, the defaults; empty, only `access_token`.
    #[serde(default = "default_refused_query_params")]
    pub refused_query_params: Vec<String>,
    /// Headers that carry a credential Tsong doesn't exchange, matched by
    /// normalized name, as query names are, so `X_API_Key` is `X-API-Key`.
    /// A request with one is refused, bearer token or not. Unset, the
    /// defaults.
    #[serde(default = "default_refused_headers")]
    pub refused_headers: Vec<String>,
    pub cache: Cache,
}

fn default_read_timeout() -> Duration {
    Duration::from_secs(60)
}

/// The query parameter always refused, whatever the config says: RFC
/// 6750's `access_token`.
pub const ACCESS_TOKEN: &str = "access_token";

/// The query parameters refused by default beside `access_token`:
/// GitLab's `private_token` and `job_token`, and `api_key`.
pub fn default_refused_query_params() -> Vec<String> {
    ["private_token", "job_token", "api_key"]
        .map(String::from)
        .into()
}

/// The headers refused by default: GitLab's `PRIVATE-TOKEN` and
/// `JOB-TOKEN`, and `X-API-Key`.
pub fn default_refused_headers() -> Vec<String> {
    ["PRIVATE-TOKEN", "JOB-TOKEN", "X-API-Key"]
        .map(String::from)
        .into()
}

/// The exchanged-token cache.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cache {
    pub max_entries: u64,
}

/// An issuer whose tokens Tsong accepts.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedIssuer {
    /// The `iss` its tokens carry, compared exactly. An https URL.
    pub issuer: String,
    /// Put before its subjects in the tokens Tsong signs, as
    /// `<sub_prefix>:<sub>`, so two issuers' subjects never collide.
    /// Lowercase letters, digits and `-`, unique among trusted issuers.
    /// Changing it changes the identity of every subject from this issuer.
    pub sub_prefix: String,
    /// The `aud` values Tsong accepts from it.
    pub audiences: Vec<String>,
    #[serde(default)]
    pub validation: Validation,
    /// The algorithms its JWTs may be signed with.
    #[serde(default)]
    pub algorithms: Vec<InboundAlgorithm>,
    /// The `typ` header values its JWTs may carry. Compared as media
    /// types: without regard to case, with `application/` optional. Unset,
    /// `["at+jwt"]` (RFC 9068). A token without `typ` is refused unless
    /// `require_token_type` is false.
    #[serde(default = "token_type::default_token_types")]
    pub token_types: Vec<TokenType>,
    /// Whether a token must carry `typ`. Unset, true. False is for an
    /// issuer whose access tokens carry none, and gives up explicit typing
    /// (RFC 8725 section 3.11) for it: a token without `typ` passes, but a
    /// `typ` that is present must still be one of `token_types`.
    #[serde(default = "default_require_token_type")]
    pub require_token_type: bool,
    /// Where its OIDC discovery document is. Unset, it is
    /// `<issuer>/.well-known/openid-configuration`. The document must name
    /// this issuer exactly.
    pub discovery_url: Option<Url>,
    /// Where its JWKS is. Unset, it is the `jwks_uri` of the discovery
    /// document. Set, discovery is skipped, so `discovery_url` may not be
    /// set too.
    pub jwks_url: Option<Url>,
    /// How long fetched keys are trusted. Past this they expire and are
    /// refetched; until a refetch succeeds, the issuer's tokens are refused.
    #[serde(default = "default_jwks_max_age", with = "duration")]
    pub jwks_max_age: Duration,
    /// How often a failed refetch of expired keys is retried.
    #[serde(default = "default_jwks_retry", with = "duration")]
    pub jwks_retry: Duration,
    /// The shortest time between refetches a token triggers: one with an
    /// unknown key ID, or whose signature fails with a known key.
    #[serde(default = "default_jwks_refetch", with = "duration")]
    pub jwks_refetch: Duration,
    /// The longest a discovery or JWKS request may take.
    #[serde(default = "default_jwks_timeout", with = "duration")]
    pub jwks_timeout: Duration,
    pub introspection_url: Option<Url>,
    pub client_id: Option<String>,
    /// The introspection client secret.
    pub client_secret: Option<SecretRef>,
}

fn default_require_token_type() -> bool {
    true
}

fn default_jwks_max_age() -> Duration {
    Duration::from_secs(60 * 60)
}

fn default_jwks_retry() -> Duration {
    Duration::from_secs(10)
}

fn default_jwks_refetch() -> Duration {
    Duration::from_secs(30)
}

fn default_jwks_timeout() -> Duration {
    Duration::from_secs(10)
}

/// How an inbound token is validated.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Validation {
    /// Locally, against the issuer's JWKS.
    #[default]
    Jwt,
    /// By asking the issuer (RFC 7662), for opaque tokens.
    Introspection,
}

/// An algorithm an inbound JWT may be signed with. Asymmetric only: `none`
/// and the HMAC algorithms don't parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum InboundAlgorithm {
    RS256,
    RS384,
    RS512,
    PS256,
    PS384,
    PS512,
    ES256,
    ES384,
    EdDSA,
}

/// Which inbound claims carry over into exchanged tokens.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claims {
    /// Claims copied from every issuer.
    #[serde(default)]
    pub copy: Vec<String>,
    /// Per trusted issuer, inbound claim name to outbound claim name.
    #[serde(default)]
    pub rename: BTreeMap<String, BTreeMap<String, String>>,
}

/// A host mapped to a downstream service. The upstream is the caller; the
/// downstream is where the request goes.
// Parsing goes through `RouteDef`, which holds the serde attributes.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(from = "RouteDef")]
pub struct Route {
    pub name: String,
    /// The host requests for this route arrive on, without a port.
    /// Compared without regard to case.
    pub host: String,
    /// The https origin requests are forwarded to. The request's path and
    /// query are kept.
    pub downstream: Url,
    /// Added to the `aud` of tokens minted for this route. Empty adds
    /// nothing.
    pub append_audience: String,
    /// Which inbound `aud` values the route accepts, requires and denies.
    pub audiences: Policy,
    /// Which inbound scopes, from `scope` or `scp`, the route accepts,
    /// requires and denies. A token minted for the route always keeps
    /// every scope `require` lists.
    pub scopes: Policy,
    /// The algorithm tokens minted for the route are signed with. A key
    /// for it must be active. Unset, ES256.
    pub signing_algorithm: SigningAlgorithm,
    /// Client ranges allowed to this route, checked after the gateway's
    /// `allow`. Unset, the gateway's list alone applies. Empty denies
    /// every client.
    pub allow: Option<Vec<IpNet>>,
    /// Overrides `gateway.read_timeout` for this route.
    pub read_timeout: Option<Duration>,
}

/// A [`Route`] as written, with the keys an earlier Tsong took, which
/// refuse to parse.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteDef {
    name: String,
    host: String,
    downstream: Url,
    append_audience: String,
    audiences: Policy,
    scopes: Policy,
    #[serde(default)]
    signing_algorithm: SigningAlgorithm,
    allow: Option<Vec<IpNet>>,
    #[serde(default, with = "duration::option")]
    read_timeout: Option<Duration>,
    /// Refused, naming `audiences.allow` as its replacement.
    #[serde(
        default,
        rename = "allowed_audiences",
        deserialize_with = "parse::refuse_allowed_audiences"
    )]
    _allowed_audiences: Option<IgnoredAny>,
    /// Refused, naming `scopes.allow` as its replacement.
    #[serde(
        default,
        rename = "allowed_scopes",
        deserialize_with = "parse::refuse_allowed_scopes"
    )]
    _allowed_scopes: Option<IgnoredAny>,
    /// Refused, naming `scopes.require` as its replacement.
    #[serde(
        default,
        rename = "required_scopes",
        deserialize_with = "parse::refuse_required_scopes"
    )]
    _required_scopes: Option<IgnoredAny>,
}

impl From<RouteDef> for Route {
    fn from(def: RouteDef) -> Self {
        Self {
            name: def.name,
            host: def.host,
            downstream: def.downstream,
            append_audience: def.append_audience,
            audiences: def.audiences,
            scopes: def.scopes,
            signing_algorithm: def.signing_algorithm,
            allow: def.allow,
            read_timeout: def.read_timeout,
        }
    }
}

/// A route's policy for one list of the subject token's values, its
/// audiences or its scopes, checked once the token is validated. The token
/// must pass every check; the first that fails refuses it. A token carrying
/// no value passes unless `require` lists one, though validation has
/// already refused a token with no audience its trusted issuer accepts. A
/// token carrying a literal `"*"` is always refused, since a downstream may
/// read it as every value. The minted token's audiences
/// are not affected; its scopes may be narrowed by the request, but always
/// keep every one `require` lists.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// The values the token may carry: any number of them, none included,
    /// and none outside them. `require` names the values it must carry.
    /// `"*"`, alone, allows any value, and then only `deny` narrows it.
    /// Omitted, `"*"`. Empty is refused.
    #[serde(default = "Policy::any")]
    pub allow: Vec<String>,
    /// The values the token must all carry. Each must be one `allow`
    /// admits. Empty or unset requires none.
    #[serde(default)]
    pub require: Vec<String>,
    /// The values the token may not carry. Holds values only when `allow`
    /// is `"*"`; under a named `allow`, leave the value out of `allow`
    /// instead. Empty or unset denies none.
    #[serde(default)]
    pub deny: Vec<String>,
}

impl Default for Policy {
    /// The policy of an empty table, `{}`: `allow` is `"*"`, as it is
    /// whenever `allow` is omitted, and nothing is required or denied.
    fn default() -> Self {
        Self {
            allow: Self::any(),
            require: Vec::new(),
            deny: Vec::new(),
        }
    }
}

impl Policy {
    /// The `allow` an omitted one stands for: `"*"`.
    fn any() -> Vec<String> {
        vec![ANY.to_owned()]
    }

    /// Whether `allow` admits `value`.
    pub fn allows(&self, value: &str) -> bool {
        self.allow
            .iter()
            .any(|allowed| allowed == ANY || allowed == value)
    }

    /// Whether `deny` lists `value`.
    pub fn denies(&self, value: &str) -> bool {
        self.deny.iter().any(|denied| denied == value)
    }

    /// Whether the policy admits `value` on its own: `allow` admits it and
    /// `deny` doesn't list it.
    pub fn admits(&self, value: &str) -> bool {
        self.allows(value) && !self.denies(value)
    }

    /// The first value `require` lists that `carries` says the token
    /// lacks, or `None` when it carries them all.
    pub fn missing(&self, carries: impl Fn(&str) -> bool) -> Option<&str> {
        self.require
            .iter()
            .map(String::as_str)
            .find(|required| !carries(required))
    }

    /// Why the policy refuses a token carrying these values, or `None` when
    /// it accepts them. The token may not carry `"*"`, may carry no value
    /// outside `allow`, must carry every one `require` lists, and may carry
    /// none `deny` lists.
    pub fn refusal<'a>(&'a self, values: &[&'a str]) -> Option<Refusal<'a>> {
        if values.contains(&ANY) {
            return Some(Refusal::Any);
        }
        if let Some(outside) = values.iter().find(|value| !self.allows(value)) {
            return Some(Refusal::Outside(outside));
        }
        if let Some(missing) = self.missing(|required| values.contains(&required)) {
            return Some(Refusal::Missing(missing));
        }
        values
            .iter()
            .find(|value| self.denies(value))
            .map(|denied| Refusal::Denied(denied))
    }
}

/// Why a [`Policy`] refuses a subject token's values: the first of its
/// checks that failed, in the order they run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal<'a> {
    /// The token carries a literal `"*"`, which no policy admits: a
    /// downstream may read it as every value.
    Any,
    /// The token carries this value, which is outside `allow`.
    Outside(&'a str),
    /// The token lacks this value, which `require` lists.
    Missing(&'a str),
    /// The token carries this value, which `deny` lists.
    Denied(&'a str),
}

/// Which of a route's policies a [`Policy`] is, and how messages name it
/// and the values it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyKind {
    /// `[routes.audiences]`, over the token's `aud` values.
    Audiences,
    /// `[routes.scopes]`, over the token's `scope` or `scp` values.
    Scopes,
}

impl PolicyKind {
    /// The route key the policy is under, which also names several of its
    /// values: `audiences` or `scopes`.
    pub const fn key(self) -> &'static str {
        match self {
            Self::Audiences => "audiences",
            Self::Scopes => "scopes",
        }
    }

    /// One value: `audience` or `scope`.
    pub const fn noun(self) -> &'static str {
        match self {
            Self::Audiences => "audience",
            Self::Scopes => "scope",
        }
    }
}

/// Whether `c` may appear in an OAuth scope token: an RFC 6749 NQCHAR,
/// printable ASCII other than space, `"` and the backslash.
pub fn is_scope_char(c: char) -> bool {
    matches!(c, '!' | '#'..='[' | ']'..='~')
}

/// Whether `text` is one OAuth scope token: one or more RFC 6749 NQCHARs.
pub fn is_scope_token(text: &str) -> bool {
    !text.is_empty() && text.chars().all(is_scope_char)
}

impl Route {
    /// The longest the gateway waits on this route's downstream between
    /// reads.
    pub fn read_timeout(&self, gateway: &Gateway) -> Duration {
        self.read_timeout.unwrap_or(gateway.read_timeout)
    }

    /// The route's policies, each with its kind, for checks that treat
    /// them alike.
    pub fn policies(&self) -> [(PolicyKind, &Policy); 2] {
        [
            (PolicyKind::Audiences, &self.audiences),
            (PolicyKind::Scopes, &self.scopes),
        ]
    }
}

/// The entry in an `allow` list that accepts any value.
pub const ANY: &str = "*";

/// The routes keyed by host, for lookup in constant time.
#[derive(Debug, Clone, Default)]
pub struct RouteTable {
    routes: HashMap<String, Route>,
}

impl RouteTable {
    /// Indexes `routes` by lowercased host. A validated config has no
    /// repeated host; were one repeated, the first route would win.
    pub fn new(routes: &[Route]) -> Self {
        let mut table = HashMap::with_capacity(routes.len());
        for route in routes {
            table
                .entry(route.host.to_ascii_lowercase())
                .or_insert_with(|| route.clone());
        }
        Self { routes: table }
    }

    /// The route for `host`, compared without regard to case. The host
    /// carries no port.
    pub fn get(&self, host: &str) -> Option<&Route> {
        self.routes.get(&host.to_ascii_lowercase())
    }
}

/// Why a config didn't load.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("reading {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("parsing: {0}")]
    Parse(#[from] ParseError),
    #[error("invalid config:\n{0}")]
    Invalid(Problems),
    /// The store couldn't produce the config, such as a failed fetch.
    #[error("{0}")]
    Store(String),
}

impl Config {
    /// Parses and validates a TOML document.
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let config: Self = parse::from_str(text)?;
        config.validate().map_err(ConfigError::Invalid)?;
        Ok(config)
    }

    /// Reads, parses and validates a TOML file. Relative `file` secret
    /// references are taken from the file's directory.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        Self::from_text(&store::read(path)?, Some(&store::directory(path)))
    }

    /// Parses and validates a TOML document, taking relative `file` secret
    /// references from `base_dir`. Without one, as for a store with no
    /// directory, a relative path is a problem: it has nothing to be
    /// relative to.
    pub fn from_text(text: &str, base_dir: Option<&Path>) -> Result<Self, ConfigError> {
        let mut config = Self::from_toml(text)?;
        let mut problems = Vec::new();
        let keys = config.issuer.signing.keys.iter_mut().filter_map(|key| {
            let field = format!("issuer.signing.keys {:?} private_key", key.kid);
            key.private_key.as_mut().map(|secret| (field, secret))
        });
        let clients = config
            .trusted_issuers
            .iter_mut()
            .filter_map(|(name, trusted)| {
                let field = format!("trusted_issuers.{name}.client_secret");
                trusted.client_secret.as_mut().map(|secret| (field, secret))
            });
        for (field, secret) in keys.chain(clients) {
            match base_dir {
                Some(dir) => {
                    if secret.rebase(dir).is_err() {
                        problems.push(format!(
                            "{field} is relative to a directory whose name isn't UTF-8"
                        ));
                    }
                }
                None if secret.is_relative_file() => problems.push(format!(
                    "{field} must be an absolute path, since the config has no directory"
                )),
                None => {}
            }
        }
        if problems.is_empty() {
            Ok(config)
        } else {
            Err(ConfigError::Invalid(Problems(problems)))
        }
    }

    /// The active signing key for `algorithm`: at most one, in a
    /// validated config.
    pub fn active_key(&self, algorithm: SigningAlgorithm) -> Option<&KeyEntry> {
        self.issuer
            .signing
            .keys
            .iter()
            .find(|key| key.state == KeyState::Active && key.algorithm == algorithm)
    }
}
