//! Dirora software-licensing client for Rust.
//!
//! ```no_run
//! use dirora_license::{Client, Config};
//! let mut client = Client::new(Config {
//!     tenant: "your-shop".into(),
//!     public_key_hex: "79b5…".into(),           // Admin › Licences › For developers
//!     app_version: "2.4.0".into(),
//!     build_date: Some("2026-11-01T00:00:00Z".parse().unwrap()),
//!     cache_path: Some(dirs_next_or_your_choice().join("licence.json")),
//!     ..Config::default()
//! })?;
//! client.activate("XXXXX-XXXXX-XXXXX-XXXXX-XXXXX", "")?;
//! let state = client.check();                    // on every start
//! if !state.can_run { std::process::exit(1) }
//! # fn dirs_next_or_your_choice() -> std::path::PathBuf { "/tmp".into() }
//! # Ok::<(), dirora_license::Error>(())
//! ```

mod machine;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub use machine::{arch, collect_hardware, hash_component, is_virtual, looks_virtual, machine_fingerprint, platform, HardwareInfo};

pub const DEFAULT_BASE_URL: &str = "https://api.dirora.com/api/licenses/v";

/// Stable error codes of the licence API.
pub mod codes {
    pub const INVALID_REQUEST: &str = "invalid_request";
    pub const TENANT_NOT_FOUND: &str = "tenant_not_found";
    pub const LICENSE_NOT_FOUND: &str = "license_not_found";
    pub const KEY_REPLACED: &str = "key_replaced";
    pub const LICENSE_BLOCKED: &str = "license_blocked";
    pub const ACTIVATION_LIMIT: &str = "activation_limit_reached";
    pub const ACTIVATION_CODE_REQUIRED: &str = "activation_code_required";
    pub const ACTIVATION_CODE_INVALID: &str = "activation_code_invalid";
    pub const MACHINE_NOT_ACTIVATED: &str = "machine_not_activated";
    pub const RELEASE_NOT_FOUND: &str = "release_not_found";
    pub const UPDATE_NOT_COVERED: &str = "update_not_covered";
    pub const FILE_UNAVAILABLE: &str = "file_unavailable";
    pub const VIRTUAL_MACHINE: &str = "virtual_machine_not_allowed";
    pub const NO_SEAT_AVAILABLE: &str = "no_seat_available";
    pub const TRIAL_NOT_AVAILABLE: &str = "trial_not_available";
    pub const TRIAL_LIMIT: &str = "trial_limit_reached";
    pub const SIGN_IN_REQUIRED: &str = "sign_in_required";
    pub const DEVICE_CODE_INVALID: &str = "device_code_invalid";
    pub const NO_SEAT: &str = "no_seat";
    pub const USAGE_LIMIT: &str = "usage_limit_reached";
    pub const METER_NOT_FOUND: &str = "meter_not_found";
    pub const RATE_LIMITED: &str = "rate_limited";
}

#[derive(Debug)]
pub enum Error {
    /// A refusal from the licence API: `code` is stable, `message` English.
    Api { status: u16, code: String, message: String },
    /// The answer was not signed by your shop's key, or not for this request.
    BadSignature,
    /// A downloaded file does not match its signed SHA-256.
    Checksum,
    /// The person did not allow the sign-in ("denied"), or it expired ("expired").
    SignIn(String),
    /// Network failure (offline, timeout…).
    Transport(String),
    Io(std::io::Error),
    Config(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Api { status, code, message } => write!(f, "licence API {status} {code}: {message}"),
            Error::BadSignature => write!(f, "licence answer signature does not verify"),
            Error::Checksum => write!(f, "downloaded file checksum mismatch"),
            Error::SignIn(r) => write!(f, "sign-in {r}"),
            Error::Transport(e) => write!(f, "licence API unreachable: {e}"),
            Error::Io(e) => write!(f, "{e}"),
            Error::Config(e) => write!(f, "{e}"),
        }
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

impl Error {
    /// The stable API code, if this is a refusal.
    pub fn code(&self) -> Option<&str> {
        match self {
            Error::Api { code, .. } => Some(code),
            _ => None,
        }
    }
}

/// A signed answer or document: base64 payload bytes and their Ed25519
/// signature; `kid` names the key. Only the verified payload is trusted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedToken {
    pub alg: String,
    pub payload: String,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

/// A verified licence answer.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Token {
    #[serde(rename = "v")]
    pub version: i32,
    pub license_id: String,
    pub product_id: String,
    pub tenant_id: String,
    pub machine_fingerprint: String,
    /// valid | lapsed | blocked
    pub status: String,
    pub reason: Option<String>,
    /// perpetual | subscription | trial
    pub license_type: String,
    pub expires_at: Option<String>,
    pub updates_policy: String,
    pub updates_until: Option<String>,
    pub support_policy: String,
    pub support_until: Option<String>,
    pub features: Vec<String>,
    pub issued_at: String,
    pub checkin_after: String,
    pub valid_until: String,
    pub nonce: Option<String>,
    /// node_locked, or floating: a lease — renew (check) and release on exit.
    pub license_model: Option<String>,
    /// key | user (signed in)
    pub auth: Option<String>,
    pub seats: i64,
    /// Activated with a licence file; no check-ins.
    pub offline: bool,
    /// SKU of the licence's current plan; None when the product has none.
    pub sku: Option<String>,
}

fn parse_time(s: Option<&str>) -> Option<DateTime<Utc>> {
    s.filter(|s| !s.is_empty())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
}

impl Token {
    pub fn has_feature(&self, name: &str) -> bool {
        self.features.iter().any(|f| f == name)
    }

    pub fn is_trial(&self) -> bool {
        self.license_type == "trial"
    }

    pub fn trial_days_left(&self, now: DateTime<Utc>) -> i64 {
        match parse_time(self.expires_at.as_deref()) {
            Some(end) if self.is_trial() && now < end => (end - now).num_days() + 1,
            _ => 0,
        }
    }

    /// Whether a build released at `build_date` is within the updates period.
    pub fn covers_build(&self, build_date: DateTime<Utc>) -> bool {
        if self.updates_policy != "term" {
            return true;
        }
        parse_time(self.updates_until.as_deref()).is_some_and(|until| build_date <= until)
    }

    /// The gate before the software starts working.
    pub fn can_run(&self, fingerprint: &str, build_date: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
        if self.status == "blocked" || self.machine_fingerprint != fingerprint {
            return false;
        }
        match parse_time(Some(&self.valid_until)) {
            Some(vu) if now <= vu => {}
            _ => return false,
        }
        if let Some(issued) = parse_time(Some(&self.issued_at)) {
            if now < issued - Duration::minutes(10) {
                return false; // clock set back
            }
        }
        if self.status == "lapsed" || self.updates_policy == "term" {
            return build_date.map_or(true, |b| self.covers_build(b));
        }
        self.status == "valid"
    }

    pub fn needs_checkin(&self, now: DateTime<Utc>) -> bool {
        parse_time(Some(&self.checkin_after)).map_or(true, |after| now >= after)
    }
}

/// A public key's id: the first 16 hex characters of its SHA-256.
pub fn key_id(key: &VerifyingKey) -> String {
    hex::encode(Sha256::digest(key.to_bytes()))[..16].to_string()
}

/// The keys an app accepts, by kid (several during a key rotation).
#[derive(Debug, Clone, Default)]
pub struct KeySet(HashMap<String, VerifyingKey>);

impl KeySet {
    pub fn new(keys: &[VerifyingKey]) -> Self {
        KeySet(keys.iter().map(|k| (key_id(k), *k)).collect())
    }

    /// Verify with the key named by kid (or any key) and return the payload bytes.
    pub fn verify_bytes(&self, signed: &SignedToken) -> Result<Vec<u8>, Error> {
        let raw = B64.decode(&signed.payload).map_err(|_| Error::BadSignature)?;
        let sig = B64.decode(&signed.signature).map_err(|_| Error::BadSignature)?;
        let sig = Signature::from_slice(&sig).map_err(|_| Error::BadSignature)?;
        let ok = match signed.kid.as_deref().filter(|k| !k.is_empty()) {
            Some(kid) => self.0.get(kid).is_some_and(|k| k.verify(&raw, &sig).is_ok()),
            None => self.0.values().any(|k| k.verify(&raw, &sig).is_ok()),
        };
        if ok {
            Ok(raw)
        } else {
            Err(Error::BadSignature)
        }
    }

    pub fn verify(&self, signed: &SignedToken) -> Result<Token, Error> {
        serde_json::from_slice(&self.verify_bytes(signed)?).map_err(|_| Error::BadSignature)
    }
}

/// Check a signed answer against the shop's key and parse its payload.
pub fn verify_token(key: &VerifyingKey, signed: &SignedToken) -> Result<Token, Error> {
    KeySet::new(&[*key]).verify(signed)
}

/// Parse the shop's 64-hex-character public key.
pub fn parse_public_key(hex_key: &str) -> Result<VerifyingKey, Error> {
    let bytes: [u8; 32] = hex::decode(hex_key.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| Error::Config("public keys must be 64 hex characters".into()))?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| Error::Config("invalid Ed25519 public key".into()))
}

pub struct Config {
    pub tenant: String,
    pub public_key_hex: String,
    /// Further keys to accept (ship old and new during a key rotation).
    pub extra_public_keys_hex: Vec<String>,
    /// Product id: trials and sign-in need it.
    pub product_id: String,
    /// Sign-in only, used when `product_id` is empty: names the product by
    /// its SKU (it stays the same when the shop renames the product).
    pub sku: String,
    pub base_url: String,
    /// Default: `machine_fingerprint(tenant)`.
    pub fingerprint: String,
    pub machine_label: String,
    pub app_version: String,
    pub build_date: Option<DateTime<Utc>>,
    pub cache_path: Option<PathBuf>,
    /// Send hashed hardware components and the VM flag (default true).
    pub send_hardware_info: bool,
    pub timeout: std::time::Duration,
    /// Clock override (tests).
    pub now: Option<fn() -> DateTime<Utc>>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            tenant: String::new(),
            public_key_hex: String::new(),
            extra_public_keys_hex: Vec::new(),
            product_id: String::new(),
            sku: String::new(),
            base_url: DEFAULT_BASE_URL.into(),
            fingerprint: String::new(),
            machine_label: String::new(),
            app_version: String::new(),
            build_date: None,
            cache_path: None,
            send_hardware_info: true,
            timeout: std::time::Duration::from_secs(30),
            now: None,
        }
    }
}

/// What `Client::check` found.
#[derive(Debug)]
pub struct State {
    pub token: Option<Token>,
    pub can_run: bool,
    /// False when the answer came from the cache.
    pub online: bool,
    pub error: Option<Error>,
}

/// A started device sign-in: show `user_code` and open `verification_url`.
#[derive(Debug, Clone, Deserialize)]
pub struct SignIn {
    pub device_code: String,
    pub user_code: String,
    pub verification_url: String,
    pub expires_in: i64,
    pub interval: i64,
    #[serde(skip, default = "Utc::now")]
    pub started: DateTime<Utc>,
}

/// One release named by the update manifest.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ManifestRelease {
    pub version: String,
    pub channel: String,
    pub released_at: String,
    pub file_id: Option<String>,
    pub file_name: Option<String>,
    pub file_size: i64,
    pub sha256: Option<String>,
}

/// The verified update manifest.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct UpdateInfo {
    pub kind: String,
    pub update_available: bool,
    pub latest: Option<ManifestRelease>,
    /// A newer version outside the updates period (renew to get it).
    pub newer_blocked: Option<ManifestRelease>,
    pub machine_fingerprint: String,
    pub nonce: String,
}

/// A usage meter's verified state.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct Usage {
    pub kind: String,
    pub meter: String,
    pub used: i64,
    pub limit: i64,
    pub remaining: i64,
    pub period: String,
    pub machine_fingerprint: String,
    pub nonce: String,
}

#[derive(Serialize, Deserialize, Default)]
struct CacheFile {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    license_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    activation_secret: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token: Option<SignedToken>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pending_offline_nonce: String,
}

fn new_nonce() -> Result<String, Error> {
    let mut nb = [0u8; 12];
    getrandom::getrandom(&mut nb).map_err(|e| Error::Config(e.to_string()))?;
    Ok(hex::encode(nb))
}

/// Talks to the licence API for one installation of your product.
pub struct Client {
    cfg: Config,
    keys: KeySet,
    agent: ureq::Agent,
    hw: std::cell::OnceCell<HardwareInfo>,
    license_key: String,
    activation_secret: String,
}

impl Client {
    pub fn new(mut cfg: Config) -> Result<Self, Error> {
        if cfg.tenant.is_empty() {
            return Err(Error::Config("tenant is required".into()));
        }
        let mut keys = vec![parse_public_key(&cfg.public_key_hex)?];
        for h in &cfg.extra_public_keys_hex {
            keys.push(parse_public_key(h)?);
        }
        cfg.base_url = cfg.base_url.trim_end_matches('/').to_string();
        if cfg.fingerprint.is_empty() {
            cfg.fingerprint = machine_fingerprint(&cfg.tenant)?;
        }
        if cfg.machine_label.is_empty() {
            cfg.machine_label = machine::hostname();
        }
        let agent = ureq::AgentBuilder::new().timeout(cfg.timeout).build();
        let mut c = Client {
            cfg,
            keys: KeySet::new(&keys),
            agent,
            hw: std::cell::OnceCell::new(),
            license_key: String::new(),
            activation_secret: String::new(),
        };
        if let Some(f) = c.load_cache() {
            c.license_key = f.license_key;
            c.activation_secret = f.activation_secret;
        }
        Ok(c)
    }

    pub fn fingerprint(&self) -> &str {
        &self.cfg.fingerprint
    }
    pub fn license_key(&self) -> &str {
        &self.license_key
    }
    /// Whether this machine is signed in with a customer account.
    pub fn signed_in(&self) -> bool {
        !self.activation_secret.is_empty()
    }

    /// Verify a signed answer with this client's keys.
    pub fn verify(&self, signed: &SignedToken) -> Result<Token, Error> {
        self.keys.verify(signed)
    }

    fn now(&self) -> DateTime<Utc> {
        self.cfg.now.map_or_else(Utc::now, |f| f())
    }

    fn hardware(&self) -> &HardwareInfo {
        self.hw.get_or_init(|| if self.cfg.send_hardware_info { collect_hardware(&self.cfg.tenant) } else { HardwareInfo::default() })
    }

    fn post(&self, path: &str, body: Value) -> Result<ureq::Response, Error> {
        match self.agent.post(&format!("{}{}", self.cfg.base_url, path)).send_json(body) {
            Ok(r) => Ok(r),
            Err(ureq::Error::Status(status, r)) => {
                let v: Value = r.into_json().unwrap_or(Value::Null);
                Err(Error::Api {
                    status,
                    code: v["error"].as_str().unwrap_or_default().into(),
                    message: v["message"].as_str().unwrap_or_default().into(),
                })
            }
            Err(e) => Err(Error::Transport(e.to_string())),
        }
    }

    fn post_data(&self, path: &str, body: Value) -> Result<Value, Error> {
        let v: Value = self.post(path, body)?.into_json().map_err(|e| Error::Transport(e.to_string()))?;
        Ok(v["data"].clone())
    }

    fn client_info(&self, mut body: Value, nonce: Option<&str>) -> Value {
        let hw = self.hardware();
        let o = body.as_object_mut().expect("object body");
        o.insert("tenant".into(), json!(self.cfg.tenant));
        o.insert("machine_fingerprint".into(), json!(self.cfg.fingerprint));
        o.insert("machine_label".into(), json!(self.cfg.machine_label));
        o.insert("platform".into(), json!(platform()));
        o.insert("app_version".into(), json!(self.cfg.app_version));
        o.insert("components".into(), json!(hw.components));
        o.insert("virtual".into(), json!(hw.r#virtual));
        if let Some(n) = nonce {
            o.insert("nonce".into(), json!(n));
        }
        body
    }

    fn credential(&self, mut body: Value) -> Result<Value, Error> {
        let o = body.as_object_mut().expect("object body");
        if !self.activation_secret.is_empty() {
            o.insert("activation_secret".into(), json!(self.activation_secret));
        } else if !self.license_key.is_empty() {
            o.insert("license_key".into(), json!(self.license_key));
        } else {
            return Err(Error::Api { status: 0, code: codes::MACHINE_NOT_ACTIVATED.into(), message: "no licence activated on this machine".into() });
        }
        o.insert("tenant".into(), json!(self.cfg.tenant));
        o.insert("machine_fingerprint".into(), json!(self.cfg.fingerprint));
        Ok(body)
    }

    fn accept(&self, signed_v: &Value, nonce: &str, mut store: CacheFile) -> Result<Token, Error> {
        let signed: SignedToken = serde_json::from_value(signed_v.clone()).map_err(|_| Error::BadSignature)?;
        let tok = self.keys.verify(&signed)?;
        if tok.nonce.as_deref() != Some(nonce) || tok.machine_fingerprint != self.cfg.fingerprint {
            return Err(Error::BadSignature);
        }
        store.token = Some(signed);
        self.save_cache(&store)?;
        Ok(tok)
    }

    fn token_call(&self, path: &str, body: Value, store: CacheFile) -> Result<Token, Error> {
        let nonce = new_nonce()?;
        let d = self.post_data(path, self.client_info(body, Some(&nonce)))?;
        self.accept(&d, &nonce, store)
    }

    fn verified_doc<T: serde::de::DeserializeOwned>(&self, signed_v: &Value, kind: &str, nonce: &str) -> Result<T, Error> {
        let signed: SignedToken = serde_json::from_value(signed_v.clone()).map_err(|_| Error::BadSignature)?;
        let raw = self.keys.verify_bytes(&signed)?;
        let v: Value = serde_json::from_slice(&raw).map_err(|_| Error::BadSignature)?;
        if v["kind"] != kind || v["nonce"] != nonce || v["machine_fingerprint"] != self.cfg.fingerprint.as_str() {
            return Err(Error::BadSignature);
        }
        serde_json::from_value(v).map_err(|_| Error::BadSignature)
    }

    /// Register this machine (or take a floating seat) with a licence key and store the answer.
    pub fn activate(&mut self, license_key: &str, activation_code: &str) -> Result<Token, Error> {
        let key = license_key.trim().to_uppercase();
        let tok = self.token_call(
            "/activate",
            json!({"license_key": key, "activation_code": activation_code}),
            CacheFile { license_key: key.clone(), ..Default::default() },
        )?;
        self.license_key = key;
        self.activation_secret.clear();
        Ok(tok)
    }

    /// Check in online (renews a floating seat).
    pub fn validate(&self) -> Result<Token, Error> {
        let body = self.credential(json!({}))?;
        self.token_call(
            "/validate",
            body,
            CacheFile { license_key: self.license_key.clone(), activation_secret: self.activation_secret.clone(), ..Default::default() },
        )
    }

    /// Free a floating seat when the app closes (the licence stays on the machine).
    pub fn release(&self) -> Result<(), Error> {
        if self.license_key.is_empty() && self.activation_secret.is_empty() {
            return Ok(());
        }
        self.post("/deactivate", self.credential(json!({}))?)?;
        Ok(())
    }

    /// Free this machine's place and forget the licence on it.
    pub fn deactivate(&mut self) -> Result<(), Error> {
        self.release()?;
        self.license_key.clear();
        self.activation_secret.clear();
        if let Some(p) = &self.cfg.cache_path {
            let _ = fs::remove_file(p);
        }
        Ok(())
    }

    /// Start-up routine: cached answer while fresh, online when due, cache as fallback within the offline grace.
    pub fn check(&self) -> State {
        let now = self.now();
        let fp = &self.cfg.fingerprint;
        let bd = self.cfg.build_date;
        let cached = self.cached_token();
        if let Some(c) = &cached {
            if c.offline || !c.needs_checkin(now) {
                let can_run = c.can_run(fp, bd, now);
                return State { token: cached, can_run, online: false, error: None };
            }
        }
        match self.validate() {
            Ok(tok) => {
                let can_run = tok.can_run(fp, bd, self.now());
                State { token: Some(tok), can_run, online: true, error: None }
            }
            Err(e @ Error::Api { status: 1..=428 | 430..=499, .. }) => State { token: None, can_run: false, online: false, error: Some(e) },
            Err(e) => {
                let can_run = cached.as_ref().is_some_and(|c| c.can_run(fp, bd, now));
                State { token: cached, can_run, online: false, error: Some(e) }
            }
        }
    }

    /// Start (or resume) this machine's free trial of `Config::product_id`.
    pub fn start_trial(&mut self, email: &str) -> Result<Token, Error> {
        if self.cfg.product_id.is_empty() {
            return Err(Error::Config("product_id is required for trials".into()));
        }
        let nonce = new_nonce()?;
        let d = self.post_data("/trials/start", self.client_info(json!({"product_id": self.cfg.product_id, "email": email}), Some(&nonce)))?;
        let key = d["license_key"].as_str().unwrap_or_default().to_uppercase();
        let tok = self.accept(&d["token"], &nonce, CacheFile { license_key: key.clone(), ..Default::default() })?;
        self.license_key = key;
        self.activation_secret.clear();
        Ok(tok)
    }

    /// Begin signing this machine in with a customer account: show `user_code` and open `verification_url`.
    pub fn start_sign_in(&self) -> Result<SignIn, Error> {
        let product = if !self.cfg.product_id.is_empty() {
            json!({"product_id": self.cfg.product_id})
        } else if !self.cfg.sku.is_empty() {
            json!({"sku": self.cfg.sku})
        } else {
            return Err(Error::Config("product_id or sku is required for sign-in".into()));
        };
        let d = self.post_data("/device/start", self.client_info(product, None))?;
        let mut s: SignIn = serde_json::from_value(d).map_err(|e| Error::Transport(e.to_string()))?;
        s.started = self.now();
        Ok(s)
    }

    /// Ask once; `None` while waiting for approval.
    pub fn poll_sign_in(&mut self, s: &SignIn) -> Result<Option<Token>, Error> {
        let nonce = new_nonce()?;
        let d = self.post_data("/device/poll", json!({"tenant": self.cfg.tenant, "device_code": s.device_code, "nonce": nonce}))?;
        match d["status"].as_str().unwrap_or_default() {
            "pending" => return Ok(None),
            st @ ("denied" | "expired") => return Err(Error::SignIn(st.into())),
            _ => {}
        }
        let secret = d["activation_secret"].as_str().unwrap_or_default().to_string();
        let tok = self.accept(&d["token"], &nonce, CacheFile { activation_secret: secret.clone(), ..Default::default() })?;
        self.license_key.clear();
        self.activation_secret = secret;
        Ok(Some(tok))
    }

    pub fn wait_for_sign_in(&mut self, s: &SignIn) -> Result<Token, Error> {
        loop {
            if let Some(tok) = self.poll_sign_in(s)? {
                return Ok(tok);
            }
            if self.now() > s.started + Duration::seconds(s.expires_in) {
                return Err(Error::SignIn("expired".into()));
            }
            std::thread::sleep(std::time::Duration::from_secs(s.interval.max(2) as u64));
        }
    }

    /// Request text for a machine without internet (save as a .req file).
    pub fn offline_request(&self, license_key: &str) -> Result<String, Error> {
        if self.cfg.cache_path.is_none() {
            return Err(Error::Config("cache_path is required for offline activation".into()));
        }
        let nonce = new_nonce()?;
        let mut req = self.client_info(
            json!({"v": 1, "kind": "offline_request", "license_key": license_key.trim().to_uppercase(), "product_id": self.cfg.product_id}),
            Some(&nonce),
        );
        req.as_object_mut().expect("object").remove("tenant");
        let mut cache = self.load_cache().unwrap_or_default();
        cache.pending_offline_nonce = nonce;
        self.save_cache(&cache)?;
        Ok(B64.encode(serde_json::to_vec(&req).expect("serialise")))
    }

    /// Check and store the licence file answering this machine's request.
    pub fn import_offline_licence(&mut self, file_content: &str) -> Result<Token, Error> {
        let f: Value = serde_json::from_str(file_content).map_err(|_| Error::Config("not a licence file".into()))?;
        if f["kind"] != "dirora_offline_licence" {
            return Err(Error::Config("not a licence file".into()));
        }
        let pending = self.load_cache().map(|c| c.pending_offline_nonce).unwrap_or_default();
        if pending.is_empty() {
            return Err(Error::Config("no offline request is pending on this machine".into()));
        }
        let signed: SignedToken = serde_json::from_value(f["token"].clone()).map_err(|_| Error::BadSignature)?;
        let tok = self.keys.verify(&signed)?;
        if !tok.offline || tok.nonce.as_deref() != Some(pending.as_str()) || tok.machine_fingerprint != self.cfg.fingerprint {
            return Err(Error::BadSignature);
        }
        self.save_cache(&CacheFile { token: Some(signed), ..Default::default() })?;
        self.license_key.clear();
        self.activation_secret.clear();
        Ok(tok)
    }

    /// Count `amount` on a usage meter (0 reads it); retries with the same `idempotency_key` count once.
    pub fn report_usage(&self, meter: &str, amount: i64, idempotency_key: &str) -> Result<Usage, Error> {
        let nonce = new_nonce()?;
        let body = self.credential(json!({"meter": meter, "amount": amount, "idempotency_key": idempotency_key, "nonce": nonce}))?;
        let d = self.post_data("/usage", body)?;
        self.verified_doc(&d, "usage", &nonce)
    }

    /// The verified update manifest (`channel`: "stable" | "beta").
    pub fn check_for_update(&self, channel: &str) -> Result<UpdateInfo, Error> {
        let nonce = new_nonce()?;
        let body = self.credential(json!({"current_version": self.cfg.app_version, "platform": platform(), "arch": arch(),
            "channel": channel, "nonce": nonce}))?;
        let d = self.post_data("/updates/check", body)?;
        if !d["manifest"].is_object() {
            return Err(Error::BadSignature);
        }
        self.verified_doc(&d["manifest"], "update", &nonce)
    }

    /// Download a release (from the manifest) to `destination`, moved into place only when the signed SHA-256 matches.
    pub fn download(&self, release: &ManifestRelease, destination: &Path) -> Result<(), Error> {
        let body = self.credential(json!({"file_id": release.file_id}))?;
        let res = self.post("/releases/download", body)?;
        let want = release
            .sha256
            .clone()
            .filter(|s| !s.is_empty())
            .or_else(|| res.header("X-Checksum-SHA256").map(String::from))
            .unwrap_or_default()
            .to_lowercase();
        let tmp = destination.with_extension("part");
        let mut out = fs::File::create(&tmp)?;
        let mut hasher = Sha256::new();
        let mut reader = res.into_reader();
        let mut buf = vec![0u8; 1 << 16];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            out.write_all(&buf[..n])?;
        }
        drop(out);
        if !want.is_empty() && want != hex::encode(hasher.finalize()) {
            let _ = fs::remove_file(&tmp);
            return Err(Error::Checksum);
        }
        fs::rename(&tmp, destination)?;
        Ok(())
    }

    fn load_cache(&self) -> Option<CacheFile> {
        let p = self.cfg.cache_path.as_ref()?;
        serde_json::from_slice(&fs::read(p).ok()?).ok()
    }

    fn save_cache(&self, f: &CacheFile) -> Result<(), Error> {
        let Some(p) = &self.cfg.cache_path else { return Ok(()) };
        if let Some(dir) = p.parent() {
            fs::create_dir_all(dir)?;
        }
        let tmp = p.with_extension("tmp");
        fs::write(&tmp, serde_json::to_vec(f).expect("serialise"))?;
        fs::rename(&tmp, p)?;
        Ok(())
    }

    fn cached_token(&self) -> Option<Token> {
        self.keys.verify(self.load_cache()?.token.as_ref()?).ok()
    }
}
