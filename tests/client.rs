use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chrono::{Duration, Utc};
use dirora_license::{key_id, parse_public_key, verify_token, Client, Config, Error, KeySet, SignedToken};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

const KEY: &str = "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE";

fn iso(d: chrono::DateTime<Utc>) -> String {
    d.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

#[test]
fn server_vector_kid_and_manifest() {
    let v: Value = serde_json::from_str(&std::fs::read_to_string("testdata/token-v2.json").unwrap()).unwrap();
    let key = parse_public_key(v["public_key_hex"].as_str().unwrap()).unwrap();
    assert_eq!(key_id(&key), v["kid"].as_str().unwrap());
    let signed: SignedToken = serde_json::from_value(v["response"]["data"].clone()).unwrap();
    let tok = verify_token(&key, &signed).unwrap();
    assert_eq!(tok.status, "valid");
    assert_eq!(tok.license_model.as_deref(), Some("node_locked"));
    let fp = tok.machine_fingerprint.clone();
    let now = "2026-11-30T00:00:00Z".parse().unwrap();
    assert!(tok.can_run(&fp, Some("2027-01-01T00:00:00Z".parse().unwrap()), now));
    assert!(!tok.can_run(&fp, Some("2027-08-01T00:00:00Z".parse().unwrap()), now));
    let raw = String::from_utf8(B64.decode(&signed.payload).unwrap()).unwrap().replace("\"valid\"", "\"VALID\"");
    let bad = SignedToken { payload: B64.encode(raw), ..signed };
    assert!(matches!(verify_token(&key, &bad), Err(Error::BadSignature)));
    let m: SignedToken = serde_json::from_value(v["update_manifest"].clone()).unwrap();
    let doc: Value = serde_json::from_slice(&KeySet::new(&[key]).verify_bytes(&m).unwrap()).unwrap();
    assert_eq!(doc["latest"]["sha256"], hex::encode(Sha256::digest(b"binary")));
}

#[derive(Default)]
struct Fake {
    floating: bool,
    approved: bool,
    seats: HashSet<String>,
    seen: HashSet<String>,
    used: i64,
    device_fp: String,
    /// How the last sign-in named the product: "product_id=… sku=…".
    sign_in_for: String,
}

struct Api {
    sk: SigningKey,
    pub_hex: String,
    base: String,
    state: Arc<Mutex<Fake>>,
    srv: Arc<tiny_http::Server>,
}

fn sign(sk: &SigningKey, p: Value) -> Value {
    let raw = serde_json::to_vec(&p).unwrap();
    json!({"alg": "Ed25519", "kid": key_id(&sk.verifying_key()), "payload": B64.encode(&raw), "signature": B64.encode(sk.sign(&raw).to_bytes())})
}

fn token(sk: &SigningKey, floating: bool, fp: &Value, nonce: &Value, auth: &str, extra: Value) -> Value {
    let now = Utc::now();
    let valid = if floating { Duration::minutes(10) } else { Duration::hours(48) };
    let mut p = json!({"v": 2, "status": "valid", "machine_fingerprint": fp, "nonce": nonce, "updates_policy": "lifetime",
        "license_model": if floating { "floating" } else { "node_locked" }, "auth": auth, "sku": "PLAN-PRO",
        "issued_at": iso(now), "checkin_after": iso(now + valid / 2), "valid_until": iso(now + valid)});
    for (k, v) in extra.as_object().unwrap() {
        p[k] = v.clone();
    }
    sign(sk, p)
}

fn serve() -> Api {
    let sk = SigningKey::generate(&mut rand::rngs::OsRng);
    let pub_hex = hex::encode(sk.verifying_key().to_bytes());
    let srv = Arc::new(tiny_http::Server::http("127.0.0.1:0").unwrap());
    let base = format!("http://{}", srv.server_addr().to_ip().unwrap());
    let state = Arc::new(Mutex::new(Fake::default()));
    let (s, st, k) = (srv.clone(), state.clone(), sk.clone());
    std::thread::spawn(move || {
        for mut req in s.incoming_requests() {
            let mut b = String::new();
            req.as_reader().read_to_string(&mut b).unwrap();
            let b: Value = serde_json::from_str(&b).unwrap_or(json!({}));
            let mut f = st.lock().unwrap();
            let fp = b["machine_fingerprint"].clone();
            let fps = fp.as_str().unwrap_or_default().to_string();
            let ok = b["license_key"] == KEY || b["activation_secret"] == "secret-1";
            let data = |d: Value| tiny_http::Response::from_string(json!({"data": d}).to_string());
            let refuse = |code: u16, e: &str| tiny_http::Response::from_string(json!({"error": e}).to_string()).with_status_code(code);
            let resp = match req.url() {
                "/activate" | "/validate" => {
                    if !ok {
                        refuse(404, "license_not_found")
                    } else if f.floating && !f.seats.contains(&fps) && !f.seats.is_empty() {
                        refuse(409, "no_seat_available")
                    } else {
                        if f.floating {
                            f.seats.insert(fps);
                        }
                        let auth = if b["activation_secret"].is_string() { "user" } else { "key" };
                        data(token(&k, f.floating, &fp, &b["nonce"], auth, json!({})))
                    }
                }
                "/deactivate" => {
                    f.seats.remove(&fps);
                    data(json!({}))
                }
                "/trials/start" => data(json!({"license_key": "TTTTT-TTTTT-TTTTT-TTTTT-TTTTT",
                    "token": token(&k, false, &fp, &b["nonce"], "key", json!({"license_type": "trial", "expires_at": iso(Utc::now() + Duration::days(14))}))})),
                "/device/start" => {
                    f.device_fp = fps;
                    f.sign_in_for = format!("product_id={} sku={}", b["product_id"].as_str().unwrap_or(""), b["sku"].as_str().unwrap_or(""));
                    data(json!({"device_code": "dev-1", "user_code": "ABCD-EFGH", "verification_url": "https://shop/account/device", "expires_in": 900, "interval": 0}))
                }
                "/device/poll" => {
                    if f.approved {
                        let dfp = json!(f.device_fp);
                        data(json!({"status": "approved", "activation_secret": "secret-1", "token": token(&k, false, &dfp, &b["nonce"], "user", json!({}))}))
                    } else {
                        data(json!({"status": "pending"}))
                    }
                }
                "/usage" => {
                    let mut amount = b["amount"].as_i64().unwrap();
                    let key = b["idempotency_key"].as_str().unwrap_or_default().to_string();
                    if !key.is_empty() && f.seen.contains(&key) {
                        amount = 0;
                    }
                    if f.used + amount > 3 {
                        refuse(409, "usage_limit_reached")
                    } else {
                        f.used += amount;
                        if !key.is_empty() {
                            f.seen.insert(key);
                        }
                        data(sign(&k, json!({"kind": "usage", "meter": b["meter"], "used": f.used, "limit": 3, "remaining": 3 - f.used,
                            "machine_fingerprint": fp, "nonce": b["nonce"]})))
                    }
                }
                "/updates/check" => data(json!({"manifest": sign(&k, json!({"kind": "update", "machine_fingerprint": fp, "nonce": b["nonce"],
                    "update_available": true, "latest": {"version": "2.0.0", "file_id": "f-1", "sha256": hex::encode(Sha256::digest(b"binary"))}}))})),
                "/releases/download" => tiny_http::Response::from_string("binary"),
                _ => tiny_http::Response::from_string("{}"),
            };
            drop(f);
            let _ = req.respond(resp);
        }
    });
    Api { sk, pub_hex, base, state, srv }
}

static SKEW_H: OnceLock<Mutex<i64>> = OnceLock::new();
fn skewed() -> chrono::DateTime<Utc> {
    Utc::now() + Duration::hours(*SKEW_H.get_or_init(Default::default).lock().unwrap())
}

fn make(api: &Api, fp: &str, cache: &Path) -> Client {
    Client::new(Config {
        tenant: "shop".into(),
        public_key_hex: api.pub_hex.clone(),
        product_id: "p-1".into(),
        base_url: api.base.clone(),
        fingerprint: fp.into(),
        cache_path: Some(cache.into()),
        timeout: std::time::Duration::from_secs(2),
        now: Some(skewed),
        ..Config::default()
    })
    .unwrap()
}

#[test]
fn activate_check_offline_grace() {
    let api = serve();
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("licence.json");
    let mut c = make(&api, "fp-1", &cache);
    assert_eq!(c.activate("zzzzz-zzzzz-zzzzz-zzzzz-zzzzz", "").unwrap_err().code(), Some("license_not_found"));
    c.activate(&KEY.to_lowercase(), "").unwrap();
    assert!(c.check().can_run);
    api.srv.unblock();
    let unused = format!("http://127.0.0.1:{}", std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port());
    let offline = |h: i64| {
        *SKEW_H.get_or_init(Default::default).lock().unwrap() = h;
        let st = Client::new(Config {
            tenant: "shop".into(),
            public_key_hex: api.pub_hex.clone(),
            base_url: unused.clone(),
            fingerprint: "fp-1".into(),
            cache_path: Some(cache.clone()),
            timeout: std::time::Duration::from_secs(2),
            now: Some(skewed),
            ..Config::default()
        })
        .unwrap()
        .check();
        *SKEW_H.get_or_init(Default::default).lock().unwrap() = 0;
        st
    };
    let later = offline(30);
    assert!(later.can_run && !later.online);
    assert!(!offline(72).can_run);
}

#[test]
fn key_rotation() {
    let api = serve();
    let dir = tempfile::tempdir().unwrap();
    let old = hex::encode(SigningKey::generate(&mut rand::rngs::OsRng).verifying_key().to_bytes());
    let cfg = |extra: Vec<String>, f: &str| Config {
        tenant: "shop".into(),
        public_key_hex: old.clone(),
        extra_public_keys_hex: extra,
        base_url: api.base.clone(),
        fingerprint: "fp".into(),
        cache_path: Some(dir.path().join(f)),
        ..Config::default()
    };
    Client::new(cfg(vec![api.pub_hex.clone()], "a.json")).unwrap().activate(KEY, "").unwrap();
    assert!(matches!(Client::new(cfg(vec![], "b.json")).unwrap().activate(KEY, ""), Err(Error::BadSignature)));
}

#[test]
fn floating_seat_and_release() {
    let api = serve();
    api.state.lock().unwrap().floating = true;
    let dir = tempfile::tempdir().unwrap();
    let mut a = make(&api, "fp-a", &dir.path().join("a.json"));
    let mut b = make(&api, "fp-b", &dir.path().join("b.json"));
    assert_eq!(a.activate(KEY, "").unwrap().license_model.as_deref(), Some("floating"));
    assert_eq!(b.activate(KEY, "").unwrap_err().code(), Some("no_seat_available"));
    a.release().unwrap();
    assert!(!a.license_key().is_empty());
    b.activate(KEY, "").unwrap();
}

#[test]
fn trial_and_sign_in() {
    let api = serve();
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("licence.json");
    let mut c = make(&api, "fp-1", &cache);
    let trial = c.start_trial("me@example.com").unwrap();
    assert!(trial.is_trial() && trial.trial_days_left(Utc::now()) >= 13);
    let s = c.start_sign_in().unwrap();
    assert_eq!(s.user_code, "ABCD-EFGH");
    assert!(c.poll_sign_in(&s).unwrap().is_none());
    api.state.lock().unwrap().approved = true;
    let tok = c.wait_for_sign_in(&s).unwrap();
    assert_eq!(tok.auth.as_deref(), Some("user"));
    assert_eq!(tok.sku.as_deref(), Some("PLAN-PRO"));
    assert_eq!(api.state.lock().unwrap().sign_in_for, "product_id=p-1 sku=");
    assert!(c.signed_in() && c.check().can_run);
    assert!(make(&api, "fp-1", &cache).signed_in());
}

#[test]
fn sign_in_by_sku() {
    let api = serve();
    let dir = tempfile::tempdir().unwrap();
    let cfg = |fp: &str, file: &str, sku: &str| Config {
        tenant: "shop".into(),
        public_key_hex: api.pub_hex.clone(),
        sku: sku.into(),
        base_url: api.base.clone(),
        fingerprint: fp.into(),
        cache_path: Some(dir.path().join(file)),
        timeout: std::time::Duration::from_secs(2),
        ..Config::default()
    };
    let c = Client::new(cfg("fp-s", "s.json", "PLAN-FREE")).unwrap();
    c.start_sign_in().unwrap();
    assert_eq!(api.state.lock().unwrap().sign_in_for, "product_id= sku=PLAN-FREE");
    let none = Client::new(cfg("fp-n", "n.json", "")).unwrap();
    assert!(none.start_sign_in().is_err());
}

#[test]
fn usage_updates_download() {
    let api = serve();
    let dir = tempfile::tempdir().unwrap();
    let mut c = make(&api, "fp-1", &dir.path().join("licence.json"));
    c.activate(KEY, "").unwrap();
    assert_eq!(c.report_usage("exports", 2, "job-1").unwrap().used, 2);
    assert_eq!(c.report_usage("exports", 2, "job-1").unwrap().used, 2);
    assert_eq!(c.report_usage("exports", 2, "job-2").unwrap_err().code(), Some("usage_limit_reached"));
    let info = c.check_for_update("stable").unwrap();
    assert!(info.update_available);
    let mut rel = info.latest.unwrap();
    let bin = dir.path().join("app.bin");
    c.download(&rel, &bin).unwrap();
    assert_eq!(std::fs::read_to_string(&bin).unwrap(), "binary");
    rel.sha256 = Some("0".repeat(64));
    assert!(matches!(c.download(&rel, &dir.path().join("bad.bin")), Err(Error::Checksum)));
}

#[test]
fn offline_request_and_import() {
    let api = serve();
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("licence.json");
    let mut c = make(&api, "fp-air", &cache);
    let req: Value = serde_json::from_slice(&B64.decode(c.offline_request(KEY).unwrap()).unwrap()).unwrap();
    assert_eq!(req["kind"], "offline_request");
    let now = Utc::now();
    let answer = |nonce: &Value| {
        json!({"kind": "dirora_offline_licence", "v": 1, "token": sign(&api.sk, json!({"v": 2, "status": "valid", "machine_fingerprint": "fp-air",
            "nonce": nonce, "offline": true, "updates_policy": "lifetime", "issued_at": iso(now),
            "checkin_after": iso(now + Duration::days(365)), "valid_until": iso(now + Duration::days(365))}))})
        .to_string()
    };
    assert!(matches!(c.import_offline_licence(&answer(&json!("other"))), Err(Error::BadSignature)));
    assert!(c.import_offline_licence(&answer(&req["nonce"])).unwrap().offline);
    api.srv.unblock();
    let st = make(&api, "fp-air", &cache).check();
    assert!(st.can_run && st.error.is_none());
}

#[test]
fn hardware_is_hashed() {
    let hw = dirora_license::collect_hardware("shop");
    assert!(hw.components.values().all(|v| v.len() == 64));
    assert!(dirora_license::looks_virtual("VMware Virtual Platform"));
    assert!(!dirora_license::looks_virtual("ThinkPad X1"));
}
