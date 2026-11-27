//! Activate a licence (key, sign-in or trial) and check it, the way an app does on start-up.
//!   cargo run --example activate -- your-shop <public-key-hex> [LICENCE-KEY]
//!   cargo run --example activate -- your-shop <public-key-hex> --signin <product-id>
//!   cargo run --example activate -- your-shop <public-key-hex> --trial <product-id>
use dirora_license::{Client, Config};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let home = std::env::var("HOME").or_else(|_| std::env::var("APPDATA")).unwrap_or_else(|_| ".".into());
    let mut client = Client::new(Config {
        tenant: args[1].clone(),
        public_key_hex: args[2].clone(),
        product_id: args.get(4).cloned().unwrap_or_default(),
        app_version: "1.0.0".into(),
        build_date: Some("2026-11-01T00:00:00Z".parse().unwrap()),
        cache_path: Some(std::path::Path::new(&home).join(".example-app").join("licence.json")),
        ..Config::default()
    })
    .expect("config");
    let result = match args.get(3).map(String::as_str) {
        Some("--signin") => client.start_sign_in().and_then(|s| {
            println!("Open {} and approve code {}", s.verification_url, s.user_code);
            client.wait_for_sign_in(&s)
        }),
        Some("--trial") => client.start_trial(""),
        Some(key) => client.activate(key, ""),
        None => Ok(Default::default()),
    };
    if let Err(e) = result {
        eprintln!("failed: {}", e.code().unwrap_or("unreachable"));
        std::process::exit(1);
    }
    let state = client.check();
    if !state.can_run {
        eprintln!("licence not valid for this build: {:?}", state.error);
        std::process::exit(1);
    }
    let t = state.token.unwrap();
    println!("licensed ({}, {}, online={})", t.status, t.license_model.as_deref().unwrap_or("node_locked"), state.online);
    if t.license_model.as_deref() == Some("floating") {
        let _ = client.release(); // free the seat on exit
    }
}
