use serde_json::{json, Value};
use std::fs;
use std::time::Duration;

pub struct ApiClient {
    base_url: String,
    api_key: String,
    agent: ureq::Agent,
}

impl ApiClient {
    pub fn from_env_or(base_url: Option<String>, api_key: Option<String>) -> Result<Self, String> {
        let base = base_url
            .filter(|s| !s.trim().is_empty())
            .or_else(|| std::env::var("HOOKGUARD_URL").ok().filter(|s| !s.trim().is_empty()))
            .unwrap_or_else(|| "http://localhost:3000".to_owned());
        let key = api_key
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("HOOKGUARD_API_KEY")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
            .ok_or_else(|| {
                "HOOKGUARD_API_KEY (or --api-key) is required for control-plane commands".to_owned()
            })?;
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(15))
            .build();
        Ok(Self {
            base_url: base.trim_end_matches('/').to_owned(),
            api_key: key,
            agent,
        })
    }

    pub fn request(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value, String> {
        let url = format!("{}{}", self.base_url, path);
        let req = self
            .agent
            .request(method, &url)
            .set("Authorization", &format!("Bearer {}", self.api_key))
            .set("Accept", "application/json");
        let resp = match body {
            Some(v) => req.send_json(v),
            None => req.call(),
        };
        match resp {
            Ok(r) => {
                let text = r.into_string().unwrap_or_default();
                if text.trim().is_empty() {
                    Ok(json!({"ok": true}))
                } else {
                    serde_json::from_str(&text).map_err(|e| format!("decode response: {e}"))
                }
            }
            Err(ureq::Error::Status(code, r)) => {
                let text = r.into_string().unwrap_or_default();
                Err(format!("API HTTP {code}: {text}"))
            }
            Err(e) => Err(format!("API request failed: {e}")),
        }
    }

    pub fn export_config(&self, out_file: Option<&str>) -> Result<(), String> {
        let data = self.request("GET", "/api/endpoints/export", None)?;
        let pretty = serde_json::to_string_pretty(&data).unwrap();
        if let Some(p) = out_file {
            fs::write(p, format!("{pretty}\n")).map_err(|e| format!("write {p}: {e}"))?;
            println!("Exported GitOps manifest to {p}");
        } else {
            println!("{pretty}");
        }
        Ok(())
    }

    pub fn apply_config(&self, file_path: &str, dry_run: bool) -> Result<(), String> {
        let raw = fs::read_to_string(file_path).map_err(|e| format!("read {file_path}: {e}"))?;
        let expanded = expand_env(&raw);
        let mut payload: Value =
            serde_json::from_str(&expanded).map_err(|e| format!("parse {file_path}: {e}"))?;
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("dry_run".into(), Value::Bool(dry_run));
        }
        let res = self.request("POST", "/api/endpoints/sync", Some(payload))?;
        println!("{}", serde_json::to_string_pretty(&res).unwrap());
        Ok(())
    }
}

fn expand_env(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            if let Some(rel_end) = input[i + 2..].find('}') {
                let name = &input[i + 2..i + 2 + rel_end];
                if let Ok(val) = std::env::var(name) {
                    out.push_str(&val);
                }
                i += 2 + rel_end + 1;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}
