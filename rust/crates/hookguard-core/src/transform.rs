use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// Declarative zero-cold-start edge payload transformation rules executed in
/// Rust right before forwarding to downstream targets.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TransformRules {
    /// Dot-paths whose values are replaced with `"[REDACTED]"` (e.g., PII fields).
    #[serde(default)]
    pub redact_fields: Vec<String>,
    /// Dot-paths removed completely from the JSON payload.
    #[serde(default)]
    pub drop_fields: Vec<String>,
    /// Optional allowlist of dot-paths: when non-empty, builds a fresh JSON
    /// object containing only the picked fields.
    #[serde(default)]
    pub pick_fields: Vec<String>,
    /// Map of `old.dot.path -> new.dot.path` renames.
    #[serde(default)]
    pub rename_fields: BTreeMap<String, String>,
    /// Map of `dot.path -> JSON value` injected into the payload. String values
    /// interpolate `${slug}`, `${event_id}`, and `${provider}`.
    #[serde(default)]
    pub set_fields: BTreeMap<String, Value>,
}

pub struct TransformContext<'a> {
    pub slug: &'a str,
    pub event_id: &'a str,
    pub provider: &'a str,
}

impl TransformRules {
    pub fn is_empty(&self) -> bool {
        self.redact_fields.is_empty()
            && self.drop_fields.is_empty()
            && self.pick_fields.is_empty()
            && self.rename_fields.is_empty()
            && self.set_fields.is_empty()
    }

    /// Applies the declarative transform pipeline to a JSON payload. Non-JSON
    /// payloads are returned unchanged.
    pub fn apply(&self, payload: &[u8], ctx: &TransformContext<'_>) -> Vec<u8> {
        if self.is_empty() {
            return payload.to_vec();
        }
        let Ok(mut doc) = serde_json::from_slice::<Value>(payload) else {
            return payload.to_vec();
        };

        if !self.pick_fields.is_empty() {
            let mut picked = Value::Object(Map::new());
            for path in &self.pick_fields {
                if let Some(val) = get_dot_path(&doc, path).cloned() {
                    set_dot_path(&mut picked, path, val);
                }
            }
            doc = picked;
        }

        for path in &self.drop_fields {
            remove_dot_path(&mut doc, path);
        }

        for path in &self.redact_fields {
            if get_dot_path(&doc, path).is_some() {
                set_dot_path(&mut doc, path, Value::String("[REDACTED]".to_owned()));
            }
        }

        for (from_path, to_path) in &self.rename_fields {
            if let Some(val) = remove_dot_path(&mut doc, from_path) {
                set_dot_path(&mut doc, to_path, val);
            }
        }

        for (path, val) in &self.set_fields {
            let resolved = interpolate_value(val, ctx);
            set_dot_path(&mut doc, path, resolved);
        }

        serde_json::to_vec(&doc).unwrap_or_else(|_| payload.to_vec())
    }
}

fn interpolate_value(val: &Value, ctx: &TransformContext<'_>) -> Value {
    match val {
        Value::String(s) => Value::String(
            s.replace("${slug}", ctx.slug)
                .replace("${event_id}", ctx.event_id)
                .replace("${provider}", ctx.provider),
        ),
        other => other.clone(),
    }
}

fn get_dot_path<'a>(doc: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = doc;
    for seg in path.trim().split('.').filter(|s| !s.is_empty()) {
        match cur {
            Value::Object(map) => cur = map.get(seg)?,
            Value::Array(arr) => {
                let idx = seg.parse::<usize>().ok()?;
                cur = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(cur)
}

fn set_dot_path(doc: &mut Value, path: &str, value: Value) {
    let segs: Vec<&str> = path.trim().split('.').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return;
    }
    let mut cur = doc;
    for seg in &segs[..segs.len() - 1] {
        if !cur.is_object() {
            *cur = Value::Object(Map::new());
        }
        let map = cur.as_object_mut().unwrap();
        cur = map
            .entry((*seg).to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
    }
    if !cur.is_object() {
        *cur = Value::Object(Map::new());
    }
    cur.as_object_mut()
        .unwrap()
        .insert(segs[segs.len() - 1].to_owned(), value);
}

fn remove_dot_path(doc: &mut Value, path: &str) -> Option<Value> {
    let segs: Vec<&str> = path.trim().split('.').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return None;
    }
    let mut cur = doc;
    for seg in &segs[..segs.len() - 1] {
        cur = cur.as_object_mut()?.get_mut(*seg)?;
    }
    cur.as_object_mut()?.remove(segs[segs.len() - 1])
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redacts_pii_drops_noise_renames_and_injects_metadata() {
        let input = br#"{"id":"evt_1","type":"payment_intent.succeeded","data":{"object":{"amount":4900,"customer_email":"alice@example.com","debug_trace":"huge"}}}"#;
        let mut rename = BTreeMap::new();
        rename.insert("data.object.amount".into(), "amount_cents".into());
        let mut set = BTreeMap::new();
        set.insert("hookguard.slug".into(), json!("${slug}"));
        set.insert("hookguard.event_id".into(), json!("${event_id}"));

        let rules = TransformRules {
            redact_fields: vec!["data.object.customer_email".into()],
            drop_fields: vec!["data.object.debug_trace".into()],
            pick_fields: vec![],
            rename_fields: rename,
            set_fields: set,
        };
        let out = rules.apply(
            input,
            &TransformContext {
                slug: "stripe",
                event_id: "hg_123",
                provider: "stripe",
            },
        );
        let parsed: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed["data"]["object"]["customer_email"], "[REDACTED]");
        assert!(parsed["data"]["object"].get("debug_trace").is_none());
        assert_eq!(parsed["amount_cents"], 4900);
        assert_eq!(parsed["hookguard"]["slug"], "stripe");
        assert_eq!(parsed["hookguard"]["event_id"], "hg_123");
    }
}
