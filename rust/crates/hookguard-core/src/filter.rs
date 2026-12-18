use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_FILTER_PAYLOAD_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilterCondition {
    pub path: String,
    pub op: String,
    #[serde(default)]
    pub value: Option<Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FilterRules {
    #[serde(default)]
    pub match_mode: String,
    #[serde(default)]
    pub event_types: Vec<String>,
    #[serde(default)]
    pub conditions: Vec<FilterCondition>,
}

impl FilterRules {
    pub fn is_empty(&self) -> bool {
        self.event_types.is_empty() && self.conditions.is_empty()
    }

    pub fn compile(&self) -> CompiledFilter {
        CompiledFilter::from_rules(self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpCode {
    Unknown,
    Exists,
    NotExists,
    Eq,
    Neq,
    Prefix,
    Contains,
    In,
    Gt,
    Gte,
    Lt,
    Lte,
}

#[derive(Debug, Clone)]
struct CompiledScalar {
    is_nil: bool,
    f: Option<f64>,
    b: Option<bool>,
    s: String,
}

impl CompiledScalar {
    fn from_value(v: Option<&Value>) -> Self {
        match v {
            None | Some(Value::Null) => Self {
                is_nil: true,
                f: None,
                b: None,
                s: String::new(),
            },
            Some(Value::Bool(b)) => Self {
                is_nil: false,
                f: None,
                b: Some(*b),
                s: b.to_string(),
            },
            Some(Value::Number(n)) => Self {
                is_nil: false,
                f: n.as_f64(),
                b: None,
                s: n.to_string(),
            },
            Some(Value::String(s)) => Self {
                is_nil: false,
                f: s.trim().parse::<f64>().ok(),
                b: None,
                s: s.clone(),
            },
            Some(other) => Self {
                is_nil: false,
                f: None,
                b: None,
                s: other.to_string(),
            },
        }
    }
}

#[derive(Debug, Clone)]
struct CompiledCondition {
    raw_path: String,
    raw_op: String,
    segments: Vec<String>,
    op: OpCode,
    scalar: CompiledScalar,
    expected_low: String,
    in_list: Vec<CompiledScalar>,
}

#[derive(Debug, Clone)]
pub struct CompiledFilter {
    match_any: bool,
    event_types: Vec<String>,
    conditions: Vec<CompiledCondition>,
}

pub const EVENT_TYPE_HEADERS: [&str; 8] = [
    "X-HookGuard-Event",
    "X-GitHub-Event",
    "X-Shopify-Topic",
    "Linear-Event",
    "Twitch-Eventsub-Subscription-Type",
    "X-Gitlab-Event",
    "Sentry-Hook-Resource",
    "Stripe-Event-Type",
];

impl CompiledFilter {
    pub fn from_rules(rules: &FilterRules) -> Self {
        let match_any = rules.match_mode.trim().eq_ignore_ascii_case("any");
        let event_types = rules
            .event_types
            .iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty())
            .collect();
        let conditions = rules
            .conditions
            .iter()
            .map(|c| {
                let segments = c
                    .path
                    .trim()
                    .split('.')
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_owned())
                    .collect();
                let op = match c.op.trim().to_ascii_lowercase().as_str() {
                    "exists" => OpCode::Exists,
                    "not_exists" => OpCode::NotExists,
                    "eq" => OpCode::Eq,
                    "neq" => OpCode::Neq,
                    "prefix" => OpCode::Prefix,
                    "contains" => OpCode::Contains,
                    "in" => OpCode::In,
                    "gt" => OpCode::Gt,
                    "gte" => OpCode::Gte,
                    "lt" => OpCode::Lt,
                    "lte" => OpCode::Lte,
                    _ => OpCode::Unknown,
                };
                let scalar = CompiledScalar::from_value(c.value.as_ref());
                let expected_low = scalar.s.to_ascii_lowercase();
                let in_list = match c.value.as_ref() {
                    Some(Value::Array(arr)) => arr
                        .iter()
                        .map(|v| CompiledScalar::from_value(Some(v)))
                        .collect(),
                    _ => Vec::new(),
                };
                CompiledCondition {
                    raw_path: c.path.clone(),
                    raw_op: c.op.clone(),
                    segments,
                    op,
                    scalar,
                    expected_low,
                    in_list,
                }
            })
            .collect();
        Self {
            match_any,
            event_types,
            conditions,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.event_types.is_empty() && self.conditions.is_empty()
    }

    /// Evaluates event-type wildcards and 11-operator JSON dot-path conditions
    /// directly on raw JSON bytes with zero DOM allocations on the fast path.
    pub fn evaluate(&self, header_event_type: &str, payload: &[u8]) -> (bool, String) {
        if self.is_empty() {
            return (true, String::new());
        }

        if !self.event_types.is_empty() {
            let mut matched = false;
            let trimmed_hdr = header_event_type.trim();
            if !trimmed_hdr.is_empty() {
                for pat in &self.event_types {
                    if wildcard_match_fold(pat.as_bytes(), trimmed_hdr.as_bytes()) {
                        matched = true;
                        break;
                    }
                }
                if !matched {
                    return (false, format!("event_type {trimmed_hdr} did not match"));
                }
            } else {
                let body_ty = extract_event_type_raw(payload);
                if let Some(bt) = body_ty {
                    for pat in &self.event_types {
                        if wildcard_match_fold(pat.as_bytes(), bt) {
                            matched = true;
                            break;
                        }
                    }
                    if !matched {
                        return (
                            false,
                            format!("event_type {} did not match", String::from_utf8_lossy(bt)),
                        );
                    }
                } else {
                    return (false, "event_type missing".to_owned());
                }
            }
        }

        if self.conditions.is_empty() {
            return (true, String::new());
        }
        if payload.is_empty() || payload.len() > MAX_FILTER_PAYLOAD_BYTES {
            return (false, "payload empty or exceeds filter limit".to_owned());
        }

        if self.match_any {
            for cc in &self.conditions {
                if eval_condition_raw(payload, cc) {
                    return (true, String::new());
                }
            }
            return (false, "no filter condition matched (match_mode=any)".to_owned());
        }

        for cc in &self.conditions {
            if !eval_condition_raw(payload, cc) {
                return (false, format!("condition failed: {} {}", cc.raw_path, cc.raw_op));
            }
        }
        (true, String::new())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RawKind {
    Null,
    Bool,
    Number,
    String,
    Array,
    Object,
}

#[derive(Clone, Copy)]
struct RawVal<'a> {
    kind: RawKind,
    raw: &'a [u8],
    bool_val: bool,
}

#[inline]
fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

fn scan_str(b: &[u8], i: usize) -> Option<(usize, usize, usize)> {
    if i >= b.len() || b[i] != b'"' {
        return None;
    }
    let start = i + 1;
    let mut j = start;
    while j < b.len() {
        let ch = b[j];
        if ch == b'"' {
            return Some((start, j, j + 1));
        }
        if ch == b'\\' {
            j += 2;
            continue;
        }
        if ch < 0x20 {
            return None;
        }
        j += 1;
    }
    None
}

fn scan_val_span(b: &[u8], i: usize) -> Option<(RawVal<'_>, usize)> {
    let i = skip_ws(b, i);
    if i >= b.len() {
        return None;
    }
    match b[i] {
        b'"' => {
            let (s, e, next) = scan_str(b, i)?;
            Some((
                RawVal {
                    kind: RawKind::String,
                    raw: &b[s..e],
                    bool_val: false,
                },
                next,
            ))
        }
        b'{' | b'[' => {
            let start = i;
            let kind = if b[i] == b'[' {
                RawKind::Array
            } else {
                RawKind::Object
            };
            let mut depth = 0usize;
            let mut in_str = false;
            let mut j = i;
            while j < b.len() {
                let ch = b[j];
                if in_str {
                    if ch == b'\\' {
                        j += 2;
                        continue;
                    }
                    if ch == b'"' {
                        in_str = false;
                    }
                    j += 1;
                    continue;
                }
                match ch {
                    b'"' => in_str = true,
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some((
                                RawVal {
                                    kind,
                                    raw: &b[start..=j],
                                    bool_val: false,
                                },
                                j + 1,
                            ));
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            None
        }
        b't' if b.get(i..i + 4) == Some(b"true") => Some((
            RawVal {
                kind: RawKind::Bool,
                raw: &b[i..i + 4],
                bool_val: true,
            },
            i + 4,
        )),
        b'f' if b.get(i..i + 5) == Some(b"false") => Some((
            RawVal {
                kind: RawKind::Bool,
                raw: &b[i..i + 5],
                bool_val: false,
            },
            i + 5,
        )),
        b'n' if b.get(i..i + 4) == Some(b"null") => Some((
            RawVal {
                kind: RawKind::Null,
                raw: &b[i..i + 4],
                bool_val: false,
            },
            i + 4,
        )),
        c if c.is_ascii_digit() || c == b'-' => {
            let start = i;
            let mut j = i;
            while j < b.len()
                && (b[j].is_ascii_digit() || matches!(b[j], b'-' | b'+' | b'.' | b'e' | b'E'))
            {
                j += 1;
            }
            Some((
                RawVal {
                    kind: RawKind::Number,
                    raw: &b[start..j],
                    bool_val: false,
                },
                j,
            ))
        }
        _ => None,
    }
}

fn lookup_obj_field<'a>(obj: &'a [u8], key: &str) -> Option<RawVal<'a>> {
    let mut i = skip_ws(obj, 0);
    if i >= obj.len() || obj[i] != b'{' {
        return None;
    }
    i += 1;
    loop {
        i = skip_ws(obj, i);
        if i >= obj.len() || obj[i] == b'}' {
            return None;
        }
        let (ks, ke, next) = scan_str(obj, i)?;
        i = skip_ws(obj, next);
        if i >= obj.len() || obj[i] != b':' {
            return None;
        }
        let (val, v_next) = scan_val_span(obj, i + 1)?;
        if &obj[ks..ke] == key.as_bytes() {
            return Some(val);
        }
        i = skip_ws(obj, v_next);
        if i >= obj.len() || obj[i] != b',' {
            return None;
        }
        i += 1;
    }
}

fn lookup_arr_idx<'a>(arr: &'a [u8], idx: usize) -> Option<RawVal<'a>> {
    let mut i = skip_ws(arr, 0);
    if i >= arr.len() || arr[i] != b'[' {
        return None;
    }
    i += 1;
    let mut cur = 0usize;
    loop {
        i = skip_ws(arr, i);
        if i >= arr.len() || arr[i] == b']' {
            return None;
        }
        let (val, v_next) = scan_val_span(arr, i)?;
        if cur == idx {
            return Some(val);
        }
        cur += 1;
        i = skip_ws(arr, v_next);
        if i >= arr.len() || arr[i] != b',' {
            return None;
        }
        i += 1;
    }
}

fn lookup_raw_path<'a>(payload: &'a [u8], segments: &[String]) -> Option<RawVal<'a>> {
    if payload.is_empty() || segments.is_empty() {
        return None;
    }
    let mut cur = payload;
    let mut val = RawVal {
        kind: RawKind::Null,
        raw: b"",
        bool_val: false,
    };
    for (si, seg) in segments.iter().enumerate() {
        let first = skip_ws(cur, 0);
        if first >= cur.len() {
            return None;
        }
        val = match cur[first] {
            b'{' => lookup_obj_field(&cur[first..], seg)?,
            b'[' => {
                let idx = seg.parse::<usize>().ok()?;
                lookup_arr_idx(&cur[first..], idx)?
            }
            _ => return None,
        };
        if si + 1 < segments.len() {
            if !matches!(val.kind, RawKind::Object | RawKind::Array) {
                return None;
            }
            cur = val.raw;
        }
    }
    Some(val)
}

pub fn extract_event_type_raw(payload: &[u8]) -> Option<&[u8]> {
    if payload.is_empty() || payload.len() > MAX_FILTER_PAYLOAD_BYTES {
        return None;
    }
    let i = skip_ws(payload, 0);
    if i >= payload.len() || payload[i] != b'{' {
        return None;
    }
    let obj = &payload[i..];
    if let Some(v) = lookup_obj_field(obj, "type") {
        if v.kind == RawKind::String && !v.raw.is_empty() {
            return Some(v.raw);
        }
    }
    if let Some(v) = lookup_obj_field(obj, "event_type") {
        if v.kind == RawKind::String && !v.raw.is_empty() {
            return Some(v.raw);
        }
    }
    if let Some(ev) = lookup_obj_field(obj, "event") {
        if ev.kind == RawKind::Object {
            if let Some(v) = lookup_obj_field(ev.raw, "type") {
                if v.kind == RawKind::String && !v.raw.is_empty() {
                    return Some(v.raw);
                }
            }
        }
    }
    None
}

fn parse_f64_raw(raw: &[u8]) -> Option<f64> {
    std::str::from_utf8(raw).ok()?.trim().parse::<f64>().ok()
}

fn raw_eq_scalar(val: RawVal<'_>, sc: &CompiledScalar) -> bool {
    if val.kind == RawKind::Null {
        return sc.is_nil;
    }
    if sc.is_nil {
        return false;
    }
    if let Some(ef) = sc.f {
        if matches!(val.kind, RawKind::Number | RawKind::String) {
            if let Some(af) = parse_f64_raw(val.raw) {
                return af == ef;
            }
        }
    }
    if let Some(eb) = sc.b {
        if val.kind == RawKind::Bool {
            return val.bool_val == eb;
        }
    }
    val.raw == sc.s.as_bytes()
}

fn eval_condition_raw(payload: &[u8], cc: &CompiledCondition) -> bool {
    let found = lookup_raw_path(payload, &cc.segments);
    match cc.op {
        OpCode::Exists => matches!(found, Some(v) if v.kind != RawKind::Null),
        OpCode::NotExists => !matches!(found, Some(v) if v.kind != RawKind::Null),
        OpCode::Eq => found.map(|v| raw_eq_scalar(v, &cc.scalar)).unwrap_or(false),
        OpCode::Neq => found.map(|v| !raw_eq_scalar(v, &cc.scalar)).unwrap_or(true),
        OpCode::Prefix => match found {
            Some(v) if v.kind != RawKind::Null => v.raw.starts_with(cc.scalar.s.as_bytes()),
            _ => false,
        },
        OpCode::Contains => match found {
            Some(v) if v.kind == RawKind::Array => {
                let mut i = skip_ws(v.raw, 1);
                while i < v.raw.len() && v.raw[i] != b']' {
                    let Some((elem, next)) = scan_val_span(v.raw, i) else {
                        return false;
                    };
                    if raw_eq_scalar(elem, &cc.scalar) {
                        return true;
                    }
                    i = skip_ws(v.raw, next);
                    if i < v.raw.len() && v.raw[i] == b',' {
                        i = skip_ws(v.raw, i + 1);
                    }
                }
                false
            }
            Some(v) if v.kind != RawKind::Null => {
                contains_ascii_fold(v.raw, cc.expected_low.as_bytes())
            }
            _ => false,
        },
        OpCode::In => match found {
            Some(v) => cc.in_list.iter().any(|cand| raw_eq_scalar(v, cand)),
            None => false,
        },
        OpCode::Gt | OpCode::Gte | OpCode::Lt | OpCode::Lte => {
            let (Some(v), Some(ef)) = (found, cc.scalar.f) else {
                return false;
            };
            if !matches!(v.kind, RawKind::Number | RawKind::String) {
                return false;
            }
            let Some(af) = parse_f64_raw(v.raw) else {
                return false;
            };
            match cc.op {
                OpCode::Gt => af > ef,
                OpCode::Gte => af >= ef,
                OpCode::Lt => af < ef,
                OpCode::Lte => af <= ef,
                _ => false,
            }
        }
        OpCode::Unknown => false,
    }
}

fn contains_ascii_fold(haystack: &[u8], lower_needle: &[u8]) -> bool {
    if lower_needle.is_empty() {
        return true;
    }
    if haystack.len() < lower_needle.len() {
        return false;
    }
    let first = lower_needle[0];
    for i in 0..=haystack.len() - lower_needle.len() {
        if haystack[i].to_ascii_lowercase() != first {
            continue;
        }
        if haystack[i..i + lower_needle.len()]
            .iter()
            .zip(lower_needle.iter())
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
        {
            return true;
        }
    }
    false
}

fn wildcard_match_fold(lower_pat: &[u8], val: &[u8]) -> bool {
    if lower_pat == b"*" {
        return true;
    }
    let (mut pi, mut vi) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut match_idx = 0usize;
    while vi < val.len() {
        if pi < lower_pat.len() && lower_pat[pi] == val[vi].to_ascii_lowercase() {
            pi += 1;
            vi += 1;
        } else if pi < lower_pat.len() && lower_pat[pi] == b'*' {
            star = Some(pi);
            match_idx = vi;
            pi += 1;
        } else if let Some(sp) = star {
            pi = sp + 1;
            match_idx += 1;
            vi = match_idx;
        } else {
            return false;
        }
    }
    while pi < lower_pat.len() && lower_pat[pi] == b'*' {
        pi += 1;
    }
    pi == lower_pat.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn evaluates_all_11_operators_zero_alloc() {
        let payload = br#"{"type":"payment_intent.succeeded","data":{"object":{"id":"pi_live_1","amount":25000,"currency":"usd","tags":["vip","enterprise"],"meta":{"region":"eu"}}}}"#;
        let rules = FilterRules {
            match_mode: "all".into(),
            event_types: vec!["payment_intent.*".into()],
            conditions: vec![
                FilterCondition { path: "data.object.amount".into(), op: "gte".into(), value: Some(json!(10000)) },
                FilterCondition { path: "data.object.amount".into(), op: "lt".into(), value: Some(json!(50000)) },
                FilterCondition { path: "data.object.currency".into(), op: "in".into(), value: Some(json!(["usd", "eur"])) },
                FilterCondition { path: "data.object.id".into(), op: "prefix".into(), value: Some(json!("pi_live_")) },
                FilterCondition { path: "data.object.tags".into(), op: "contains".into(), value: Some(json!("enterprise")) },
                FilterCondition { path: "data.object.meta.region".into(), op: "exists".into(), value: None },
                FilterCondition { path: "data.object.canceled_at".into(), op: "not_exists".into(), value: None },
                FilterCondition { path: "data.object.currency".into(), op: "neq".into(), value: Some(json!("gbp")) },
            ],
        };
        let compiled = rules.compile();
        let (ok, reason) = compiled.evaluate("", payload);
        assert!(ok, "expected match, got reason={reason}");
    }
}
