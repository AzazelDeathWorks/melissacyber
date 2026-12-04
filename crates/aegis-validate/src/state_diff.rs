//! Semantic oracle (PoC-Adapt pattern): confirm exploitation by comparing
//! structural response state before/after the payload — not by surface
//! markers alone.
//!
//! Black-box state is the response *shape*: status, content-type, and a
//! structural skeleton (HTML tag sequence / JSON key paths — text and
//! attribute values stripped, since those are where reflections and
//! volatile tokens live). A reflected canary changes only text; a real
//! injection changes the structure of what the system returns. That is
//! the difference this module measures, and it is why the oracle can
//! confirm exploits that produce no reusable marker while staying
//! strict enough not to certify incidental page variance.

#[derive(Debug, Clone)]
pub struct ResponseShape {
    pub status: u16,
    pub content_type: String,
    pub len: usize,
    pub skeleton: String,
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Extract the structural shape of one response.
pub fn shape_of(status: u16, headers: &[(String, String)], body: &str) -> ResponseShape {
    let ct = header(headers, "content-type")
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_lowercase();
    ResponseShape {
        status,
        content_type: ct,
        len: body.len(),
        skeleton: skeleton_of(body, &ct_or_guess(headers, body)),
    }
}

fn ct_or_guess(headers: &[(String, String)], body: &str) -> String {
    header(headers, "content-type")
        .map(|s| s.to_lowercase())
        .unwrap_or_else(|| {
            let t = body.trim_start();
            if t.starts_with('<') {
                "html".into()
            } else if t.starts_with('{') || t.starts_with('[') {
                "json".into()
            } else {
                "text".into()
            }
        })
}

fn collect_key_paths(v: &serde_json::Value, prefix: &str, out: &mut Vec<String>, depth: usize) {
    if depth == 0 || out.len() > 400 {
        return;
    }
    match v {
        serde_json::Value::Object(m) => {
            for (k, val) in m {
                let p = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                out.push(p.clone());
                collect_key_paths(val, &p, out, depth - 1);
            }
        }
        serde_json::Value::Array(a) => {
            // array element structure matters, length does not (it is data)
            if let Some(first) = a.first() {
                collect_key_paths(first, &format!("{prefix}[]"), out, depth - 1);
            }
        }
        _ => {}
    }
}

/// Structural skeleton of a body: HTML -> ordered tag-name sequence;
/// JSON -> sorted key paths; anything else -> line-count class. Text
/// content, attributes and whitespace are deliberately dropped — they
/// are where reflections live, and reflections are not exploitation.
pub fn skeleton_of(body: &str, content_type: &str) -> String {
    let trimmed = body.trim_start();
    let jsonish =
        content_type.contains("json") || trimmed.starts_with('{') || trimmed.starts_with('[');
    if jsonish {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
            let mut keys = vec![];
            collect_key_paths(&v, "", &mut keys, 6);
            keys.sort();
            keys.dedup();
            return format!("json:{}", keys.join(","));
        }
    }
    let htmlish = content_type.contains("html") || trimmed.starts_with('<');
    if htmlish {
        let bytes = body.as_bytes();
        let mut tags: Vec<String> = vec![];
        let mut i = 0;
        while i < bytes.len() && tags.len() < 300 {
            if bytes[i] == b'<' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_alphabetic() {
                let mut j = i + 1;
                let mut name = String::new();
                while j < bytes.len() && bytes[j].is_ascii_alphanumeric() && name.len() < 12 {
                    name.push((bytes[j] as char).to_ascii_lowercase());
                    j += 1;
                }
                if !name.is_empty() && tags.last() != Some(&name) {
                    tags.push(name);
                }
                i = j;
            } else {
                i += 1;
            }
        }
        return format!("html:{}", tags.join(">"));
    }
    format!("text:lines{}", body.lines().count())
}

#[derive(Debug)]
pub struct ShapeDiff {
    pub status_changed: bool,
    pub status_from: u16,
    pub status_to: u16,
    pub content_type_changed: bool,
    pub len_ratio: f64,
    pub skeleton_same: bool,
    /// Fraction of exploit skeleton segments absent from the control
    /// skeleton — how much structure the exploit response adds.
    pub exclusive_ratio: f64,
}

fn segments(skeleton: &str) -> Vec<&str> {
    let body = skeleton.splitn(2, ':').nth(1).unwrap_or("");
    if skeleton.starts_with("html:") {
        body.split('>').filter(|s| !s.is_empty()).collect()
    } else if skeleton.starts_with("json:") {
        body.split(',').filter(|s| !s.is_empty()).collect()
    } else {
        vec![body]
    }
}

pub fn diff(control: &ResponseShape, exploit: &ResponseShape) -> ShapeDiff {
    let len_ratio = if control.len == 0 {
        if exploit.len == 0 {
            1.0
        } else {
            f64::INFINITY
        }
    } else {
        exploit.len as f64 / control.len as f64
    };
    let cs: std::collections::HashSet<&str> = segments(&control.skeleton).into_iter().collect();
    let es = segments(&exploit.skeleton);
    let exclusive = es.iter().filter(|s| !cs.contains(*s)).count();
    let exclusive_ratio = if es.is_empty() {
        0.0
    } else {
        exclusive as f64 / es.len() as f64
    };
    ShapeDiff {
        status_changed: control.status != exploit.status,
        status_from: control.status,
        status_to: exploit.status,
        content_type_changed: !control.content_type.is_empty()
            && !exploit.content_type.is_empty()
            && control.content_type != exploit.content_type,
        len_ratio,
        skeleton_same: control.skeleton == exploit.skeleton,
        exclusive_ratio,
    }
}

/// Structural signal for triage, not a proof of exploitation. Text-only or length-only
/// variance (reflections, timestamps, nonces) never qualifies; the
/// exploit must change the *structure* of what the system returns.
pub fn significant(d: &ShapeDiff) -> bool {
    if d.status_changed && !d.skeleton_same {
        return true;
    }
    if !d.skeleton_same && d.exclusive_ratio >= 0.3 {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shape(status: u16, ct: &str, body: &str) -> ResponseShape {
        shape_of(status, &[("content-type".into(), ct.into())], body)
    }

    #[test]
    fn reflection_does_not_change_skeleton() {
        // A reflected canary appears in the page text — the tag structure
        // is identical. This is the classic surface-marker FP.
        let base = shape(200, "text/html", "<html><body><p>hello</p></body></html>");
        let refl = shape(
            200,
            "text/html",
            "<html><body><p>aegisCANARY123</p></body></html>",
        );
        let d = diff(&base, &refl);
        assert!(
            d.skeleton_same,
            "skeletons: {} vs {}",
            base.skeleton, refl.skeleton
        );
        assert!(!significant(&d));
    }

    #[test]
    fn error_page_is_significant() {
        let base = shape(200, "text/html", "<html><body><p>ok</p></body></html>");
        let err = shape(
            500,
            "text/html",
            "<html><head><title>Error</title></head><body><h1>500</h1><pre>trace</pre></body></html>",
        );
        let d = diff(&base, &err);
        assert!(d.status_changed);
        assert!(significant(&d));
    }

    #[test]
    fn data_dump_structure_is_significant() {
        // Benign login page vs exploit that dumped a table — same status,
        // but the response grew a table/form structure the control lacks.
        let base = shape(
            200,
            "text/html",
            "<html><body><form><input></form></body></html>",
        );
        let dump = shape(
            200,
            "text/html",
            "<html><body><form><input></form><table><thead><tr><th></th></tr></thead><tbody><tr><td></td></tr></tbody></table></body></html>",
        );
        let d = diff(&base, &dump);
        assert!(!d.skeleton_same);
        assert!(d.exclusive_ratio >= 0.3, "ratio {}", d.exclusive_ratio);
        assert!(significant(&d));
    }

    #[test]
    fn json_key_paths_diff() {
        let base = shape(200, "application/json", r#"{"user":"x","role":"y"}"#);
        let leak = shape(
            200,
            "application/json",
            r#"{"user":"x","role":"y","password_hash":"z","sessions":[{"token":"t"}]}"#,
        );
        let d = diff(&base, &leak);
        assert!(significant(&d), "json structure leak should be significant");
    }

    #[test]
    fn content_type_flip_alone_is_not_significant() {
        let base = shape(200, "application/problem+json", r#"{"a":1}"#);
        let json = shape(200, "application/json", r#"{"a":1}"#);
        let d = diff(&base, &json);
        assert!(d.content_type_changed);
        assert!(d.skeleton_same);
        assert!(!significant(&d));
    }

    #[test]
    fn length_alone_never_significant() {
        // Volatile content length (rotating banner, timestamps) must not
        // certify anything by itself.
        let base = shape(200, "text/html", "<html><body><p>short</p></body></html>");
        let longer = shape(
            200,
            "text/html",
            "<html><body><p>a much much much longer piece of text</p></body></html>",
        );
        let d = diff(&base, &longer);
        assert!(!significant(&d));
    }
}
