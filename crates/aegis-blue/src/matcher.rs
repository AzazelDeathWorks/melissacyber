//! Offline evaluation of a deliberately limited web-log rule dialect.
use anyhow::{bail, ensure, Context, Result};
use serde::Serialize;
use serde_yaml::Value;
use std::collections::BTreeMap;

pub use aegis_evidence::bundle::WebEvent;

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Match {
    pub matched: bool,
    pub selections: BTreeMap<String, bool>,
}

#[derive(Debug)]
enum Predicate {
    Text(String, Vec<String>, bool, bool),
    Status(u16),
    Nosniff(bool),
}

impl Predicate {
    fn parse(key: &str, value: &Value) -> Result<Self> {
        match key {
            "sc-status" => {
                let n = value.as_u64().context("status requires an integer")?;
                ensure!((100..=599).contains(&n), "invalid HTTP status");
                return Ok(Self::Status(n as u16));
            }
            "nosniff" => {
                return Ok(Self::Nosniff(
                    value.as_bool().context("nosniff requires a boolean")?,
                ))
            }
            _ => {}
        }
        let mut parts = key.split('|');
        let field = parts.next().unwrap_or_default();
        ensure!(
            matches!(field, "cs-uri-stem" | "cs-uri-query" | "cs-method"),
            "unsupported field {field}"
        );
        let modifiers: Vec<_> = parts.collect();
        ensure!(
            matches!(
                modifiers.as_slice(),
                [] | ["contains"] | ["contains", "all"]
            ),
            "unsupported modifiers on {key}"
        );
        let values = match value.as_sequence() {
            Some(xs) => xs
                .iter()
                .map(|x| x.as_str().context("expected literal text"))
                .collect::<Result<Vec<_>>>()?,
            None => vec![value.as_str().context("expected literal text")?],
        };
        ensure!(
            !values.is_empty()
                && values.len() <= 64
                && values.iter().all(|s| !s.is_empty()
                    && s.len() <= 1024
                    && s.is_ascii()
                    && !s.contains(['*', '?', '\\'])
                    && !s.bytes().any(|b| b.is_ascii_control())),
            "unsupported or empty text literal"
        );
        Ok(Self::Text(
            field.to_string(),
            values.into_iter().map(str::to_ascii_lowercase).collect(),
            !modifiers.is_empty(),
            modifiers.ends_with(&["all"]),
        ))
    }

    fn matches(&self, e: &WebEvent) -> bool {
        match self {
            Self::Status(n) => *n == e.status,
            Self::Nosniff(b) => *b == e.nosniff,
            Self::Text(field, values, contains, all) => {
                let (path, query) = e
                    .request_target
                    .split_once('?')
                    .unwrap_or((&e.request_target, ""));
                let text = match field.as_str() {
                    "cs-uri-stem" => path,
                    "cs-uri-query" => query,
                    _ => &e.method,
                }
                .to_ascii_lowercase();
                let check = |p: &String| {
                    if *contains {
                        text.contains(p)
                    } else {
                        text == *p
                    }
                };
                if *all {
                    values.iter().all(check)
                } else {
                    values.iter().any(check)
                }
            }
        }
    }
}

#[derive(Debug)]
pub struct Sigma {
    selections: BTreeMap<String, Vec<Predicate>>,
    // Disjunction of conjunctions. Each term carries its negation flag.
    condition: Vec<Vec<(String, bool)>>,
}

impl Sigma {
    pub fn parse(src: &str) -> Result<Self> {
        ensure!(src.len() <= 65536, "rule too large");
        let root: Value = serde_yaml::from_str(src)?;
        let doc = root.as_mapping().context("expected a rule mapping")?;
        for k in doc.keys() {
            ensure!(
                matches!(
                    k.as_str(),
                    Some(
                        "title"
                            | "id"
                            | "status"
                            | "description"
                            | "logsource"
                            | "detection"
                            | "level"
                            | "tags"
                    )
                ),
                "unsupported rule property"
            );
        }
        let log = root["logsource"]
            .as_mapping()
            .context("missing logsource")?;
        ensure!(
            log.len() == 1 && root["logsource"]["category"].as_str() == Some("webserver"),
            "unsupported logsource"
        );
        let detection = root["detection"]
            .as_mapping()
            .context("missing detection mapping")?;
        ensure!(detection.len() <= 65, "too many selections");
        let mut selections = BTreeMap::new();
        for (k, v) in detection {
            let name = k.as_str().context("expected selection name")?;
            if name == "condition" {
                continue;
            }
            ensure!(
                !name.is_empty()
                    && !matches!(name, "and" | "or" | "not")
                    && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                "unsupported selection name"
            );
            let fields = v.as_mapping().context("selection requires field mapping")?;
            ensure!(
                !fields.is_empty() && fields.len() <= 16,
                "empty or oversized selection"
            );
            let predicates = fields
                .iter()
                .map(|(k, v)| Predicate::parse(k.as_str().context("invalid field")?, v))
                .collect::<Result<_>>()?;
            selections.insert(name.into(), predicates);
        }
        let mut tokens = root["detection"]["condition"]
            .as_str()
            .context("missing condition")?
            .split_whitespace();
        let mut group = Vec::new();
        let mut condition = Vec::new();
        loop {
            let term = tokens.next().context("expected condition operand")?;
            let negated = term == "not";
            let name = if negated {
                tokens.next().context("missing operand after not")?
            } else {
                term
            };
            ensure!(
                selections.contains_key(name),
                "unknown selection or unsupported expression {name}"
            );
            group.push((name.to_owned(), negated));
            match tokens.next() {
                None => {
                    condition.push(group);
                    break;
                }
                Some("and") => {}
                Some("or") => {
                    condition.push(std::mem::take(&mut group));
                }
                Some(op) => bail!("unsupported operator {op}"),
            }
        }
        Ok(Self {
            selections,
            condition,
        })
    }

    pub(crate) fn url_only(&self) -> bool {
        self.selections
            .values()
            .flatten()
            .all(|p| matches!(p, Predicate::Text(f, ..) if f != "cs-method"))
    }

    pub fn evaluate(&self, event: &WebEvent) -> Match {
        let selections: BTreeMap<_, _> = self
            .selections
            .iter()
            .map(|(name, predicates)| (name.clone(), predicates.iter().all(|p| p.matches(event))))
            .collect();
        let matched = self
            .condition
            .iter()
            .any(|g| g.iter().all(|(name, negated)| selections[name] != *negated));
        Match {
            matched,
            selections,
        }
    }
}

/// Exact supported Suricata header and sticky buffer. Literal content is ANDed.
/// Hex blocks safely encode punctuation and preserve the recorded bytes.
#[derive(Debug)]
pub struct Suricata(Vec<Vec<u8>>);

impl Suricata {
    pub fn parse(src: &str) -> Result<Self> {
        ensure!(src.len() <= 65536, "rule too large");
        let body = src
            .trim()
            .strip_prefix("alert http any any -> any any (")
            .and_then(|s| s.strip_suffix(')'))
            .context("unsupported Suricata header")?;
        let mut opts = body
            .strip_suffix(';')
            .context("unterminated option")?
            .split(';')
            .map(str::trim);
        ensure!(opts.next() == Some("http.uri.raw"), "expected http.uri.raw");
        let mut patterns = Vec::new();
        let mut sid = None;
        let mut rev = None;
        for opt in opts {
            if let Some(s) = opt
                .strip_prefix("content:\"")
                .and_then(|s| s.strip_suffix('"'))
            {
                ensure!(sid.is_none(), "content after sid");
                let bytes = if let Some(hex) = s.strip_prefix('|').and_then(|s| s.strip_suffix('|'))
                {
                    hex.split_whitespace()
                        .map(|b| {
                            ensure!(b.len() == 2, "invalid hex byte");
                            Ok(u8::from_str_radix(b, 16)?)
                        })
                        .collect::<Result<Vec<_>>>()?
                } else {
                    ensure!(
                        s.bytes().all(|b| (32..127).contains(&b)) && !s.contains(['"', '|', '\\']),
                        "unsupported content escape"
                    );
                    s.as_bytes().to_vec()
                };
                ensure!(
                    !bytes.is_empty() && bytes.len() <= 1024 && patterns.len() < 64,
                    "empty or oversized content"
                );
                patterns.push(bytes);
            } else if let Some(s) = opt.strip_prefix("sid:") {
                ensure!(sid.is_none() && rev.is_none(), "duplicate or misplaced sid");
                sid = Some(s.parse::<u32>()?);
            } else if let Some(s) = opt.strip_prefix("rev:") {
                ensure!(sid.is_some() && rev.is_none(), "duplicate or misplaced rev");
                rev = Some(s.parse::<u32>()?);
            } else {
                bail!("unsupported Suricata option {opt}");
            }
        }
        ensure!(
            !patterns.is_empty() && sid.unwrap_or(0) > 0 && rev.unwrap_or(0) > 0,
            "missing content, sid or rev"
        );
        Ok(Self(patterns))
    }

    pub fn evaluate(&self, e: &WebEvent) -> Match {
        let selections: BTreeMap<_, _> = self
            .0
            .iter()
            .enumerate()
            .map(|(i, b)| {
                (
                    format!("content_{}", i + 1),
                    e.request_target.as_bytes().windows(b.len()).any(|w| w == b),
                )
            })
            .collect();
        Match {
            matched: selections.values().all(|v| *v),
            selections,
        }
    }
}

pub enum CompiledRule {
    Sigma(Sigma),
    Suricata(Suricata),
}

impl CompiledRule {
    pub fn from_file(path: &std::path::Path) -> Result<Self> {
        let bytes = read_input(path, 65536)?;
        let text = std::str::from_utf8(&bytes)?;
        match path.extension().and_then(|s| s.to_str()) {
            Some("yaml" | "yml") => Ok(Self::Sigma(Sigma::parse(text)?)),
            Some("rule") => Ok(Self::Suricata(Suricata::parse(text)?)),
            _ => bail!("expected .yml, .yaml or .rule"),
        }
    }
    pub fn evaluate(&self, event: &WebEvent) -> Result<Match> {
        ensure!(
            event.request_target.len() <= 8192
                && event.method.len() <= 32
                && (100..=599).contains(&event.status)
                && !event.method.is_empty()
                && event.method.bytes().all(|b| b.is_ascii_uppercase())
                && event.request_target.starts_with('/')
                && !event.request_target.contains('#')
                && !event.request_target.bytes().any(|b| b.is_ascii_control()),
            "invalid HTTP event"
        );
        Ok(match self {
            Self::Sigma(rule) => rule.evaluate(event),
            Self::Suricata(rule) => rule.evaluate(event),
        })
    }
}

pub fn read_input(path: &std::path::Path, max: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    ensure!(
        std::fs::metadata(path)?.is_file(),
        "expected a regular input file"
    );
    let file = std::fs::File::open(path)?;
    ensure!(file.metadata()?.is_file(), "expected a regular input file");
    let mut bytes = Vec::new();
    file.take(max + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= max, "input too large");
    Ok(bytes)
}
