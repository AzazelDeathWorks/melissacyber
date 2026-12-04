use anyhow::{anyhow, bail, ensure, Result};
use serde::Deserialize;
use serde_yaml::Value;
use std::collections::BTreeMap;

/// A client-to-server HTTP request record, not a network replay. The target is
/// the origin-form request target, including its original percent encoding.
pub struct RecordedRequest<'a> {
    pub method: Option<&'a str>,
    pub target: &'a str,
    pub headers: &'a [(&'a str, &'a str)],
    pub body: Option<&'a str>,
}

impl RecordedRequest<'_> {
    pub(crate) fn path(&self) -> &str {
        self.target
            .split_once('?')
            .map_or(self.target, |(path, _)| path)
    }

    pub(crate) fn query(&self) -> Option<&str> {
        self.target.split_once('?').map(|(_, query)| query)
    }
}

#[derive(Deserialize)]
struct Sigma {
    detection: BTreeMap<String, Value>,
}

pub(crate) fn sigma_matches(text: &str, request: &RecordedRequest<'_>) -> Result<bool> {
    let mut detection = serde_yaml::from_str::<Sigma>(text)?.detection;
    let condition = detection
        .remove("condition")
        .ok_or_else(|| anyhow!("missing Sigma condition"))?;
    let condition = condition
        .as_str()
        .ok_or_else(|| anyhow!("Sigma condition must be a string"))?;
    let mut matches = BTreeMap::new();
    for (name, selection) in detection {
        ensure!(
            valid_selection_name(&name),
            "unsupported Sigma selection name {name}"
        );
        let fields = selection
            .as_mapping()
            .ok_or_else(|| anyhow!("selection {name} must be a field map"))?;
        ensure!(!fields.is_empty(), "empty Sigma selection {name}");
        let mut selected = true;
        for (field, value) in fields {
            let field = field
                .as_str()
                .ok_or_else(|| anyhow!("invalid Sigma field"))?;
            selected &= sigma_field(field, value, request)?;
        }
        matches.insert(name, selected);
    }
    let condition = condition.replace('(', " ( ").replace(')', " ) ");
    let tokens: Vec<_> = condition.split_ascii_whitespace().collect();
    ensure!(tokens.len() <= 128, "Sigma condition too complex");
    let mut parser = Condition {
        tokens: &tokens,
        selections: &matches,
    };
    let matched = parser.or()?;
    ensure!(parser.tokens.is_empty(), "unexpected Sigma condition token");
    Ok(matched)
}

fn valid_selection_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !matches!(name, "and" | "or" | "not")
}

fn sigma_field(field: &str, value: &Value, request: &RecordedRequest<'_>) -> Result<bool> {
    let mut parts = field.split('|');
    let values: Vec<&str> = match parts.next().unwrap() {
        "cs-method" => request.method.into_iter().collect(),
        "cs-uri-stem" => vec![request.path()],
        "cs-uri" => vec![request.target],
        "cs-uri-query" => request.query().into_iter().collect(),
        "cs-body" => request.body.into_iter().collect(),
        header if header.starts_with("http-header-") && header.len() > 12 => request
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case(&header[12..]))
            .map(|(_, value)| *value)
            .collect(),
        name => bail!("unsupported Sigma HTTP field {name}"),
    };
    let mut operation = None;
    let mut all = false;
    for modifier in parts {
        match modifier {
            "contains" | "startswith" | "endswith" if operation.is_none() => {
                operation = Some(modifier)
            }
            "all" if !all => all = true,
            _ => bail!("unsupported or repeated Sigma modifier {modifier}"),
        }
    }
    let patterns = match value {
        Value::Sequence(values) => values.as_slice(),
        _ if !all => std::slice::from_ref(value),
        _ => bail!("Sigma all requires a list"),
    };
    ensure!(!patterns.is_empty(), "empty Sigma pattern list");
    let mut count = 0;
    for pattern in patterns {
        let literal = sigma_literal(
            pattern
                .as_str()
                .ok_or_else(|| anyhow!("Sigma pattern must be a string"))?,
        )?;
        let literal = literal.to_lowercase();
        count += usize::from(values.iter().any(|value| {
            let value = value.to_lowercase();
            match operation {
                Some("contains") => value.contains(&literal),
                Some("startswith") => value.starts_with(&literal),
                Some("endswith") => value.ends_with(&literal),
                _ => value == literal,
            }
        }));
    }
    Ok(if all {
        count == patterns.len()
    } else {
        count > 0
    })
}

fn sigma_literal(pattern: &str) -> Result<String> {
    let mut literal = String::new();
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if matches!(chars.peek(), Some('\\' | '?' | '*')) => {
                literal.push(chars.next().unwrap())
            }
            '?' | '*' => bail!("Sigma wildcard patterns are unsupported"),
            _ => literal.push(c),
        }
    }
    ensure!(!literal.is_empty(), "empty Sigma pattern");
    Ok(literal)
}

struct Condition<'a> {
    tokens: &'a [&'a str],
    selections: &'a BTreeMap<String, bool>,
}

impl Condition<'_> {
    fn take(&mut self, expected: &str) -> bool {
        if self.tokens.first() == Some(&expected) {
            self.tokens = &self.tokens[1..];
            return true;
        }
        false
    }

    fn or(&mut self) -> Result<bool> {
        let mut result = self.and()?;
        while self.take("or") {
            result |= self.and()?;
        }
        Ok(result)
    }

    fn and(&mut self) -> Result<bool> {
        let mut result = self.term()?;
        while self.take("and") {
            result &= self.term()?;
        }
        Ok(result)
    }

    fn term(&mut self) -> Result<bool> {
        if self.take("not") {
            return Ok(!self.term()?);
        }
        if self.take("(") {
            let result = self.or()?;
            ensure!(self.take(")"), "unclosed Sigma condition group");
            return Ok(result);
        }
        let (name, rest) = self
            .tokens
            .split_first()
            .ok_or_else(|| anyhow!("missing Sigma selection"))?;
        self.tokens = rest;
        self.selections
            .get(*name)
            .copied()
            .ok_or_else(|| anyhow!("unknown Sigma selection {name}"))
    }
}

#[derive(Clone, Copy)]
enum Buffer {
    RawUri,
    Method,
    Body,
}

pub(crate) fn suricata_matches(text: &str, request: &RecordedRequest<'_>) -> Result<bool> {
    let (header, options) = text
        .trim()
        .split_once('(')
        .ok_or_else(|| anyhow!("missing Suricata options"))?;
    ensure!(
        header
            .split_whitespace()
            .eq(["alert", "http", "any", "any", "->", "any", "any"]),
        "unsupported Suricata header"
    );
    let options = options
        .strip_suffix(')')
        .ok_or_else(|| anyhow!("unclosed Suricata options"))?;
    let mut buffer = None;
    let mut contents: Vec<(Buffer, Vec<u8>, bool, bool)> = Vec::new();
    let mut last_was_content = false;
    for option in suricata_options(options)? {
        let (key, value) = option
            .split_once(':')
            .map_or((option, ""), |(k, v)| (k, v.trim()));
        match (key.trim(), value) {
            ("http.uri.raw", "") => buffer = Some(Buffer::RawUri),
            ("http.method", "") => buffer = Some(Buffer::Method),
            ("http.request_body", "") => buffer = Some(Buffer::Body),
            ("content", value) => contents.push((
                buffer.ok_or_else(|| {
                    anyhow!("Suricata content requires a supported sticky buffer")
                })?,
                suricata_content(value)?,
                false,
                false,
            )),
            ("nocase" | "startswith", "") if last_was_content => {
                let clause = contents.last_mut().unwrap();
                let flag = if key.trim() == "nocase" {
                    &mut clause.2
                } else {
                    &mut clause.3
                };
                ensure!(!*flag, "duplicate Suricata content modifier");
                *flag = true;
            }
            ("flow", "established,to_server") => {}
            ("msg", value) => {
                quoted(value)?;
            }
            ("sid" | "rev", value) if value.parse::<u32>().is_ok_and(|n| n > 0) => {}
            _ => bail!("unsupported Suricata option {key}"),
        }
        last_was_content = matches!(key.trim(), "content" | "nocase" | "startswith");
    }
    ensure!(!contents.is_empty(), "no Suricata content clauses");
    Ok(contents.iter().all(|(buffer, needle, nocase, anchored)| {
        let value = match buffer {
            Buffer::RawUri => Some(request.target),
            Buffer::Method => request.method,
            Buffer::Body => request.body,
        };
        value.is_some_and(|value| {
            let windows = value.as_bytes().windows(needle.len());
            let count = if *anchored { 1 } else { usize::MAX };
            windows.take(count).any(|bytes| {
                if *nocase {
                    bytes.eq_ignore_ascii_case(needle)
                } else {
                    bytes == needle
                }
            })
        })
    }))
}

fn suricata_options(text: &str) -> Result<Vec<&str>> {
    let mut options = Vec::new();
    let (mut start, mut quoted, mut escaped) = (0, false, false);
    for (i, c) in text.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ';' if !quoted => {
                options.push(text[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    ensure!(
        !quoted && text[start..].trim().is_empty(),
        "invalid Suricata option terminator"
    );
    Ok(options)
}

fn quoted(value: &str) -> Result<&str> {
    value
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or_else(|| anyhow!("Suricata option must be quoted"))
}

fn suricata_content(value: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut chars = quoted(value)?.chars();
    while let Some(c) = chars.next() {
        match c {
            '|' => {
                let (hex, rest) = chars
                    .as_str()
                    .split_once('|')
                    .ok_or_else(|| anyhow!("unclosed Suricata hex content"))?;
                ensure!(!hex.trim().is_empty(), "empty Suricata hex content");
                for byte in hex.split_ascii_whitespace() {
                    ensure!(byte.len() == 2, "invalid Suricata hex byte");
                    bytes.push(u8::from_str_radix(byte, 16)?);
                }
                chars = rest.chars();
            }
            '\\' => match chars.next() {
                Some(c @ ('\\' | '"' | ';')) => bytes.push(c as u8),
                _ => bail!("unsupported Suricata content escape"),
            },
            '"' | ';' => bail!("unescaped Suricata content delimiter"),
            c => bytes.extend(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    ensure!(!bytes.is_empty(), "empty Suricata content");
    Ok(bytes)
}
