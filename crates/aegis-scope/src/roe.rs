//! Rules of engagement — dangerous actions are off by default and each
//! requires an explicit opt-in flag here.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Roe {
    /// Written attestation: "I am authorized to test these assets".
    pub authorization_statement: Option<String>,
    pub allow_dos: bool,
    pub allow_exfil: bool,
    pub allow_persistence: bool,
    pub allow_bruteforce: bool,
    pub allow_social_engineering: bool,
    pub rate_limit_rps: u32,
    /// Human-in-the-loop approval gate for dangerous actions.
    pub hitl_required: bool,
    pub window_utc: Option<(String, String)>,
}

impl Default for Roe {
    fn default() -> Self {
        Self {
            authorization_statement: None,
            allow_dos: false,
            allow_exfil: false,
            allow_persistence: false,
            allow_bruteforce: false,
            allow_social_engineering: false,
            rate_limit_rps: 10,
            hitl_required: true,
            window_utc: None,
        }
    }
}

impl Roe {
    /// Evaluate attestation and an optional inclusive UTC time window.
    pub fn require_authorization(&self, unix_seconds: u64) -> anyhow::Result<()> {
        self.authorization_window_end(unix_seconds).map(|_| ())
    }

    /// Return the inclusive Unix second at the end of the currently authorized window.
    pub fn authorization_window_end(&self, unix_seconds: u64) -> anyhow::Result<Option<u64>> {
        anyhow::ensure!(
            self.authorization_statement
                .as_ref()
                .is_some_and(|s| !s.trim().is_empty()),
            "scope has no authorization statement"
        );
        if let Some((start, end)) = &self.window_utc {
            fn minute(s: &str) -> anyhow::Result<u64> {
                let b = s.as_bytes();
                anyhow::ensure!(
                    b.len() == 5
                        && b[2] == b':'
                        && b.iter()
                            .enumerate()
                            .all(|(i, b)| i == 2 || b.is_ascii_digit()),
                    "invalid UTC window"
                );
                let h: u64 = s[..2].parse()?;
                let m: u64 = s[3..].parse()?;
                anyhow::ensure!(h < 24 && m < 60, "invalid UTC window");
                Ok(h * 60 + m)
            }
            let (start, end) = (minute(start)?, minute(end)?);
            let now = unix_seconds / 60 % 1440;
            anyhow::ensure!(
                if start <= end {
                    (start..=end).contains(&now)
                } else {
                    now >= start || now <= end
                },
                "outside authorized UTC window"
            );
            let remaining = (end + 1440 - now) % 1440 * 60 + (59 - unix_seconds % 60);
            let end = unix_seconds
                .checked_add(remaining)
                .ok_or_else(|| anyhow::anyhow!("authorization window end overflow"))?;
            return Ok(Some(end));
        }
        Ok(None)
    }
}
