// SPDX-License-Identifier: AGPL-3.0-only

//! `GET /version` (RFC 003 §5).

/// What this binary was built from. Passed in (not read from globals) so
/// tests can serve a known mirror.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildInfo {
    pub version: &'static str,
    /// Full Git commit SHA of the build, or `"unknown"` when built outside a
    /// Git checkout without `PASSBAND_BUILD_COMMIT`.
    pub commit: String,
}

impl BuildInfo {
    /// The running binary's own build identity.
    #[must_use]
    pub fn current() -> Self {
        Self {
            version: env!("CARGO_PKG_VERSION"),
            commit: env!("PASSBAND_BUILD_COMMIT").to_owned(),
        }
    }

    /// JSON body for `GET /version`.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\"name\":\"passband-hub\",\"version\":\"{}\",\"commit\":\"{}\",\"license\":\"AGPL-3.0-only\",\"source\":\"/source.git\"}}\n",
            json_escape(self.version),
            json_escape(&self.commit)
        )
    }
}

fn json_escape(value: &str) -> String {
    value
        .chars()
        .flat_map(|c| match c {
            '"' => vec!['\\', '"'],
            '\\' => vec!['\\', '\\'],
            c if c.is_control() => format!("\\u{:04x}", u32::from(c)).chars().collect(),
            c => vec![c],
        })
        .collect()
}
