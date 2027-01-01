//! Looks for a newer app version and newer YARA-Forge rules on GitHub. Only tells; never installs.

use anyhow::{Context, Result};
use std::io::Read;
use std::path::Path;
use std::time::Duration;

pub const APP_RELEASE_PAGE: &str = "https://github.com/ShadowGrey000/CrackOrTrap/releases/latest";
pub const RULES_RELEASE_PAGE: &str = "https://github.com/YARAHQ/yara-forge/releases/latest";
/// New rules appear every week. Telling about each of them would be noise.
const RULES_MAX_AGE_DAYS: i64 = 21;
pub const CHECK_INTERVAL_SECS: i64 = 24 * 60 * 60;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Updates {
    /// Newer app version.
    pub app: Option<String>,
    /// Release date of newer YARA-Forge rules.
    pub rules: Option<String>,
}

/// Numbers of a version tag: `v5.2.2-r1` is version 5.2.2.
fn version(tag: &str) -> Option<Vec<u32>> {
    let tag = tag.trim().trim_start_matches('v');
    tag.split('-').next()?.split('.').map(|n| n.parse().ok()).collect()
}

fn is_newer(latest: &str, current: &str) -> bool {
    matches!((version(latest), version(current)), (Some(l), Some(c)) if l > c)
}

/// Date of the installed YARA-Forge rules, from the header of the file.
fn installed_rules_date(rules_dir: &Path) -> Option<chrono::NaiveDate> {
    let mut head = Vec::new();
    std::fs::File::open(rules_dir.join("yara-forge-core.yar")).ok()?.take(4096).read_to_end(&mut head).ok()?;
    let head = String::from_utf8_lossy(&head);
    let date = head.lines().find_map(|l| l.split_once("Creation Date:"))?.1;
    chrono::NaiveDate::parse_from_str(date.trim(), "%Y-%m-%d").ok()
}

fn outdated_rules(tag: &str, installed: chrono::NaiveDate) -> Option<String> {
    let latest = chrono::NaiveDate::parse_from_str(tag, "%Y%m%d").ok()?;
    ((latest - installed).num_days() >= RULES_MAX_AGE_DAYS).then(|| latest.format("%Y-%m-%d").to_string())
}

async fn latest_tag(client: &reqwest::Client, repo: &str) -> Result<String> {
    let url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let reply: serde_json::Value = client.get(url).send().await?.error_for_status()?.json().await?;
    reply["tag_name"].as_str().map(String::from).context("GitHub named no release")
}

pub async fn check(rules_dir: &Path) -> Result<Updates> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent(concat!("CrackOrTrap/", env!("CARGO_PKG_VERSION")))
        .build()?;
    let installed = installed_rules_date(rules_dir);
    let (app, rules) = tokio::join!(latest_tag(&client, "ShadowGrey000/CrackOrTrap"), async {
        match installed {
            Some(date) => latest_tag(&client, "YARAHQ/yara-forge").await.map(|tag| outdated_rules(&tag, date)),
            None => Ok(None),
        }
    });
    Ok(Updates {
        app: Some(app?).filter(|tag| is_newer(tag, env!("CARGO_PKG_VERSION"))),
        // The app check alone is still worth reporting.
        rules: rules.unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_compared_as_numbers() {
        assert!(is_newer("v5.10.0", "5.9.3"));
        assert!(is_newer("v5.2.2-r1", "5.2.1"));
        assert!(!is_newer("v5.2.1-r3", "5.2.1"));
        assert!(!is_newer("v5.2.0", "5.2.1"));
        assert!(!is_newer("nightly", "5.2.1"));
    }

    #[test]
    fn only_clearly_older_rules_are_reported() {
        let day = |s: &str| chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap();
        assert_eq!(outdated_rules("20261227", day("2026-11-29")).as_deref(), Some("2026-12-27"));
        assert_eq!(outdated_rules("20261227", day("2026-12-13")), None);
        assert_eq!(outdated_rules("latest", day("2026-12-13")), None);
    }
}
