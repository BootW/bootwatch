use std::io::{self, Write};
use std::path::Path;
use std::process::Command;
use serde::Deserialize;
use crate::schema::ProjectMeta;

#[derive(Debug, Deserialize)]
struct BootwatchJsonConfig {
    slug: Option<String>,
    console_target: Option<String>,
    visibility: Option<String>,
}

#[derive(Debug, Clone)]
pub struct IdentityFlags {
    pub project: Option<String>,
    pub private: bool,
    pub build: Option<String>,
    pub console: Option<String>,
    pub interactive: bool,
    pub api_url: String,
}

#[derive(Debug, Deserialize)]
struct ProjectsApiResp {
    projects: Option<Vec<PublicProjectItem>>,
}

#[derive(Debug, Deserialize)]
struct PublicProjectItem {
    slug: String,
    name: String,
}

/// Canonicalizes a git remote URL (HTTPS or SSH) to `forge/owner/repo`.
pub fn canonicalize_git_remote(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/').trim_end_matches(".git");
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("git@") {
        let normalized = rest.replacen(':', "/", 1);
        return Some(normalized.to_ascii_lowercase());
    }
    let stripped = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("ssh://git@"))
        .unwrap_or(trimmed);
    let clean = stripped.split('@').last().unwrap_or(stripped);
    if clean.contains('/') {
        Some(clean.to_ascii_lowercase())
    } else {
        None
    }
}

fn read_git_metadata() -> (Option<String>, Option<String>, bool) {
    let remote = Command::new("git")
        .args(["remote", "get-url", "origin"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| canonicalize_git_remote(&s));

    let sha = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s.len() >= 7 && s.chars().all(|c| c.is_ascii_hexdigit()));

    let dirty = Command::new("git")
        .args(["status", "--porcelain"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| !String::from_utf8_lossy(&o.stdout).trim().is_empty())
        .unwrap_or(false);

    (remote, sha, dirty)
}

/// 4-step Project Identity resolver:
/// 1) `./bootwatch.json`
/// 2) `.git` (`origin` canonicalized + `HEAD` SHA + `git_dirty`)
/// 3) CLI flags (`--project`, `--private`, `--build`, `--console`)
/// 4) Interactive fuzzy picker against `GET /api/v1/projects.json` (human mode only)
pub async fn resolve_project_identity(flags: &IdentityFlags) -> ProjectMeta {
    let mut slug: Option<String> = None;
    let mut console_target = "ps5".to_string();
    let mut visibility = "public_repo".to_string();

    // Step 1: ./bootwatch.json
    if Path::new("bootwatch.json").is_file() {
        if let Ok(raw) = std::fs::read_to_string("bootwatch.json") {
            if let Ok(cfg) = serde_json::from_str::<BootwatchJsonConfig>(&raw) {
                if cfg.slug.is_some() {
                    slug = cfg.slug;
                }
                if let Some(ct) = cfg.console_target {
                    console_target = ct;
                }
                if let Some(vis) = cfg.visibility {
                    visibility = vis;
                }
            }
        }
    }

    // Step 2: .git metadata
    let (repo_canonical, commit_sha, git_dirty) = read_git_metadata();

    // Step 3: CLI flags override
    if let Some(p) = &flags.project {
        slug = Some(p.trim().to_ascii_lowercase());
    }
    if flags.private {
        visibility = "private_off_github".to_string();
    }
    if let Some(ct) = &flags.console {
        console_target = ct.trim().to_ascii_lowercase();
    }

    // Step 4: Interactive human picker when nothing identified the project
    if flags.interactive && slug.is_none() && repo_canonical.is_none() && flags.build.is_none() {
        if let Some((picked_slug, picked_vis)) = interactive_pick_project(&flags.api_url).await {
            slug = picked_slug;
            visibility = picked_vis;
        }
    }

    ProjectMeta {
        slug,
        visibility,
        repo_canonical,
        commit_sha,
        git_dirty,
        build_label: flags.build.clone(),
        console_target,
    }
}

async fn interactive_pick_project(api_url: &str) -> Option<(Option<String>, String)> {
    let url = format!("{}/api/v1/projects.json", api_url.trim_end_matches('/'));
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .ok()?;
    let resp = client.get(&url).send().await.ok()?;
    let data = resp.json::<ProjectsApiResp>().await.ok()?;
    let list = data.projects.unwrap_or_default();

    println!("\nSelect project (enter number, search text, or 0 for Private / Unlisted Build):");
    println!("  [0] Private / Unlisted Build");
    for (idx, p) in list.iter().take(15).enumerate() {
        println!("  [{}] {} ({})", idx + 1, p.name, p.slug);
    }
    print!("> ");
    let _ = io::stdout().flush();

    let mut line = String::new();
    io::stdin().read_line(&mut line).ok()?;
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed == "0" {
        return Some((None, "private_off_github".to_string()));
    }
    if let Ok(num) = trimmed.parse::<usize>() {
        if num >= 1 && num <= list.len() {
            return Some((Some(list[num - 1].slug.clone()), "public_repo".to_string()));
        }
    }
    let needle = trimmed.to_ascii_lowercase();
    if let Some(found) = list
        .iter()
        .find(|p| p.slug.to_ascii_lowercase().contains(&needle) || p.name.to_ascii_lowercase().contains(&needle))
    {
        return Some((Some(found.slug.clone()), "public_repo".to_string()));
    }
    Some((None, "private_off_github".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_https_and_ssh_git_remotes() {
        assert_eq!(
            canonicalize_git_remote("https://github.com/BackseatDrivers-Unbound/VIctory-Flamingo-Drive.git").as_deref(),
            Some("github.com/backseatdrivers-unbound/victory-flamingo-drive")
        );
        assert_eq!(
            canonicalize_git_remote("git@codeberg.org:TrustNo1-Coder/Darner.git").as_deref(),
            Some("codeberg.org/trustno1-coder/darner")
        );
    }
}
