use std::io::{self, Write};
use std::path::{Path, PathBuf};
use serde::{Deserialize, Serialize};
use crate::schema::BootwatchRunV1;
use crate::scrub::assert_no_leaks;

#[derive(Debug, Deserialize)]
struct InitRunResponse {
    run_id: String,
    upload_token: String,
    frame_uploads: Vec<FrameUploadSlot>,
}

#[derive(Debug, Deserialize)]
struct FrameUploadSlot {
    index: usize,
    staging_object_key: String,
    put_url: String,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct CompleteRunResponse {
    pub short_id: String,
    pub run_url: String,
    pub status: String,
    pub media_status: String,
    pub proof_review_status: String,
    #[serde(default)]
    pub latest_runner_version: Option<String>,
    #[serde(default)]
    pub update_available: bool,
    #[serde(default)]
    pub update_url: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct LatestRunnerInfo {
    pub latest_version: String,
    pub release_tag: String,
    pub release_url: String,
    pub releases_url: String,
}

fn parse_semver_tuple(raw: &str) -> Option<(u64, u64, u64)> {
    let cleaned = raw
        .trim()
        .strip_prefix("bw-run-")
        .unwrap_or(raw.trim());
    let cleaned = cleaned.strip_prefix('v').or_else(|| cleaned.strip_prefix('V')).unwrap_or(cleaned);
    let mut parts = cleaned.split('.');
    let maj = parts.next()?.parse::<u64>().ok()?;
    let min = parts.next()?.parse::<u64>().ok()?;
    let pat_raw = parts.next().unwrap_or("0").split('-').next().unwrap_or("0");
    let pat = pat_raw.parse::<u64>().ok()?;
    Some((maj, min, pat))
}

/// Returns true iff `latest` is strictly greater than `current` in semver order.
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver_tuple(current), parse_semver_tuple(latest)) {
        (Some(c), Some(l)) => l > c,
        _ => false,
    }
}

/// Explicit opt-in update check (`bw-run --check-update`). Never runs automatically.
pub async fn check_latest_runner(api_url: &str) -> Result<LatestRunnerInfo, String> {
    let base = api_url.trim_end_matches('/');
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|e| format!("Failed to create HTTP client: {}", e))?;

    let resp = client
        .get(format!("{}/api/v1/runs/latest-runner", base))
        .send()
        .await
        .map_err(|e| format!("GET /api/v1/runs/latest-runner failed: {}", e))?;
    if !resp.status().is_success() {
        return Err(format!(
            "GET /api/v1/runs/latest-runner returned HTTP {}",
            resp.status()
        ));
    }
    resp.json::<LatestRunnerInfo>()
        .await
        .map_err(|e| format!("Failed to decode latest-runner JSON: {}", e))
}

/// Local-first output writer: always writes `./bw-run-out/<run_id>/bootwatch-run-v1.json`
/// and `frame_01..03.webp` before any optional network upload.
pub fn write_local_bundle(
    run: &BootwatchRunV1,
    frame_buffers: &[Vec<u8>],
) -> Result<PathBuf, String> {
    let dir = PathBuf::from("bw-run-out").join(&run.run_id);
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("Failed to create output directory {:?}: {}", dir, e))?;

    let json = serde_json::to_string_pretty(run)
        .map_err(|e| format!("Failed to serialize bootwatch-run-v1 JSON: {}", e))?;
    assert_no_leaks(&json)?;

    std::fs::write(dir.join("bootwatch-run-v1.json"), json)
        .map_err(|e| format!("Failed to write bootwatch-run-v1.json: {}", e))?;

    for (idx, bytes) in frame_buffers.iter().take(3).enumerate() {
        let name = format!("frame_{:02}.webp", idx + 1);
        std::fs::write(dir.join(name), bytes)
            .map_err(|e| format!("Failed to write local frame: {}", e))?;
    }

    Ok(dir)
}

/// Prints the concise 6-line human terminal summary.
pub fn print_human_summary(run: &BootwatchRunV1, saved_dir: &Path) {
    let proj = run
        .project
        .slug
        .as_deref()
        .or(run.project.build_label.as_deref())
        .or(run.project.repo_canonical.as_deref())
        .unwrap_or("unlisted-build");
    let avg = run
        .performance
        .fps_native_avg
        .map(|v| format!("{:.1}", v))
        .unwrap_or_else(|| "n/a".into());
    let low1 = run
        .performance
        .fps_native_1pct_low
        .map(|v| format!("{:.1}", v))
        .unwrap_or_else(|| "n/a".into());
    let warmup = run
        .execution
        .shader_warmup_sec
        .map(|v| format!("{:.1}s", v))
        .unwrap_or_else(|| "n/a".into());
    let vram = run
        .memory
        .vram_peak_mb
        .map(|v| format!("{} MB / {} MB", v, run.hardware.vram_total_mb))
        .unwrap_or_else(|| format!("n/a / {} MB", run.hardware.vram_total_mb));

    println!("Project:      {} ({})", proj, run.project.console_target);
    println!("Native FPS:   {} avg / {} 1% low{}", avg, low1, if run.performance.frame_gen_detected { " [Frame Gen Detected]" } else { "" });
    println!("Warmup:       {}", warmup);
    println!("VRAM Peak:    {}{}", vram, if run.memory.vram_budget_exceeded { " [VRAM WALL HIT]" } else { "" });
    println!("Frames:       {} cropped WebP ({} non-blank)", run.frames.len(), run.frames.iter().filter(|f| !f.blank_flagged).count());
    println!("Saved path:   {}", saved_dir.display());
}

/// Prompts the human for explicit upload consent (`[y/N]`). Never uploads by default.
pub fn confirm_human_upload(frame_count: usize, api_url: &str) -> bool {
    print!(
        "Upload sanitized telemetry + {} cropped {} to {}? [y/N] ",
        frame_count,
        if frame_count == 1 { "frame" } else { "frames" },
        api_url
    );
    let _ = io::stdout().flush();
    let mut input = String::new();
    if io::stdin().read_line(&mut input).is_err() {
        return false;
    }
    matches!(input.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// Executes the 2-step zero-bloat Bootwatch upload:
/// 1) `POST /api/v1/runs/init`
/// 2) `PUT` each cropped WebP to its presigned R2 staging URL
/// 3) `POST /api/v1/runs/complete`
pub async fn upload_run(
    api_url: &str,
    api_key: Option<&str>,
    run: &mut BootwatchRunV1,
    frame_buffers: &[Vec<u8>],
) -> Result<CompleteRunResponse, String> {
    let base = api_url.trim_end_matches('/');
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| format!("Failed to create HTTP client: {}", e))?;

    let frame_count = frame_buffers.len().min(3);
    let content_types: Vec<&str> = vec!["image/webp"; frame_count];

    let mut init_req = client
        .post(format!("{}/api/v1/runs/init", base))
        .json(&serde_json::json!({
            "frame_count": frame_count,
            "content_types": content_types,
        }));
    if let Some(key) = api_key {
        init_req = init_req.header("Authorization", format!("Bearer {}", key));
    }

    let init_resp = init_req
        .send()
        .await
        .map_err(|e| format!("POST /api/v1/runs/init failed: {}", e))?;
    if !init_resp.status().is_success() {
        let status = init_resp.status();
        let text = init_resp.text().await.unwrap_or_default();
        return Err(format!("POST /api/v1/runs/init returned {}: {}", status, text));
    }

    let init_data: InitRunResponse = init_resp
        .json()
        .await
        .map_err(|e| format!("Failed to decode /init response: {}", e))?;

    run.run_id = init_data.run_id;

    // Upload frames directly to private R2 staging bucket
    for slot in &init_data.frame_uploads {
        if let Some(bytes) = frame_buffers.get(slot.index) {
            let put_resp = client
                .put(&slot.put_url)
                .header("Content-Type", "image/webp")
                .body(bytes.clone())
                .send()
                .await
                .map_err(|e| format!("PUT frame {} failed: {}", slot.index, e))?;
            if !put_resp.status().is_success() {
                return Err(format!(
                    "PUT frame {} returned HTTP {}",
                    slot.index,
                    put_resp.status()
                ));
            }
            if let Some(meta) = run.frames.get_mut(slot.index) {
                meta.staging_object_key = Some(slot.staging_object_key.clone());
            }
        }
    }

    let payload_json = serde_json::to_string(&run)
        .map_err(|e| format!("Failed to serialize payload: {}", e))?;
    assert_no_leaks(&payload_json)?;

    let complete_resp = client
        .post(format!("{}/api/v1/runs/complete", base))
        .json(&serde_json::json!({
            "upload_token": init_data.upload_token,
            "run": run,
        }))
        .send()
        .await
        .map_err(|e| format!("POST /api/v1/runs/complete failed: {}", e))?;

    if !complete_resp.status().is_success() {
        let status = complete_resp.status();
        let text = complete_resp.text().await.unwrap_or_default();
        return Err(format!(
            "POST /api/v1/runs/complete returned {}: {}",
            status, text
        ));
    }

    complete_resp
        .json::<CompleteRunResponse>()
        .await
        .map_err(|e| format!("Failed to decode /complete response: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semver_versions_cleanly() {
        assert!(is_newer_version("0.1.0", "0.1.1"));
        assert!(is_newer_version("0.1.1", "v0.1.2"));
        assert!(is_newer_version("0.1.9", "bw-run-v0.2.0"));
        assert!(!is_newer_version("0.1.2", "0.1.2"));
        assert!(!is_newer_version("0.2.0", "0.1.9"));
        assert!(!is_newer_version("invalid", "0.1.2"));
    }
}
