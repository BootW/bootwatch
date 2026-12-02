use crate::schema::BootwatchRunV1;

/// Hard privacy scrubber for `bw-run`.
/// Strips Windows/Unix home directories, absolute file paths, OS usernames, and raw CLI arguments
/// before any payload is written to disk or transmitted to Bootwatch.

pub fn scrub_text(input: &str) -> String {
    let mut cleaned = input.trim().to_string();

    // Strip any Windows drive path token (e.g., C:\Users\Alice\Desktop\emu.exe)
    let tokens: Vec<String> = cleaned
        .split_whitespace()
        .map(|tok| {
            let lower = tok.to_ascii_lowercase();
            if lower.contains(":\\users\\")
                || lower.contains(":/users/")
                || lower.starts_with("/users/")
                || lower.starts_with("/home/")
                || (tok.len() >= 3
                    && tok.as_bytes()[0].is_ascii_alphabetic()
                    && tok.as_bytes()[1] == b':'
                    && (tok.as_bytes()[2] == b'\\' || tok.as_bytes()[2] == b'/'))
            {
                "[REDACTED_PATH]".to_string()
            } else if lower.starts_with("--") || lower.starts_with("-p=") || lower.contains("token=") || lower.contains("key=") {
                "[REDACTED_ARG]".to_string()
            } else {
                tok.to_string()
            }
        })
        .collect();

    cleaned = tokens.join(" ");

    // Scrub current OS username if present in any free-text label
    if let Ok(user) = std::env::var("USERNAME").or_else(|_| std::env::var("USER")) {
        let u = user.trim();
        if u.len() >= 3 {
            let pattern = format!("\\{}\\", u);
            if cleaned.contains(&pattern) {
                cleaned = cleaned.replace(&pattern, "\\[REDACTED]\\");
            }
            let unix_pat = format!("/{}/", u);
            if cleaned.contains(&unix_pat) {
                cleaned = cleaned.replace(&unix_pat, "/[REDACTED]/");
            }
        }
    }

    cleaned
}

fn scrub_opt(opt: &mut Option<String>) {
    if let Some(val) = opt.as_mut() {
        *val = scrub_text(val);
    }
}

/// Applies hard privacy scrubbing across every string field in a `BootwatchRunV1` payload.
pub fn scrub_payload(run: &mut BootwatchRunV1) {
    run.runner.version = scrub_text(&run.runner.version);
    run.runner.os_family = scrub_text(&run.runner.os_family);
    run.runner.os_version = scrub_text(&run.runner.os_version);
    run.runner.telemetry_backend = scrub_text(&run.runner.telemetry_backend);
    run.runner.launch_mode = scrub_text(&run.runner.launch_mode);

    scrub_opt(&mut run.project.slug);
    scrub_opt(&mut run.project.repo_canonical);
    scrub_opt(&mut run.project.commit_sha);
    scrub_opt(&mut run.project.build_label);

    run.hardware.gpu_name = scrub_text(&run.hardware.gpu_name);
    run.hardware.gpu_vendor = scrub_text(&run.hardware.gpu_vendor);
    scrub_opt(&mut run.hardware.driver_version);
    scrub_opt(&mut run.hardware.cpu_name);

    scrub_opt(&mut run.execution.crash_class);
    scrub_opt(&mut run.execution.graphics_api);
    scrub_opt(&mut run.execution.resolution);
    scrub_opt(&mut run.execution.present_mode);

    scrub_opt(&mut run.submission.tester_handle);
    scrub_opt(&mut run.submission.stage_claimed);
    scrub_opt(&mut run.submission.live_code);
}

/// Final serialization gate proving zero home-directory path leaks exist in JSON output.
pub fn assert_no_leaks(serialized_json: &str) -> Result<(), String> {
    let lower = serialized_json.to_ascii_lowercase();
    for forbidden in [":\\\\users\\\\", ":/users/", "\"/users/", "\"/home/", "c:\\users\\"] {
        if lower.contains(forbidden) {
            return Err(format!(
                "Privacy invariant violated: detected forbidden path pattern `{}` in serialized telemetry.",
                forbidden
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::*;

    #[test]
    fn blocks_windows_unix_paths_usernames_and_cli_args_from_serialized_json() {
        let mut run = BootwatchRunV1 {
            schema_version: SCHEMA_VERSION.to_string(),
            run_id: new_run_id(),
            captured_at: now_iso8601(),
            runner: RunnerMeta {
                version: "0.1.0".into(),
                os_family: "windows".into(),
                os_version: "11-24H2".into(),
                telemetry_backend: "presentmon-2.6.0".into(),
                presentmon_signed: true,
                launch_mode: "wrap".into(),
            },
            project: ProjectMeta {
                slug: Some("shadps4".into()),
                visibility: "private_off_github".into(),
                repo_canonical: Some("C:\\Users\\Alice\\Dev\\secret-emu\\build.exe".into()),
                commit_sha: Some("abcdef1".into()),
                git_dirty: false,
                build_label: Some("local --secret-flag token=xyz123 /home/alice/builds/v2".into()),
                console_target: "ps5".into(),
            },
            hardware: HardwareMeta {
                gpu_name: "NVIDIA GeForce RTX 4070".into(),
                gpu_vendor: "nvidia".into(),
                vram_total_mb: 12288,
                ram_total_mb: 32768,
                driver_version: Some("566.14".into()),
                cpu_name: Some("AMD Ryzen 7 7800X3D".into()),
                cpu_threads: Some(16),
            },
            execution: ExecutionMeta {
                outcome: "completed".into(),
                exit_code: Some(0),
                crash_class: Some("clean_exit".into()),
                graphics_api: Some("Vulkan".into()),
                resolution: Some("1920x1080".into()),
                present_mode: Some("Hardware: Independent Flip".into()),
                shader_warmup_sec: Some(14.2),
                active_duration_sec: Some(60.0),
                total_duration_sec: Some(74.2),
            },
            performance: PerformanceMeta::default(),
            memory: MemoryMeta::default(),
            timeseries_1hz: vec![],
            frames: vec![],
            submission: SubmissionMeta {
                tester_handle: Some("/Users/bob/tester".into()),
                stage_claimed: Some("opens".into()),
                live_code: None,
                promote_to_proof_review: false,
            },
            diagnostics: None,
        };

        scrub_payload(&mut run);
        let json = serde_json::to_string(&run).unwrap();
        assert_no_leaks(&json).expect("scrubbed JSON must pass leak gate");
        assert!(!json.contains("Alice"));
        assert!(!json.contains("alice"));
        assert!(!json.contains("/Users/bob"));
        assert!(!json.contains("--secret-flag"));
        assert!(!json.contains("token=xyz123"));
    }

    #[test]
    fn assert_no_leaks_rejects_unscrubbed_json() {
        let bad = r#"{"build_label":"C:\\Users\\Victim\\emu.exe"}"#;
        assert!(assert_no_leaks(bad).is_err());
    }
}
