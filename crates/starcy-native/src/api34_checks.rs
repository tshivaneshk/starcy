//! DET-05: Android API 34–36 security posture checks.
//!
//! Covers:
//! - Mutable `PendingIntent` with implicit `Intent` (`FLAG_MUTABLE` without `FLAG_IMMUTABLE`)
//! - Dynamic `registerReceiver` missing `RECEIVER_EXPORTED` / `RECEIVER_NOT_EXPORTED`
//! - Foreground service missing `foregroundServiceType` declaration
//! - Partial media access (`READ_MEDIA_IMAGES`/`READ_MEDIA_VIDEO` without `READ_MEDIA_VISUAL_USER_SELECTED`)

use starcy_model::{
    compute_finding_id, AppMetadata, Category, Confidence, Evidence, Finding, LineRange, Origin,
    Reachability, Remediation, Severity, Standards,
};

/// Evaluates manifest-level API 34–36 checks based on `target_sdk`.
pub fn check_api34_manifest(metadata: &AppMetadata) -> Vec<Finding> {
    let target = metadata.target_sdk.unwrap_or(0);
    if target < 34 {
        return Vec::new();
    }

    let mut findings = Vec::new();
    let has_media_full = metadata.permissions.iter().any(|p| {
        p.name == "android.permission.READ_MEDIA_IMAGES"
            || p.name == "android.permission.READ_MEDIA_VIDEO"
    });
    let has_media_partial = metadata
        .permissions
        .iter()
        .any(|p| p.name == "android.permission.READ_MEDIA_VISUAL_USER_SELECTED");
    if has_media_full && !has_media_partial {
        findings.push(make_api34_finding(
            "android.api34.partial_media_missing",
            "Full media permissions requested without READ_MEDIA_VISUAL_USER_SELECTED",
            Severity::Low,
            "AndroidManifest.xml",
            None,
            "READ_MEDIA_IMAGES / READ_MEDIA_VIDEO",
            format!("App targets API {target} and requests full media permissions without declaring READ_MEDIA_VISUAL_USER_SELECTED for partial access."),
            "Declare android.permission.READ_MEDIA_VISUAL_USER_SELECTED and handle user-selected partial photo/video access gracefully.",
            vec!["CWE-276"],
            vec!["MASVS-PRIVACY-1"],
        ));
    }

    let has_fgs_perm = metadata
        .permissions
        .iter()
        .any(|p| p.name == "android.permission.FOREGROUND_SERVICE");
    let has_typed_fgs_perm = metadata
        .permissions
        .iter()
        .any(|p| p.name.starts_with("android.permission.FOREGROUND_SERVICE_"));
    if has_fgs_perm && !has_typed_fgs_perm {
        findings.push(make_api34_finding(
            "android.api34.fgs_missing_type",
            "FOREGROUND_SERVICE declared without typed foreground service permission",
            Severity::Medium,
            "AndroidManifest.xml",
            None,
            "android.permission.FOREGROUND_SERVICE",
            format!("App targets API {target} and declares FOREGROUND_SERVICE without any typed FOREGROUND_SERVICE_* permission required on Android 14+."),
            "Declare the specific android.permission.FOREGROUND_SERVICE_<TYPE> permission(s) and set android:foregroundServiceType on each foreground <service>.",
            vec!["CWE-250"],
            vec!["MASVS-PLATFORM-1"],
        ));
    }

    findings
}

/// Scans decompiled Java/Kotlin source snippets for API 34–36 runtime API issues.
pub fn check_api34_source(file_path: &str, content: &str, target_sdk: Option<u32>) -> Vec<Finding> {
    let target = target_sdk.unwrap_or(0);
    if target < 34 {
        return Vec::new();
    }

    let mut findings = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let line_no = (idx + 1) as u32;
        let trimmed = line.trim();

        if trimmed.contains("FLAG_MUTABLE")
            && !trimmed.contains("FLAG_IMMUTABLE")
            && trimmed.contains("PendingIntent")
        {
            findings.push(make_api34_finding(
                "android.api34.pending_intent_mutable",
                "Mutable PendingIntent used on API 34+ target",
                Severity::High,
                file_path,
                Some(line_no),
                trimmed,
                format!("App targets API {target} and creates a PendingIntent with FLAG_MUTABLE, which risks intent hijacking if paired with an implicit Intent."),
                "Use PendingIntent.FLAG_IMMUTABLE whenever the wrapped Intent does not need caller modification, or ensure the Intent is strictly explicit.",
                vec!["CWE-927"],
                vec!["MASVS-PLATFORM-1"],
            ));
        }

        if trimmed.contains("registerReceiver(")
            && !trimmed.contains("RECEIVER_EXPORTED")
            && !trimmed.contains("RECEIVER_NOT_EXPORTED")
        {
            findings.push(make_api34_finding(
                "android.api34.receiver_flag_missing",
                "Dynamic registerReceiver missing RECEIVER_EXPORTED/NOT_EXPORTED flag",
                Severity::Medium,
                file_path,
                Some(line_no),
                trimmed,
                format!("App targets API {target} and calls registerReceiver without explicitly specifying Context.RECEIVER_EXPORTED or Context.RECEIVER_NOT_EXPORTED."),
                "Pass Context.RECEIVER_NOT_EXPORTED for internal broadcasts or Context.RECEIVER_EXPORTED only when cross-app reception is intended and guarded.",
                vec!["CWE-926"],
                vec!["MASVS-PLATFORM-1"],
            ));
        }
    }

    findings
}

#[allow(clippy::too_many_arguments)]
fn make_api34_finding(
    rule_id: &str,
    title: &str,
    severity: Severity,
    file: &str,
    line: Option<u32>,
    snippet: &str,
    summary: String,
    remediation: &str,
    cwe: Vec<&str>,
    masvs: Vec<&str>,
) -> Finding {
    let line_range = line.map(|l| LineRange { start: l, end: l });
    let id = compute_finding_id(rule_id, file, line_range, snippet);
    Finding {
        id,
        rule_id: rule_id.to_string(),
        title: title.to_string(),
        category: Category::Components,
        severity,
        confidence: Confidence::High,
        summary,
        impact: "May cause runtime SecurityExceptions on Android 14–16 or expose IPC/media surfaces beyond least privilege.".to_string(),
        evidence: vec![Evidence {
            file: file.to_string(),
            line_range,
            snippet: snippet.chars().take(240).collect(),
            tool: "starcy-api34".to_string(),
            jadx_link: None,
            symbol: None,
        }],
        occurrences: Vec::new(),
        standards: Standards {
            cwe: cwe.into_iter().map(str::to_string).collect(),
            masvs: masvs.into_iter().map(str::to_string).collect(),
            mastg: Vec::new(),
            cvss_score: None,
            cvss_vector: None,
        },
        cves: Vec::new(),
        sources: vec!["starcy-api34".to_string()],
        remediation: Remediation {
            summary: remediation.to_string(),
            ..Remediation::default()
        },
        reachability: Reachability::default(),
        tags: vec!["api34".to_string()],
        origin: Origin::default(),
        origin_reason: String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use starcy_model::PermissionDecl;

    fn perm(name: &str) -> PermissionDecl {
        PermissionDecl {
            name: name.to_string(),
            protection_level: None,
            is_definition: false,
            max_sdk_version: None,
        }
    }

    #[test]
    fn api34_manifest_flags_missing_partial_media_and_fgs_type() {
        let mut meta = AppMetadata {
            target_sdk: Some(35),
            ..AppMetadata::default()
        };
        meta.permissions
            .push(perm("android.permission.READ_MEDIA_IMAGES"));
        meta.permissions
            .push(perm("android.permission.FOREGROUND_SERVICE"));
        let hits = check_api34_manifest(&meta);
        assert!(hits
            .iter()
            .any(|f| f.rule_id == "android.api34.partial_media_missing"));
        assert!(hits
            .iter()
            .any(|f| f.rule_id == "android.api34.fgs_missing_type"));

        // Safe fixture
        meta.permissions
            .push(perm("android.permission.READ_MEDIA_VISUAL_USER_SELECTED"));
        meta.permissions
            .push(perm("android.permission.FOREGROUND_SERVICE_DATA_SYNC"));
        let safe = check_api34_manifest(&meta);
        assert!(safe.is_empty());
    }

    #[test]
    fn api34_source_flags_mutable_pending_intent_and_unflagged_receiver() {
        let bad = "PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_MUTABLE);\nctx.registerReceiver(r, filter);\n";
        let hits = check_api34_source("MainActivity.java", bad, Some(34));
        assert_eq!(hits.len(), 2);

        let good = "PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_IMMUTABLE);\nctx.registerReceiver(r, filter, Context.RECEIVER_NOT_EXPORTED);\n";
        let safe = check_api34_source("MainActivity.java", good, Some(36));
        assert!(safe.is_empty());
    }

    #[test]
    fn api34_checks_skip_older_target_sdk() {
        let bad = "PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_MUTABLE);";
        assert!(check_api34_source("MainActivity.java", bad, Some(33)).is_empty());
    }
}
