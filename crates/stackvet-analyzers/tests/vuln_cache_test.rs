use stackvet_analyzers::security::SecurityAnalyzer;
use stackvet_analyzers::vuln_cache::{
    CachedVulnerability, VulnCacheEntry, VulnCacheManager, VulnCacheStatus, VulnDatabaseCache,
};
use stackvet_core::{Analyzer, ProjectContext, PythonProjectInfo};

use std::fs;

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir()
        .join("stackvet_test_vuln_cache")
        .join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn create_dummy_python_context(root: &Path, direct_deps: &[(&str, &str)]) -> ProjectContext {
    let manifest_file = root.join("pyproject.toml");
    fs::write(&manifest_file, "[project]\nname = \"dummy\"\n").unwrap();

    let mut py_info = PythonProjectInfo {
        manifest_file: manifest_file.clone(),
        ..Default::default()
    };
    for (pkg, ver) in direct_deps {
        py_info
            .direct_dependencies
            .insert(pkg.to_string(), ver.to_string());
        py_info
            .locked_packages
            .insert(pkg.to_string(), ver.to_string());
    }

    let mut ctx = ProjectContext::new(root.to_path_buf());
    ctx.manifest_files.push(manifest_file);
    ctx.python = Some(py_info);
    ctx
}

#[test]
fn test_vuln_cache_missing_in_offline_mode_emits_sec001() {
    let dir = temp_test_dir("missing_cache");
    let ctx = create_dummy_python_context(&dir, &[("requests", "2.25.0")]);

    let cache_path = dir.join("nonexistent_cache.json");
    let analyzer = SecurityAnalyzer::with_cache_path(true, false, cache_path);

    let diags = analyzer.analyze(&ctx).expect("analyze");
    assert_eq!(diags.len(), 1);
    assert_eq!(diags[0].rule_id.0, "SEC-001");
    assert!(diags[0].message.contains("offline mode is active"));
}

#[test]
fn test_vuln_cache_fresh_detects_vulnerability() {
    let dir = temp_test_dir("fresh_cache");
    let ctx = create_dummy_python_context(&dir, &[("requests", "2.25.0")]);

    let cache_path = dir.join("vulnerabilities.json");
    let mgr = VulnCacheManager::with_custom_path(cache_path.clone());

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let cache = VulnDatabaseCache {
        schema_version: "1.0.0".to_string(),
        source: "osv.dev".to_string(),
        last_updated: now,
        ttl_seconds: 604800,
        entries: vec![VulnCacheEntry {
            package: "requests".to_string(),
            ecosystem: "PyPI".to_string(),
            version: "2.25.0".to_string(),
            vulnerabilities: vec![CachedVulnerability {
                id: "GHSA-j8r2-6x86-q33q".to_string(),
                summary: "Requests Proxy-Authorization leak".to_string(),
                severity: "HIGH".to_string(),
                fixed_in: Some("2.31.0".to_string()),
            }],
        }],
    };

    mgr.save_cache(&cache).expect("save cache");
    assert_eq!(
        mgr.status(Some(&cache)),
        VulnCacheStatus::Fresh { age_seconds: 0 }
    );

    let analyzer = SecurityAnalyzer::with_cache_path(true, false, cache_path);
    let diags = analyzer.analyze(&ctx).expect("analyze");

    assert_eq!(diags.len(), 1);
    assert_eq!(diags[0].rule_id.0, "DEP-006");
    assert!(diags[0].message.contains("requests==2.25.0"));
    assert!(diags[0].message.contains("GHSA-j8r2-6x86-q33q"));
    assert!(diags[0]
        .suggested_remediation
        .contains("Upgrade 'requests' to version 2.31.0"));
}

#[test]
fn test_vuln_cache_stale_emits_sec002_and_vulnerabilities() {
    let dir = temp_test_dir("stale_cache");
    let ctx = create_dummy_python_context(&dir, &[("urllib3", "1.26.4")]);

    let cache_path = dir.join("vulnerabilities.json");
    let mgr = VulnCacheManager::with_custom_path(cache_path.clone());

    let old_time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - (10 * 86400); // 10 days old (TTL is 7 days)

    let cache = VulnDatabaseCache {
        schema_version: "1.0.0".to_string(),
        source: "osv.dev".to_string(),
        last_updated: old_time,
        ttl_seconds: 604800,
        entries: vec![VulnCacheEntry {
            package: "urllib3".to_string(),
            ecosystem: "PyPI".to_string(),
            version: "1.26.4".to_string(),
            vulnerabilities: vec![CachedVulnerability {
                id: "CVE-2021-33503".to_string(),
                summary: "Catastrophic backtracking in URL authority parser".to_string(),
                severity: "CRITICAL".to_string(),
                fixed_in: Some("1.26.5".to_string()),
            }],
        }],
    };

    mgr.save_cache(&cache).expect("save cache");

    let analyzer = SecurityAnalyzer::with_cache_path(true, false, cache_path.clone());
    let diags = analyzer.analyze(&ctx).expect("analyze");

    // Must emit SEC-002 (stale cache warning) AND DEP-006 (finding from stale cache)
    assert_eq!(diags.len(), 2);
    let rule_ids: Vec<&str> = diags.iter().map(|d| d.rule_id.0.as_str()).collect();
    assert!(
        rule_ids.contains(&"SEC-002"),
        "Expected SEC-002 warning for stale cache"
    );
    assert!(
        rule_ids.contains(&"DEP-006"),
        "Expected DEP-006 vulnerability finding"
    );
}

#[test]
fn test_refresh_cache_updates_timestamp() {
    let dir = temp_test_dir("refresh_cache");
    let ctx = create_dummy_python_context(&dir, &[("requests", "2.25.0")]);

    let cache_path = dir.join("vulnerabilities.json");
    let mgr = VulnCacheManager::with_custom_path(cache_path.clone());

    let past_time = 1_000_000;
    let cache = VulnDatabaseCache {
        schema_version: "1.0.0".to_string(),
        source: "osv.dev".to_string(),
        last_updated: past_time,
        ttl_seconds: 604800,
        entries: Vec::new(),
    };
    mgr.save_cache(&cache).expect("save cache");

    // Run with refresh_cache = true
    let analyzer = SecurityAnalyzer::with_cache_path(false, true, cache_path);
    let _ = analyzer.analyze(&ctx).expect("analyze");

    let updated_cache = mgr.load_cache().expect("load").expect("exists");
    assert!(updated_cache.last_updated > past_time);
}

#[test]
fn test_refresh_cache_when_cache_missing_populates_and_saves() {
    let dir = temp_test_dir("missing_refresh");
    let ctx = create_dummy_python_context(&dir, &[("jinja2", "2.4.1")]);

    let cache_path = dir.join("vulnerabilities.json");
    let mgr = VulnCacheManager::with_custom_path(cache_path.clone());

    // Cache does not exist initially
    assert!(!cache_path.exists());

    // Run with refresh_cache = true and offline = false
    let analyzer = SecurityAnalyzer::with_cache_path(false, true, cache_path.clone());
    let diags = analyzer.analyze(&ctx).expect("analyze");

    // Cache should now exist on disk
    assert!(cache_path.exists(), "Cache file must be created on refresh");

    // SEC-001 (missing cache warning) must NOT be emitted
    let has_sec001 = diags.iter().any(|d| d.rule_id.0 == "SEC-001");
    assert!(
        !has_sec001,
        "SEC-001 should not be emitted when cache is refreshed"
    );

    // Loaded cache must have entries
    let loaded = mgr.load_cache().expect("load").expect("cache exists");
    assert!(
        !loaded.entries.is_empty(),
        "Cache should be populated with entries"
    );
}

#[test]
fn test_corrupt_cache_is_treated_as_missing_and_emits_sec001() {
    let dir = temp_test_dir("corrupt_cache_offline");
    let ctx = create_dummy_python_context(&dir, &[("requests", "2.25.0")]);

    let cache_path = dir.join("vulnerabilities.json");
    // Write invalid/corrupt JSON content
    fs::write(&cache_path, "{ invalid_json: true, unterminated...").unwrap();

    let analyzer = SecurityAnalyzer::with_cache_path(true, false, cache_path);
    // Should NOT return Err, but succeed and emit SEC-001
    let diags = analyzer
        .analyze(&ctx)
        .expect("analyze must not fail on corrupt cache");
    assert_eq!(diags.len(), 1);
    assert_eq!(diags[0].rule_id.0, "SEC-001");
    assert!(
        diags[0].message.contains("corrupted or invalid"),
        "Message should indicate corrupt cache: {}",
        diags[0].message
    );
}

#[test]
#[ignore = "requires network access to api.osv.dev"]
fn test_corrupt_cache_is_repaired_on_refresh() {
    let dir = temp_test_dir("corrupt_cache_refresh");
    let ctx = create_dummy_python_context(&dir, &[("jinja2", "2.4.1")]);

    let cache_path = dir.join("vulnerabilities.json");
    fs::write(&cache_path, "MALFORMED_NON_JSON_DATA").unwrap();

    let analyzer = SecurityAnalyzer::with_cache_path(false, true, cache_path.clone());
    let diags = analyzer
        .analyze(&ctx)
        .expect("analyze must succeed when refreshing corrupt cache");

    // SEC-001 should not be emitted because cache was refreshed
    let has_sec001 = diags.iter().any(|d| d.rule_id.0 == "SEC-001");
    assert!(
        !has_sec001,
        "SEC-001 should not be emitted after successful refresh"
    );

    let mgr = VulnCacheManager::with_custom_path(cache_path);
    let loaded = mgr
        .load_cache()
        .expect("load")
        .expect("repaired cache exists");
    assert!(
        !loaded.entries.is_empty(),
        "Repaired cache has fresh OSV entries"
    );
}

#[test]
fn test_network_failure_with_missing_cache_emits_sec001_with_actionable_error() {
    let dir = temp_test_dir("network_failure_missing_cache");
    let ctx = create_dummy_python_context(&dir, &[("requests", "2.25.0")]);
    let cache_path = dir.join("nonexistent_cache.json");

    // Point to non-routable port to simulate immediate connection failure
    let analyzer = SecurityAnalyzer::with_endpoint(false, false, cache_path, "http://127.0.0.1:9");
    let diags = analyzer.analyze(&ctx).expect("analyze must succeed");

    assert_eq!(diags.len(), 1);
    assert_eq!(diags[0].rule_id.0, "SEC-001");
    assert!(
        diags[0]
            .message
            .contains("unavailable and no local cache was found"),
        "Diagnostic message should indicate unavailable advisory database: {}",
        diags[0].message
    );
    assert!(
        diags[0]
            .message
            .contains("Network error connecting to OSV.dev"),
        "Diagnostic message should include actionable network error: {}",
        diags[0].message
    );
}

#[test]
fn test_network_refresh_failure_with_existing_cache_emits_sec003_and_uses_cache() {
    let dir = temp_test_dir("network_refresh_failure_existing_cache");
    let ctx = create_dummy_python_context(&dir, &[("requests", "2.25.0")]);
    let cache_path = dir.join("vulnerabilities.json");
    let mgr = VulnCacheManager::with_custom_path(cache_path.clone());

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let cache = VulnDatabaseCache {
        schema_version: "1.0.0".to_string(),
        source: "osv.dev".to_string(),
        last_updated: now,
        ttl_seconds: 604800,
        entries: vec![VulnCacheEntry {
            package: "requests".to_string(),
            ecosystem: "PyPI".to_string(),
            version: "2.25.0".to_string(),
            vulnerabilities: vec![CachedVulnerability {
                id: "GHSA-j8r2-6x86-q33q".to_string(),
                summary: "Requests Proxy-Authorization leak".to_string(),
                severity: "HIGH".to_string(),
                fixed_in: Some("2.31.0".to_string()),
            }],
        }],
    };
    mgr.save_cache(&cache).expect("save cache");

    let analyzer = SecurityAnalyzer::with_endpoint(false, true, cache_path, "http://127.0.0.1:9");
    let diags = analyzer.analyze(&ctx).expect("analyze must succeed");

    // SEC-003 must be emitted for refresh failure
    let sec003 = diags.iter().find(|d| d.rule_id.0 == "SEC-003");
    assert!(
        sec003.is_some(),
        "SEC-003 must be emitted when refresh fails but cache is present"
    );
    assert!(
        sec003
            .unwrap()
            .message
            .contains("Falling back to existing local cache"),
        "SEC-003 should explain fallback: {}",
        sec003.unwrap().message
    );

    // SEC-001 must NOT be emitted because local cache was available
    let has_sec001 = diags.iter().any(|d| d.rule_id.0 == "SEC-001");
    assert!(!has_sec001, "SEC-001 must not be emitted when cache exists");

    // DEP-006 should still be emitted using the fallback cache
    let has_dep006 = diags.iter().any(|d| d.rule_id.0 == "DEP-006");
    assert!(
        has_dep006,
        "DEP-006 should be detected using the fallback cache"
    );
}

#[test]
fn test_fresh_cache_clean_result_has_no_sec_and_no_dep006() {
    let dir = temp_test_dir("clean_cache");
    let ctx = create_dummy_python_context(&dir, &[("safe-package", "1.0.0")]);
    let cache_path = dir.join("vulnerabilities.json");
    let mgr = VulnCacheManager::with_custom_path(cache_path.clone());

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let cache = VulnDatabaseCache {
        schema_version: "1.0.0".to_string(),
        source: "osv.dev".to_string(),
        last_updated: now,
        ttl_seconds: 604800,
        entries: vec![VulnCacheEntry {
            package: "safe-package".to_string(),
            ecosystem: "PyPI".to_string(),
            version: "1.0.0".to_string(),
            vulnerabilities: vec![],
        }],
    };
    mgr.save_cache(&cache).expect("save cache");

    let analyzer = SecurityAnalyzer::with_cache_path(true, false, cache_path);
    let diags = analyzer.analyze(&ctx).expect("analyze must succeed");

    assert!(
        diags.is_empty(),
        "Clean scan must produce zero diagnostics, found: {:?}",
        diags
    );
}

#[test]
fn test_http_error_response_with_missing_cache_triggers_all_failures_path() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind mock server");
    let port = listener.local_addr().unwrap().port();
    let server_handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            use std::io::{Read, Write};
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let response = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });

    let dir = temp_test_dir("http_500_missing_cache");
    let ctx = create_dummy_python_context(&dir, &[("requests", "2.25.0")]);
    let cache_path = dir.join("vulnerabilities.json");

    let analyzer = SecurityAnalyzer::with_endpoint(
        false,
        false,
        cache_path,
        format!("http://127.0.0.1:{port}"),
    );
    let (diags, vuln_summary) = analyzer.scan_with_status(&ctx).expect("scan_with_status");

    let sec001 = diags.iter().find(|d| d.rule_id.0 == "SEC-001");
    assert!(
        sec001.is_some(),
        "SEC-001 must be emitted when HTTP returns 500"
    );
    assert!(
        sec001.unwrap().message.contains("HTTP status 500"),
        "Message should include HTTP status: {}",
        sec001.unwrap().message
    );
    assert_eq!(
        vuln_summary.as_ref().unwrap().status,
        stackvet_core::VulnerabilityCheckStatus::Failed
    );

    let _ = server_handle.join();
}

#[test]
fn test_partial_failure_with_existing_cache_falls_back_and_does_not_save_partial_entries() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind mock server");
    let port = listener.local_addr().unwrap().port();
    let server_handle = std::thread::spawn(move || {
        use std::io::{Read, Write};
        // Handle first request (success)
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let body = "{\"vulns\":[]}";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
        // Handle second request (failure)
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let response = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });

    let dir = temp_test_dir("partial_failure_existing_cache");
    let ctx = create_dummy_python_context(&dir, &[("pkg-a", "1.0.0"), ("pkg-b", "2.0.0")]);
    let cache_path = dir.join("vulnerabilities.json");
    let mgr = VulnCacheManager::with_custom_path(cache_path.clone());

    let original_timestamp = 100_000u64;
    let initial_cache = VulnDatabaseCache {
        schema_version: "1.0.0".to_string(),
        source: "osv.dev".to_string(),
        last_updated: original_timestamp,
        ttl_seconds: 604800,
        entries: vec![
            VulnCacheEntry {
                package: "pkg-a".to_string(),
                ecosystem: "PyPI".to_string(),
                version: "1.0.0".to_string(),
                vulnerabilities: vec![],
            },
            VulnCacheEntry {
                package: "pkg-b".to_string(),
                ecosystem: "PyPI".to_string(),
                version: "2.0.0".to_string(),
                vulnerabilities: vec![CachedVulnerability {
                    id: "TEST-VULN-001".to_string(),
                    summary: "Known issue in pkg-b".to_string(),
                    severity: "HIGH".to_string(),
                    fixed_in: Some("2.1.0".to_string()),
                }],
            },
        ],
    };
    mgr.save_cache(&initial_cache).expect("save initial cache");

    let analyzer = SecurityAnalyzer::with_endpoint(
        false,
        true, // refresh_cache = true
        cache_path.clone(),
        format!("http://127.0.0.1:{port}"),
    );

    let (diags, vuln_summary) = analyzer.scan_with_status(&ctx).expect("scan_with_status");

    // SEC-003 must be emitted because refresh failed and fell back to cache
    let sec003 = diags.iter().find(|d| d.rule_id.0 == "SEC-003");
    assert!(
        sec003.is_some(),
        "SEC-003 must be emitted when one package fails during refresh: {:?}",
        diags
    );
    assert!(
        sec003.unwrap().message.contains("HTTP status 500"),
        "SEC-003 message should contain error detail: {}",
        sec003.unwrap().message
    );

    // Existing cache must still detect DEP-006 for pkg-b
    let dep006 = diags.iter().find(|d| d.rule_id.0 == "DEP-006");
    assert!(
        dep006.is_some(),
        "Fallback cache vulnerabilities must be detected: {:?}",
        diags
    );

    // Cache file on disk must NOT have been updated or partially overwritten
    let reloaded_cache = mgr.load_cache().expect("load cache").expect("cache exists");
    assert_eq!(
        reloaded_cache.last_updated, original_timestamp,
        "Cache timestamp must not be bumped on partial refresh failure"
    );
    assert_eq!(reloaded_cache.entries.len(), 2);

    assert_eq!(
        vuln_summary.as_ref().unwrap().status,
        stackvet_core::VulnerabilityCheckStatus::CompletedWithWarnings
    );

    let _ = server_handle.join();
}

#[test]
fn test_invalid_json_response_triggers_refresh_failure_and_cache_fallback() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind mock server");
    let port = listener.local_addr().unwrap().port();
    let server_handle = std::thread::spawn(move || {
        use std::io::{Read, Write};
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let body = "<html><body>Not JSON</body></html>";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });

    let dir = temp_test_dir("invalid_json_cache_fallback");
    let ctx = create_dummy_python_context(&dir, &[("requests", "2.25.0")]);
    let cache_path = dir.join("vulnerabilities.json");
    let mgr = VulnCacheManager::with_custom_path(cache_path.clone());

    let original_timestamp = 200_000u64;
    let initial_cache = VulnDatabaseCache {
        schema_version: "1.0.0".to_string(),
        source: "osv.dev".to_string(),
        last_updated: original_timestamp,
        ttl_seconds: 604800,
        entries: vec![VulnCacheEntry {
            package: "requests".to_string(),
            ecosystem: "PyPI".to_string(),
            version: "2.25.0".to_string(),
            vulnerabilities: vec![],
        }],
    };
    mgr.save_cache(&initial_cache).expect("save initial cache");

    let analyzer = SecurityAnalyzer::with_endpoint(
        false,
        true, // refresh_cache = true
        cache_path.clone(),
        format!("http://127.0.0.1:{port}"),
    );

    let (diags, vuln_summary) = analyzer.scan_with_status(&ctx).expect("scan_with_status");

    let sec003 = diags.iter().find(|d| d.rule_id.0 == "SEC-003");
    assert!(
        sec003.is_some(),
        "SEC-003 must be emitted on invalid JSON response: {:?}",
        diags
    );
    assert!(
        sec003
            .unwrap()
            .message
            .contains("Failed to parse OSV advisory response"),
        "SEC-003 message should explain JSON parse error: {}",
        sec003.unwrap().message
    );

    // Cache on disk should NOT be modified
    let reloaded_cache = mgr.load_cache().expect("load cache").expect("cache exists");
    assert_eq!(
        reloaded_cache.last_updated, original_timestamp,
        "Cache timestamp must not be bumped on parse failure"
    );

    assert_eq!(
        vuln_summary.as_ref().unwrap().status,
        stackvet_core::VulnerabilityCheckStatus::CompletedWithWarnings
    );

    let _ = server_handle.join();
}

#[test]
fn test_stale_cache_refresh_failure_retains_stale_status_and_emits_sec003_and_sec002() {
    let dir = temp_test_dir("stale_cache_refresh_failure");
    let ctx = create_dummy_python_context(&dir, &[("requests", "2.25.0")]);
    let cache_path = dir.join("vulnerabilities.json");
    let mgr = VulnCacheManager::with_custom_path(cache_path.clone());

    // 10 days old with a 7 day TTL -> Stale
    let stale_time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - (10 * 86400);

    let initial_cache = VulnDatabaseCache {
        schema_version: "1.0.0".to_string(),
        source: "osv.dev".to_string(),
        last_updated: stale_time,
        ttl_seconds: 604800,
        entries: vec![VulnCacheEntry {
            package: "requests".to_string(),
            ecosystem: "PyPI".to_string(),
            version: "2.25.0".to_string(),
            vulnerabilities: vec![CachedVulnerability {
                id: "GHSA-j8r2-6x86-q33q".to_string(),
                summary: "Requests Proxy-Authorization leak".to_string(),
                severity: "HIGH".to_string(),
                fixed_in: Some("2.31.0".to_string()),
            }],
        }],
    };
    mgr.save_cache(&initial_cache).expect("save initial cache");

    // Point to non-routable port to force immediate network failure during refresh
    let analyzer = SecurityAnalyzer::with_endpoint(
        false,
        true, // refresh_cache = true
        cache_path,
        "http://127.0.0.1:9",
    );

    let (diags, vuln_summary) = analyzer.scan_with_status(&ctx).expect("scan_with_status");

    // SEC-002 (stale cache) AND SEC-003 (refresh failure) must both be present
    let sec002 = diags.iter().find(|d| d.rule_id.0 == "SEC-002");
    assert!(
        sec002.is_some(),
        "SEC-002 must be emitted for expired cache: {:?}",
        diags
    );

    let sec003 = diags.iter().find(|d| d.rule_id.0 == "SEC-003");
    assert!(
        sec003.is_some(),
        "SEC-003 must be emitted for refresh failure: {:?}",
        diags
    );

    let summary = vuln_summary.expect("summary should be present");
    assert_eq!(
        summary.status,
        stackvet_core::VulnerabilityCheckStatus::CompletedWithWarnings
    );
    // Cache status must remain "stale", NOT overwritten to "cached"
    assert_eq!(
        summary.cache_status.as_deref(),
        Some("stale"),
        "Expired cache must retain 'stale' status even on refresh failure"
    );
    assert!(
        summary.message.contains("refresh failed"),
        "Summary message should mention refresh failure: {}",
        summary.message
    );
}

#[test]
fn test_security_analyzer_in_current_thread_tokio_runtime_does_not_panic() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let dir = temp_test_dir("current_thread_runtime_no_panic");
        let ctx = create_dummy_python_context(&dir, &[("requests", "2.25.0")]);
        let cache_path = dir.join("nonexistent_cache.json");

        // Force network query to an unreachable address to trigger run_async_future
        let analyzer =
            SecurityAnalyzer::with_endpoint(false, true, cache_path, "http://127.0.0.1:9");

        // Must NOT panic with "can call blocking only when running on the multi-threaded runtime"
        let (diags, summary) = analyzer
            .scan_with_status(&ctx)
            .expect("scan_with_status must return recoverable error");

        assert!(
            !diags.is_empty(),
            "Should emit diagnostic on network failure"
        );
        assert_eq!(diags[0].rule_id.0, "SEC-001");
        assert!(summary.is_some());
    });
}

#[test]
fn test_security_analyzer_in_multi_thread_tokio_runtime() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let dir = temp_test_dir("multi_thread_runtime");
        let ctx = create_dummy_python_context(&dir, &[("requests", "2.25.0")]);
        let cache_path = dir.join("nonexistent_cache.json");

        let analyzer =
            SecurityAnalyzer::with_endpoint(false, true, cache_path, "http://127.0.0.1:9");

        let (diags, summary) = analyzer
            .scan_with_status(&ctx)
            .expect("scan_with_status must succeed in multi_thread runtime");

        assert_eq!(diags[0].rule_id.0, "SEC-001");
        assert!(summary.is_some());
    });
}

#[test]
fn test_oversized_vulnerability_cache_rejected_and_emits_sec001() {
    let dir = temp_test_dir("oversized_vuln_cache");
    let ctx = create_dummy_python_context(&dir, &[("requests", "2.25.0")]);

    let cache_path = dir.join("vulnerabilities.json");
    // Write 500 bytes of dummy JSON
    let large_content = format!(
        "{{\"schema_version\":\"1.0.0\",\"source\":\"osv.dev\",\"padding\":\"{}\"}}",
        "a".repeat(400)
    );
    fs::write(&cache_path, large_content).unwrap();

    // Configure a small maximum size limit of 100 bytes
    let mgr = VulnCacheManager::with_custom_path(cache_path.clone()).with_max_file_size(100);
    let err = mgr.load_cache().unwrap_err();
    assert!(
        err.to_string().contains("exceeds maximum allowed size"),
        "Error should describe size limit: {err}"
    );

    // Running through SecurityAnalyzer with custom max cache size must not crash
    let analyzer =
        SecurityAnalyzer::with_cache_path(true, false, cache_path).with_max_cache_size(100);
    let (diags, summary) = analyzer
        .scan_with_status(&ctx)
        .expect("analyze must succeed without crashing on oversized cache");

    assert_eq!(diags.len(), 1);
    assert_eq!(diags[0].rule_id.0, "SEC-001");
    assert!(
        diags[0].message.contains("corrupted or invalid"),
        "Diagnostic message should describe cache invalidation: {}",
        diags[0].message
    );
    assert!(
        diags[0].message.contains("exceeds maximum allowed size"),
        "Diagnostic message should include size limit reason: {}",
        diags[0].message
    );
    assert_eq!(
        summary.unwrap().status,
        stackvet_core::VulnerabilityCheckStatus::Failed
    );
}

#[test]
fn test_symlink_vulnerability_cache_handling() {
    let dir = temp_test_dir("symlink_vuln_cache");
    let ctx = create_dummy_python_context(&dir, &[("requests", "2.25.0")]);

    let outside_dir = temp_test_dir("symlink_vuln_cache_outside");
    let outside_cache = outside_dir.join("secret_vulnerabilities.json");
    fs::write(&outside_cache, "{}").unwrap();

    let cache_link = dir.join("vulnerabilities.json");

    #[cfg(unix)]
    let symlink_created = std::os::unix::fs::symlink(&outside_cache, &cache_link).is_ok();
    #[cfg(windows)]
    let symlink_created = std::os::windows::fs::symlink_file(&outside_cache, &cache_link).is_ok();

    if symlink_created {
        let mgr = VulnCacheManager::with_custom_path(cache_link.clone()).with_root(&dir);
        let load_res = mgr.load_cache();
        assert!(
            load_res.is_err(),
            "Symlink pointing outside repo boundary must be rejected"
        );
        let err_msg = load_res.unwrap_err().to_string();
        assert!(
            err_msg.contains("escapes repository boundary"),
            "Error should indicate boundary escape: {err_msg}"
        );

        let analyzer = SecurityAnalyzer::with_cache_path(true, false, cache_link);
        let (diags, _) = analyzer
            .scan_with_status(&ctx)
            .expect("scan should not crash");
        assert_eq!(diags[0].rule_id.0, "SEC-001");
    }
}

#[test]
fn test_corrupt_cache_with_refresh_failure_appends_both_errors() {
    let dir = temp_test_dir("corrupt_cache_refresh_failure");
    let ctx = create_dummy_python_context(&dir, &[("requests", "2.25.0")]);

    let cache_path = dir.join("vulnerabilities.json");
    fs::write(&cache_path, "{ invalid_json: true, unterminated...").unwrap();

    let analyzer = SecurityAnalyzer::with_endpoint(false, false, cache_path, "http://127.0.0.1:9");
    let (diags, summary) = analyzer
        .scan_with_status(&ctx)
        .expect("analyze must succeed without crashing");

    assert_eq!(diags.len(), 1);
    assert_eq!(diags[0].rule_id.0, "SEC-001");
    assert!(
        diags[0].message.contains("corrupted or invalid"),
        "Diagnostic message should describe cache invalidation: {}",
        diags[0].message
    );
    assert!(
        diags[0]
            .message
            .contains("The vulnerability advisory database (OSV.dev) is also unavailable"),
        "Diagnostic message should describe OSV.dev refresh failure: {}",
        diags[0].message
    );

    let sum = summary.expect("summary should be present");
    assert_eq!(sum.status, stackvet_core::VulnerabilityCheckStatus::Failed);
    assert_eq!(sum.message, diags[0].message);
}

#[test]
fn test_vuln_cache_u64_max_file_size_does_not_overflow() {
    let dir = temp_test_dir("u64_max_file_size");
    let cache_path = dir.join("vulnerabilities.json");
    fs::write(&cache_path, "{}").unwrap();

    let mgr = VulnCacheManager::with_custom_path(cache_path).with_max_file_size(u64::MAX);
    let _ = mgr.load_cache();
}

#[test]
fn test_vuln_cache_lookup_merges_aliases_and_wildcards() {
    let dir = temp_test_dir("merge_lookup");
    let cache_path = dir.join("vulnerabilities.json");
    let mgr = VulnCacheManager::with_custom_path(cache_path);
    let mut cache = VulnDatabaseCache {
        schema_version: "1.0.0".to_string(),
        source: "osv.dev".to_string(),
        last_updated: 0,
        ttl_seconds: 604800,
        entries: vec![
            VulnCacheEntry {
                package: "Pydantic_Core".to_string(),
                ecosystem: "PyPI".to_string(),
                version: "2.10.0".to_string(),
                vulnerabilities: vec![CachedVulnerability {
                    id: "GHSA-1111".to_string(),
                    summary: "First vuln".to_string(),
                    severity: "HIGH".to_string(),
                    fixed_in: Some("2.11.0".to_string()),
                }],
            },
            VulnCacheEntry {
                package: "pydantic-core".to_string(),
                ecosystem: "PyPI".to_string(),
                version: "*".to_string(),
                vulnerabilities: vec![
                    CachedVulnerability {
                        id: "GHSA-1111".to_string(),
                        summary: "Duplicate vuln".to_string(),
                        severity: "HIGH".to_string(),
                        fixed_in: Some("2.11.0".to_string()),
                    },
                    CachedVulnerability {
                        id: "GHSA-2222".to_string(),
                        summary: "Second vuln".to_string(),
                        severity: "CRITICAL".to_string(),
                        fixed_in: None,
                    },
                ],
            },
        ],
    };

    // A matching alias still has to belong to the requested ecosystem and version.
    for (ecosystem, version) in [("npm", "2.10.0"), ("PyPI", "2.9.0")] {
        cache.entries.push(VulnCacheEntry {
            package: "pydantic-core".to_string(),
            ecosystem: ecosystem.to_string(),
            version: version.to_string(),
            vulnerabilities: vec![CachedVulnerability {
                id: "GHSA-unrelated".to_string(),
                summary: "Must not match this lookup".to_string(),
                severity: "HIGH".to_string(),
                fixed_in: None,
            }],
        });
    }

    let found = mgr.lookup(&cache, "pydantic.core", "PyPI", "2.10.0");
    assert_eq!(found.len(), 2);
    assert_eq!(found[0].id, "GHSA-1111");
    assert_eq!(found[1].id, "GHSA-2222");
}

#[test]
fn test_security_analyzer_skips_unpinned_ranges_without_lockfile_and_audits_exact_pins() {
    let dir = temp_test_dir("unpinned_vs_pinned");
    let manifest_file = dir.join("pyproject.toml");
    fs::write(&manifest_file, "[project]\nname = \"dummy\"\n").unwrap();

    let mut py_info = PythonProjectInfo {
        manifest_file: manifest_file.clone(),
        ..Default::default()
    };
    py_info
        .direct_dependencies
        .insert("requests".to_string(), ">=2.28.0".to_string());
    py_info
        .direct_dependencies
        .insert("urllib3".to_string(), "==1.26.4".to_string());

    let mut ctx = ProjectContext::new(dir.clone());
    ctx.manifest_files.push(manifest_file);
    ctx.python = Some(py_info);

    let cache_path = dir.join("vulnerabilities.json");
    let mgr = VulnCacheManager::with_custom_path(cache_path.clone());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cache = VulnDatabaseCache {
        schema_version: "1.0.0".to_string(),
        source: "osv.dev".to_string(),
        last_updated: now,
        ttl_seconds: 604800,
        entries: vec![VulnCacheEntry {
            package: "urllib3".to_string(),
            ecosystem: "PyPI".to_string(),
            version: "1.26.4".to_string(),
            vulnerabilities: vec![CachedVulnerability {
                id: "GHSA-urllib3".to_string(),
                summary: "Urllib3 issue".to_string(),
                severity: "HIGH".to_string(),
                fixed_in: Some("1.26.5".to_string()),
            }],
        }],
    };
    mgr.save_cache(&cache).unwrap();

    let analyzer = SecurityAnalyzer::with_cache_path(true, false, cache_path);
    let (diags, summary) = analyzer.scan_with_status(&ctx).expect("scan succeeds");
    assert_eq!(diags.len(), 1);
    assert_eq!(diags[0].rule_id.0, "DEP-006");
    assert!(diags[0].message.contains("urllib3==1.26.4"));
    let sum = summary.unwrap();
    assert_eq!(sum.vulnerabilities_found, Some(1));
    assert_eq!(
        sum.status,
        stackvet_core::VulnerabilityCheckStatus::CompletedWithWarnings
    );
    assert!(sum.message.contains("1 unpinned dependency(ies) skipped"));
}

#[test]
fn test_security_analyzer_partial_coverage_when_pinned_clean_and_other_unpinned() {
    let dir = temp_test_dir("partial_clean_plus_unpinned");
    let manifest_file = dir.join("pyproject.toml");
    fs::write(&manifest_file, "[project]\nname = \"dummy\"\n").unwrap();

    let mut py_info = PythonProjectInfo {
        manifest_file: manifest_file.clone(),
        ..Default::default()
    };
    py_info
        .direct_dependencies
        .insert("requests".to_string(), ">=2.28.0".to_string());
    py_info
        .direct_dependencies
        .insert("urllib3".to_string(), "==2.2.0".to_string());

    let mut ctx = ProjectContext::new(dir.clone());
    ctx.manifest_files.push(manifest_file);
    ctx.python = Some(py_info);

    let cache_path = dir.join("vulnerabilities.json");
    let mgr = VulnCacheManager::with_custom_path(cache_path.clone());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cache = VulnDatabaseCache {
        schema_version: "1.0.0".to_string(),
        source: "osv.dev".to_string(),
        last_updated: now,
        ttl_seconds: 604800,
        entries: vec![VulnCacheEntry {
            package: "urllib3".to_string(),
            ecosystem: "PyPI".to_string(),
            version: "2.2.0".to_string(),
            vulnerabilities: vec![],
        }],
    };
    mgr.save_cache(&cache).unwrap();

    let analyzer = SecurityAnalyzer::with_cache_path(true, false, cache_path);
    let (diags, summary) = analyzer.scan_with_status(&ctx).expect("scan succeeds");
    assert!(diags.is_empty());
    let sum = summary.unwrap();
    assert_eq!(
        sum.status,
        stackvet_core::VulnerabilityCheckStatus::CompletedWithWarnings
    );
    assert!(sum.message.contains("partial coverage"));
    assert!(sum.message.contains("1 unpinned dependency(ies) skipped"));
}
