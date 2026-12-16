use stackvet_analyzers::run_all_analyzers;
use stackvet_core::{Diagnostic, Severity};
use stackvet_frameworks::run_all_framework_analyzers;
use stackvet_node::detect_node_project;
use stackvet_python::detect_python_project;
use stackvet_scanner::ProjectScanner;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

fn analyze_fixture(rel_path: &str) -> Vec<Diagnostic> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root");
    let fixture_path = workspace_root
        .join("tests")
        .join("fixtures")
        .join("regression")
        .join(rel_path);

    assert!(
        fixture_path.exists(),
        "Fixture path does not exist: {}",
        fixture_path.display()
    );

    let scanner = ProjectScanner::new(&fixture_path).with_parents(false);
    let mut ctx = scanner.build_context().expect("Failed to build context");
    ctx.python = detect_python_project(&fixture_path);
    ctx.node = detect_node_project(&fixture_path);

    let mut diags = run_all_analyzers(&ctx, true).expect("Failed to run core analyzers");
    let mut fw_diags =
        run_all_framework_analyzers(&ctx).expect("Failed to run framework analyzers");
    diags.append(&mut fw_diags);
    diags
}

#[test]
fn test_fastapi_positive_findings_and_severity() {
    let diags = analyze_fixture("positive/fastapi_violations");
    let rule_ids: HashSet<String> = diags.iter().map(|d| d.rule_id.0.clone()).collect();

    assert!(
        rule_ids.contains("FAP-001"),
        "Expected FAP-001 (blocking sleep)"
    );
    assert!(
        rule_ids.contains("FAP-003"),
        "Expected FAP-003 (missing response_model)"
    );
    assert!(
        rule_ids.contains("FAP-004"),
        "Expected FAP-004 (insecure CORS)"
    );
    assert!(
        rule_ids.contains("FAP-006"),
        "Expected FAP-006 (path parameter mismatch)"
    );
    assert!(
        rule_ids.contains("FAP-008"),
        "Expected FAP-008 (deprecated on_event)"
    );
    assert!(
        rule_ids.contains("FAP-010"),
        "Expected FAP-010 (duplicate route)"
    );
    assert!(
        rule_ids.contains("FAP-011"),
        "Expected FAP-011 (mutable default argument)"
    );
    assert!(
        rule_ids.contains("FAP-015"),
        "Expected FAP-015 (sync file I/O in async route)"
    );

    // Verify severities
    let fap001 = diags.iter().find(|d| d.rule_id.0 == "FAP-001").unwrap();
    assert_eq!(fap001.severity, Severity::Critical);

    let fap004 = diags.iter().find(|d| d.rule_id.0 == "FAP-004").unwrap();
    assert_eq!(fap004.severity, Severity::Critical);

    let fap006 = diags.iter().find(|d| d.rule_id.0 == "FAP-006").unwrap();
    assert_eq!(fap006.severity, Severity::Error);

    // Verify locations
    assert!(fap001.location.file_path.ends_with("main.py"));
    assert!(fap001.location.span.is_some());
}

#[test]
fn test_fastapi_negative_zero_false_positives() {
    let diags = analyze_fixture("negative/clean_fastapi");
    let fap_diags: Vec<_> = diags
        .iter()
        .filter(|d| d.rule_id.0.starts_with("FAP"))
        .collect();
    assert!(
        fap_diags.is_empty(),
        "Expected 0 FAP false-positive findings, found: {:?}",
        fap_diags
    );
}

#[test]
fn test_sqlalchemy_positive_findings_and_severity() {
    let diags = analyze_fixture("positive/sqlalchemy_violations");
    let rule_ids: HashSet<String> = diags.iter().map(|d| d.rule_id.0.clone()).collect();

    assert!(rule_ids.contains("SQL-001"), "Expected SQL-001 (N+1 query)");
    assert!(
        rule_ids.contains("SQL-004"),
        "Expected SQL-004 (SQL injection)"
    );
    assert!(
        rule_ids.contains("SQL-005"),
        "Expected SQL-005 (legacy query)"
    );
    assert!(
        rule_ids.contains("SQL-008"),
        "Expected SQL-008 (missing pool_pre_ping)"
    );
    assert!(
        rule_ids.contains("SQL-010"),
        "Expected SQL-010 (hardcoded credentials)"
    );
    assert!(
        rule_ids.contains("SQL-014"),
        "Expected SQL-014 (deprecated declarative_base)"
    );
    assert!(
        rule_ids.contains("SQL-025"),
        "Expected SQL-025 (engine.execute)"
    );

    let sql004 = diags.iter().find(|d| d.rule_id.0 == "SQL-004").unwrap();
    assert_eq!(sql004.severity, Severity::Critical);

    let sql010 = diags.iter().find(|d| d.rule_id.0 == "SQL-010").unwrap();
    assert_eq!(sql010.severity, Severity::Critical);
}

#[test]
fn test_sqlalchemy_negative_zero_false_positives() {
    let diags = analyze_fixture("negative/clean_sqlalchemy");
    let sql_diags: Vec<_> = diags
        .iter()
        .filter(|d| d.rule_id.0.starts_with("SQL"))
        .collect();
    assert!(
        sql_diags.is_empty(),
        "Expected 0 SQL false-positive findings, found: {:?}",
        sql_diags
    );
}

#[test]
fn test_django_positive_findings_and_severity() {
    let diags = analyze_fixture("positive/django_violations");
    let rule_ids: HashSet<String> = diags.iter().map(|d| d.rule_id.0.clone()).collect();

    assert!(
        rule_ids.contains("DJG-001"),
        "Expected DJG-001 (DEBUG = True)"
    );
    assert!(
        rule_ids.contains("DJG-002"),
        "Expected DJG-002 (insecure SECRET_KEY)"
    );
    assert!(
        rule_ids.contains("DJG-004"),
        "Expected DJG-004 (insecure cookies)"
    );
    assert!(
        rule_ids.contains("DJG-006"),
        "Expected DJG-006 (@csrf_exempt)"
    );

    let djg002 = diags.iter().find(|d| d.rule_id.0 == "DJG-002").unwrap();
    assert_eq!(djg002.severity, Severity::Critical);
}

#[test]
fn test_django_negative_zero_false_positives() {
    let diags = analyze_fixture("negative/clean_django");
    let djg_diags: Vec<_> = diags
        .iter()
        .filter(|d| d.rule_id.0.starts_with("DJG"))
        .collect();
    assert!(
        djg_diags.is_empty(),
        "Expected 0 DJG false-positive findings, found: {:?}",
        djg_diags
    );
}

#[test]
fn test_celery_positive_findings_and_severity() {
    let diags = analyze_fixture("positive/celery_violations");
    let rule_ids: HashSet<String> = diags.iter().map(|d| d.rule_id.0.clone()).collect();

    assert!(
        rule_ids.contains("CEL-001"),
        "Expected CEL-001 (.apply synchronous call)"
    );
    assert!(
        rule_ids.contains("CEL-003"),
        "Expected CEL-003 (missing autoretry_for)"
    );
    assert!(
        rule_ids.contains("CEL-004"),
        "Expected CEL-004 (missing time_limit)"
    );
}

#[test]
fn test_celery_negative_zero_false_positives() {
    let diags = analyze_fixture("negative/clean_celery");
    let cel_diags: Vec<_> = diags
        .iter()
        .filter(|d| d.rule_id.0.starts_with("CEL"))
        .collect();
    assert!(
        cel_diags.is_empty(),
        "Expected 0 CEL false-positive findings, found: {:?}",
        cel_diags
    );
}

#[test]
fn test_docker_positive_findings_and_severity() {
    let diags = analyze_fixture("positive/docker_violations");
    let rule_ids: HashSet<String> = diags.iter().map(|d| d.rule_id.0.clone()).collect();

    assert!(
        rule_ids.contains("DOC-001"),
        "Expected DOC-001 (layer caching)"
    );
    assert!(
        rule_ids.contains("DOC-002"),
        "Expected DOC-002 (unpinned image tag)"
    );
    assert!(
        rule_ids.contains("DOC-003"),
        "Expected DOC-003 (missing .dockerignore)"
    );
    assert!(
        rule_ids.contains("DOC-004"),
        "Expected DOC-004 (running as root user)"
    );
    assert!(
        rule_ids.contains("DOC-005"),
        "Expected DOC-005 (missing HEALTHCHECK)"
    );
    assert!(
        rule_ids.contains("DOC-006"),
        "Expected DOC-006 (secret in ENV)"
    );
    assert!(
        rule_ids.contains("DOC-007"),
        "Expected DOC-007 (apt-get without clean)"
    );
    assert!(
        rule_ids.contains("DOC-008"),
        "Expected DOC-008 (pip without --no-cache-dir)"
    );
    assert!(
        rule_ids.contains("DOC-009"),
        "Expected DOC-009 (missing PYTHONUNBUFFERED)"
    );
    assert!(
        rule_ids.contains("DOC-010"),
        "Expected DOC-010 (missing PYTHONDONTWRITEBYTECODE)"
    );
    assert!(
        rule_ids.contains("DOC-011"),
        "Expected DOC-011 (web server without EXPOSE)"
    );
    assert!(
        rule_ids.contains("DOC-012"),
        "Expected DOC-012 (ADD instead of COPY)"
    );
    assert!(
        rule_ids.contains("DOC-013"),
        "Expected DOC-013 (sudo installed)"
    );

    let doc006 = diags.iter().find(|d| d.rule_id.0 == "DOC-006").unwrap();
    assert_eq!(doc006.severity, Severity::Critical);
}

#[test]
fn test_docker_negative_zero_false_positives() {
    let diags = analyze_fixture("negative/clean_docker");
    let doc_diags: Vec<_> = diags
        .iter()
        .filter(|d| d.rule_id.0.starts_with("DOC"))
        .collect();
    assert!(
        doc_diags.is_empty(),
        "Expected 0 DOC false-positive findings, found: {:?}",
        doc_diags
    );
}

#[test]
fn test_env_drift_positive_findings_and_severity() {
    let diags = analyze_fixture("positive/env_drift_violations");
    let rule_ids: HashSet<String> = diags.iter().map(|d| d.rule_id.0.clone()).collect();

    assert!(
        rule_ids.contains("ENV-001"),
        "Expected ENV-001 (.python-version / .nvmrc drift)"
    );
    assert!(
        rule_ids.contains("ENV-002"),
        "Expected ENV-002 (Dockerfile runtime drift)"
    );
    assert!(
        rule_ids.contains("ENV-003"),
        "Expected ENV-003 (CI matrix runtime drift)"
    );

    let env002 = diags.iter().find(|d| d.rule_id.0 == "ENV-002").unwrap();
    assert_eq!(env002.severity, Severity::Error);

    let env003 = diags.iter().find(|d| d.rule_id.0 == "ENV-003").unwrap();
    assert_eq!(env003.severity, Severity::Error);
}

#[test]
fn test_env_drift_negative_zero_false_positives() {
    let diags = analyze_fixture("negative/clean_env");
    let env_diags: Vec<_> = diags
        .iter()
        .filter(|d| d.rule_id.0.starts_with("ENV"))
        .collect();
    assert!(
        env_diags.is_empty(),
        "Expected 0 ENV false-positive findings, found: {:?}",
        env_diags
    );
}

#[test]
fn test_imports_arch_positive_findings_and_severity() {
    let diags = analyze_fixture("positive/imports_arch_violations");
    let rule_ids: HashSet<String> = diags.iter().map(|d| d.rule_id.0.clone()).collect();

    assert!(
        rule_ids.contains("IMP-001"),
        "Expected IMP-001 (circular import cycle)"
    );
    assert!(
        rule_ids.contains("IMP-002"),
        "Expected IMP-002 (unresolved relative import)"
    );
    assert!(
        rule_ids.contains("IMP-003"),
        "Expected IMP-003 (orphan dead code file)"
    );
    assert!(
        rule_ids.contains("IMP-004"),
        "Expected IMP-004 (removed stdlib module in PEP 594)"
    );

    let imp001 = diags.iter().find(|d| d.rule_id.0 == "IMP-001").unwrap();
    assert_eq!(imp001.severity, Severity::Error);

    let imp002 = diags.iter().find(|d| d.rule_id.0 == "IMP-002").unwrap();
    assert_eq!(imp002.severity, Severity::Error);

    let imp003 = diags.iter().find(|d| d.rule_id.0 == "IMP-003").unwrap();
    assert_eq!(imp003.severity, Severity::Warning);

    let imp004 = diags.iter().find(|d| d.rule_id.0 == "IMP-004").unwrap();
    assert_eq!(imp004.severity, Severity::Error);
}

#[test]
fn test_imports_arch_negative_zero_false_positives() {
    let diags = analyze_fixture("negative/clean_imports");
    let imp_diags: Vec<_> = diags
        .iter()
        .filter(|d| d.rule_id.0.starts_with("IMP"))
        .collect();
    assert!(
        imp_diags.is_empty(),
        "Expected 0 IMP false-positive findings, found: {:?}",
        imp_diags
    );
}

#[test]
fn test_react_next_positive_findings_and_severity() {
    let diags = analyze_fixture("positive/react_next_violations");
    let rule_ids: HashSet<String> = diags.iter().map(|d| d.rule_id.0.clone()).collect();

    assert!(
        rule_ids.contains("NXT-001"),
        "Expected NXT-001 (hook in server component)"
    );
    assert!(
        rule_ids.contains("NXT-002"),
        "Expected NXT-002 (private secret in client component)"
    );
    assert!(
        rule_ids.contains("RCT-002"),
        "Expected RCT-002 (conditional hook)"
    );
    assert!(
        rule_ids.contains("RCT-004"),
        "Expected RCT-004 (missing key in map)"
    );
    assert!(
        rule_ids.contains("RCT-005"),
        "Expected RCT-005 (barrel import bloat)"
    );

    let nxt002 = diags.iter().find(|d| d.rule_id.0 == "NXT-002").unwrap();
    assert_eq!(nxt002.severity, Severity::Critical);
}

#[test]
fn test_react_next_negative_zero_false_positives() {
    let diags = analyze_fixture("negative/clean_react_next");
    let rct_diags: Vec<_> = diags
        .iter()
        .filter(|d| d.rule_id.0.starts_with("RCT") || d.rule_id.0.starts_with("NXT"))
        .collect();
    assert!(
        rct_diags.is_empty(),
        "Expected 0 RCT/NXT false-positive findings, found: {:?}",
        rct_diags
    );
}

#[test]
fn test_python_deps_positive_findings_and_severity() {
    let diags = analyze_fixture("positive/python_deps_violations");
    let rule_ids: HashSet<String> = diags.iter().map(|d| d.rule_id.0.clone()).collect();

    assert!(
        rule_ids.contains("DEP-002"),
        "Expected DEP-002 (missing dependency)"
    );
    assert!(
        rule_ids.contains("DEP-003"),
        "Expected DEP-003 (unused dependency)"
    );

    let dep002 = diags.iter().find(|d| d.rule_id.0 == "DEP-002").unwrap();
    assert_eq!(dep002.severity, Severity::Error);
    assert!(dep002.location.file_path.ends_with("app.py"));

    let dep003 = diags.iter().find(|d| d.rule_id.0 == "DEP-003").unwrap();
    assert_eq!(dep003.severity, Severity::Warning);
    assert!(dep003.location.file_path.ends_with("pyproject.toml"));
}

#[test]
fn test_python_deps_negative_zero_false_positives() {
    let diags = analyze_fixture("negative/clean_python_deps");
    let dep_diags: Vec<_> = diags
        .iter()
        .filter(|d| d.rule_id.0.starts_with("DEP"))
        .collect();
    assert!(
        dep_diags.is_empty(),
        "Expected 0 DEP false-positive findings, found: {:?}",
        dep_diags
    );
}

#[test]
fn test_node_deps_positive_findings_and_severity() {
    let diags = analyze_fixture("positive/node_deps_violations");
    let rule_ids: HashSet<String> = diags.iter().map(|d| d.rule_id.0.clone()).collect();

    assert!(
        rule_ids.contains("NDEP-001"),
        "Expected NDEP-001 (undeclared package)"
    );
    assert!(
        rule_ids.contains("NDEP-002"),
        "Expected NDEP-002 (unused package)"
    );

    let ndep001 = diags.iter().find(|d| d.rule_id.0 == "NDEP-001").unwrap();
    assert_eq!(ndep001.severity, Severity::Error);
    assert!(ndep001
        .location
        .file_path
        .ends_with(Path::new("src").join("index.ts")));

    let ndep002 = diags.iter().find(|d| d.rule_id.0 == "NDEP-002").unwrap();
    assert_eq!(ndep002.severity, Severity::Warning);
    assert!(ndep002.location.file_path.ends_with("package.json"));
}

#[test]
fn test_node_deps_negative_zero_false_positives() {
    let diags = analyze_fixture("negative/clean_node_deps");
    let ndep_diags: Vec<_> = diags
        .iter()
        .filter(|d| d.rule_id.0.starts_with("NDEP"))
        .collect();
    assert!(
        ndep_diags.is_empty(),
        "Expected 0 NDEP false-positive findings, found: {:?}",
        ndep_diags
    );
}

#[test]
fn test_monorepo_positive_findings_and_severity() {
    let diags = analyze_fixture("positive/monorepo_violations");
    let rule_ids: HashSet<String> = diags.iter().map(|d| d.rule_id.0.clone()).collect();

    assert!(
        rule_ids.contains("NDEP-006"),
        "Expected NDEP-006 (conflicting dependency versions across workspace members)"
    );
    assert!(
        rule_ids.contains("NDEP-004"),
        "Expected NDEP-004 (unresolved workspace dependency)"
    );

    let ndep006 = diags.iter().find(|d| d.rule_id.0 == "NDEP-006").unwrap();
    assert_eq!(ndep006.severity, Severity::Warning);

    let ndep004 = diags.iter().find(|d| d.rule_id.0 == "NDEP-004").unwrap();
    assert_eq!(ndep004.severity, Severity::Warning);
}

#[test]
fn test_monorepo_negative_zero_false_positives() {
    let diags = analyze_fixture("negative/clean_monorepo");
    let ndep_diags: Vec<_> = diags
        .iter()
        .filter(|d| d.rule_id.0.starts_with("NDEP"))
        .collect();
    assert!(
        ndep_diags.is_empty(),
        "Expected 0 NDEP false-positive findings in clean monorepo, found: {:?}",
        ndep_diags
    );
}

#[test]
fn test_python_pep503_normalization_zero_false_positives() {
    let temp_dir = std::env::temp_dir().join(format!(
        "stackvet_pep503_test_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(&temp_dir).unwrap();

    // pyproject declares canonical names with capital letters and underscores
    std::fs::write(
        temp_dir.join("pyproject.toml"),
        r#"[project]
name = "pep503-app"
version = "0.1.0"
dependencies = [
    "PyYAML>=6.0",
    "typing_extensions>=4.0",
]
"#,
    )
    .unwrap();
    std::fs::write(
        temp_dir.join("uv.lock"),
        r#"version = 1
revision = 1

[[package]]
name = "pyyaml"
version = "6.0.1"

[[package]]
name = "typing-extensions"
version = "4.10.0"
"#,
    )
    .unwrap();

    // app.py imports the canonical module names
    std::fs::write(
        temp_dir.join("app.py"),
        r#"import yaml
import typing_extensions

def parse():
    return yaml.safe_load("a: 1")
"#,
    )
    .unwrap();

    let scanner = ProjectScanner::new(&temp_dir).with_parents(false);
    let mut ctx = scanner.build_context().expect("Failed to build context");
    ctx.python = detect_python_project(&temp_dir);

    let diags = run_all_analyzers(&ctx, true).expect("Failed to run core analyzers");
    let dep_diags: Vec<_> = diags
        .iter()
        .filter(|d| d.rule_id.0.starts_with("DEP"))
        .collect();

    assert!(
        dep_diags.is_empty(),
        "PEP 503 normalized package names must have 0 false-positive findings, found: {:?}",
        dep_diags
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_python_underscore_local_modules_and_relative_imports_no_false_positives() {
    let temp_dir = std::env::temp_dir().join(format!(
        "stackvet_underscore_local_test_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let pkg_dir = temp_dir.join("my_pkg");
    std::fs::create_dir_all(&pkg_dir).unwrap();

    std::fs::write(
        temp_dir.join("pyproject.toml"),
        "[project]\nname = \"local-app\"\nversion = \"0.1.0\"\ndependencies = []\n",
    )
    .unwrap();
    std::fs::write(pkg_dir.join("__init__.py"), "").unwrap();
    std::fs::write(pkg_dir.join("cgi.py"), "def helper():\n    return 1\n").unwrap();
    std::fs::write(temp_dir.join("my_utils.py"), "def util():\n    return 2\n").unwrap();
    std::fs::write(
        pkg_dir.join("runner.py"),
        "import my_utils\nfrom my_pkg.cgi import helper\nfrom .cgi import helper as rel_helper\n",
    )
    .unwrap();

    let scanner = ProjectScanner::new(&temp_dir).with_parents(false);
    let mut ctx = scanner.build_context().expect("Failed to build context");
    ctx.python = detect_python_project(&temp_dir);

    let diags = run_all_analyzers(&ctx, true).expect("Failed to run analyzers");
    let false_pos: Vec<_> = diags
        .iter()
        .filter(|d| d.rule_id.0 == "DEP-002" || d.rule_id.0 == "IMP-004")
        .collect();
    assert!(
        false_pos.is_empty(),
        "Local underscore modules and relative imports must not trigger DEP-002/IMP-004: {:?}",
        false_pos
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_react_ast_directives_and_conditional_hooks_accuracy() {
    let temp_dir = std::env::temp_dir().join(format!(
        "stackvet_react_ast_test_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let app_dir = temp_dir.join("app");
    std::fs::create_dir_all(&app_dir).unwrap();

    // Valid client component with leading license comment before "use client"
    // plus a braceless guard `if (!ready) return;` before top-level `useEffect`
    std::fs::write(
        app_dir.join("ClientWithBanner.tsx"),
        r#"// Copyright (c) 2026
/* License header */
"use client";
import React, { useState, useEffect } from 'react';

export function ClientWithBanner({ ready }: { ready: boolean }) {
  const [count, setCount] = useState(0);
  if (!ready) return null;
  useEffect(() => {
    setCount(1);
  }, []);
  return <div>{count}</div>;
}
"#,
    )
    .unwrap();

    // Invalid conditional hook written as `const [x, setX] = useState(0)` inside `if`
    std::fs::write(
        app_dir.join("ConditionalAssignedHook.tsx"),
        r#""use client";
import React, { useState } from 'react';

export function BadHook({ cond }: { cond: boolean }) {
  if (cond) {
    const [val, setVal] = useState(0);
    return <button onClick={() => setVal(val + 1)}>{val}</button>;
  }
  return <div />;
}
"#,
    )
    .unwrap();

    let scanner = ProjectScanner::new(&temp_dir).with_parents(false);
    let ctx = scanner.build_context().expect("Failed to build context");
    let diags = run_all_framework_analyzers(&ctx).expect("Failed to run framework analyzers");

    let banner_diags: Vec<_> = diags
        .iter()
        .filter(|d| d.location.file_path.ends_with("ClientWithBanner.tsx"))
        .collect();
    assert!(
        banner_diags.is_empty(),
        "Expected 0 findings on ClientWithBanner.tsx, got: {:?}",
        banner_diags
    );

    let bad_hook_diags: Vec<_> = diags
        .iter()
        .filter(|d| {
            d.location
                .file_path
                .ends_with("ConditionalAssignedHook.tsx")
                && d.rule_id.0 == "RCT-002"
        })
        .collect();
    assert_eq!(
        bad_hook_diags.len(),
        1,
        "Expected RCT-002 for const [val, setVal] = useState(0) inside if block"
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_python_local_module_does_not_suppress_distinct_missing_pep503_sibling() {
    let temp_dir = std::env::temp_dir().join(format!(
        "stackvet_pep503_sibling_test_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    std::fs::create_dir_all(&temp_dir).unwrap();

    std::fs::write(
        temp_dir.join("pyproject.toml"),
        "[project]\nname = \"sibling-app\"\nversion = \"0.1.0\"\ndependencies = []\n",
    )
    .unwrap();
    // Only my__utils.py exists locally; my_utils does NOT exist
    std::fs::write(temp_dir.join("my__utils.py"), "VALUE = 1\n").unwrap();
    std::fs::write(
        temp_dir.join("main.py"),
        "import my__utils\nimport my_utils\n",
    )
    .unwrap();

    let scanner = ProjectScanner::new(&temp_dir).with_parents(false);
    let mut ctx = scanner.build_context().expect("Failed to build context");
    ctx.python = detect_python_project(&temp_dir);

    let diags = run_all_analyzers(&ctx, true).expect("Failed to run analyzers");
    let dep002: Vec<_> = diags.iter().filter(|d| d.rule_id.0 == "DEP-002").collect();
    assert_eq!(
        dep002.len(),
        1,
        "Missing `my_utils` must still emit DEP-002 even when `my__utils.py` exists locally: {:?}",
        dep002
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_react_ast_edge_cases_globalthis_nested_fn_spreads_fragments_and_branches() {
    let temp_dir = std::env::temp_dir().join(format!(
        "stackvet_react_edge_test_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let app_dir = temp_dir.join("app");
    std::fs::create_dir_all(&app_dir).unwrap();

    // 1. globalThis.window in App Router Server Component -> NXT-001
    std::fs::write(
        app_dir.join("GlobalPage.tsx"),
        "export default function Page() {\n  return <div>{globalThis.window.location.href}</div>;\n}\n",
    )
    .unwrap();

    // 2. Unconditional hooks inside nested function & ternary arrow components -> NO RCT-002;
    // inner branch inside nested component -> 1 RCT-002; direct ternary hook -> 1 RCT-002.
    std::fs::write(
        app_dir.join("NestedComponent.tsx"),
        r#""use client";
import React, { useState } from 'react';
export function Outer({ enabled, inner }: { enabled: boolean; inner: boolean }) {
  const TernaryArrow = enabled
    ? () => {
        const [a] = useState(0);
        return <span>{a}</span>;
      }
    : () => null;
  if (enabled) {
    function Child() {
      const [x] = useState(0);
      if (inner) {
        const [y] = useState(1);
        return <div>{x + y}</div>;
      }
      return <div>{x}</div>;
    }
    return <Child />;
  }
  const direct = enabled ? useState(2) : null;
  return <div>{direct ? <TernaryArrow /> : null}</div>;
}
"#,
    )
    .unwrap();

    // 3. Keyless spread, shorthand fragment, and conditional return inside .map() -> RCT-004 x3
    std::fs::write(
        app_dir.join("MapCases.tsx"),
        r#""use client";
import React from 'react';
export function Maps({ items }: { items: { active: boolean; name: string }[] }) {
  const a = items.map(item => <span {...{}}>{item.name}</span>);
  const b = items.map(item => <><span>{item.name}</span></>);
  const c = items.map(item => {
    if (item.active) {
      return <span>{item.name}</span>;
    }
    return null;
  });
  return <div>{a}{b}{c}</div>;
}
"#,
    )
    .unwrap();

    let scanner = ProjectScanner::new(&temp_dir).with_parents(false);
    let ctx = scanner.build_context().expect("Failed to build context");
    let diags = run_all_framework_analyzers(&ctx).expect("Failed to run framework analyzers");

    assert!(
        diags
            .iter()
            .any(|d| d.location.file_path.ends_with("GlobalPage.tsx") && d.rule_id.0 == "NXT-001"),
        "Expected NXT-001 for globalThis.window: {:?}",
        diags
    );

    let nested_rct002: Vec<_> = diags
        .iter()
        .filter(|d| {
            d.location.file_path.ends_with("NestedComponent.tsx") && d.rule_id.0 == "RCT-002"
        })
        .collect();
    assert_eq!(
        nested_rct002.len(),
        2,
        "Expected only inner branch (line 14) and direct ternary (line 20) RCT-002 findings, not unconditional hooks in Child/TernaryArrow: {:?}",
        nested_rct002
    );

    let map_rct004: Vec<_> = diags
        .iter()
        .filter(|d| d.location.file_path.ends_with("MapCases.tsx") && d.rule_id.0 == "RCT-004")
        .collect();
    assert_eq!(
        map_rct004.len(),
        3,
        "Expected 3 RCT-004 findings (keyless spread, fragment, nested return): {:?}",
        map_rct004
    );

    let _ = std::fs::remove_dir_all(&temp_dir);
}
