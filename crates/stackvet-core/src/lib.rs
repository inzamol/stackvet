use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};

pub mod rules_catalog;
pub use rules_catalog::{get_rule_meta, validate_rule, RuleMeta, RuleValidationError, ALL_RULES};

pub mod baseline;
pub use baseline::{BaselineData, BaselineDiff, BaselineIssueEntry};

pub mod config;
pub use config::{
    evaluate_custom_rules, ArchitectureConfig, CacheConfig, ConfigError, CustomRuleDefinition,
    ForbiddenDependencyRule, ScannerConfig, StackvetConfig,
};

pub mod exit_codes;
pub use exit_codes::ExitCode;

pub mod suppression;
pub use suppression::{
    apply_suppressions, parse_inline_suppressions, InlineSuppression, SuppressedDiagnostic,
    SuppressionEntry, SuppressionOutcome, SuppressionSource,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Severity {
    #[serde(alias = "HINT", alias = "hint")]
    Hint,
    #[serde(alias = "INFO", alias = "info")]
    Info,
    #[serde(alias = "WARN", alias = "WARNING", alias = "warning", alias = "warn")]
    Warning,
    #[serde(alias = "ERROR", alias = "error")]
    Error,
    #[serde(
        alias = "CRITICAL",
        alias = "critical",
        alias = "fatal",
        alias = "FATAL"
    )]
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Hint => "HINT",
            Severity::Info => "INFO",
            Severity::Warning => "WARN",
            Severity::Error => "ERROR",
            Severity::Critical => "CRITICAL",
        }
    }

    /// Health score deduction points associated with this severity level.
    ///
    /// StackVet uses an additive penalty model subtracted from a base health score of 100:
    /// - `Critical` (-20 pts): Catastrophic system failures, blocking event loops, fatal runtime breaks.
    /// - `Error` (-8 pts): Definite runtime breakages, missing dependencies, circular imports.
    /// - `Warning` (-2 pts): Transitive dependency risks, unpinned versions, runtime drift, anti-patterns.
    /// - `Info` (0 pts): Non-penalizing informational observations and architecture insights.
    /// - `Hint` (0 pts): Advisory recommendations.
    pub fn penalty_points(&self) -> i32 {
        match self {
            Severity::Critical => 20,
            Severity::Error => 8,
            Severity::Warning => 2,
            Severity::Info | Severity::Hint => 0,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl std::str::FromStr for Severity {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_lowercase().as_str() {
            "hint" => Ok(Severity::Hint),
            "info" => Ok(Severity::Info),
            "warn" | "warning" => Ok(Severity::Warning),
            "error" => Ok(Severity::Error),
            "critical" | "fatal" => Ok(Severity::Critical),
            other => Err(format!(
                "Unknown severity '{}'. Expected one of: hint, info, warning, error, critical",
                other
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RuleId(pub String);

impl RuleId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LanguageTarget {
    Python,
    Node,
    Docker,
    Ci,
    General,
}

impl LanguageTarget {
    pub fn as_str(&self) -> &'static str {
        match self {
            LanguageTarget::Python => "Python",
            LanguageTarget::Node => "Node.js",
            LanguageTarget::Docker => "Docker",
            LanguageTarget::Ci => "CI/CD",
            LanguageTarget::General => "General",
        }
    }
}

impl fmt::Display for LanguageTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TextSpan {
    pub start_line: usize,
    pub start_col: usize,
    pub end_line: usize,
    pub end_col: usize,
}

impl TextSpan {
    pub fn new(start_line: usize, end_line: usize, start_col: usize, end_col: usize) -> Self {
        Self {
            start_line,
            start_col,
            end_line,
            end_col,
        }
    }

    pub fn single_line(line: usize, start_col: usize, end_col: usize) -> Self {
        Self::new(line, line, start_col, end_col)
    }

    pub fn is_multiline(&self) -> bool {
        self.start_line != self.end_line
    }

    pub fn line_count(&self) -> usize {
        if self.end_line >= self.start_line {
            self.end_line - self.start_line + 1
        } else {
            1
        }
    }

    pub fn contains_line(&self, line: usize) -> bool {
        line >= self.start_line && line <= self.end_line
    }
}

/// Normalizes a Python package name according to PEP 503:
/// lowercases ASCII/Unicode characters and collapses runs of `-`, `_`, and `.` into `-`.
pub fn normalize_python_package_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut prev_hyphen = false;
    for ch in name.chars() {
        if ch == '-' || ch == '_' || ch == '.' {
            if !prev_hyphen {
                out.push('-');
                prev_hyphen = true;
            }
        } else {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
            prev_hyphen = false;
        }
    }
    out
}

/// Converts a 0-based byte offset within a UTF-8 source string to 1-based (line, column).
/// The column is 1-based Unicode character (code point) offset on that line.
pub fn byte_offset_to_line_col(source: &str, byte_offset: usize) -> (usize, usize) {
    let mut clamped_offset = byte_offset.min(source.len());
    while clamped_offset > 0 && !source.is_char_boundary(clamped_offset) {
        clamped_offset -= 1;
    }
    let prefix = &source[..clamped_offset];
    let line = prefix.chars().filter(|&c| c == '\n').count() + 1;
    let last_newline_pos = prefix.rfind('\n').map(|idx| idx + 1).unwrap_or(0);
    let line_prefix = &prefix[last_newline_pos..];
    let col = line_prefix.chars().count() + 1;
    (line, col)
}

/// Converts a byte range (start_byte..end_byte) in a UTF-8 source string to a `TextSpan`.
/// Lines and columns are 1-based, and columns count Unicode characters.
pub fn byte_range_to_span(source: &str, start_byte: usize, end_byte: usize) -> TextSpan {
    let (start_line, start_col) = byte_offset_to_line_col(source, start_byte);
    let (end_line, end_col) = byte_offset_to_line_col(source, end_byte.max(start_byte));
    TextSpan::new(start_line, end_line, start_col, end_col)
}

/// Extracts a snippet corresponding to a TextSpan from the given source string.
pub fn extract_snippet_from_source(source: &str, span: &TextSpan) -> Option<String> {
    if span.start_line == 0
        || span.end_line == 0
        || span.start_line > span.end_line
        || span.start_col == 0
        || span.end_col == 0
    {
        return None;
    }
    let lines: Vec<&str> = source.lines().collect();
    if span.start_line > lines.len() {
        return None;
    }
    let start_idx = span.start_line - 1;
    let end_idx = (span.end_line - 1).min(lines.len() - 1);

    if start_idx == end_idx {
        let line = lines[start_idx];
        if span.start_col > 1 || span.end_col > span.start_col {
            let chars: Vec<char> = line.chars().collect();
            if span.start_col <= chars.len() + 1 {
                let s_col = span.start_col - 1;
                let e_col = (span.end_col - 1).min(chars.len());
                if e_col >= s_col {
                    return Some(chars[s_col..e_col].iter().collect());
                }
            }
        }
        return Some(line.trim_end().to_string());
    }

    let mut snippet = String::new();
    for line in &lines[start_idx..=end_idx] {
        if !snippet.is_empty() {
            snippet.push('\n');
        }
        snippet.push_str(line.trim_end());
    }
    Some(snippet)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DiagnosticLocation {
    pub file_path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span: Option<TextSpan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl DiagnosticLocation {
    pub fn new(file_path: impl Into<PathBuf>) -> Self {
        Self {
            file_path: file_path.into(),
            span: None,
            snippet: None,
            message: None,
        }
    }

    pub fn with_span(mut self, span: TextSpan) -> Self {
        self.span = Some(span);
        self
    }

    pub fn with_snippet(mut self, snippet: impl Into<String>) -> Self {
        self.snippet = Some(snippet.into());
        self
    }

    pub fn with_message(mut self, message: impl Into<String>) -> Self {
        self.message = Some(message.into());
        self
    }

    /// Checks if this location points to a known file on disk (not empty or synthetic placeholder).
    pub fn is_empty(&self) -> bool {
        self.file_path.as_os_str().is_empty() || self.file_path.to_str() == Some("<unknown>")
    }

    /// Returns a normalized, cross-platform path (forward slashes, stripped UNC prefix),
    /// or `None` if the location is empty or synthetic.
    pub fn normalized_path(&self) -> Option<String> {
        if self.is_empty() {
            None
        } else {
            Some(
                self.file_path
                    .to_string_lossy()
                    .replace(r"\\?\", "")
                    .replace('\\', "/"),
            )
        }
    }

    /// Consistent human-readable display string across CLI, tables, and reports.
    /// Format: `path:line:col` or `path:start_line-end_line` or `path` or `-`.
    pub fn display_location(&self) -> String {
        if let Some(path) = self.normalized_path() {
            if let Some(span) = &self.span {
                if span.start_line == span.end_line {
                    if span.start_col > 1 {
                        format!("{}:{}:{}", path, span.start_line, span.start_col)
                    } else {
                        format!("{}:{}", path, span.start_line)
                    }
                } else if span.start_col > 1 || span.end_col > 1 {
                    format!(
                        "{}:{}:{}-{}:{}",
                        path, span.start_line, span.start_col, span.end_line, span.end_col
                    )
                } else {
                    format!("{}:{}-{}", path, span.start_line, span.end_line)
                }
            } else {
                path
            }
        } else {
            "-".to_string()
        }
    }

    /// Extracts code snippet from source for this location's span if present.
    pub fn extract_snippet_from_source(source: &str, span: &TextSpan) -> Option<String> {
        extract_snippet_from_source(source, span)
    }
}

impl Default for DiagnosticLocation {
    fn default() -> Self {
        Self {
            file_path: PathBuf::new(),
            span: None,
            snippet: None,
            message: None,
        }
    }
}

impl From<PathBuf> for DiagnosticLocation {
    fn from(file_path: PathBuf) -> Self {
        Self::new(file_path)
    }
}

impl From<&Path> for DiagnosticLocation {
    fn from(path: &Path) -> Self {
        Self::new(path)
    }
}

impl From<String> for DiagnosticLocation {
    fn from(s: String) -> Self {
        Self::new(s)
    }
}

impl From<&str> for DiagnosticLocation {
    fn from(s: &str) -> Self {
        Self::new(s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FixAction {
    pub description: String,
    pub file_path: PathBuf,
    pub replacement: String,
    pub span: Option<TextSpan>,
}

impl FixAction {
    pub fn new(
        description: impl Into<String>,
        file_path: impl Into<PathBuf>,
        replacement: impl Into<String>,
    ) -> Self {
        Self {
            description: description.into(),
            file_path: file_path.into(),
            replacement: replacement.into(),
            span: None,
        }
    }

    pub fn with_span(mut self, span: TextSpan) -> Self {
        self.span = Some(span);
        self
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
pub enum Confidence {
    #[default]
    High,
    Medium,
    Low,
}

impl Confidence {
    pub fn as_str(&self) -> &'static str {
        match self {
            Confidence::High => "HIGH",
            Confidence::Medium => "MEDIUM",
            Confidence::Low => "LOW",
        }
    }
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Diagnostic {
    pub rule_id: RuleId,
    pub message: String,
    pub severity: Severity,
    pub location: DiagnosticLocation,
    pub explanation: String,
    pub suggested_remediation: String,
    pub fix: Option<FixAction>,
    pub language: LanguageTarget,
    #[serde(default)]
    pub confidence: Confidence,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_locations: Vec<DiagnosticLocation>,
}

impl Default for Diagnostic {
    fn default() -> Self {
        Self {
            rule_id: RuleId::new(""),
            message: String::new(),
            severity: Severity::Warning,
            location: DiagnosticLocation::default(),
            explanation: String::new(),
            suggested_remediation: String::new(),
            fix: None,
            language: LanguageTarget::General,
            confidence: Confidence::High,
            related_locations: Vec::new(),
        }
    }
}

/// Contribution of an individual diagnostic to health score deduction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticContribution {
    pub rule_id: String,
    pub severity: Severity,
    pub penalty: u32,
    pub file_path: String,
    pub line: Option<usize>,
    pub message: String,
}

/// Aggregated contribution of a specific rule violation to health score deduction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleScoreContribution {
    pub rule_id: String,
    pub severity: Severity,
    pub penalty_per_finding: u32,
    pub count: usize,
    pub total_penalty: u32,
    pub title: String,
}

/// Comprehensive, explainable breakdown of the health score calculation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthScoreExplanation {
    /// Initial base score before deductions (standard: 100).
    pub base_score: u32,
    /// Final computed health score clamped between 0 and 100.
    pub final_score: u32,
    /// Letter grade representation (A, B, C, F).
    pub grade: String,
    /// Total points deducted from base score.
    pub total_deductions: u32,
    /// Count of unique diagnostics that contributed to the score.
    pub unique_findings_count: usize,
    /// Count of duplicate or redundant findings ignored during scoring.
    pub duplicate_findings_ignored: usize,
    /// Count of findings suppressed via configuration or inline comments.
    #[serde(default)]
    pub suppressed_findings_count: usize,
    /// Deductions grouped by rule ID.
    pub rule_contributions: Vec<RuleScoreContribution>,
    /// Exact diagnostics that incurred deductions.
    pub diagnostic_details: Vec<DiagnosticContribution>,
}

impl Diagnostic {
    pub fn builder(
        rule_id: impl Into<String>,
        severity: Severity,
        language: LanguageTarget,
    ) -> DiagnosticBuilder {
        DiagnosticBuilder::new(rule_id, severity, language)
    }
}

pub struct DiagnosticBuilder {
    rule_id: RuleId,
    message: Option<String>,
    severity: Severity,
    location: Option<DiagnosticLocation>,
    explanation: String,
    suggested_remediation: String,
    fix: Option<FixAction>,
    language: LanguageTarget,
    confidence: Confidence,
    related_locations: Vec<DiagnosticLocation>,
}

impl DiagnosticBuilder {
    pub fn new(rule_id: impl Into<String>, severity: Severity, language: LanguageTarget) -> Self {
        Self {
            rule_id: RuleId::new(rule_id),
            message: None,
            severity,
            location: None,
            explanation: String::new(),
            suggested_remediation: String::new(),
            fix: None,
            language,
            confidence: Confidence::High,
            related_locations: Vec::new(),
        }
    }

    pub fn confidence(mut self, conf: Confidence) -> Self {
        self.confidence = conf;
        self
    }

    pub fn message(mut self, msg: impl Into<String>) -> Self {
        self.message = Some(msg.into());
        self
    }

    pub fn location(mut self, loc: DiagnosticLocation) -> Self {
        self.location = Some(loc);
        self
    }

    pub fn file(mut self, file: impl Into<PathBuf>) -> Self {
        self.location = Some(DiagnosticLocation::new(file));
        self
    }

    pub fn explanation(mut self, exp: impl Into<String>) -> Self {
        self.explanation = exp.into();
        self
    }

    pub fn remediation(mut self, rem: impl Into<String>) -> Self {
        self.suggested_remediation = rem.into();
        self
    }

    pub fn fix(mut self, fix: FixAction) -> Self {
        self.fix = Some(fix);
        self
    }

    pub fn related_location(mut self, loc: DiagnosticLocation) -> Self {
        self.related_locations.push(loc);
        self
    }

    pub fn related_locations(mut self, locs: Vec<DiagnosticLocation>) -> Self {
        self.related_locations = locs;
        self
    }

    pub fn build(self) -> Diagnostic {
        let location = self
            .location
            .unwrap_or_else(|| DiagnosticLocation::new("<unknown>"));
        Diagnostic {
            rule_id: self.rule_id,
            message: self.message.unwrap_or_default(),
            severity: self.severity,
            location,
            explanation: self.explanation,
            suggested_remediation: self.suggested_remediation,
            fix: self.fix,
            language: self.language,
            confidence: self.confidence,
            related_locations: self.related_locations,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct WorkspaceMemberInfo {
    pub name: String,
    pub version: Option<String>,
    pub manifest_path: PathBuf,
    pub root_dir: PathBuf,
    #[serde(default)]
    pub dependencies: HashMap<String, String>,
    #[serde(default)]
    pub dev_dependencies: HashMap<String, String>,
    #[serde(default)]
    pub peer_dependencies: HashMap<String, String>,
    #[serde(default)]
    pub optional_dependencies: HashMap<String, String>,
    #[serde(default)]
    pub scripts: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PythonProjectInfo {
    pub requires_python: Option<String>,
    pub package_manager: String, // uv, poetry, pip, pdm
    pub manifest_file: PathBuf,
    pub lock_file: Option<PathBuf>,
    pub direct_dependencies: HashMap<String, String>, // name -> version requirement
    pub dev_dependencies: HashMap<String, String>,
    pub installed_packages: HashMap<String, String>, // if virtualenv detected
    pub locked_packages: HashMap<String, String>,    // primary locked version per package
    pub locked_versions: HashMap<String, Vec<String>>, // all locked versions per package
    pub workspace_packages: HashMap<String, String>, // workspace package name -> version
    #[serde(default)]
    pub workspace_members: Vec<WorkspaceMemberInfo>,
    #[serde(default)]
    pub entry_points: Vec<String>,
    #[serde(default)]
    pub pythonpath: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NodeProjectInfo {
    pub node_version_constraint: Option<String>,
    pub package_manager: String, // npm, pnpm, yarn, bun
    pub package_json_path: PathBuf,
    pub lock_file: Option<PathBuf>,
    pub dependencies: HashMap<String, String>,
    pub dev_dependencies: HashMap<String, String>,
    pub peer_dependencies: HashMap<String, String>,
    pub locked_packages: HashMap<String, String>, // primary locked version per package
    pub locked_versions: HashMap<String, Vec<String>>, // all locked versions per package
    pub workspace_packages: HashMap<String, String>, // workspace package name -> version
    pub tsconfig_paths: HashMap<String, Vec<String>>,
    pub tsconfig_base_url: Option<String>,
    #[serde(default)]
    pub workspace_members: Vec<WorkspaceMemberInfo>,
    #[serde(default)]
    pub scripts: HashMap<String, String>,
    #[serde(default)]
    pub entry_points: Vec<String>,
    #[serde(default)]
    pub package_imports: HashMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectContext {
    pub root: PathBuf,
    pub python: Option<PythonProjectInfo>,
    pub node: Option<NodeProjectInfo>,
    pub source_files: Vec<PathBuf>,
    pub dockerfiles: Vec<PathBuf>,
    pub ci_workflows: Vec<PathBuf>,
    #[serde(default)]
    pub manifest_files: Vec<PathBuf>,
    #[serde(default)]
    pub discovery_diagnostics: Vec<Diagnostic>,
    #[serde(default)]
    pub architecture: Option<ArchitectureConfig>,
}

impl ProjectContext {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            python: None,
            node: None,
            source_files: Vec::new(),
            dockerfiles: Vec::new(),
            ci_workflows: Vec::new(),
            manifest_files: Vec::new(),
            discovery_diagnostics: Vec::new(),
            architecture: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum CauseRelationship {
    Verified,
    #[default]
    Inferred,
}

impl fmt::Display for CauseRelationship {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Verified => write!(f, "Verified"),
            Self::Inferred => write!(f, "Inferred"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootCauseEvidence {
    pub file_path: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub span: Option<TextSpan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationStep {
    pub order: usize,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_file: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootCause {
    pub id: String,
    pub title: String,
    pub summary: String,
    pub impact_severity: Severity,
    pub primary_remediation: String,
    pub automated_fix: Option<FixAction>,
    pub symptoms: Vec<Diagnostic>,
    #[serde(default)]
    pub relationship: CauseRelationship,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supporting_evidence: Vec<RootCauseEvidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remediation_plan: Vec<RemediationStep>,
}

/// Execution status of dependency vulnerability security analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VulnerabilityCheckStatus {
    /// Vulnerability check completed successfully against advisory database or cache.
    Completed,
    /// Vulnerability check completed using fallback data (e.g. stale cache or refresh failed).
    CompletedWithWarnings,
    /// Vulnerability check was skipped (e.g. offline execution without local cache).
    Skipped,
    /// Vulnerability check failed (e.g. network failure with no cache, or corrupted cache).
    Failed,
    /// Vulnerability check was not run (e.g. no dependency packages detected).
    NotRun,
}

impl VulnerabilityCheckStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::CompletedWithWarnings => "completed_with_warnings",
            Self::Skipped => "skipped",
            Self::Failed => "failed",
            Self::NotRun => "not_run",
        }
    }
}

/// Explicit status and metadata for dependency vulnerability scanning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VulnerabilityCheckSummary {
    /// Execution status of vulnerability analysis.
    pub status: VulnerabilityCheckStatus,
    /// Human-readable explanation of check status or failure cause.
    pub message: String,
    /// Advisory database queried (e.g., "OSV.dev").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory_database: Option<String>,
    /// Cache freshness indicator: "fresh", "stale", "cached", "missing", or "corrupted".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_status: Option<String>,
    /// Number of distinct known security vulnerabilities identified (None if check did not run).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vulnerabilities_found: Option<usize>,
}

pub trait Analyzer: Send + Sync {
    fn name(&self) -> &'static str;
    fn language(&self) -> LanguageTarget;
    fn analyze(&self, ctx: &ProjectContext) -> Result<Vec<Diagnostic>>;
}

#[derive(Debug, Clone, Default)]
pub struct CancellationToken {
    cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self {
            cancelled: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    pub fn cancel(&self) {
        self.cancelled
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(std::sync::atomic::Ordering::SeqCst)
    }
}
