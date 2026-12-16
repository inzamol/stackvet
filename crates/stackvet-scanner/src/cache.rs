use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use stackvet_core::Diagnostic;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const CACHE_SCHEMA_VERSION: u32 = 3;
pub const DEFAULT_CACHE_DIR: &str = ".stackvet/cache";
pub const DEFAULT_CACHE_FILE: &str = "scan_cache.json";
pub const DEFAULT_MAX_SCAN_CACHE_SIZE_BYTES: u64 = 20 * 1024 * 1024; // 20 MB

/// Computes a fast, deterministic hex hash for a byte slice.
pub fn hash_bytes(bytes: &[u8]) -> String {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut hasher);
    format!("{:016x}", hasher.finish())
}

/// Computes a fast, deterministic hex hash for a file's content on disk using bounded streaming I/O.
pub fn hash_file_content(path: &Path) -> Result<String> {
    use std::io::Read;
    let file = fs::File::open(path)
        .with_context(|| format!("Failed to open file for hashing: {}", path.display()))?;
    let mut reader = std::io::BufReader::new(file);
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total_bytes: u64 = 0;

    loop {
        let n = reader
            .read(&mut buf)
            .with_context(|| format!("Failed to read file for hashing: {}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.write(&buf[..n]);
        total_bytes += n as u64;
    }
    hasher.write_u64(total_bytes);
    Ok(format!("{:016x}", hasher.finish()))
}

/// Normalizes a path relative to the repository root with forward slashes for cross-platform stability.
pub fn normalize_rel_path(root: &Path, file_path: &Path) -> String {
    let rel = file_path.strip_prefix(root).unwrap_or(file_path);
    let cleaned: PathBuf = rel
        .components()
        .filter(|c| !matches!(c, std::path::Component::CurDir))
        .collect();
    let s = cleaned.to_string_lossy().replace('\\', "/");
    if s.is_empty() {
        ".".to_string()
    } else {
        s
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileCacheEntry {
    pub content_hash: String,
    pub file_size: u64,
    pub mtime: u128,
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanCacheData {
    pub schema_version: u32,
    pub stackvet_version: String,
    pub timestamp: u128,
    pub config_hash: String,
    pub manifest_hashes: BTreeMap<String, String>,
    #[serde(default)]
    pub dockerfile_hashes: BTreeMap<String, String>,
    #[serde(default)]
    pub ci_workflow_hashes: BTreeMap<String, String>,
    pub files: BTreeMap<String, FileCacheEntry>,
    #[serde(default)]
    pub project_diagnostics: Vec<Diagnostic>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vulnerability_check: Option<stackvet_core::VulnerabilityCheckSummary>,
}

impl ScanCacheData {
    pub fn new(config_hash: String) -> Self {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        Self {
            schema_version: CACHE_SCHEMA_VERSION,
            stackvet_version: env!("CARGO_PKG_VERSION").to_string(),
            timestamp,
            config_hash,
            manifest_hashes: BTreeMap::new(),
            dockerfile_hashes: BTreeMap::new(),
            ci_workflow_hashes: BTreeMap::new(),
            files: BTreeMap::new(),
            project_diagnostics: Vec::new(),
            vulnerability_check: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheInvalidationReason {
    CacheMissing,
    CacheCorrupted(String),
    CacheOversized { size: u64, max_size: u64 },
    VersionMismatch { cached: String, current: String },
    SchemaMismatch { cached: u32, current: u32 },
    ConfigChanged,
    ManifestChanged { manifest: String },
    ManifestCountChanged { cached: usize, current: usize },
    DockerfileChanged { dockerfile: String },
    DockerfileCountChanged { cached: usize, current: usize },
    CiWorkflowChanged { workflow: String },
    CiWorkflowCountChanged { cached: usize, current: usize },
    Disabled,
}

impl std::fmt::Display for CacheInvalidationReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CacheMissing => write!(f, "Cache file does not exist"),
            Self::CacheCorrupted(err) => write!(f, "Cache is corrupted: {err}"),
            Self::CacheOversized { size, max_size } => {
                write!(
                    f,
                    "Cache file exceeds size limit ({size} bytes > max {max_size} bytes)"
                )
            }
            Self::VersionMismatch { cached, current } => {
                write!(f, "StackVet version changed from {cached} to {current}")
            }
            Self::SchemaMismatch { cached, current } => {
                write!(f, "Cache schema changed from {cached} to {current}")
            }
            Self::ConfigChanged => write!(f, "Configuration or ignore rules changed"),
            Self::ManifestChanged { manifest } => {
                write!(f, "Dependency manifest modified: {manifest}")
            }
            Self::ManifestCountChanged { cached, current } => {
                write!(
                    f,
                    "Manifest count changed (cached: {cached}, current: {current})"
                )
            }
            Self::DockerfileChanged { dockerfile } => {
                write!(f, "Dockerfile modified: {dockerfile}")
            }
            Self::DockerfileCountChanged { cached, current } => {
                write!(
                    f,
                    "Dockerfile count changed (cached: {cached}, current: {current})"
                )
            }
            Self::CiWorkflowChanged { workflow } => {
                write!(f, "CI workflow modified: {workflow}")
            }
            Self::CiWorkflowCountChanged { cached, current } => {
                write!(
                    f,
                    "CI workflow count changed (cached: {cached}, current: {current})"
                )
            }
            Self::Disabled => write!(f, "Incremental caching is disabled"),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanChanges {
    pub unchanged_files: Vec<PathBuf>,
    pub modified_files: Vec<PathBuf>,
    pub added_files: Vec<PathBuf>,
    pub deleted_files: Vec<PathBuf>,
}

impl ScanChanges {
    pub fn has_changes(&self) -> bool {
        !self.modified_files.is_empty()
            || !self.added_files.is_empty()
            || !self.deleted_files.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum CacheValidationResult {
    Valid {
        cached_data: ScanCacheData,
        changes: ScanChanges,
    },
    Invalid(CacheInvalidationReason),
}

pub struct IncrementalCacheManager {
    root: PathBuf,
    cache_dir: PathBuf,
    cache_file: PathBuf,
    max_file_size: u64,
}

impl IncrementalCacheManager {
    pub fn new(root: impl AsRef<Path>) -> Self {
        let r = root.as_ref().to_path_buf();
        let c_dir = r.join(DEFAULT_CACHE_DIR);
        let c_file = c_dir.join(DEFAULT_CACHE_FILE);
        Self {
            root: r,
            cache_dir: c_dir,
            cache_file: c_file,
            max_file_size: DEFAULT_MAX_SCAN_CACHE_SIZE_BYTES,
        }
    }

    pub fn with_custom_cache_dir(root: impl AsRef<Path>, cache_dir: impl AsRef<Path>) -> Self {
        let r = root.as_ref().to_path_buf();
        let c = cache_dir.as_ref();
        let c_dir = if c.is_absolute() {
            c.to_path_buf()
        } else {
            r.join(c)
        };
        let c_file = c_dir.join(DEFAULT_CACHE_FILE);
        Self {
            root: r,
            cache_dir: c_dir,
            cache_file: c_file,
            max_file_size: DEFAULT_MAX_SCAN_CACHE_SIZE_BYTES,
        }
    }

    pub fn with_max_file_size(mut self, max_size: u64) -> Self {
        self.max_file_size = max_size;
        self
    }

    pub fn max_file_size(&self) -> u64 {
        self.max_file_size
    }

    pub fn cache_file_path(&self) -> &Path {
        &self.cache_file
    }

    /// Loads and validates the cache against current configuration, manifests, dockerfiles, CI workflows, and source files.
    pub fn validate(
        &self,
        current_manifests: &[PathBuf],
        current_source_files: &[PathBuf],
        current_dockerfiles: &[PathBuf],
        current_ci_workflows: &[PathBuf],
        current_config_hash: &str,
    ) -> CacheValidationResult {
        let symlink_meta = match fs::symlink_metadata(&self.cache_file) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return CacheValidationResult::Invalid(CacheInvalidationReason::CacheMissing);
            }
            Err(e) => {
                return CacheValidationResult::Invalid(CacheInvalidationReason::CacheCorrupted(
                    e.to_string(),
                ));
            }
        };

        if symlink_meta.is_symlink() {
            let canonical_root = self
                .root
                .canonicalize()
                .unwrap_or_else(|_| self.root.clone());
            if let Ok(canonical_file) = self.cache_file.canonicalize() {
                if !canonical_file.starts_with(&canonical_root) {
                    return CacheValidationResult::Invalid(
                        CacheInvalidationReason::CacheCorrupted(format!(
                            "Cache file symlink '{}' escapes repository boundary",
                            self.cache_file.display()
                        )),
                    );
                }
            } else {
                return CacheValidationResult::Invalid(CacheInvalidationReason::CacheCorrupted(
                    format!(
                        "Cache file '{}' is a broken or unresolvable symlink",
                        self.cache_file.display()
                    ),
                ));
            }
        }

        let metadata = match fs::metadata(&self.cache_file) {
            Ok(m) => m,
            Err(e) => {
                return CacheValidationResult::Invalid(CacheInvalidationReason::CacheCorrupted(
                    e.to_string(),
                ));
            }
        };

        if !metadata.is_file() {
            return CacheValidationResult::Invalid(CacheInvalidationReason::CacheCorrupted(
                format!(
                    "Cache path '{}' is not a regular file",
                    self.cache_file.display()
                ),
            ));
        }

        if metadata.len() > self.max_file_size {
            return CacheValidationResult::Invalid(CacheInvalidationReason::CacheOversized {
                size: metadata.len(),
                max_size: self.max_file_size,
            });
        }

        let file = match fs::File::open(&self.cache_file) {
            Ok(f) => f,
            Err(e) => {
                return CacheValidationResult::Invalid(CacheInvalidationReason::CacheCorrupted(
                    e.to_string(),
                ));
            }
        };

        use std::io::Read;
        let mut handle = std::io::Read::take(file, self.max_file_size.saturating_add(1));
        let mut content = String::new();
        if let Err(e) = handle.read_to_string(&mut content) {
            return CacheValidationResult::Invalid(CacheInvalidationReason::CacheCorrupted(
                e.to_string(),
            ));
        }

        if content.len() as u64 > self.max_file_size {
            return CacheValidationResult::Invalid(CacheInvalidationReason::CacheOversized {
                size: content.len() as u64,
                max_size: self.max_file_size,
            });
        }

        let cached_data: ScanCacheData = match serde_json::from_str(&content) {
            Ok(d) => d,
            Err(e) => {
                return CacheValidationResult::Invalid(CacheInvalidationReason::CacheCorrupted(
                    e.to_string(),
                ));
            }
        };

        // 1. Check schema version
        if cached_data.schema_version != CACHE_SCHEMA_VERSION {
            return CacheValidationResult::Invalid(CacheInvalidationReason::SchemaMismatch {
                cached: cached_data.schema_version,
                current: CACHE_SCHEMA_VERSION,
            });
        }

        // 2. Check StackVet engine version
        let current_version = env!("CARGO_PKG_VERSION");
        if cached_data.stackvet_version != current_version {
            return CacheValidationResult::Invalid(CacheInvalidationReason::VersionMismatch {
                cached: cached_data.stackvet_version,
                current: current_version.to_string(),
            });
        }

        // 3. Check configuration hash
        if cached_data.config_hash != current_config_hash {
            return CacheValidationResult::Invalid(CacheInvalidationReason::ConfigChanged);
        }

        // 4. Check manifests & lockfiles
        if cached_data.manifest_hashes.len() != current_manifests.len() {
            return CacheValidationResult::Invalid(CacheInvalidationReason::ManifestCountChanged {
                cached: cached_data.manifest_hashes.len(),
                current: current_manifests.len(),
            });
        }

        for manifest_path in current_manifests {
            let rel = normalize_rel_path(&self.root, manifest_path);
            let current_hash = match hash_file_content(manifest_path) {
                Ok(h) => h,
                Err(_) => {
                    return CacheValidationResult::Invalid(
                        CacheInvalidationReason::ManifestChanged { manifest: rel },
                    );
                }
            };

            match cached_data.manifest_hashes.get(&rel) {
                Some(cached_h) if cached_h == &current_hash => {}
                _ => {
                    return CacheValidationResult::Invalid(
                        CacheInvalidationReason::ManifestChanged { manifest: rel },
                    );
                }
            }
        }

        // 5. Check Dockerfiles
        if cached_data.dockerfile_hashes.len() != current_dockerfiles.len() {
            return CacheValidationResult::Invalid(
                CacheInvalidationReason::DockerfileCountChanged {
                    cached: cached_data.dockerfile_hashes.len(),
                    current: current_dockerfiles.len(),
                },
            );
        }

        for dockerfile_path in current_dockerfiles {
            let rel = normalize_rel_path(&self.root, dockerfile_path);
            let current_hash = match hash_file_content(dockerfile_path) {
                Ok(h) => h,
                Err(_) => {
                    return CacheValidationResult::Invalid(
                        CacheInvalidationReason::DockerfileChanged { dockerfile: rel },
                    );
                }
            };

            match cached_data.dockerfile_hashes.get(&rel) {
                Some(cached_h) if cached_h == &current_hash => {}
                _ => {
                    return CacheValidationResult::Invalid(
                        CacheInvalidationReason::DockerfileChanged { dockerfile: rel },
                    );
                }
            }
        }

        // 6. Check CI workflows
        if cached_data.ci_workflow_hashes.len() != current_ci_workflows.len() {
            return CacheValidationResult::Invalid(
                CacheInvalidationReason::CiWorkflowCountChanged {
                    cached: cached_data.ci_workflow_hashes.len(),
                    current: current_ci_workflows.len(),
                },
            );
        }

        for workflow_path in current_ci_workflows {
            let rel = normalize_rel_path(&self.root, workflow_path);
            let current_hash = match hash_file_content(workflow_path) {
                Ok(h) => h,
                Err(_) => {
                    return CacheValidationResult::Invalid(
                        CacheInvalidationReason::CiWorkflowChanged { workflow: rel },
                    );
                }
            };

            match cached_data.ci_workflow_hashes.get(&rel) {
                Some(cached_h) if cached_h == &current_hash => {}
                _ => {
                    return CacheValidationResult::Invalid(
                        CacheInvalidationReason::CiWorkflowChanged { workflow: rel },
                    );
                }
            }
        }

        // 7. Categorize source files into unchanged, modified, added, deleted
        let mut changes = ScanChanges::default();
        let mut current_set = HashMap::new();

        for path in current_source_files {
            let rel = normalize_rel_path(&self.root, path);
            current_set.insert(rel.clone(), path.clone());

            let metadata = match fs::metadata(path) {
                Ok(m) => m,
                Err(_) => {
                    changes.modified_files.push(path.clone());
                    continue;
                }
            };

            let file_size = metadata.len();

            if let Some(entry) = cached_data.files.get(&rel) {
                // If file size differs, content has definitely changed.
                // If file size matches, verify content hash to ensure changes are not missed
                // even when size and modification timestamp are preserved (Issue #61).
                if entry.file_size != file_size {
                    changes.modified_files.push(path.clone());
                } else {
                    let content_hash = hash_file_content(path).unwrap_or_default();
                    if entry.content_hash == content_hash {
                        changes.unchanged_files.push(path.clone());
                    } else {
                        changes.modified_files.push(path.clone());
                    }
                }
            } else {
                changes.added_files.push(path.clone());
            }
        }

        // Detect deleted files
        for cached_rel in cached_data.files.keys() {
            if !current_set.contains_key(cached_rel) {
                changes.deleted_files.push(self.root.join(cached_rel));
            }
        }

        CacheValidationResult::Valid {
            cached_data,
            changes,
        }
    }

    /// Convenience method to validate cache against a ProjectContext.
    pub fn validate_project_context(
        &self,
        ctx: &stackvet_core::ProjectContext,
        current_config_hash: &str,
    ) -> CacheValidationResult {
        self.validate(
            &ctx.manifest_files,
            &ctx.source_files,
            &ctx.dockerfiles,
            &ctx.ci_workflows,
            current_config_hash,
        )
    }

    /// Saves updated scan cache atomically using a temporary file.
    pub fn save(&self, data: &ScanCacheData) -> Result<()> {
        if !self.cache_dir.exists() {
            fs::create_dir_all(&self.cache_dir).with_context(|| {
                format!(
                    "Failed to create cache directory '{}'",
                    self.cache_dir.display()
                )
            })?;
        }

        let serialized = serde_json::to_string_pretty(data)
            .context("Failed to serialize scan cache data to JSON")?;

        let tmp_file = self.cache_dir.join(format!("{}.tmp", DEFAULT_CACHE_FILE));
        fs::write(&tmp_file, &serialized).with_context(|| {
            format!(
                "Failed to write temporary cache file '{}'",
                tmp_file.display()
            )
        })?;

        fs::rename(&tmp_file, &self.cache_file).with_context(|| {
            format!(
                "Failed to atomically rename cache file to '{}'",
                self.cache_file.display()
            )
        })?;

        Ok(())
    }

    /// Clears any cached scan data.
    pub fn clear(&self) -> Result<()> {
        if self.cache_file.exists() {
            fs::remove_file(&self.cache_file).with_context(|| {
                format!(
                    "Failed to remove cache file '{}'",
                    self.cache_file.display()
                )
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "stackvet_test_cache_{}_{}",
            name,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_cache_missing_validation() {
        let dir = make_test_dir("missing");
        let manager = IncrementalCacheManager::new(&dir);
        let res = manager.validate(&[], &[], &[], &[], "hash1");
        assert_eq!(
            res,
            CacheValidationResult::Invalid(CacheInvalidationReason::CacheMissing)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_cache_atomic_save_and_load() {
        let dir = make_test_dir("save_load");
        let manager = IncrementalCacheManager::new(&dir);

        let mut data = ScanCacheData::new("conf_hash_1".to_string());
        data.files.insert(
            "app.py".to_string(),
            FileCacheEntry {
                content_hash: "abcd".to_string(),
                file_size: 100,
                mtime: 1000,
                diagnostics: vec![],
            },
        );

        manager.save(&data).unwrap();
        assert!(manager.cache_file_path().exists());

        // Validate with identical config and no manifests/dockerfiles/workflows
        let res = manager.validate(&[], &[], &[], &[], "conf_hash_1");
        match res {
            CacheValidationResult::Valid {
                cached_data,
                changes,
            } => {
                assert_eq!(cached_data.config_hash, "conf_hash_1");
                assert_eq!(changes.deleted_files.len(), 1); // app.py not in current_source_files
            }
            _ => panic!("Expected valid cache"),
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_cache_config_invalidation() {
        let dir = make_test_dir("config_inv");
        let manager = IncrementalCacheManager::new(&dir);

        let data = ScanCacheData::new("conf_hash_1".to_string());
        manager.save(&data).unwrap();

        let res = manager.validate(&[], &[], &[], &[], "conf_hash_2");
        assert_eq!(
            res,
            CacheValidationResult::Invalid(CacheInvalidationReason::ConfigChanged)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_cache_manifest_invalidation() {
        let dir = make_test_dir("manifest_inv");
        let manifest = dir.join("pyproject.toml");
        fs::write(&manifest, "[project]\nname='test'\n").unwrap();

        let manager = IncrementalCacheManager::new(&dir);
        let mut data = ScanCacheData::new("conf1".to_string());
        data.manifest_hashes.insert(
            "pyproject.toml".to_string(),
            hash_file_content(&manifest).unwrap(),
        );
        manager.save(&data).unwrap();

        // Mutate manifest
        fs::write(&manifest, "[project]\nname='test2'\n").unwrap();

        let res = manager.validate(std::slice::from_ref(&manifest), &[], &[], &[], "conf1");
        match res {
            CacheValidationResult::Invalid(CacheInvalidationReason::ManifestChanged {
                manifest: m,
            }) => {
                assert_eq!(m, "pyproject.toml");
            }
            _ => panic!("Expected ManifestChanged invalidation"),
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_cache_dockerfile_invalidation() {
        let dir = make_test_dir("docker_inv");
        let dockerfile = dir.join("Dockerfile");
        fs::write(&dockerfile, "FROM python:latest\n").unwrap();

        let manager = IncrementalCacheManager::new(&dir);
        let mut data = ScanCacheData::new("conf1".to_string());
        data.dockerfile_hashes.insert(
            "Dockerfile".to_string(),
            hash_file_content(&dockerfile).unwrap(),
        );
        manager.save(&data).unwrap();

        // 1. Unchanged Dockerfile -> Valid
        let res_valid = manager.validate(&[], &[], std::slice::from_ref(&dockerfile), &[], "conf1");
        match res_valid {
            CacheValidationResult::Valid { .. } => {}
            _ => panic!("Expected valid cache hit when Dockerfile is unchanged"),
        }

        // 2. Mutate Dockerfile -> Invalid(DockerfileChanged)
        fs::write(&dockerfile, "FROM python:3.11-slim\n").unwrap();
        let res_invalid =
            manager.validate(&[], &[], std::slice::from_ref(&dockerfile), &[], "conf1");
        match res_invalid {
            CacheValidationResult::Invalid(CacheInvalidationReason::DockerfileChanged {
                dockerfile: d,
            }) => {
                assert_eq!(d, "Dockerfile");
            }
            _ => panic!("Expected DockerfileChanged invalidation"),
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_cache_ci_workflow_invalidation() {
        let dir = make_test_dir("ci_inv");
        let workflow_dir = dir.join(".github").join("workflows");
        fs::create_dir_all(&workflow_dir).unwrap();
        let workflow = workflow_dir.join("ci.yml");
        fs::write(&workflow, "name: CI\non: push\n").unwrap();

        let manager = IncrementalCacheManager::new(&dir);
        let mut data = ScanCacheData::new("conf1".to_string());
        data.ci_workflow_hashes.insert(
            ".github/workflows/ci.yml".to_string(),
            hash_file_content(&workflow).unwrap(),
        );
        manager.save(&data).unwrap();

        // 1. Unchanged CI workflow -> Valid
        let res_valid = manager.validate(&[], &[], &[], std::slice::from_ref(&workflow), "conf1");
        match res_valid {
            CacheValidationResult::Valid { .. } => {}
            _ => panic!("Expected valid cache hit when CI workflow is unchanged"),
        }

        // 2. Mutate CI workflow -> Invalid(CiWorkflowChanged)
        fs::write(&workflow, "name: CI\non: pull_request\n").unwrap();
        let res_invalid = manager.validate(&[], &[], &[], std::slice::from_ref(&workflow), "conf1");
        match res_invalid {
            CacheValidationResult::Invalid(CacheInvalidationReason::CiWorkflowChanged {
                workflow: w,
            }) => {
                assert_eq!(w, ".github/workflows/ci.yml");
            }
            _ => panic!("Expected CiWorkflowChanged invalidation"),
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_cache_detects_content_change_when_mtime_and_size_preserved() {
        let dir = make_test_dir("mtime_size_preserved");
        let app_file = dir.join("app.py");
        fs::write(&app_file, "val_a = 100\n").unwrap();

        let initial_meta = fs::metadata(&app_file).unwrap();
        let initial_mtime = initial_meta.modified().unwrap();

        let manager = IncrementalCacheManager::new(&dir);
        let mut data = ScanCacheData::new("conf1".to_string());
        let file_size = initial_meta.len();
        let mtime_nanos = initial_mtime.duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let content_hash = hash_file_content(&app_file).unwrap();

        data.files.insert(
            "app.py".to_string(),
            FileCacheEntry {
                content_hash,
                file_size,
                mtime: mtime_nanos,
                diagnostics: vec![],
            },
        );
        manager.save(&data).unwrap();

        // Mutate app.py keeping exact same byte length
        fs::write(&app_file, "val_b = 200\n").unwrap();
        assert_eq!(fs::metadata(&app_file).unwrap().len(), file_size);

        // Restore original mtime using File::set_modified
        let file = fs::File::options().write(true).open(&app_file).unwrap();
        file.set_modified(initial_mtime).unwrap();
        drop(file);

        // Verify mtime and file_size match
        let restored_meta = fs::metadata(&app_file).unwrap();
        assert_eq!(restored_meta.len(), file_size);
        assert_eq!(
            restored_meta
                .modified()
                .unwrap()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            mtime_nanos
        );

        // Validate: must detect app.py in modified_files despite preserved mtime and size
        let res = manager.validate(&[], std::slice::from_ref(&app_file), &[], &[], "conf1");
        match res {
            CacheValidationResult::Valid { changes, .. } => {
                assert_eq!(changes.modified_files.len(), 1);
                assert_eq!(changes.modified_files[0], app_file);
                assert!(changes.unchanged_files.is_empty());
            }
            _ => panic!("Expected valid cache with modified file"),
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_cache_oversized_invalidation() {
        let dir = make_test_dir("oversized_cache");
        let file_a = dir.join("a.py");
        fs::write(&file_a, "x = 1\n").unwrap();

        let manager = IncrementalCacheManager::new(&dir).with_max_file_size(50);
        let mut data = ScanCacheData::new("conf1".to_string());
        data.files.insert(
            "a.py".to_string(),
            FileCacheEntry {
                content_hash: "dummy".to_string(),
                file_size: 10,
                mtime: 0,
                diagnostics: vec![],
            },
        );
        manager.save(&data).unwrap();

        let val = manager.validate(&[], std::slice::from_ref(&file_a), &[], &[], "conf1");
        match val {
            CacheValidationResult::Invalid(CacheInvalidationReason::CacheOversized {
                size,
                max_size,
            }) => {
                assert_eq!(max_size, 50);
                assert!(size > 50);
            }
            other => panic!("Expected CacheOversized invalidation, got: {:?}", other),
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_cache_u64_max_file_size_does_not_overflow() {
        let dir = make_test_dir("u64_max_file_size");
        let manager = IncrementalCacheManager::new(&dir).with_max_file_size(u64::MAX);

        let data = ScanCacheData::new("conf1".to_string());
        manager.save(&data).unwrap();

        // Validating with max_file_size = u64::MAX must not panic on saturating_add
        let val = manager.validate(&[], &[], &[], &[], "conf1");
        assert!(matches!(val, CacheValidationResult::Valid { .. }));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_normalize_rel_path_handles_dot_roots() {
        assert_eq!(
            normalize_rel_path(Path::new("."), Path::new("./src/app.py")),
            "src/app.py"
        );
        assert_eq!(
            normalize_rel_path(Path::new("."), Path::new("src/./app.py")),
            "src/app.py"
        );
    }
}
