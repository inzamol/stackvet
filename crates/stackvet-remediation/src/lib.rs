use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use stackvet_core::{Diagnostic, FixAction, TextSpan};
use std::fs;
use std::path::{Path, PathBuf};
use toml_edit::{Array, DocumentMut, Item, Value};

pub const ROLLBACK_FILENAME: &str = ".stackvet-rollback.json";
pub const ROLLBACK_DIR: &str = ".stackvet/rollbacks";
const LATEST_ROLLBACK_FILENAME: &str = "latest.json";
const PENDING_ROLLBACK_PREFIX: &str = "pending-";
const LEGACY_PENDING_ROLLBACK_FILENAME: &str = "pending.json";

static REMEDIATION_TX_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[derive(Clone, Copy)]
enum WriteSecurityMode {
    PreserveTarget,
    OwnerOnly,
}

fn sync_dir_durable(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        fs::File::open(dir)
            .with_context(|| format!("Failed to open directory {} for sync", dir.display()))?
            .sync_all()
            .with_context(|| format!("Failed to sync directory {}", dir.display()))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn ensure_dir_with_permissions(dir: &Path, owner_only: bool) -> Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                anyhow::bail!("Refusing symlinked directory target: {}", dir.display());
            }
            if !meta.is_dir() {
                anyhow::bail!("Path exists and is not a directory: {}", dir.display());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)
                .with_context(|| format!("Failed to create directory {}", dir.display()))?;
            let meta = fs::symlink_metadata(dir).with_context(|| {
                format!("Failed to inspect created directory {}", dir.display())
            })?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                anyhow::bail!(
                    "Refusing unsafe created directory target: {}",
                    dir.display()
                );
            }
            if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
                let _ = sync_dir_durable(parent);
            }
        }
        Err(e) => {
            return Err(e)
                .with_context(|| format!("Failed to inspect directory {}", dir.display()));
        }
    }
    #[cfg(unix)]
    if owner_only {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("Failed to restrict permissions on {}", dir.display()))?;
    }
    #[cfg(not(unix))]
    let _ = owner_only;
    Ok(())
}

/// Validates `.stackvet` and `.stackvet/rollbacks` stay strictly non-symlink directories within `project_root`.
fn validate_rollback_dir_within_root(
    project_root: &Path,
    create_if_missing: bool,
) -> Result<Option<PathBuf>> {
    let canon_root = fs::canonicalize(project_root)
        .with_context(|| format!("Failed to resolve project root {}", project_root.display()))?;
    let mut curr = canon_root.clone();

    for comp in Path::new(ROLLBACK_DIR).components() {
        curr.push(comp);
        match fs::symlink_metadata(&curr) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    anyhow::bail!(
                        "Refusing to use symlinked rollback directory component: {}",
                        curr.display()
                    );
                }
                if !meta.is_dir() {
                    anyhow::bail!(
                        "Rollback directory component is not a directory: {}",
                        curr.display()
                    );
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !create_if_missing {
                    return Ok(None);
                }
                match fs::create_dir(&curr) {
                    Ok(()) => {
                        if let Some(parent) = curr.parent() {
                            let _ = sync_dir_durable(parent);
                        }
                    }
                    Err(ce) if ce.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(ce) => {
                        return Err(ce).with_context(|| {
                            format!("Failed to create rollback directory {}", curr.display())
                        });
                    }
                }
                let meta = fs::symlink_metadata(&curr).with_context(|| {
                    format!("Failed to inspect rollback directory {}", curr.display())
                })?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    anyhow::bail!(
                        "Refusing unsafe rollback directory component: {}",
                        curr.display()
                    );
                }
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("Failed to inspect rollback directory {}", curr.display())
                });
            }
        }

        let canon_curr = fs::canonicalize(&curr)
            .with_context(|| format!("Failed to resolve rollback directory {}", curr.display()))?;
        if !canon_curr.starts_with(&canon_root) {
            anyhow::bail!(
                "Refusing rollback directory escaping project root {}: {}",
                canon_root.display(),
                curr.display()
            );
        }
        curr = canon_curr;
    }

    Ok(Some(curr))
}

enum AtomicWriteError {
    BeforeRename(anyhow::Error),
    AfterRenameSync(anyhow::Error),
}

fn atomic_write_file_checked(
    path: &Path,
    content: &str,
    mode: WriteSecurityMode,
) -> std::result::Result<(), AtomicWriteError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_dir_with_permissions(parent, matches!(mode, WriteSecurityMode::OwnerOnly))
        .map_err(AtomicWriteError::BeforeRename)?;

    #[cfg(unix)]
    let preserved_perms = if matches!(mode, WriteSecurityMode::PreserveTarget) {
        fs::metadata(path).ok().map(|m| m.permissions())
    } else {
        None
    };

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy())
        .unwrap_or_else(|| std::borrow::Cow::Borrowed("file"));
    let tmp_path = parent.join(format!(
        ".{}.tmp.{}.{}",
        file_name,
        std::process::id(),
        nanos
    ));

    let write_and_rename = (|| -> Result<()> {
        use std::io::Write;
        let mut f = fs::File::create(&tmp_path)
            .with_context(|| format!("Failed to create temporary file {}", tmp_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            match (&mode, &preserved_perms) {
                (WriteSecurityMode::OwnerOnly, _) => {
                    f.set_permissions(fs::Permissions::from_mode(0o600))?;
                }
                (WriteSecurityMode::PreserveTarget, Some(perms)) => {
                    f.set_permissions(perms.clone())?;
                }
                _ => {}
            }
        }
        f.write_all(content.as_bytes())
            .with_context(|| format!("Failed to write temporary file {}", tmp_path.display()))?;
        f.sync_all()
            .with_context(|| format!("Failed to sync temporary file {}", tmp_path.display()))?;
        drop(f);
        fs::rename(&tmp_path, path).with_context(|| {
            format!(
                "Failed to rename {} to {}",
                tmp_path.display(),
                path.display()
            )
        })?;
        Ok(())
    })();

    if let Err(err) = write_and_rename {
        let _ = fs::remove_file(&tmp_path);
        return Err(AtomicWriteError::BeforeRename(err));
    }

    if let Err(err) = sync_dir_durable(parent) {
        return Err(AtomicWriteError::AfterRenameSync(err));
    }

    Ok(())
}

/// Atomically writes `content` to `path` by writing to a temporary sibling file and renaming.
/// Preserves existing target permissions (or restricts rollback artifacts to owner-only on Unix).
fn atomic_write_file(path: &Path, content: &str, mode: WriteSecurityMode) -> Result<()> {
    atomic_write_file_checked(path, content, mode).map_err(|e| match e {
        AtomicWriteError::BeforeRename(err) | AtomicWriteError::AfterRenameSync(err) => err,
    })
}

/// Extracts the raw package name from a Python PEP 508 requirement specifier
pub fn extract_python_package_name(req: &str) -> &str {
    let trimmed = req.trim();
    let end = trimmed
        .find(|c: char| !c.is_alphanumeric() && c != '_' && c != '-' && c != '.')
        .unwrap_or(trimmed.len());
    &trimmed[..end]
}

/// Normalizes Python package names according to PEP 503 (lowercase, `[-_.]+` collapsed to `-`).
pub fn normalize_python_package_name(name: &str) -> String {
    stackvet_core::normalize_python_package_name(name)
}

/// Injects dependency into pyproject.toml without altering existing formatting or comments
pub fn add_dependency_to_pyproject(content: &str, package: &str, version: &str) -> Result<String> {
    let mut doc: DocumentMut = content
        .parse()
        .context("Failed to parse pyproject.toml for editing: invalid TOML syntax")?;

    let norm_pkg = normalize_python_package_name(package);

    let spec = if version.is_empty() {
        package.to_string()
    } else if version.starts_with('>')
        || version.starts_with('=')
        || version.starts_with('~')
        || version.starts_with('<')
        || version.starts_with('^')
        || version.starts_with('!')
    {
        format!("{}{}", package, version)
    } else {
        format!("{}>={}", package, version)
    };

    let has_project_table = doc.get("project").and_then(Item::as_table).is_some();
    let has_project_deps = doc
        .get("project")
        .and_then(Item::as_table)
        .and_then(|p| p.get("dependencies"))
        .is_some();
    let has_poetry_table = doc
        .get("tool")
        .and_then(Item::as_table)
        .and_then(|t| t.get("poetry"))
        .and_then(Item::as_table)
        .is_some();
    let has_poetry_deps = doc
        .get("tool")
        .and_then(Item::as_table)
        .and_then(|t| t.get("poetry"))
        .and_then(Item::as_table)
        .and_then(|p| p.get("dependencies"))
        .is_some();
    let is_poetry_backend = doc
        .get("build-system")
        .and_then(Item::as_table)
        .and_then(|bs| bs.get("build-backend"))
        .and_then(Item::as_str)
        .is_some_and(|b| b.to_ascii_lowercase().contains("poetry"));

    let target_project = has_project_deps
        || (has_project_table && (!has_poetry_table || (!has_poetry_deps && !is_poetry_backend)));

    if target_project {
        let already_in_project = doc
            .get("project")
            .and_then(Item::as_table)
            .and_then(|p| p.get("dependencies"))
            .and_then(Item::as_array)
            .is_some_and(|deps| {
                deps.iter().any(|v| {
                    v.as_str().is_some_and(|s| {
                        normalize_python_package_name(extract_python_package_name(s)) == norm_pkg
                    })
                })
            });
        if already_in_project {
            return Ok(content.to_string());
        }
        let project = doc
            .get_mut("project")
            .and_then(Item::as_table_mut)
            .expect("project table checked");
        if let Some(deps_item) = project.get_mut("dependencies") {
            if let Some(deps) = deps_item.as_array_mut() {
                let mut val = Value::from(spec.clone());
                // Inherit indentation and newline formatting from existing array items
                if let Some(first) = deps.iter().next() {
                    if let Some(s) = first.decor().prefix().and_then(|p| p.as_str()) {
                        if s.contains('\n') {
                            val.decor_mut().set_prefix(s);
                        }
                    }
                }
                deps.push_formatted(val);
            } else {
                anyhow::bail!(
                    "Failed to edit pyproject.toml: 'dependencies' in [project] is not an array"
                );
            }
        } else {
            let mut arr = Array::new();
            arr.push(spec);
            project.insert("dependencies", Item::Value(Value::Array(arr)));
        }
    } else if has_poetry_table {
        let already_in_poetry = doc
            .get("tool")
            .and_then(Item::as_table)
            .and_then(|t| t.get("poetry"))
            .and_then(Item::as_table)
            .and_then(|p| p.get("dependencies"))
            .and_then(Item::as_table)
            .is_some_and(|deps| {
                deps.iter()
                    .any(|(k, _)| normalize_python_package_name(k) == norm_pkg)
            });
        if already_in_poetry {
            return Ok(content.to_string());
        }
        let poetry = doc
            .get_mut("tool")
            .and_then(Item::as_table_mut)
            .and_then(|t| t.get_mut("poetry"))
            .and_then(Item::as_table_mut)
            .expect("poetry table checked");
        if let Some(deps_item) = poetry.get_mut("dependencies") {
            if let Some(deps) = deps_item.as_table_mut() {
                let ver_spec = if version.is_empty() { "*" } else { version };
                deps.insert(package, Item::Value(Value::from(ver_spec)));
            } else {
                anyhow::bail!(
                    "Failed to edit pyproject.toml: 'dependencies' in [tool.poetry] is not a table"
                );
            }
        } else {
            let mut deps_table = toml_edit::Table::new();
            let ver_spec = if version.is_empty() { "*" } else { version };
            deps_table.insert(package, Item::Value(Value::from(ver_spec)));
            poetry.insert("dependencies", Item::Table(deps_table));
        }
    } else {
        let mut project = toml_edit::Table::new();
        let mut arr = Array::new();
        arr.push(spec);
        project.insert("dependencies", Item::Value(Value::Array(arr)));
        doc.insert("project", Item::Table(project));
    }

    let modified = doc.to_string();
    let _verify: DocumentMut = modified
        .parse()
        .context("Auto-fix resulted in invalid TOML syntax; changes reverted")?;
    Ok(modified)
}

/// Scans a JSON string literal starting at the opening `"`, returning the byte index right after closing `"`.
fn scan_json_string(bytes: &[u8], start_quote: usize) -> Option<usize> {
    if bytes.get(start_quote) != Some(&b'"') {
        return None;
    }
    let mut i = start_quote + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

/// Skips ASCII whitespace starting from `idx`.
fn skip_ws(bytes: &[u8], mut idx: usize) -> usize {
    while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
        idx += 1;
    }
    idx
}

/// Finds the byte bounds `(open_brace, close_brace)` of the root JSON object.
fn find_json_root_bounds(content: &str) -> Option<(usize, usize)> {
    let bytes = content.as_bytes();
    let open = skip_ws(bytes, 0);
    if bytes.get(open) != Some(&b'{') {
        return None;
    }
    let close = bytes.iter().rposition(|&b| !b.is_ascii_whitespace())?;
    if bytes.get(close) == Some(&b'}') && close > open {
        Some((open, close))
    } else {
        None
    }
}

/// Scans end of any JSON value starting at `start`.
fn scan_json_value_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut idx = skip_ws(bytes, start);
    if idx >= bytes.len() {
        return None;
    }
    match bytes[idx] {
        b'"' => scan_json_string(bytes, idx),
        b'{' | b'[' => {
            let mut depth = 0usize;
            while idx < bytes.len() {
                match bytes[idx] {
                    b'"' => idx = scan_json_string(bytes, idx)?,
                    b'{' | b'[' => {
                        depth += 1;
                        idx += 1;
                    }
                    b'}' | b']' => {
                        depth -= 1;
                        idx += 1;
                        if depth == 0 {
                            return Some(idx);
                        }
                    }
                    _ => idx += 1,
                }
            }
            None
        }
        _ => {
            while idx < bytes.len() && !matches!(bytes[idx], b',' | b'}' | b']') {
                idx += 1;
            }
            Some(content_trim_end_ws(bytes, idx))
        }
    }
}

fn content_trim_end_ws(bytes: &[u8], mut end: usize) -> usize {
    while end > 0 && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    end
}

struct JsonObjectEntry {
    key: String,
    key_start: usize,
    value_start: usize,
    value_end: usize,
}

/// Lists direct key/value entries inside a JSON `{ ... }` object slice bounded by `open_brace..close_brace`.
fn parse_json_object_entries(
    content: &str,
    open_brace: usize,
    close_brace: usize,
) -> Option<Vec<JsonObjectEntry>> {
    let bytes = content.as_bytes();
    let mut entries = Vec::new();
    let mut idx = skip_ws(bytes, open_brace + 1);

    while idx < close_brace {
        if bytes[idx] == b',' {
            idx = skip_ws(bytes, idx + 1);
            continue;
        }
        if bytes[idx] != b'"' {
            break;
        }
        let key_start = idx;
        let key_end = scan_json_string(bytes, key_start)?;
        let key: String = serde_json::from_str(&content[key_start..key_end]).ok()?;
        let colon = skip_ws(bytes, key_end);
        if bytes.get(colon) != Some(&b':') {
            return None;
        }
        let value_start = skip_ws(bytes, colon + 1);
        let value_end = scan_json_value_end(bytes, value_start)?;
        entries.push(JsonObjectEntry {
            key,
            key_start,
            value_start,
            value_end,
        });
        idx = skip_ws(bytes, value_end);
        if idx < close_brace && bytes[idx] == b',' {
            idx = skip_ws(bytes, idx + 1);
        }
    }
    Some(entries)
}

fn detect_indent_unit(content: &str) -> &str {
    for line in content.lines() {
        let indent_len = line.len() - line.trim_start_matches([' ', '\t']).len();
        if indent_len > 0 && !line.trim().is_empty() {
            return &line[..indent_len];
        }
    }
    "  "
}

fn line_indent_at(content: &str, byte_idx: usize) -> &str {
    let line_start = content[..byte_idx].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let rest = &content[line_start..byte_idx];
    let len = rest.len() - rest.trim_start_matches([' ', '\t']).len();
    &rest[..len]
}

/// Inserts a dependency `"package": "ver_spec"` into `content` without reformatting untouched JSON.
fn insert_package_json_dep_surgical(
    content: &str,
    package: &str,
    ver_spec: &str,
) -> Result<Option<String>> {
    let Some((root_open, root_close)) = find_json_root_bounds(content) else {
        return Ok(None);
    };
    let Some(root_entries) = parse_json_object_entries(content, root_open, root_close) else {
        return Ok(None);
    };

    let root_indent = detect_indent_unit(content);
    let eol = if content.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let key_json = serde_json::to_string(package)?;
    let val_json = serde_json::to_string(ver_spec)?;
    let prop_kv = format!("{}: {}", key_json, val_json);

    if let Some(deps_entry) = root_entries.iter().find(|e| e.key == "dependencies") {
        let bytes = content.as_bytes();
        if bytes.get(deps_entry.value_start) != Some(&b'{')
            || bytes.get(deps_entry.value_end.saturating_sub(1)) != Some(&b'}')
        {
            return Ok(None);
        }
        let open_b = deps_entry.value_start;
        let close_b = deps_entry.value_end - 1;
        let Some(dep_entries) = parse_json_object_entries(content, open_b, close_b) else {
            return Ok(None);
        };
        let parent_indent = line_indent_at(content, deps_entry.key_start);

        if dep_entries.is_empty() {
            let child_indent = format!("{}{}", parent_indent, root_indent);
            let inner = &content[open_b + 1..close_b];
            let replacement = if inner.contains('\n') || content.contains('\n') {
                format!("{{{eol}{child_indent}{prop_kv}{eol}{parent_indent}}}")
            } else {
                format!("{{ {} }}", prop_kv)
            };
            let mut out = String::with_capacity(content.len() + replacement.len());
            out.push_str(&content[..open_b]);
            out.push_str(&replacement);
            out.push_str(&content[close_b + 1..]);
            return Ok(Some(out));
        }

        let last = dep_entries.last().unwrap();
        let child_indent = line_indent_at(content, last.key_start);
        let is_multiline = content[open_b..=close_b].contains('\n');
        let insertion = if is_multiline {
            format!(",{eol}{child_indent}{prop_kv}")
        } else {
            format!(", {}", prop_kv)
        };
        let mut out = String::with_capacity(content.len() + insertion.len());
        out.push_str(&content[..last.value_end]);
        out.push_str(&insertion);
        out.push_str(&content[last.value_end..]);
        return Ok(Some(out));
    }

    // No "dependencies" object yet: insert before closing `}` of root object.
    let child_indent = format!("{}{}", root_indent, root_indent);
    let block = if content.contains('\n') {
        format!("\"dependencies\": {{{eol}{child_indent}{prop_kv}{eol}{root_indent}}}")
    } else {
        format!("\"dependencies\": {{ {} }}", prop_kv)
    };

    if root_entries.is_empty() {
        let replacement = if content.contains('\n') {
            format!("{{{eol}{root_indent}{block}{eol}}}")
        } else {
            format!("{{ {} }}", block)
        };
        let mut out = String::with_capacity(content.len() + replacement.len());
        out.push_str(&content[..root_open]);
        out.push_str(&replacement);
        out.push_str(&content[root_close + 1..]);
        return Ok(Some(out));
    }

    let last = root_entries.last().unwrap();
    let insertion = if content.contains('\n') {
        format!(",{eol}{root_indent}{block}")
    } else {
        format!(", {}", block)
    };
    let mut out = String::with_capacity(content.len() + insertion.len());
    out.push_str(&content[..last.value_end]);
    out.push_str(&insertion);
    out.push_str(&content[last.value_end..]);
    Ok(Some(out))
}

/// Removes `package` from a named `"dependencies"` or `"devDependencies"` object without altering untouched formatting.
fn remove_package_json_dep_surgical(content: &str, section: &str, package: &str) -> Option<String> {
    let (root_open, root_close) = find_json_root_bounds(content)?;
    let root_entries = parse_json_object_entries(content, root_open, root_close)?;
    let section_entry = root_entries.iter().find(|e| e.key == section)?;
    let bytes = content.as_bytes();
    if bytes.get(section_entry.value_start) != Some(&b'{')
        || bytes.get(section_entry.value_end.saturating_sub(1)) != Some(&b'}')
    {
        return None;
    }
    let open_b = section_entry.value_start;
    let close_b = section_entry.value_end - 1;
    let entries = parse_json_object_entries(content, open_b, close_b)?;
    let idx = entries.iter().position(|e| e.key == package)?;

    let (del_start, del_end) = if entries.len() == 1 {
        // Leave empty `{}` cleanly
        (open_b + 1, close_b)
    } else if idx + 1 < entries.len() {
        // Not the last entry: delete from start of this entry up to start of next entry
        let line_start = content[..entries[idx].key_start]
            .rfind('\n')
            .map(|p| p + 1)
            .unwrap_or(entries[idx].key_start);
        let next_line_start = content[..entries[idx + 1].key_start]
            .rfind('\n')
            .map(|p| p + 1)
            .unwrap_or(entries[idx + 1].key_start);
        if line_start < entries[idx].key_start
            && content[line_start..entries[idx].key_start]
                .chars()
                .all(|c| c == ' ' || c == '\t')
            && next_line_start > entries[idx].value_end
            && content[next_line_start..entries[idx + 1].key_start]
                .chars()
                .all(|c| c == ' ' || c == '\t')
        {
            (line_start, next_line_start)
        } else {
            (entries[idx].key_start, entries[idx + 1].key_start)
        }
    } else {
        // Last entry: remove preceding comma through end of this entry
        let prev = &entries[idx - 1];
        let comma_pos = content[prev.value_end..entries[idx].key_start]
            .find(',')
            .map(|rel| prev.value_end + rel)
            .unwrap_or(prev.value_end);
        (comma_pos, entries[idx].value_end)
    };

    let mut out = String::with_capacity(content.len());
    out.push_str(&content[..del_start]);
    out.push_str(&content[del_end..]);
    Some(out)
}

/// Adds dependency to package.json dependencies object safely, preserving formatting and key order
pub fn add_dependency_to_package_json(
    content: &str,
    package: &str,
    version: &str,
) -> Result<String> {
    let mut val: serde_json::Value = serde_json::from_str(content)
        .context("Failed to parse package.json: invalid JSON syntax")?;

    let obj = val
        .as_object_mut()
        .context("package.json root must be a JSON object")?;

    let ver_spec = if version.is_empty() {
        "latest"
    } else {
        version
    };

    // Check if already in dependencies or devDependencies
    let in_deps = obj
        .get("dependencies")
        .and_then(|d| d.as_object())
        .is_some_and(|deps| deps.contains_key(package));
    let in_dev = obj
        .get("devDependencies")
        .and_then(|d| d.as_object())
        .is_some_and(|deps| deps.contains_key(package));

    if in_deps || in_dev {
        return Ok(content.to_string());
    }

    if let Some(deps_val) = obj.get("dependencies") {
        if !deps_val.is_object() {
            anyhow::bail!("'dependencies' in package.json is not an object");
        }
    }

    let surgical = insert_package_json_dep_surgical(content, package, ver_spec)?;

    let deps = obj
        .entry("dependencies")
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));

    if let Some(deps_map) = deps.as_object_mut() {
        deps_map.insert(
            package.to_string(),
            serde_json::Value::String(ver_spec.to_string()),
        );
    }

    if let Some(edited) = surgical {
        if serde_json::from_str::<serde_json::Value>(&edited)
            .ok()
            .as_ref()
            == Some(&val)
        {
            return Ok(edited);
        }
    }

    let mut out = serde_json::to_string_pretty(&val)?;
    if content.ends_with('\n') && !out.ends_with('\n') {
        out.push('\n');
    }

    let _verify: serde_json::Value = serde_json::from_str(&out)
        .context("Auto-fix resulted in invalid JSON; changes reverted")?;
    Ok(out)
}

/// Appends dependency to requirements.txt idempotently while preserving comments and structure
pub fn add_dependency_to_requirements_txt(
    content: &str,
    package: &str,
    version: &str,
) -> Result<String> {
    let norm_pkg = normalize_python_package_name(package);

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let decl = extract_python_package_name(trimmed);
        if normalize_python_package_name(decl) == norm_pkg {
            return Ok(content.to_string());
        }
    }

    let spec = if version.is_empty() {
        package.to_string()
    } else if version.starts_with('>')
        || version.starts_with('=')
        || version.starts_with('~')
        || version.starts_with('<')
        || version.starts_with('^')
        || version.starts_with('!')
    {
        format!("{}{}", package, version)
    } else {
        format!("{}>={}", package, version)
    };

    let mut out = content.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&spec);
    out.push('\n');
    Ok(out)
}

/// Removes dependency from pyproject.toml without altering formatting or unrelated comments
pub fn remove_dependency_from_pyproject(content: &str, package: &str) -> Result<String> {
    let mut doc: DocumentMut = content
        .parse()
        .context("Failed to parse pyproject.toml for editing: invalid TOML syntax")?;

    let norm_pkg = normalize_python_package_name(package);

    if let Some(project) = doc.get_mut("project").and_then(Item::as_table_mut) {
        if let Some(deps_item) = project.get_mut("dependencies") {
            if let Some(deps) = deps_item.as_array_mut() {
                let mut idx_to_remove = None;
                for (idx, v) in deps.iter().enumerate() {
                    if let Some(s) = v.as_str() {
                        let pkg_name = extract_python_package_name(s);
                        if normalize_python_package_name(pkg_name) == norm_pkg {
                            idx_to_remove = Some(idx);
                            break;
                        }
                    }
                }
                if let Some(idx) = idx_to_remove {
                    deps.remove(idx);
                    return Ok(doc.to_string());
                }
            }
        }
    }

    if let Some(tool) = doc.get_mut("tool").and_then(Item::as_table_mut) {
        if let Some(poetry) = tool.get_mut("poetry").and_then(Item::as_table_mut) {
            if let Some(deps) = poetry.get_mut("dependencies").and_then(Item::as_table_mut) {
                let to_remove: Vec<String> = deps
                    .iter()
                    .filter(|(k, _)| normalize_python_package_name(k) == norm_pkg)
                    .map(|(k, _)| k.to_string())
                    .collect();
                if !to_remove.is_empty() {
                    for k in to_remove {
                        deps.remove(&k);
                    }
                    return Ok(doc.to_string());
                }
            }
        }
    }

    Ok(content.to_string())
}

/// Removes dependency from package.json while preserving indentation, key order, and ending newline
pub fn remove_dependency_from_package_json(content: &str, package: &str) -> Result<String> {
    let mut val: serde_json::Value =
        serde_json::from_str(content).context("Failed to parse package.json for editing")?;

    let in_deps = val
        .get("dependencies")
        .and_then(|d| d.as_object())
        .is_some_and(|d| d.contains_key(package));
    let in_dev = val
        .get("devDependencies")
        .and_then(|d| d.as_object())
        .is_some_and(|d| d.contains_key(package));

    if !in_deps && !in_dev {
        return Ok(content.to_string());
    }

    let mut current = content.to_string();
    let mut surgical_ok = true;
    if in_deps {
        if let Some(updated) = remove_package_json_dep_surgical(&current, "dependencies", package) {
            current = updated;
        } else {
            surgical_ok = false;
        }
    }
    if in_dev && surgical_ok {
        if let Some(updated) =
            remove_package_json_dep_surgical(&current, "devDependencies", package)
        {
            current = updated;
        } else {
            surgical_ok = false;
        }
    }

    let mut removed = false;
    if let Some(deps) = val.get_mut("dependencies").and_then(|d| d.as_object_mut()) {
        if deps.remove(package).is_some() {
            removed = true;
        }
    }
    if let Some(dev_deps) = val
        .get_mut("devDependencies")
        .and_then(|d| d.as_object_mut())
    {
        if dev_deps.remove(package).is_some() {
            removed = true;
        }
    }

    if surgical_ok
        && serde_json::from_str::<serde_json::Value>(&current)
            .ok()
            .as_ref()
            == Some(&val)
    {
        return Ok(current);
    }

    if removed {
        let mut buf = Vec::new();
        let formatter = serde_json::ser::PrettyFormatter::with_indent(b"  ");
        let mut ser = serde_json::Serializer::with_formatter(&mut buf, formatter);
        val.serialize(&mut ser)?;
        let mut res = String::from_utf8(buf)?;
        if content.ends_with('\n') && !res.ends_with('\n') {
            res.push('\n');
        }
        return Ok(res);
    }

    Ok(content.to_string())
}

/// Removes dependency from requirements.txt while preserving surrounding comments
pub fn remove_dependency_from_requirements_txt(content: &str, package: &str) -> String {
    let norm_target = normalize_python_package_name(package);
    let mut lines = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.is_empty() {
            lines.push(line.to_string());
            continue;
        }
        let pkg_name = extract_python_package_name(trimmed);
        if normalize_python_package_name(pkg_name) == norm_target {
            continue;
        }
        lines.push(line.to_string());
    }
    let mut res = lines.join("\n");
    if content.ends_with('\n') && !res.ends_with('\n') {
        res.push('\n');
    }
    res
}

/// Verification result comparing pre-fix and post-fix diagnostics
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixVerificationResult {
    pub resolved_diagnostics: Vec<Diagnostic>,
    pub unresolved_diagnostics: Vec<Diagnostic>,
    pub new_regressions: Vec<Diagnostic>,
    pub is_clean: bool,
}

impl FixVerificationResult {
    /// Compares pre-fix diagnostics and post-fix diagnostics to determine resolved issues and regressions
    pub fn verify(
        pre_diagnostics: &[Diagnostic],
        post_diagnostics: &[Diagnostic],
        targeted_fixes: &[FixAction],
    ) -> Self {
        let diag_fingerprint = |d: &Diagnostic| -> String {
            let path = d.location.file_path.to_string_lossy().replace('\\', "/");
            let line = d.location.span.as_ref().map(|s| s.start_line).unwrap_or(0);
            format!("{}:{}:{}:{}", d.rule_id.as_str(), path, line, d.message)
        };

        // Diagnostics that had automated fixes targeted
        let targeted_pre: Vec<&Diagnostic> = pre_diagnostics
            .iter()
            .filter(|d| {
                if targeted_fixes.is_empty() {
                    d.fix.is_some()
                } else if let Some(dfix) = &d.fix {
                    targeted_fixes.iter().any(|tf| {
                        tf.file_path == dfix.file_path
                            && (tf.description == dfix.description
                                || tf.replacement == dfix.replacement)
                    }) || targeted_fixes
                        .iter()
                        .any(|tf| tf.description == dfix.description)
                } else {
                    false
                }
            })
            .collect();

        let post_fingerprints: std::collections::HashSet<String> =
            post_diagnostics.iter().map(diag_fingerprint).collect();
        let pre_fingerprints: std::collections::HashSet<String> =
            pre_diagnostics.iter().map(diag_fingerprint).collect();

        let mut resolved = Vec::new();
        let mut unresolved = Vec::new();

        for d in targeted_pre {
            let fp = diag_fingerprint(d);
            if post_fingerprints.contains(&fp) {
                unresolved.push(d.clone());
            } else {
                resolved.push(d.clone());
            }
        }

        let mut regressions = Vec::new();
        for d in post_diagnostics {
            let fp = diag_fingerprint(d);
            if !pre_fingerprints.contains(&fp) {
                regressions.push(d.clone());
            }
        }

        let is_clean = regressions.is_empty() && unresolved.is_empty();

        Self {
            resolved_diagnostics: resolved,
            unresolved_diagnostics: unresolved,
            new_regressions: regressions,
            is_clean,
        }
    }
}

fn char_col_to_byte_offset(line: &str, col_1_based: usize) -> usize {
    let target_char = col_1_based.saturating_sub(1);
    line.char_indices()
        .nth(target_char)
        .map(|(byte_idx, _)| byte_idx)
        .unwrap_or(line.len())
}

/// Applies a surgical span replacement to a text document.
/// Lines and columns in `TextSpan` are 1-based, with columns counting Unicode characters.
pub fn apply_span_replacement(content: &str, span: &TextSpan, replacement: &str) -> Result<String> {
    if span.start_line == 0 || span.end_line < span.start_line {
        anyhow::bail!(
            "Invalid text span: lines {}-{}",
            span.start_line,
            span.end_line
        );
    }

    let mut byte_offset = 0;
    let mut span_start_byte = None;
    let mut span_end_byte = None;

    for (idx, line) in content.split_inclusive('\n').enumerate() {
        let line_num = idx + 1;
        if line_num == span.start_line {
            let col = char_col_to_byte_offset(line, span.start_col);
            span_start_byte = Some(byte_offset + col);
        }
        if line_num == span.end_line {
            let col = char_col_to_byte_offset(line, span.end_col);
            span_end_byte = Some(byte_offset + col);
        }
        byte_offset += line.len();
    }

    if span_start_byte.is_none() {
        anyhow::bail!("Span start line {} exceeds file length", span.start_line);
    }

    let start = span_start_byte.unwrap();
    let end = span_end_byte.unwrap_or(byte_offset).max(start);

    if start > content.len() || end > content.len() {
        anyhow::bail!("Span byte offset exceeds content bounds");
    }

    let mut result = String::with_capacity(content.len() + replacement.len());
    result.push_str(&content[..start]);
    result.push_str(replacement);
    result.push_str(&content[end..]);
    Ok(result)
}

/// Computes the updated content for a single fix without modifying disk
pub fn compute_file_fix(content: &str, fix: &FixAction) -> Result<String> {
    let file_name = fix
        .file_path
        .file_name()
        .map(|s| s.to_string_lossy())
        .unwrap_or_default();

    let is_remove = fix.description.to_lowercase().starts_with("remove ");

    if is_remove {
        if file_name == "pyproject.toml" {
            remove_dependency_from_pyproject(content, &fix.replacement)
        } else if file_name == "package.json" {
            remove_dependency_from_package_json(content, &fix.replacement)
        } else if file_name == "requirements.txt" {
            Ok(remove_dependency_from_requirements_txt(
                content,
                &fix.replacement,
            ))
        } else if let Some(span) = &fix.span {
            apply_span_replacement(content, span, "")
        } else {
            Ok(content.to_string())
        }
    } else if file_name == "pyproject.toml" {
        add_dependency_to_pyproject(content, &fix.replacement, "")
    } else if file_name == "package.json" {
        add_dependency_to_package_json(content, &fix.replacement, "*")
    } else if file_name == "requirements.txt" {
        add_dependency_to_requirements_txt(content, &fix.replacement, "")
    } else if let Some(span) = &fix.span {
        apply_span_replacement(content, span, &fix.replacement)
    } else {
        Ok(content.to_string())
    }
}

/// Generates a unified diff comparing original content to modified content
pub fn generate_unified_diff(path: &Path, original: &str, modified: &str) -> String {
    if original == modified {
        return String::new();
    }

    let orig_lines: Vec<&str> = original.lines().collect();
    let mod_lines: Vec<&str> = modified.lines().collect();

    let path_str = path.display().to_string();
    let mut out = format!("--- a/{}\n+++ b/{}\n", path_str, path_str);

    let mut prefix = 0;
    while prefix < orig_lines.len()
        && prefix < mod_lines.len()
        && orig_lines[prefix] == mod_lines[prefix]
    {
        prefix += 1;
    }

    let mut orig_suffix = orig_lines.len();
    let mut mod_suffix = mod_lines.len();
    while orig_suffix > prefix
        && mod_suffix > prefix
        && orig_lines[orig_suffix - 1] == mod_lines[mod_suffix - 1]
    {
        orig_suffix -= 1;
        mod_suffix -= 1;
    }

    let ctx_before = prefix.saturating_sub(2);
    let ctx_after_orig = (orig_suffix + 2).min(orig_lines.len());
    let ctx_after_mod = (mod_suffix + 2).min(mod_lines.len());

    let orig_count = ctx_after_orig - ctx_before;
    let mod_count = ctx_after_mod - ctx_before;

    out.push_str(&format!(
        "@@ -{},{} +{},{} @@\n",
        ctx_before + 1,
        orig_count,
        ctx_before + 1,
        mod_count
    ));

    for line in &orig_lines[ctx_before..prefix] {
        out.push_str(&format!(" {}\n", line));
    }
    for line in &orig_lines[prefix..orig_suffix] {
        out.push_str(&format!("-{}\n", line));
    }
    for line in &mod_lines[prefix..mod_suffix] {
        out.push_str(&format!("+{}\n", line));
    }
    for line in &orig_lines[orig_suffix..ctx_after_orig] {
        out.push_str(&format!(" {}\n", line));
    }

    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixPreview {
    pub file_path: PathBuf,
    pub description: String,
    pub original_content: String,
    pub modified_content: String,
    pub diff: String,
    pub has_changes: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileBackup {
    pub path: PathBuf,
    pub original_content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_content: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackSnapshot {
    pub timestamp: u64,
    pub backups: Vec<FileBackup>,
    pub descriptions: Vec<String>,
    #[serde(default)]
    pub pre_diagnostics: Vec<Diagnostic>,
    #[serde(default)]
    pub fixes: Vec<FixAction>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RemediationReport {
    pub applied_count: usize,
    pub modified_files: Vec<PathBuf>,
    pub previews: Vec<FixPreview>,
}

pub struct RemediationEngine;

impl Default for RemediationEngine {
    fn default() -> Self {
        Self::new()
    }
}

fn is_manifest_file(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|s| s.to_str()),
        Some("pyproject.toml" | "package.json" | "requirements.txt")
    )
}

fn spans_overlap(a: &TextSpan, b: &TextSpan) -> bool {
    let a_end_before_b =
        a.end_line < b.start_line || (a.end_line == b.start_line && a.end_col <= b.start_col);
    let b_end_before_a =
        b.end_line < a.start_line || (b.end_line == a.start_line && b.end_col <= a.start_col);
    !(a_end_before_b || b_end_before_a)
}

fn validate_regular_non_symlink_target(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("Target file does not exist: {}", path.display()))?;
    if meta.file_type().is_symlink() {
        anyhow::bail!(
            "Refusing to modify symlink target safely: {}",
            path.display()
        );
    }
    if !meta.is_file() {
        anyhow::bail!("Target is not a regular file: {}", path.display());
    }
    Ok(())
}

/// Stages cumulative in-memory edits per canonical file path, applying span-based fixes in
/// bottom-to-top document order so multiple fixes in one file do not shift earlier offsets.
fn stage_fixes(
    fixes: &[FixAction],
) -> Result<std::collections::HashMap<PathBuf, (String, String)>> {
    let mut per_file: std::collections::HashMap<PathBuf, (PathBuf, Vec<&FixAction>)> =
        std::collections::HashMap::new();
    for fix in fixes {
        let path = &fix.file_path;
        validate_regular_non_symlink_target(path)?;
        let canon = fs::canonicalize(path).unwrap_or_else(|_| path.clone());
        let entry = per_file
            .entry(canon)
            .or_insert_with(|| (path.clone(), Vec::new()));
        entry.1.push(fix);
    }

    let mut staged: std::collections::HashMap<PathBuf, (String, String)> =
        std::collections::HashMap::new();

    for (_canon, (path, file_fixes)) in per_file {
        let orig = fs::read_to_string(&path)
            .with_context(|| format!("Failed to read {}", path.display()))?;
        let mut current = orig.clone();

        let (mut span_fixes, other_fixes): (Vec<&FixAction>, Vec<&FixAction>) = file_fixes
            .into_iter()
            .partition(|f| !is_manifest_file(&f.file_path) && f.span.is_some());

        // Apply bottom-to-top so earlier offsets stay valid across multi-line edits.
        span_fixes.sort_by(|a, b| {
            let sa = a.span.as_ref().unwrap();
            let sb = b.span.as_ref().unwrap();
            sb.start_line
                .cmp(&sa.start_line)
                .then_with(|| sb.start_col.cmp(&sa.start_col))
                .then_with(|| sb.end_line.cmp(&sa.end_line))
                .then_with(|| sb.end_col.cmp(&sa.end_col))
        });

        for pair in span_fixes.windows(2) {
            let s1 = pair[0].span.as_ref().unwrap();
            let s2 = pair[1].span.as_ref().unwrap();
            if spans_overlap(s1, s2) {
                anyhow::bail!(
                    "Overlapping remediation spans in {} at lines {}-{} and {}-{}",
                    path.display(),
                    s2.start_line,
                    s2.end_line,
                    s1.start_line,
                    s1.end_line
                );
            }
        }

        for fix in span_fixes.into_iter().chain(other_fixes) {
            current = compute_file_fix(&current, fix)
                .with_context(|| format!("Failed to compute fix for {}", path.display()))?;
        }

        staged.insert(path, (orig, current));
    }

    Ok(staged)
}

enum RestoreTargetStatus {
    Present(PathBuf),
    Missing(PathBuf),
}

fn validate_restore_target_with_missing(
    target: &Path,
    project_root: &Path,
    allow_missing: bool,
) -> Result<RestoreTargetStatus> {
    if target
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        anyhow::bail!(
            "Refusing to restore rollback path with parent traversal: {}",
            target.display()
        );
    }

    let canon_root = fs::canonicalize(project_root)
        .with_context(|| format!("Failed to resolve project root {}", project_root.display()))?;
    let candidate = if target.is_absolute() {
        target.to_path_buf()
    } else {
        canon_root.join(target)
    };

    let parent = candidate
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(&canon_root);
    let canon_parent = fs::canonicalize(parent).with_context(|| {
        format!(
            "Failed to resolve rollback target parent directory {}",
            parent.display()
        )
    })?;
    if !canon_parent.starts_with(&canon_root) {
        anyhow::bail!(
            "Refusing to restore rollback path outside project root {}: {}",
            canon_root.display(),
            target.display()
        );
    }

    match fs::symlink_metadata(&candidate) {
        Ok(_) => {
            validate_regular_non_symlink_target(&candidate)?;
            Ok(RestoreTargetStatus::Present(candidate))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && allow_missing => {
            let file_name = candidate.file_name().ok_or_else(|| {
                anyhow::anyhow!("Invalid rollback target path: {}", target.display())
            })?;
            Ok(RestoreTargetStatus::Missing(canon_parent.join(file_name)))
        }
        Err(e) => {
            Err(e).with_context(|| format!("Target file does not exist: {}", candidate.display()))
        }
    }
}

impl RemediationEngine {
    pub fn new() -> Self {
        Self
    }

    /// Previews a single fix action and returns diff without writing to disk
    pub fn preview_fix(&self, fix: &FixAction) -> Result<FixPreview> {
        let path = &fix.file_path;
        validate_regular_non_symlink_target(path)?;
        let original = fs::read_to_string(path)
            .with_context(|| format!("Failed to read {}", path.display()))?;
        let modified = compute_file_fix(&original, fix)?;
        let diff = generate_unified_diff(path, &original, &modified);
        let has_changes = original != modified;

        Ok(FixPreview {
            file_path: path.clone(),
            description: fix.description.clone(),
            original_content: original,
            modified_content: modified,
            diff,
            has_changes,
        })
    }

    /// Previews cumulative changes for multiple fix actions
    pub fn preview_fixes(&self, fixes: &[FixAction]) -> Result<Vec<FixPreview>> {
        let staged = stage_fixes(fixes)?;

        let mut previews = Vec::new();
        for (path, (orig, modified)) in staged {
            let diff = generate_unified_diff(&path, &orig, &modified);
            let has_changes = orig != modified;
            let matching_desc = fixes
                .iter()
                .filter(|f| f.file_path == path)
                .map(|f| f.description.as_str())
                .collect::<Vec<_>>()
                .join(", ");

            previews.push(FixPreview {
                file_path: path,
                description: matching_desc,
                original_content: orig,
                modified_content: modified,
                diff,
                has_changes,
            });
        }

        Ok(previews)
    }

    /// Backwards compatible method to apply a single fix
    pub fn apply_fix(&self, fix: &FixAction) -> Result<()> {
        self.apply_fixes_transactional(std::slice::from_ref(fix), None)?;
        Ok(())
    }

    /// Transactionally applies a series of fixes. If any fix fails or produces invalid files,
    /// all already modified files are automatically rolled back.
    pub fn apply_fixes_transactional(
        &self,
        fixes: &[FixAction],
        project_root: Option<&Path>,
    ) -> Result<RemediationReport> {
        self.apply_fixes_transactional_with_diagnostics(fixes, project_root, None)
    }

    /// Transactionally applies a series of fixes, persisting pre-remediation diagnostics for verification.
    pub fn apply_fixes_transactional_with_diagnostics(
        &self,
        fixes: &[FixAction],
        project_root: Option<&Path>,
        pre_diagnostics: Option<&[Diagnostic]>,
    ) -> Result<RemediationReport> {
        if fixes.is_empty() {
            return Ok(RemediationReport::default());
        }

        // Phase 1: In-memory simulation and validation
        let staged = stage_fixes(fixes)?;

        let root = project_root.unwrap_or_else(|| Path::new("."));
        let canon_root =
            if project_root.is_some() {
                Some(fs::canonicalize(root).with_context(|| {
                    format!("Failed to resolve project root {}", root.display())
                })?)
            } else {
                fs::canonicalize(root).ok()
            };

        let mut modified_targets: Vec<(PathBuf, String, String)> = Vec::new();
        let mut backups = Vec::new();
        let mut previews = Vec::new();

        for (path, (orig_content, new_content)) in staged {
            let diff = generate_unified_diff(&path, &orig_content, &new_content);
            let has_changes = orig_content != new_content;

            previews.push(FixPreview {
                file_path: path.clone(),
                description: format!("Modified {}", path.display()),
                original_content: orig_content.clone(),
                modified_content: new_content.clone(),
                diff,
                has_changes,
            });

            validate_regular_non_symlink_target(&path)?;
            let canon_target = fs::canonicalize(&path)
                .with_context(|| format!("Failed to resolve fix target {}", path.display()))?;
            let backup_path = if project_root.is_some() {
                let cr = canon_root
                    .as_ref()
                    .expect("canonical project_root checked above");
                canon_target
                    .strip_prefix(cr)
                    .map(|rel| rel.to_path_buf())
                    .map_err(|_| {
                        anyhow::anyhow!(
                            "Refusing to modify target outside project root {}: {}",
                            cr.display(),
                            path.display()
                        )
                    })?
            } else if let Some(ref cr) = canon_root {
                canon_target
                    .strip_prefix(cr)
                    .map(|rel| rel.to_path_buf())
                    .unwrap_or_else(|_| canon_target.clone())
            } else {
                canon_target.clone()
            };

            if has_changes {
                backups.push(FileBackup {
                    path: backup_path,
                    original_content: orig_content.clone(),
                    installed_content: Some(new_content.clone()),
                });
                modified_targets.push((canon_target, orig_content, new_content));
            }
        }

        if backups.is_empty() {
            return Ok(RemediationReport {
                applied_count: 0,
                modified_files: Vec::new(),
                previews,
            });
        }

        // Phase 2: Serialize recovery snapshot & persist unique pending journal BEFORE modifying targets.
        let _tx_guard = REMEDIATION_TX_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(existing_rollbacks_dir) = validate_rollback_dir_within_root(root, false)? {
            if let Some(existing_pending) = Self::find_pending_journal(&existing_rollbacks_dir)? {
                anyhow::bail!(
                    "Interrupted remediation transaction found at {}. Run 'stackvet fix --rollback' before applying new fixes.",
                    existing_pending.display()
                );
            }
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let snapshot = RollbackSnapshot {
            timestamp: now.as_secs(),
            backups,
            descriptions: fixes.iter().map(|f| f.description.clone()).collect(),
            pre_diagnostics: pre_diagnostics.map(|d| d.to_vec()).unwrap_or_default(),
            fixes: fixes.to_vec(),
        };
        let json = serde_json::to_string_pretty(&snapshot)
            .context("Failed to serialize rollback snapshot before applying edits")?;

        let rollbacks_dir = validate_rollback_dir_within_root(root, true)?
            .context("Failed to resolve rollback directory")?;
        ensure_dir_with_permissions(&rollbacks_dir, true).with_context(|| {
            format!(
                "Failed to prepare rollback directory {}",
                rollbacks_dir.display()
            )
        })?;
        let history_path = rollbacks_dir.join(format!(
            "rollback-{}-{}-{}.json",
            now.as_secs(),
            std::process::id(),
            now.subsec_nanos()
        ));
        let pending_path = rollbacks_dir.join(format!(
            "{}{}-{}-{}.json",
            PENDING_ROLLBACK_PREFIX,
            now.as_secs(),
            std::process::id(),
            now.subsec_nanos()
        ));
        let latest_path = rollbacks_dir.join(LATEST_ROLLBACK_FILENAME);
        atomic_write_file(&pending_path, &json, WriteSecurityMode::OwnerOnly)?;

        let revert_written = |written: Vec<(PathBuf, String, String)>| -> Vec<String> {
            let mut failed = Vec::new();
            for (prev_path, prev_orig, written_content) in written {
                let current_disk = fs::read_to_string(&prev_path);
                if current_disk.as_deref().ok() != Some(written_content.as_str()) {
                    failed.push(format!(
                        "{} (target modified externally after write)",
                        prev_path.display()
                    ));
                    continue;
                }
                if let Err(e) =
                    atomic_write_file(&prev_path, &prev_orig, WriteSecurityMode::PreserveTarget)
                {
                    failed.push(format!("{} ({})", prev_path.display(), e));
                }
            }
            failed
        };

        // Phase 3: Atomic Disk Writes with Rollback & explicit partial-recovery reporting
        let mut modified_files = Vec::new();
        let mut written_so_far: Vec<(PathBuf, String, String)> = Vec::new();

        for (path, orig_content, new_content) in modified_targets {
            // Re-verify target has not changed concurrently since staging
            let current_disk = fs::read_to_string(&path);
            let stale_or_missing = current_disk.as_deref().ok() != Some(orig_content.as_str());
            let write_res = if stale_or_missing {
                Err((
                    false,
                    anyhow::anyhow!("Target file changed on disk since staging"),
                ))
            } else {
                atomic_write_file_checked(&path, &new_content, WriteSecurityMode::PreserveTarget)
                    .map_err(|e| match e {
                        AtomicWriteError::BeforeRename(err) => (false, err),
                        AtomicWriteError::AfterRenameSync(err) => (true, err),
                    })
            };

            if let Err((renamed, write_err)) = write_res {
                if renamed {
                    written_so_far.push((path.clone(), orig_content, new_content));
                }
                let failed = revert_written(written_so_far);
                if failed.is_empty() {
                    let _ = fs::remove_file(&pending_path);
                    anyhow::bail!(
                        "Failed to write to {}: {}. Successfully rolled back all modified files.",
                        path.display(),
                        write_err
                    );
                } else {
                    anyhow::bail!(
                        "Failed to write to {}: {}. Partial rollback failure for [{}]; recovery snapshot retained at {}.",
                        path.display(),
                        write_err,
                        failed.join(", "),
                        pending_path.display()
                    );
                }
            }

            written_so_far.push((path.clone(), orig_content, new_content));
            modified_files.push(path);
        }

        // Phase 4: Commit history snapshot and promote pending -> latest atomically
        if let Err(snap_err) = (|| -> Result<()> {
            atomic_write_file(&history_path, &json, WriteSecurityMode::OwnerOnly)?;
            fs::rename(&pending_path, &latest_path).with_context(|| {
                format!(
                    "Failed to promote pending rollback snapshot to {}",
                    latest_path.display()
                )
            })?;
            Ok(())
        })() {
            let failed = revert_written(written_so_far);
            if failed.is_empty() {
                let _ = fs::remove_file(&pending_path);
                return Err(snap_err);
            }
            anyhow::bail!(
                "Failed to commit rollback snapshot ({}). Partial rollback failure for [{}]; recovery snapshot retained at {}.",
                snap_err,
                failed.join(", "),
                pending_path.display()
            );
        }
        if let Err(sync_err) = sync_dir_durable(&rollbacks_dir) {
            anyhow::bail!(
                "Edits were installed and recovery snapshot promoted to {}, but syncing {} failed ({}). Snapshot retained; run 'stackvet fix --rollback' if you wish to revert.",
                latest_path.display(),
                rollbacks_dir.display(),
                sync_err
            );
        }

        Ok(RemediationReport {
            applied_count: modified_files.len(),
            modified_files,
            previews,
        })
    }

    fn find_pending_journal(rollbacks_dir: &Path) -> Result<Option<PathBuf>> {
        let legacy_pending = rollbacks_dir.join(LEGACY_PENDING_ROLLBACK_FILENAME);
        match fs::symlink_metadata(&legacy_pending) {
            Ok(_) => return Ok(Some(legacy_pending)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "Failed to inspect legacy pending journal {}",
                        legacy_pending.display()
                    )
                });
            }
        }
        let entries = fs::read_dir(rollbacks_dir).with_context(|| {
            format!(
                "Failed to list rollback directory {}",
                rollbacks_dir.display()
            )
        })?;
        let mut pending = Vec::new();
        for entry_res in entries {
            let de = entry_res.with_context(|| {
                format!(
                    "Failed to read directory entry in {}",
                    rollbacks_dir.display()
                )
            })?;
            let p = de.path();
            if p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.starts_with(PENDING_ROLLBACK_PREFIX) && n.ends_with(".json"))
            {
                pending.push(p);
            }
        }
        pending.sort();
        Ok(pending.into_iter().next())
    }

    fn resolve_active_rollback_path(project_root: &Path) -> Result<Option<PathBuf>> {
        if let Some(rollbacks_dir) = validate_rollback_dir_within_root(project_root, false)? {
            if let Some(pending) = Self::find_pending_journal(&rollbacks_dir)? {
                validate_regular_non_symlink_target(&pending)?;
                return Ok(Some(pending));
            }
            let latest = rollbacks_dir.join(LATEST_ROLLBACK_FILENAME);
            if fs::symlink_metadata(&latest).is_ok() {
                validate_regular_non_symlink_target(&latest)?;
                return Ok(Some(latest));
            }
        }
        let legacy = project_root.join(ROLLBACK_FILENAME);
        if fs::symlink_metadata(&legacy).is_ok() {
            validate_regular_non_symlink_target(&legacy)?;
            return Ok(Some(legacy));
        }
        Ok(None)
    }

    fn active_rollback_path(project_root: &Path) -> Option<PathBuf> {
        Self::resolve_active_rollback_path(project_root)
            .ok()
            .flatten()
    }

    /// Fallibly checks whether a rollback session or invalid rollback state exists
    pub fn try_has_rollback_session(&self, project_root: &Path) -> Result<bool> {
        Ok(Self::resolve_active_rollback_path(project_root)?.is_some())
    }

    /// Checks if a rollback session exists
    pub fn has_rollback_session(&self, project_root: &Path) -> bool {
        Self::active_rollback_path(project_root).is_some()
    }

    /// Reads active rollback snapshot
    pub fn read_rollback_snapshot(&self, project_root: &Path) -> Result<RollbackSnapshot> {
        let snapshot_path =
            Self::resolve_active_rollback_path(project_root)?.with_context(|| {
                format!(
                    "No active rollback session found in {}",
                    project_root.display()
                )
            })?;

        let content = fs::read_to_string(&snapshot_path).with_context(|| {
            format!(
                "Failed to read rollback snapshot from {}",
                snapshot_path.display()
            )
        })?;
        let snapshot: RollbackSnapshot =
            serde_json::from_str(&content).context("Failed to parse rollback snapshot JSON")?;
        Ok(snapshot)
    }

    /// Reverts files changed in the last remediation session (including interrupted pending journals)
    pub fn rollback_session(&self, project_root: &Path) -> Result<Vec<PathBuf>> {
        let _tx_guard = REMEDIATION_TX_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let snapshot_path =
            Self::resolve_active_rollback_path(project_root)?.with_context(|| {
                format!(
                    "No active rollback session found in {}",
                    project_root.display()
                )
            })?;
        let content = fs::read_to_string(&snapshot_path).with_context(|| {
            format!(
                "Failed to read rollback snapshot from {}",
                snapshot_path.display()
            )
        })?;
        let snapshot: RollbackSnapshot =
            serde_json::from_str(&content).context("Failed to parse rollback snapshot JSON")?;

        let is_pending = snapshot_path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| {
                n.starts_with(PENDING_ROLLBACK_PREFIX) || n == LEGACY_PENDING_ROLLBACK_FILENAME
            });

        // Validate every restore target stays strictly inside project_root and is a regular non-symlink
        let mut validated_backups = Vec::with_capacity(snapshot.backups.len());
        for backup in snapshot.backups {
            let status =
                validate_restore_target_with_missing(&backup.path, project_root, is_pending)?;
            validated_backups.push((
                backup.path,
                status,
                backup.original_content,
                backup.installed_content,
            ));
        }

        let mut restored = Vec::new();
        let mut external_conflicts = Vec::new();
        for (orig_backup_path, status, original_content, installed_content) in validated_backups {
            let resolved_path = match status {
                RestoreTargetStatus::Missing(missing_path) => {
                    external_conflicts.push(format!(
                        "{} (target missing on disk during pending recovery)",
                        missing_path.display()
                    ));
                    continue;
                }
                RestoreTargetStatus::Present(p) => p,
            };

            if is_pending {
                match (
                    fs::read_to_string(&resolved_path),
                    installed_content.as_deref(),
                ) {
                    (Ok(cur), _) if cur == original_content => {
                        if let Some(parent) =
                            resolved_path.parent().filter(|p| !p.as_os_str().is_empty())
                        {
                            sync_dir_durable(parent)?;
                        }
                        continue;
                    }
                    (Ok(cur), Some(expected)) if cur != expected => {
                        external_conflicts.push(format!(
                            "{} (target modified externally after transaction start)",
                            resolved_path.display()
                        ));
                        continue;
                    }
                    (Err(e), Some(_)) => {
                        external_conflicts.push(format!(
                            "{} (failed to verify current contents: {})",
                            resolved_path.display(),
                            e
                        ));
                        continue;
                    }
                    _ => {}
                }
            }
            atomic_write_file(
                &resolved_path,
                &original_content,
                WriteSecurityMode::PreserveTarget,
            )
            .with_context(|| {
                format!(
                    "Failed to restore original content to {}",
                    resolved_path.display()
                )
            })?;
            restored.push(orig_backup_path);
        }

        if is_pending {
            if !external_conflicts.is_empty() {
                anyhow::bail!(
                    "Refused to overwrite external edits during pending recovery for [{}]; recovery snapshot retained at {}.",
                    external_conflicts.join(", "),
                    snapshot_path.display()
                );
            }
            fs::remove_file(&snapshot_path).with_context(|| {
                format!(
                    "Failed to clear pending rollback journal at {}",
                    snapshot_path.display()
                )
            })?;
        } else {
            // Remove legacy root snapshot first so deleting latest.json never reactivates an old session
            let legacy_path = project_root.join(ROLLBACK_FILENAME);
            if legacy_path.is_file() {
                fs::remove_file(&legacy_path).with_context(|| {
                    format!(
                        "Failed to remove legacy rollback snapshot at {}",
                        legacy_path.display()
                    )
                })?;
            }
            let latest_path = project_root
                .join(ROLLBACK_DIR)
                .join(LATEST_ROLLBACK_FILENAME);
            if latest_path.is_file() {
                fs::remove_file(&latest_path).with_context(|| {
                    format!(
                        "Failed to clear active rollback session at {}",
                        latest_path.display()
                    )
                })?;
            }
        }
        Ok(restored)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempTestDir(PathBuf);
    impl TempTestDir {
        fn new(name: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "stackvet_test_{}_{}",
                name,
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
            ));
            let _ = fs::create_dir_all(&p);
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn test_add_dependency_to_pyproject() {
        let original = r#"
[project]
name = "sample"
version = "0.1.0"
dependencies = [
    "requests>=2.28.0",
]
"#;
        let modified = add_dependency_to_pyproject(original, "fastapi", "0.100.0").unwrap();
        assert!(modified.contains("\"fastapi>=0.100.0\""));
        assert!(modified.contains("\"requests>=2.28.0\""));
    }

    #[test]
    fn test_toml_comment_preservation() {
        let original = r#"# Top header comment
[project]
# Name comment
name = "sample"
version = "0.1.0" # Inline version comment

# Dependencies header
dependencies = [
    # HTTP client
    "requests>=2.28.0", # Main requests lib
]

[tool.mypy]
strict = true # Strict typing
"#;
        let modified = add_dependency_to_pyproject(original, "pydantic", "2.0").unwrap();
        assert!(modified.contains("# Top header comment"));
        assert!(modified.contains("# Name comment"));
        assert!(modified.contains("# Inline version comment"));
        assert!(modified.contains("# Dependencies header"));
        assert!(modified.contains("# HTTP client"));
        assert!(modified.contains("# Main requests lib"));
        assert!(modified.contains("# Strict typing"));
        assert!(modified.contains("\"pydantic>=2.0\""));
    }

    #[test]
    fn test_idempotency_pyproject() {
        let original = r#"[project]
name = "sample"
dependencies = [
    "requests>=2.28.0",
]
"#;
        let first_pass = add_dependency_to_pyproject(original, "fastapi", "0.100.0").unwrap();
        let second_pass = add_dependency_to_pyproject(&first_pass, "fastapi", "0.100.0").unwrap();
        assert_eq!(first_pass, second_pass);

        // Case-insensitive / PEP 503 normalization idempotency
        let third_pass = add_dependency_to_pyproject(&second_pass, "FastAPI", "").unwrap();
        assert_eq!(second_pass, third_pass);
    }

    #[test]
    fn test_package_name_prefix_matching() {
        let original = r#"[project]
name = "sample"
dependencies = [
    "pytest-cov>=4.0",
    "flask-cors>=3.0",
]
"#;
        // Adding pytest should NOT be blocked by pytest-cov
        let with_pytest = add_dependency_to_pyproject(original, "pytest", "7.0").unwrap();
        assert!(with_pytest.contains("\"pytest>=7.0\""));
        assert!(with_pytest.contains("\"pytest-cov>=4.0\""));

        // Adding flask should NOT be blocked by flask-cors
        let with_flask = add_dependency_to_pyproject(&with_pytest, "flask", "").unwrap();
        assert!(with_flask.contains("\"flask\""));
        assert!(with_flask.contains("\"flask-cors>=3.0\""));
    }

    #[test]
    fn test_malformed_pyproject_toml() {
        // Syntax error
        let bad_toml = r#"[project
name = "broken"
"#;
        let res = add_dependency_to_pyproject(bad_toml, "requests", "");
        assert!(res.is_err());

        // Dependencies is not an array
        let invalid_deps_type = r#"[project]
name = "broken"
dependencies = "not-an-array"
"#;
        let res2 = add_dependency_to_pyproject(invalid_deps_type, "requests", "");
        assert!(res2.is_err());
    }

    #[test]
    fn test_add_dependency_to_package_json() {
        let original = r#"{
  "name": "sample",
  "dependencies": {
    "react": "^18.0.0"
  }
}"#;
        let modified = add_dependency_to_package_json(original, "axios", "^1.6.0").unwrap();
        assert!(modified.contains("\"axios\": \"^1.6.0\""));
        assert!(modified.contains("\"react\": \"^18.0.0\""));
    }

    #[test]
    fn test_idempotency_package_json() {
        let original = r#"{
  "name": "sample",
  "dependencies": {
    "react": "^18.0.0"
  }
}"#;
        let first_pass = add_dependency_to_package_json(original, "axios", "^1.6.0").unwrap();
        let second_pass = add_dependency_to_package_json(&first_pass, "axios", "^1.6.0").unwrap();
        assert_eq!(first_pass, second_pass);

        // Does not overwrite existing dependency
        let already_has_react = add_dependency_to_package_json(&first_pass, "react", "*").unwrap();
        assert_eq!(first_pass, already_has_react);
    }

    #[test]
    fn test_malformed_package_json() {
        // Broken JSON
        let bad_json = r#"{ "name": "bad", dependencies: }"#;
        assert!(add_dependency_to_package_json(bad_json, "axios", "").is_err());

        // Root is array
        let arr_json = r#"["not", "an", "object"]"#;
        assert!(add_dependency_to_package_json(arr_json, "axios", "").is_err());

        // dependencies is string
        let bad_deps = r#"{ "dependencies": "react" }"#;
        assert!(add_dependency_to_package_json(bad_deps, "axios", "").is_err());
    }

    #[test]
    fn test_requirements_txt_idempotency_and_comments() {
        let original = r#"# Production requirements
requests==2.28.0
# Async server
uvicorn>=0.20.0
"#;
        let modified = add_dependency_to_requirements_txt(original, "fastapi", "0.100.0").unwrap();
        assert!(modified.contains("# Production requirements"));
        assert!(modified.contains("# Async server"));
        assert!(modified.ends_with("fastapi>=0.100.0\n"));

        // Idempotency
        let pass2 = add_dependency_to_requirements_txt(&modified, "fastapi", "0.100.0").unwrap();
        assert_eq!(modified, pass2);

        // Normalized match
        let pass3 = add_dependency_to_requirements_txt(&pass2, "FASTAPI", "").unwrap();
        assert_eq!(pass2, pass3);
    }

    #[test]
    fn test_apply_span_replacement() {
        let text = "alpha\nbravo\ncharlie\n";
        let span = TextSpan::new(2, 2, 1, 6); // replace line 2 "bravo"
        let res = apply_span_replacement(text, &span, "BETTER").unwrap();
        assert_eq!(res, "alpha\nBETTER\ncharlie\n");

        // Invalid span out of bounds
        let bad_span = TextSpan::new(10, 10, 1, 1);
        assert!(apply_span_replacement(text, &bad_span, "foo").is_err());
    }

    #[test]
    fn test_diff_preview() {
        let orig = "line 1\nline 2\nline 3\n";
        let modif = "line 1\nline 2 updated\nline 3\n";
        let diff = generate_unified_diff(Path::new("test.txt"), orig, modif);
        assert!(diff.contains("--- a/test.txt"));
        assert!(diff.contains("+++ b/test.txt"));
        assert!(diff.contains("-line 2"));
        assert!(diff.contains("+line 2 updated"));
    }

    #[test]
    fn test_transactional_rollback_on_failure() {
        let dir = TempTestDir::new("rollback_failure");
        let file1 = dir.path().join("pyproject.toml");
        let orig_content = r#"[project]
name = "sample"
dependencies = []
"#;
        fs::write(&file1, orig_content).unwrap();

        let engine = RemediationEngine::new();
        let fix1 = FixAction::new("Add fastapi", &file1, "fastapi");
        // Fix2 points to a non-existent file
        let fix2 = FixAction::new(
            "Add express",
            dir.path().join("non_existent.json"),
            "express",
        );

        let res = engine.apply_fixes_transactional(&[fix1, fix2], Some(dir.path()));
        assert!(res.is_err());

        // File 1 must remain completely unmodified
        let content_after = fs::read_to_string(&file1).unwrap();
        assert_eq!(content_after, orig_content);
    }

    #[test]
    fn test_explicit_rollback_session() {
        let dir = TempTestDir::new("rollback_session");
        let file1 = dir.path().join("pyproject.toml");
        let orig_content = r#"[project]
name = "sample"
dependencies = []
"#;
        fs::write(&file1, orig_content).unwrap();

        let engine = RemediationEngine::new();
        let fix = FixAction::new("Add fastapi", &file1, "fastapi");

        let report = engine
            .apply_fixes_transactional(&[fix], Some(dir.path()))
            .unwrap();
        assert_eq!(report.applied_count, 1);

        let content_modified = fs::read_to_string(&file1).unwrap();
        assert!(content_modified.contains("fastapi"));
        assert!(engine.has_rollback_session(dir.path()));

        // Perform rollback
        let restored = engine.rollback_session(dir.path()).unwrap();
        assert_eq!(restored.len(), 1);
        let content_restored = fs::read_to_string(&file1).unwrap();
        assert_eq!(content_restored, orig_content);
        assert!(!engine.has_rollback_session(dir.path()));
    }

    #[test]
    fn test_remove_dependency_from_pyproject() {
        let orig = r#"[project]
name = "sample"
dependencies = [
    "requests>=2.28.0",
    "unused-pkg>=1.0.0",
]
"#;
        let modified = remove_dependency_from_pyproject(orig, "unused_pkg").unwrap();
        assert!(!modified.contains("unused-pkg"));
        assert!(modified.contains("requests>=2.28.0"));

        let poetry_orig = r#"[tool.poetry.dependencies]
python = "^3.10"
requests = "^2.28.0"
unused-lib = "^1.0.0"
"#;
        let poetry_mod = remove_dependency_from_pyproject(poetry_orig, "unused_lib").unwrap();
        assert!(!poetry_mod.contains("unused-lib"));
        assert!(poetry_mod.contains("requests"));
    }

    #[test]
    fn test_remove_dependency_from_package_json() {
        let orig = r#"{
  "name": "sample",
  "dependencies": {
    "axios": "^1.0.0",
    "lodash": "^4.17.21"
  }
}
"#;
        let modified = remove_dependency_from_package_json(orig, "lodash").unwrap();
        assert!(!modified.contains("lodash"));
        assert!(modified.contains("axios"));
    }

    #[test]
    fn test_remove_dependency_from_requirements_txt() {
        let orig = "# Header\nrequests>=2.28.0\nunused-pkg==1.0.0\n# Footer\n";
        let modified = remove_dependency_from_requirements_txt(orig, "unused_pkg");
        assert!(!modified.contains("unused-pkg"));
        assert!(modified.contains("requests>=2.28.0"));
        assert!(modified.contains("# Header"));
        assert!(modified.contains("# Footer"));
    }

    #[test]
    fn test_fix_verification_result() {
        use stackvet_core::{Diagnostic, DiagnosticLocation, RuleId, Severity};

        let diag1 = Diagnostic {
            rule_id: RuleId::new("DEP-002"),
            message: "Missing requests".to_string(),
            severity: Severity::Error,
            location: DiagnosticLocation::new("main.py"),
            fix: Some(FixAction::new("Add requests", "pyproject.toml", "requests")),
            ..Default::default()
        };
        let diag2 = Diagnostic {
            rule_id: RuleId::new("NDEP-002"),
            message: "Unused lodash".to_string(),
            severity: Severity::Warning,
            location: DiagnosticLocation::new("package.json"),
            fix: Some(FixAction::new("Remove lodash", "package.json", "lodash")),
            ..Default::default()
        };

        let pre = vec![diag1.clone(), diag2.clone()];
        // Post fix: diag1 is resolved, diag2 is still unresolved, and no new regressions
        let post = vec![diag2.clone()];
        let targeted = vec![diag1.fix.clone().unwrap(), diag2.fix.clone().unwrap()];

        let res = FixVerificationResult::verify(&pre, &post, &targeted);
        assert_eq!(res.resolved_diagnostics.len(), 1);
        assert_eq!(res.resolved_diagnostics[0].rule_id.0, "DEP-002");
        assert_eq!(res.unresolved_diagnostics.len(), 1);
        assert_eq!(res.unresolved_diagnostics[0].rule_id.0, "NDEP-002");
        assert!(res.new_regressions.is_empty());
        assert!(!res.is_clean); // not clean because diag2 unresolved
    }

    #[test]
    fn test_remove_dependency_from_poetry_with_project_table() {
        let orig = r#"[project]
name = "hybrid-app"
version = "0.1.0"

[tool.poetry.dependencies]
python = "^3.11"
unused-poetry-pkg = "^1.2.0"
requests = "^2.31.0"
"#;
        let modified = remove_dependency_from_pyproject(orig, "unused-poetry-pkg").unwrap();
        assert!(!modified.contains("unused-poetry-pkg"));
        assert!(modified.contains("requests = \"^2.31.0\""));
        assert!(modified.contains("name = \"hybrid-app\""));
    }

    #[test]
    fn test_apply_span_replacement_with_multibyte_utf8() {
        let content = "# 🚀 café\nconst msg = \"日本\"; badCall()\n";
        // Line 2: 'const msg = "日本"; ' has 18 Unicode chars ('日','本' are 3 bytes each)
        let bad_col = "const msg = \"日本\"; ".chars().count() + 1;
        let bad_end = bad_col + "badCall()".chars().count();
        let span = TextSpan::single_line(2, bad_col, bad_end);

        let updated = apply_span_replacement(content, &span, "goodCall()").unwrap();
        assert_eq!(updated, "# 🚀 café\nconst msg = \"日本\"; goodCall()\n");
    }

    #[test]
    fn test_pr77_overlapping_spans_abort_entire_transaction() {
        let dir = TempTestDir::new("overlap");
        let source = dir.path().join("app.py");
        let manifest = dir.path().join("requirements.txt");
        fs::write(&source, "abcdef\n").unwrap();
        fs::write(&manifest, "requests==2.28.0\n").unwrap();
        let fixes = [
            FixAction::new("Add httpx", &manifest, "httpx"),
            FixAction::new("Replace bcd", &source, "X").with_span(TextSpan::single_line(1, 2, 5)),
            FixAction::new("Replace def", &source, "Y").with_span(TextSpan::single_line(1, 4, 7)),
        ];
        let engine = RemediationEngine::new();
        let Err(err) = engine.apply_fixes_transactional(&fixes, Some(dir.path())) else {
            panic!("overlapping edits must be rejected");
        };
        assert!(format!("{err:#}").contains("Overlapping remediation spans"));
        assert_eq!(fs::read_to_string(source).unwrap(), "abcdef\n");
        assert_eq!(fs::read_to_string(manifest).unwrap(), "requests==2.28.0\n");
        assert!(!engine.try_has_rollback_session(dir.path()).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn test_pr77_apply_and_rollback_preserve_target_mode_and_protect_snapshots() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempTestDir::new("permissions");
        let source = dir.path().join("app.py");
        fs::write(&source, "old\n").unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o750)).unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;

        let engine = RemediationEngine::new();
        let fix =
            FixAction::new("Replace old", &source, "new").with_span(TextSpan::single_line(1, 1, 4));
        engine
            .apply_fixes_transactional(&[fix], Some(dir.path()))
            .unwrap();

        assert_eq!(fs::read_to_string(&source).unwrap(), "new\n");
        assert_eq!(mode(&source), 0o750);
        let rollback_dir = dir.path().join(ROLLBACK_DIR);
        assert_eq!(mode(&rollback_dir), 0o700);
        assert_eq!(mode(&rollback_dir.join(LATEST_ROLLBACK_FILENAME)), 0o600);
        for entry in fs::read_dir(&rollback_dir).unwrap() {
            assert_eq!(mode(&entry.unwrap().path()), 0o600);
        }

        // A successful rollback must also clear any superseded legacy snapshot.
        let legacy = dir.path().join(ROLLBACK_FILENAME);
        fs::copy(rollback_dir.join(LATEST_ROLLBACK_FILENAME), &legacy).unwrap();
        engine.rollback_session(dir.path()).unwrap();
        assert_eq!(fs::read_to_string(&source).unwrap(), "old\n");
        assert_eq!(mode(&source), 0o750);
        assert!(!legacy.exists());
        assert!(!engine.try_has_rollback_session(dir.path()).unwrap());
    }

    #[test]
    fn test_multiple_spans_same_file_do_not_corrupt_offsets() {
        let dir = TempTestDir::new("multi_span");
        let file = dir.path().join("app.py");
        fs::write(&file, "line1\nfirst_bad()\nline3\nsecond_bad()\n").unwrap();

        // First fix replaces `first_bad()` with a 2-line replacement;
        // second fix targets original line 4 (`second_bad()`).
        let fix1 = FixAction::new("Replace first", &file, "line2a()\nline2b()")
            .with_span(TextSpan::single_line(2, 1, 12));
        let fix2 = FixAction::new("Replace second", &file, "fixed_second()")
            .with_span(TextSpan::single_line(4, 1, 13));

        let engine = RemediationEngine::new();
        engine
            .apply_fixes_transactional(&[fix1, fix2], Some(dir.path()))
            .unwrap();

        let updated = fs::read_to_string(&file).unwrap();
        assert_eq!(
            updated,
            "line1\nline2a()\nline2b()\nline3\nfixed_second()\n"
        );
    }

    #[test]
    fn test_package_json_preserves_indentation_and_key_order() {
        let orig = "{\n    \"scripts\": {\n        \"test\": \"jest\"\n    },\n    \"name\": \"custom-app\",\n    \"dependencies\": {\n        \"zeta\": \"^1.0.0\"\n    }\n}\n";
        let added = add_dependency_to_package_json(orig, "alpha", "^2.0.0").unwrap();
        // Custom 4-space indent & original key ordering (`scripts` before `name` before `dependencies`) preserved
        assert!(added.contains(
            "\"scripts\": {\n        \"test\": \"jest\"\n    },\n    \"name\": \"custom-app\","
        ));
        assert!(added.contains("        \"zeta\": \"^1.0.0\",\n        \"alpha\": \"^2.0.0\""));

        let removed = remove_dependency_from_package_json(&added, "alpha").unwrap();
        assert_eq!(removed, orig);
    }

    #[test]
    fn test_add_dependency_to_hybrid_pyproject_poetry() {
        let orig = r#"[project]
name = "hybrid-app"
version = "0.1.0"

[tool.poetry.dependencies]
python = "^3.11"
requests = "^2.31.0"
"#;
        let modified = add_dependency_to_pyproject(orig, "fastapi", "^0.110.0").unwrap();
        assert!(modified.contains("fastapi = \"^0.110.0\""));
        assert!(!modified.contains("dependencies = ["));

        // Poetry 2 manifest where `[project].dependencies = []` owns built package metadata:
        // presence only in `[tool.poetry.dependencies]` must NOT suppress adding to `[project].dependencies`.
        let poetry2 = r#"[project]
name = "poetry2-app"
dependencies = []

[tool.poetry.dependencies]
httpx = "^0.27.0"
"#;
        let updated = add_dependency_to_pyproject(poetry2, "httpx", "").unwrap();
        assert!(updated.contains("dependencies = [\"httpx\"]"));
    }

    #[test]
    fn test_rollback_snapshot_persisted_under_stackvet_rollbacks_dir() {
        let dir = TempTestDir::new("rollback_dir");
        let file = dir.path().join("requirements.txt");
        fs::write(&file, "requests>=2.28.0\n").unwrap();

        let engine = RemediationEngine::new();
        let fix = FixAction::new("Add httpx", &file, "httpx");
        engine
            .apply_fixes_transactional(&[fix], Some(dir.path()))
            .unwrap();

        let rollbacks_dir = dir.path().join(ROLLBACK_DIR);
        assert!(rollbacks_dir.is_dir());
        let has_history_file = fs::read_dir(&rollbacks_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().starts_with("rollback-"));
        assert!(has_history_file);
        assert!(engine.has_rollback_session(dir.path()));

        engine.rollback_session(dir.path()).unwrap();
        assert!(!engine.has_rollback_session(dir.path()));
        // Historical snapshot remains persisted under .stackvet/rollbacks/
        let still_has_history = fs::read_dir(&rollbacks_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().starts_with("rollback-"));
        assert!(still_has_history);
    }

    #[test]
    fn test_setuptools_with_stray_poetry_section_targets_project_dependencies() {
        let orig = r#"[build-system]
build-backend = "setuptools.build_meta"

[project]
name = "pep621-pkg"
version = "0.1.0"

[tool.poetry]
description = "legacy metadata"
"#;
        let updated = add_dependency_to_pyproject(orig, "requests", ">=2.31.0").unwrap();
        assert!(updated.contains("dependencies = [\"requests>=2.31.0\"]"));
        assert!(!updated.contains("[tool.poetry.dependencies]"));
    }

    #[test]
    fn test_pending_journal_blocks_new_apply_and_recovers_via_rollback() {
        let dir = TempTestDir::new("pending_journal_recovery");
        let file = dir.path().join("requirements.txt");
        fs::write(&file, "requests>=2.28.0\n").unwrap();

        let rollbacks_dir = dir.path().join(ROLLBACK_DIR);
        fs::create_dir_all(&rollbacks_dir).unwrap();
        let pending = rollbacks_dir.join("pending-100-1-1.json");
        let snapshot = RollbackSnapshot {
            timestamp: 100,
            backups: vec![FileBackup {
                path: file.clone(),
                original_content: "requests>=2.28.0\n".to_string(),
                installed_content: Some("requests>=2.28.0\nhttpx\n".to_string()),
            }],
            descriptions: vec!["Add httpx".to_string()],
            pre_diagnostics: vec![],
            fixes: vec![],
        };
        // Simulate partial write before crash
        fs::write(&file, "requests>=2.28.0\nhttpx\n").unwrap();
        fs::write(&pending, serde_json::to_string_pretty(&snapshot).unwrap()).unwrap();

        let engine = RemediationEngine::new();
        assert!(engine.has_rollback_session(dir.path()));

        // A new apply must refuse to proceed until pending recovery completes
        let fix = FixAction::new("Add pydantic", &file, "pydantic");
        let blocked = engine.apply_fixes_transactional(&[fix], Some(dir.path()));
        assert!(blocked.is_err());

        // Rolling back recovers the partially modified file and clears the pending journal
        let restored = engine.rollback_session(dir.path()).unwrap();
        assert_eq!(restored, vec![file.clone()]);
        assert_eq!(fs::read_to_string(&file).unwrap(), "requests>=2.28.0\n");
        assert!(!pending.exists());
        assert!(!engine.has_rollback_session(dir.path()));
    }

    #[test]
    fn test_rollback_rejects_escaping_backup_path_outside_project_root() {
        let outer = TempTestDir::new("rollback_escape_outer");
        let project = outer.path().join("repo");
        let rollbacks_dir = project.join(ROLLBACK_DIR);
        fs::create_dir_all(&rollbacks_dir).unwrap();

        let victim = outer.path().join("victim.txt");
        fs::write(&victim, "untouched\n").unwrap();

        let pending = rollbacks_dir.join("pending-200-1-1.json");
        let snapshot = RollbackSnapshot {
            timestamp: 200,
            backups: vec![FileBackup {
                path: PathBuf::from("../victim.txt"),
                original_content: "pwned\n".to_string(),
                installed_content: None,
            }],
            descriptions: vec!["Malicious restore".to_string()],
            pre_diagnostics: vec![],
            fixes: vec![],
        };
        fs::write(&pending, serde_json::to_string_pretty(&snapshot).unwrap()).unwrap();

        let engine = RemediationEngine::new();
        let res = engine.rollback_session(&project);
        assert!(res.is_err());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "untouched\n");
    }

    #[test]
    fn test_pending_recovery_refuses_to_overwrite_external_edits() {
        let dir = TempTestDir::new("pending_external_conflict");
        let file = dir.path().join("requirements.txt");
        fs::write(&file, "requests>=2.28.0\n").unwrap();

        let rollbacks_dir = dir.path().join(ROLLBACK_DIR);
        fs::create_dir_all(&rollbacks_dir).unwrap();
        let pending = rollbacks_dir.join("pending-300-1-1.json");
        let snapshot = RollbackSnapshot {
            timestamp: 300,
            backups: vec![FileBackup {
                path: PathBuf::from("requirements.txt"),
                original_content: "requests>=2.28.0\n".to_string(),
                installed_content: Some("requests>=2.28.0\nhttpx\n".to_string()),
            }],
            descriptions: vec!["Add httpx".to_string()],
            pre_diagnostics: vec![],
            fixes: vec![],
        };
        // Simulate external manual edit differing from both original and expected transaction output
        let external_edit = "requests>=2.28.0\n# manual hotfix\n";
        fs::write(&file, external_edit).unwrap();
        fs::write(&pending, serde_json::to_string_pretty(&snapshot).unwrap()).unwrap();

        let engine = RemediationEngine::new();
        let res = engine.rollback_session(dir.path());
        assert!(res.is_err());
        assert_eq!(fs::read_to_string(&file).unwrap(), external_edit);
        assert!(pending.exists());
    }

    #[test]
    fn test_apply_records_portable_root_relative_backup_path_and_rolls_back() {
        let dir = TempTestDir::new("portable_backup_path");
        let sub = dir.path().join("sub");
        fs::create_dir_all(&sub).unwrap();
        let file = dir.path().join("requirements.txt");
        fs::write(&file, "requests>=2.28.0\n").unwrap();

        // Pass a non-canonical path containing `sub/..`
        let non_canon_file = sub.join("..").join("requirements.txt");
        let engine = RemediationEngine::new();
        let fix = FixAction::new("Add httpx", &non_canon_file, "httpx");
        let report = engine
            .apply_fixes_transactional(&[fix], Some(dir.path()))
            .unwrap();
        assert_eq!(report.applied_count, 1);

        let snap = engine.read_rollback_snapshot(dir.path()).unwrap();
        assert_eq!(snap.backups.len(), 1);
        assert_eq!(snap.backups[0].path, PathBuf::from("requirements.txt"));
        assert!(snap.backups[0]
            .installed_content
            .as_deref()
            .is_some_and(|c| c.contains("httpx")));

        let restored = engine.rollback_session(dir.path()).unwrap();
        assert_eq!(restored, vec![PathBuf::from("requirements.txt")]);
        assert_eq!(fs::read_to_string(&file).unwrap(), "requests>=2.28.0\n");
    }

    #[cfg(unix)]
    #[test]
    fn test_rollback_and_apply_reject_symlinked_rollbacks_dir() {
        use std::os::unix::fs::symlink;

        let outer = TempTestDir::new("rollback_symlink_dir");
        let project = outer.path().join("repo");
        let outside = outer.path().join("outside");
        fs::create_dir_all(project.join(".stackvet")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, project.join(ROLLBACK_DIR)).unwrap();

        let file = project.join("requirements.txt");
        fs::write(&file, "requests>=2.28.0\n").unwrap();

        let engine = RemediationEngine::new();
        let fix = FixAction::new("Add httpx", &file, "httpx");
        assert!(engine
            .apply_fixes_transactional(&[fix], Some(&project))
            .is_err());
        assert!(engine.try_has_rollback_session(&project).is_err());
        assert!(engine.rollback_session(&project).is_err());
    }

    #[test]
    fn test_add_dependency_to_pyproject_preserves_project_metadata_for_poetry_backend() {
        let orig = r#"[build-system]
build-backend = "poetry.core.masonry.api"

[project]
name = "my-poetry2-app"
version = "0.4.0"
"#;
        let updated = add_dependency_to_pyproject(orig, "httpx", ">=0.27.0").unwrap();
        assert!(updated.contains("name = \"my-poetry2-app\""));
        assert!(updated.contains("version = \"0.4.0\""));
        assert!(updated.contains("\"httpx>=0.27.0\""));
    }

    #[test]
    fn test_package_json_crlf_and_duplicate_key_handling() {
        let crlf_pkg = "{\r\n  \"name\": \"app\",\r\n  \"dependencies\": {\r\n    \"react\": \"^18.0.0\"\r\n  }\r\n}\r\n";
        let added = add_dependency_to_package_json(crlf_pkg, "axios", "^1.0.0").unwrap();
        assert!(added.contains("\"react\": \"^18.0.0\",\r\n    \"axios\": \"^1.0.0\"\r\n"));

        let dup_pkg = "{\"dependencies\":{},\"dependencies\":{\"react\":\"1\"}}";
        let updated_dup = add_dependency_to_package_json(dup_pkg, "axios", "^1.0.0").unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&updated_dup).unwrap();
        assert_eq!(parsed["dependencies"]["react"], "1");
        assert_eq!(parsed["dependencies"]["axios"], "^1.0.0");

        let dup_remove = "{\"dependencies\":{\"react\":\"1\",\"react\":\"2\"}}";
        let removed_dup = remove_dependency_from_package_json(dup_remove, "react").unwrap();
        let parsed_rm: serde_json::Value = serde_json::from_str(&removed_dup).unwrap();
        assert!(parsed_rm["dependencies"].get("react").is_none());
    }

    #[test]
    fn test_apply_rejects_out_of_root_target_before_writing() {
        let outer = TempTestDir::new("apply_out_of_root");
        let repo = outer.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        let outside_file = outer.path().join("other.txt");
        fs::write(&outside_file, "requests>=2.28.0\n").unwrap();

        let engine = RemediationEngine::new();
        let fix = FixAction::new("Add httpx", &outside_file, "httpx");
        assert!(engine
            .apply_fixes_transactional(&[fix], Some(&repo))
            .is_err());
        assert_eq!(
            fs::read_to_string(&outside_file).unwrap(),
            "requests>=2.28.0\n"
        );
        assert!(!engine.has_rollback_session(&repo));
    }

    #[test]
    fn test_pending_recovery_restores_unaffected_file_when_sibling_target_missing() {
        let dir = TempTestDir::new("pending_missing_target");
        let file_a = dir.path().join("requirements.txt");
        let file_b = dir.path().join("other.txt");
        fs::write(&file_a, "requests>=2.28.0\nhttpx\n").unwrap();

        let rollbacks_dir = dir.path().join(ROLLBACK_DIR);
        fs::create_dir_all(&rollbacks_dir).unwrap();
        let pending = rollbacks_dir.join("pending-400-1-1.json");
        let snapshot = RollbackSnapshot {
            timestamp: 400,
            backups: vec![
                FileBackup {
                    path: PathBuf::from("requirements.txt"),
                    original_content: "requests>=2.28.0\n".to_string(),
                    installed_content: Some("requests>=2.28.0\nhttpx\n".to_string()),
                },
                FileBackup {
                    path: PathBuf::from("other.txt"),
                    original_content: "flask\n".to_string(),
                    installed_content: Some("flask\nuvicorn\n".to_string()),
                },
            ],
            descriptions: vec!["Add deps".to_string()],
            pre_diagnostics: vec![],
            fixes: vec![],
        };
        fs::write(&pending, serde_json::to_string_pretty(&snapshot).unwrap()).unwrap();
        let _ = file_b;

        let engine = RemediationEngine::new();
        let res = engine.rollback_session(dir.path());
        assert!(res.is_err());
        assert_eq!(fs::read_to_string(&file_a).unwrap(), "requests>=2.28.0\n");
        assert!(pending.exists());
    }

    #[cfg(unix)]
    #[test]
    fn test_try_has_rollback_session_propagates_symlinked_pending_journal_error() {
        use std::os::unix::fs::symlink;

        let dir = TempTestDir::new("symlinked_pending_journal");
        let rollbacks_dir = dir.path().join(ROLLBACK_DIR);
        fs::create_dir_all(&rollbacks_dir).unwrap();
        let target = dir.path().join("real.json");
        fs::write(&target, "{}").unwrap();
        symlink(&target, rollbacks_dir.join("pending-500-1-1.json")).unwrap();

        let engine = RemediationEngine::new();
        assert!(engine.try_has_rollback_session(dir.path()).is_err());
    }
}
