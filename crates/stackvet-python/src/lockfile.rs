use crate::normalize_package_name;
use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use stackvet_core::WorkspaceMemberInfo;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LockfileData {
    pub locked_packages: HashMap<String, String>,
    pub locked_versions: HashMap<String, Vec<String>>,
    pub workspace_packages: HashMap<String, String>,
}

/// Parses uv.lock (TOML format)
pub fn parse_uv_lock(content: &str) -> LockfileData {
    let mut data = LockfileData::default();
    if let Ok(val) = toml::from_str::<toml::Value>(content) {
        if let Some(pkgs) = val.get("package").and_then(|p| p.as_array()) {
            for pkg in pkgs {
                if let (Some(name), Some(version)) = (
                    pkg.get("name").and_then(|n| n.as_str()),
                    pkg.get("version").and_then(|v| v.as_str()),
                ) {
                    let norm_name = normalize_package_name(name);
                    let is_workspace = pkg
                        .get("source")
                        .and_then(|s| s.get("workspace"))
                        .and_then(|w| w.as_bool())
                        .unwrap_or(false)
                        || pkg
                            .get("source")
                            .and_then(|s| s.get("editable"))
                            .and_then(|e| e.as_str())
                            .is_some();

                    if is_workspace {
                        data.workspace_packages
                            .insert(norm_name.clone(), version.to_string());
                    }

                    data.locked_versions
                        .entry(norm_name.clone())
                        .or_default()
                        .push(version.to_string());
                    data.locked_packages.insert(norm_name, version.to_string());
                }
            }
        }
    }
    data
}

/// Parses poetry.lock (TOML format)
pub fn parse_poetry_lock(content: &str) -> LockfileData {
    let mut data = LockfileData::default();
    if let Ok(val) = toml::from_str::<toml::Value>(content) {
        if let Some(pkgs) = val.get("package").and_then(|p| p.as_array()) {
            for pkg in pkgs {
                if let (Some(name), Some(version)) = (
                    pkg.get("name").and_then(|n| n.as_str()),
                    pkg.get("version").and_then(|v| v.as_str()),
                ) {
                    let norm_name = normalize_package_name(name);
                    let is_develop = pkg
                        .get("develop")
                        .and_then(|d| d.as_bool())
                        .unwrap_or(false);

                    if is_develop {
                        data.workspace_packages
                            .insert(norm_name.clone(), version.to_string());
                    }

                    data.locked_versions
                        .entry(norm_name.clone())
                        .or_default()
                        .push(version.to_string());
                    data.locked_packages.insert(norm_name, version.to_string());
                }
            }
        }
    }
    data
}

/// Parses Pipfile.lock (JSON format)
pub fn parse_pipfile_lock(content: &str) -> LockfileData {
    let mut data = LockfileData::default();
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(content) {
        for section in ["default", "develop"] {
            if let Some(pkgs) = val.get(section).and_then(|s| s.as_object()) {
                for (name, info) in pkgs {
                    if let Some(ver_str) = info.get("version").and_then(|v| v.as_str()) {
                        let clean_ver = ver_str.trim_start_matches('=').trim();
                        let norm_name = normalize_package_name(name);
                        data.locked_versions
                            .entry(norm_name.clone())
                            .or_default()
                            .push(clean_ver.to_string());
                        data.locked_packages
                            .insert(norm_name, clean_ver.to_string());
                    }
                }
            }
        }
    }
    data
}

/// Normalizes PEP 440 implicit numeric post-release syntax (`1.0-1` -> `1.0.post1`)
/// before normalizing `-`/`_` separators into `.`.
fn normalize_pep440_separators(rest: &str) -> String {
    let lower = rest.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut out = String::with_capacity(lower.len() + 8);
    let mut last = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'-'
            && i > 0
            && bytes[i - 1].is_ascii_digit()
            && i + 1 < bytes.len()
            && bytes[i + 1].is_ascii_digit()
        {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j == bytes.len() || matches!(bytes[j], b'.' | b'-' | b'_') {
                out.push_str(&lower[last..i]);
                out.push_str(".post");
                out.push_str(&lower[i + 1..j]);
                i = j;
                last = j;
                continue;
            }
        }
        if bytes[i] == b'-' || bytes[i] == b'_' {
            out.push_str(&lower[last..i]);
            out.push('.');
            i += 1;
            last = i;
            continue;
        }
        i += 1;
    }
    out.push_str(&lower[last..]);
    out
}

/// Consumes consecutive `<tag><digits>` runs in a single PEP 440 segment, returning any trailing bare tag.
fn parse_pep_tag_runs<F>(mut rem: &str, mut on_run: F) -> Option<&str>
where
    F: FnMut(&str, u64),
{
    while !rem.is_empty() {
        if let Some(digit_idx) = rem.find(|c: char| c.is_ascii_digit()) {
            let tag = &rem[..digit_idx];
            let digits_part = &rem[digit_idx..];
            let digit_len = digits_part
                .bytes()
                .take_while(|b| b.is_ascii_digit())
                .count();
            let n = digits_part[..digit_len].parse::<u64>().unwrap_or(0);
            on_run(tag, n);
            rem = &digits_part[digit_len..];
        } else {
            return Some(rem);
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Pep440Version {
    epoch: u64,
    release: Vec<u64>,
    // 0 = dev, 1 = alpha, 2 = beta, 3 = rc/c, 4 = final
    phase: u8,
    phase_num: u64,
    post_num: Option<u64>,
    dev_num: Option<u64>,
    local: Option<String>,
}

fn normalize_pep440_local(raw: &str) -> Option<String> {
    let norm = raw
        .trim()
        .to_ascii_lowercase()
        .replace(['-', '_'], ".")
        .split('.')
        .filter(|s| !s.is_empty())
        .map(|seg| {
            if seg.chars().all(|c| c.is_ascii_digit()) {
                let trimmed = seg.trim_start_matches('0');
                if trimmed.is_empty() {
                    "0"
                } else {
                    trimmed
                }
            } else {
                seg
            }
        })
        .collect::<Vec<_>>()
        .join(".");
    (!norm.is_empty()).then_some(norm)
}

impl Pep440Version {
    fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        // Preserve normalized PEP 440 local version label (+...) for explicit local-version pins
        let (main, local) = match trimmed.split_once('+') {
            Some((m, l)) => (m.trim(), normalize_pep440_local(l)),
            None => (trimmed, None),
        };
        let (epoch, rest) = if let Some((ep, after)) = main.split_once('!') {
            (ep.trim().parse::<u64>().ok()?, after.trim())
        } else {
            (0, main)
        };

        let norm = normalize_pep440_separators(rest);
        let parts: Vec<&str> = norm.split('.').filter(|s| !s.is_empty()).collect();
        if parts.is_empty() {
            return None;
        }

        let mut release = Vec::new();
        let mut phase: u8 = 4;
        let mut phase_num: u64 = 0;
        let mut post_num: Option<u64> = None;
        let mut dev_num: Option<u64> = None;
        let mut in_release = true;
        let mut pending_tag: Option<&str> = None;

        let apply_tag = |tag: &str,
                         num: u64,
                         phase: &mut u8,
                         phase_num: &mut u64,
                         post_num: &mut Option<u64>,
                         dev_num: &mut Option<u64>| {
            match tag {
                "dev" => {
                    if *phase == 4 && post_num.is_none() {
                        *phase = 0;
                        *phase_num = num;
                    } else {
                        *dev_num = Some(num);
                    }
                }
                "a" | "alpha" => {
                    *phase = 1;
                    *phase_num = num;
                }
                "b" | "beta" => {
                    *phase = 2;
                    *phase_num = num;
                }
                "c" | "rc" | "pre" | "preview" => {
                    *phase = 3;
                    *phase_num = num;
                }
                "post" | "r" | "rev" => {
                    *post_num = Some(num);
                }
                _ => {}
            }
        };

        for part in parts {
            if let Some(tag) = pending_tag.take() {
                if let Ok(n) = part.parse::<u64>() {
                    apply_tag(
                        tag,
                        n,
                        &mut phase,
                        &mut phase_num,
                        &mut post_num,
                        &mut dev_num,
                    );
                    continue;
                } else {
                    apply_tag(
                        tag,
                        0,
                        &mut phase,
                        &mut phase_num,
                        &mut post_num,
                        &mut dev_num,
                    );
                }
            }

            if in_release {
                if let Ok(n) = part.parse::<u64>() {
                    release.push(n);
                    continue;
                }
                in_release = false;
                if let Some(alpha_idx) = part.find(|c: char| !c.is_ascii_digit()) {
                    if alpha_idx > 0 {
                        if let Ok(n) = part[..alpha_idx].parse::<u64>() {
                            release.push(n);
                        }
                    }
                    let suffix = &part[alpha_idx..];
                    if let Some(trailing) = parse_pep_tag_runs(suffix, |tag, n| {
                        apply_tag(
                            tag,
                            n,
                            &mut phase,
                            &mut phase_num,
                            &mut post_num,
                            &mut dev_num,
                        );
                    }) {
                        pending_tag = Some(trailing);
                    }
                    continue;
                }
            }

            if let Some(trailing) = parse_pep_tag_runs(part, |tag, n| {
                if tag.is_empty() {
                    phase_num = n;
                } else {
                    apply_tag(
                        tag,
                        n,
                        &mut phase,
                        &mut phase_num,
                        &mut post_num,
                        &mut dev_num,
                    );
                }
            }) {
                pending_tag = Some(trailing);
            }
        }

        if let Some(tag) = pending_tag.take() {
            apply_tag(
                tag,
                0,
                &mut phase,
                &mut phase_num,
                &mut post_num,
                &mut dev_num,
            );
        }

        if release.is_empty() {
            return None;
        }

        Some(Self {
            epoch,
            release,
            phase,
            phase_num,
            post_num,
            dev_num,
            local,
        })
    }

    fn release_eq(&self, other: &Self) -> bool {
        if self.epoch != other.epoch {
            return false;
        }
        let max_len = self.release.len().max(other.release.len());
        (0..max_len).all(|i| {
            self.release.get(i).copied().unwrap_or(0) == other.release.get(i).copied().unwrap_or(0)
        })
    }

    fn matches_prefix(&self, prefix: &Self) -> bool {
        if self.epoch != prefix.epoch {
            return false;
        }
        prefix
            .release
            .iter()
            .enumerate()
            .all(|(i, &p)| self.release.get(i).copied().unwrap_or(0) == p)
    }
}

impl Ord for Pep440Version {
    fn cmp(&self, other: &Self) -> Ordering {
        if self.epoch != other.epoch {
            return self.epoch.cmp(&other.epoch);
        }
        let max_len = self.release.len().max(other.release.len());
        for i in 0..max_len {
            let ai = self.release.get(i).copied().unwrap_or(0);
            let bi = other.release.get(i).copied().unwrap_or(0);
            if ai != bi {
                return ai.cmp(&bi);
            }
        }
        if self.phase != other.phase {
            return self.phase.cmp(&other.phase);
        }
        if self.phase_num != other.phase_num {
            return self.phase_num.cmp(&other.phase_num);
        }
        if self.post_num != other.post_num {
            return self.post_num.cmp(&other.post_num);
        }
        match (self.dev_num, other.dev_num) {
            (Some(a), Some(b)) => a.cmp(&b),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        }
    }
}

impl PartialOrd for Pep440Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Compares two version strings using PEP 440 ordering (including pre/post/dev tags).
pub fn compare_numeric_versions(a: &str, b: &str) -> Ordering {
    if let (Some(va), Some(vb)) = (Pep440Version::parse(a), Pep440Version::parse(b)) {
        return va.cmp(&vb);
    }

    let a_clean = a.split(['-', '+']).next().unwrap_or(a);
    let b_clean = b.split(['-', '+']).next().unwrap_or(b);

    let a_nums: Vec<u64> = a_clean
        .split('.')
        .filter_map(|s| s.parse::<u64>().ok())
        .collect();
    let b_nums: Vec<u64> = b_clean
        .split('.')
        .filter_map(|s| s.parse::<u64>().ok())
        .collect();

    let max_len = a_nums.len().max(b_nums.len());
    for i in 0..max_len {
        let ai = a_nums.get(i).copied().unwrap_or(0);
        let bi = b_nums.get(i).copied().unwrap_or(0);
        match ai.cmp(&bi) {
            Ordering::Equal => continue,
            other => return other,
        }
    }
    Ordering::Equal
}

/// Checks whether a locked version satisfies a Python PEP 440 version requirement.
pub fn pep_version_satisfies(req_str: &str, locked_version: &str) -> bool {
    let r = req_str.trim();
    let l = locked_version.trim();

    if r.is_empty() || r == "*" {
        return true;
    }

    // Comma-separated specifiers (e.g. ">=2.28.0,<3.0.0")
    for part in r.split(',') {
        let spec = part.trim();
        if spec.is_empty() {
            continue;
        }

        if let Some(target) = spec.strip_prefix("==") {
            let target_trim = target.trim();
            if let Some(prefix) = target_trim.strip_suffix(".*") {
                match (Pep440Version::parse(prefix), Pep440Version::parse(l)) {
                    (Some(pv), Some(lv)) => {
                        if !lv.matches_prefix(&pv) {
                            return false;
                        }
                    }
                    _ => return false,
                }
            } else if let (Some(tv), Some(lv)) =
                (Pep440Version::parse(target_trim), Pep440Version::parse(l))
            {
                if lv.cmp(&tv) != Ordering::Equal {
                    return false;
                }
                if tv.local.is_some() && lv.local != tv.local {
                    return false;
                }
            } else if target_trim != l
                && compare_numeric_versions(l, target_trim) != Ordering::Equal
            {
                return false;
            }
        } else if let Some(target) = spec.strip_prefix("!=") {
            let target_trim = target.trim();
            if let Some(prefix) = target_trim.strip_suffix(".*") {
                if let (Some(pv), Some(lv)) =
                    (Pep440Version::parse(prefix), Pep440Version::parse(l))
                {
                    if lv.matches_prefix(&pv) {
                        return false;
                    }
                }
            } else if let (Some(tv), Some(lv)) =
                (Pep440Version::parse(target_trim), Pep440Version::parse(l))
            {
                let ver_eq =
                    lv.cmp(&tv) == Ordering::Equal && (tv.local.is_none() || lv.local == tv.local);
                if ver_eq {
                    return false;
                }
            } else if target_trim == l
                || compare_numeric_versions(l, target_trim) == Ordering::Equal
            {
                return false;
            }
        } else if let Some(target) = spec.strip_prefix("~=") {
            let target_trim = target.trim();
            if compare_numeric_versions(l, target_trim) == Ordering::Less {
                return false;
            }
            if let (Some(tv), Some(lv)) =
                (Pep440Version::parse(target_trim), Pep440Version::parse(l))
            {
                if tv.epoch != lv.epoch {
                    return false;
                }
                let prefix_len = tv.release.len().saturating_sub(1);
                if prefix_len > 0 {
                    for i in 0..prefix_len {
                        if lv.release.get(i).copied().unwrap_or(0) != tv.release[i] {
                            return false;
                        }
                    }
                }
            } else {
                let t_parts: Vec<&str> = target_trim.split('.').collect();
                let l_parts: Vec<&str> = l.split('.').collect();
                if t_parts.len() >= 3 && l_parts.len() >= 2 {
                    if t_parts[0] != l_parts[0] || t_parts[1] != l_parts[1] {
                        return false;
                    }
                } else if t_parts.len() == 2 && !l_parts.is_empty() && t_parts[0] != l_parts[0] {
                    return false;
                }
            }
        } else if let Some(target) = spec.strip_prefix(">=") {
            let target_trim = target.trim();
            let ord = compare_numeric_versions(l, target_trim);
            if ord == Ordering::Less {
                return false;
            }
        } else if let Some(target) = spec.strip_prefix("<=") {
            let target_trim = target.trim();
            let ord = compare_numeric_versions(l, target_trim);
            if ord == Ordering::Greater {
                return false;
            }
        } else if let Some(target) = spec.strip_prefix('>') {
            let target_trim = target.trim();
            if let (Some(tv), Some(lv)) =
                (Pep440Version::parse(target_trim), Pep440Version::parse(l))
            {
                // PEP 440: exclusive `>V` must NOT match post-releases of `V` unless `V` is already a post-release
                if lv.cmp(&tv) != Ordering::Greater
                    || (tv.post_num.is_none()
                        && lv.post_num.is_some()
                        && lv.release_eq(&tv)
                        && lv.phase == tv.phase
                        && lv.phase_num == tv.phase_num)
                {
                    return false;
                }
            } else if compare_numeric_versions(l, target_trim) != Ordering::Greater {
                return false;
            }
        } else if let Some(target) = spec.strip_prefix('<') {
            let target_trim = target.trim();
            if let (Some(tv), Some(lv)) =
                (Pep440Version::parse(target_trim), Pep440Version::parse(l))
            {
                // PEP 440: exclusive `<V` must NOT match pre/dev-releases sharing `V`'s base
                // unless `V` itself is pre/dev.
                let tv_is_pre = tv.phase < 4 || tv.dev_num.is_some();
                let lv_is_pre = lv.phase < 4 || lv.dev_num.is_some();
                let excluded_pre_of_same_base = !tv_is_pre && lv_is_pre && lv.release_eq(&tv);
                if lv.cmp(&tv) != Ordering::Less || excluded_pre_of_same_base {
                    return false;
                }
            } else if compare_numeric_versions(l, target_trim) != Ordering::Less {
                return false;
            }
        } else if spec.starts_with('^') || spec.starts_with('~') {
            // Poetry style constraint
            if let (Ok(req), Ok(vl)) = (VersionReq::parse(spec), Version::parse(l)) {
                if !req.matches(&vl) {
                    return false;
                }
            } else {
                let clean = spec[1..].trim();
                let ord = compare_numeric_versions(l, clean);
                if ord == Ordering::Less {
                    return false;
                }
            }
        }
    }

    true
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConstraintCompatibility {
    Compatible {
        suggested_resolution: Option<String>,
    },
    Incompatible {
        conflicting_members: Vec<(String, String)>,
        reason: String,
    },
}

/// Checks whether declared PEP 440 version constraints across workspace members are compatible.
pub fn check_pep_constraints_compatibility(
    member_declarations: &[(&str, &str)],
) -> ConstraintCompatibility {
    if member_declarations.len() <= 1 {
        let res = member_declarations.first().map(|(_, c)| c.to_string());
        return ConstraintCompatibility::Compatible {
            suggested_resolution: res,
        };
    }

    let mut non_wildcards: Vec<(&str, String)> = Vec::new();
    for &(member, constraint) in member_declarations {
        let clean = constraint.trim();
        if clean.is_empty() || clean == "*" {
            continue;
        }
        non_wildcards.push((member, clean.to_string()));
    }

    if non_wildcards.is_empty() {
        return ConstraintCompatibility::Compatible {
            suggested_resolution: Some("*".to_string()),
        };
    }

    let first_c = &non_wildcards[0].1;
    if non_wildcards.iter().all(|(_, c)| c == first_c) {
        return ConstraintCompatibility::Compatible {
            suggested_resolution: Some(first_c.clone()),
        };
    }

    // PEP 508 direct URL references (`@ https://...`): differing URLs conflict;
    // when mixed with version ranges, still verify the version-only subset for conflicts.
    let direct_urls: Vec<(&str, &str)> = non_wildcards
        .iter()
        .filter(|(_, c)| c.starts_with('@'))
        .map(|(m, c)| (*m, c.as_str()))
        .collect();
    if !direct_urls.is_empty() {
        let first_url = direct_urls[0].1;
        if direct_urls.iter().any(|(_, u)| *u != first_url) {
            return ConstraintCompatibility::Incompatible {
                conflicting_members: non_wildcards
                    .iter()
                    .map(|(m, c)| ((*m).to_string(), c.clone()))
                    .collect(),
                reason: "Members declare conflicting direct URL package references.".to_string(),
            };
        }
        let version_only: Vec<(&str, &str)> = non_wildcards
            .iter()
            .filter(|(_, c)| !c.starts_with('@'))
            .map(|(m, c)| (*m, c.as_str()))
            .collect();
        if version_only.len() >= 2 {
            if let ConstraintCompatibility::Incompatible {
                conflicting_members,
                reason,
            } = check_pep_constraints_compatibility(&version_only)
            {
                return ConstraintCompatibility::Incompatible {
                    conflicting_members,
                    reason,
                };
            }
        }
        return ConstraintCompatibility::Compatible {
            suggested_resolution: None,
        };
    }

    // Extract candidate versions
    let mut all_candidates: Vec<String> = vec!["0.0.0".to_string()];
    let mut expanded_bases: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (_, c) in &non_wildcards {
        for part in c.split(',') {
            let full_target = part
                .trim_start_matches(|ch: char| !ch.is_ascii_digit())
                .trim();
            let clean_part = full_target
                .trim_end_matches(|ch: char| !ch.is_ascii_digit())
                .trim();
            if !clean_part.is_empty() && expanded_bases.insert(clean_part.to_string()) {
                if !all_candidates.contains(&clean_part.to_string()) {
                    all_candidates.push(clean_part.to_string());
                }
                let nums: Vec<u64> = clean_part
                    .split('.')
                    .filter_map(|s| s.parse().ok())
                    .collect();
                if nums.len() >= 3 {
                    let c1 = format!("{}.{}.{}", nums[0], nums[1], nums[2] + 1);
                    if !all_candidates.contains(&c1) {
                        all_candidates.push(c1);
                    }
                    let c2 = format!("{}.{}.0", nums[0], nums[1] + 1);
                    if !all_candidates.contains(&c2) {
                        all_candidates.push(c2);
                    }
                    if nums[2] > 0 {
                        let c3 = format!("{}.{}.{}", nums[0], nums[1], nums[2] - 1);
                        if !all_candidates.contains(&c3) {
                            all_candidates.push(c3);
                        }
                    }
                    if nums[1] > 0 {
                        let c4 = format!("{}.{}.0", nums[0], nums[1] - 1);
                        if !all_candidates.contains(&c4) {
                            all_candidates.push(c4);
                        }
                    }
                    if nums[0] > 0 {
                        let c5 = format!("{}.0.0", nums[0] - 1);
                        if !all_candidates.contains(&c5) {
                            all_candidates.push(c5);
                        }
                    }
                } else if nums.len() == 2 {
                    let c1 = format!("{}.{}.0", nums[0], nums[1]);
                    if !all_candidates.contains(&c1) {
                        all_candidates.push(c1);
                    }
                    let c2 = format!("{}.{}", nums[0], nums[1] + 1);
                    if !all_candidates.contains(&c2) {
                        all_candidates.push(c2);
                    }
                    let c3 = format!("{}.{}.0", nums[0], nums[1] + 1);
                    if !all_candidates.contains(&c3) {
                        all_candidates.push(c3);
                    }
                    if nums[1] > 0 {
                        let c4 = format!("{}.{}", nums[0], nums[1] - 1);
                        if !all_candidates.contains(&c4) {
                            all_candidates.push(c4);
                        }
                        let c5 = format!("{}.{}.0", nums[0], nums[1] - 1);
                        if !all_candidates.contains(&c5) {
                            all_candidates.push(c5);
                        }
                    }
                    if nums[0] > 0 {
                        let c6 = format!("{}.0", nums[0] - 1);
                        if !all_candidates.contains(&c6) {
                            all_candidates.push(c6);
                        }
                        let c7 = format!("{}.0.0", nums[0] - 1);
                        if !all_candidates.contains(&c7) {
                            all_candidates.push(c7);
                        }
                    }
                } else if nums.len() == 1 {
                    let c1 = format!("{}.0.0", nums[0]);
                    if !all_candidates.contains(&c1) {
                        all_candidates.push(c1);
                    }
                    let c2 = format!("{}", nums[0] + 1);
                    if !all_candidates.contains(&c2) {
                        all_candidates.push(c2);
                    }
                    let c3 = format!("{}.0.0", nums[0] + 1);
                    if !all_candidates.contains(&c3) {
                        all_candidates.push(c3);
                    }
                    if nums[0] > 0 {
                        let c4 = format!("{}", nums[0] - 1);
                        if !all_candidates.contains(&c4) {
                            all_candidates.push(c4);
                        }
                        let c5 = format!("{}.0.0", nums[0] - 1);
                        if !all_candidates.contains(&c5) {
                            all_candidates.push(c5);
                        }
                    }
                }
            }
            // Preserve full target string (including `+local` labels and pre-release suffixes) as a candidate
            if !full_target.is_empty() && !all_candidates.contains(&full_target.to_string()) {
                all_candidates.push(full_target.to_string());
            }
        }
    }

    let mut satisfying_version: Option<String> = None;
    for v in &all_candidates {
        if non_wildcards
            .iter()
            .all(|(_, c)| pep_version_satisfies(c, v))
        {
            satisfying_version = Some(v.clone());
            break;
        }
    }

    if satisfying_version.is_some() {
        let best_constraint = non_wildcards.iter().map(|(_, c)| c.clone()).find(|c| {
            all_candidates
                .iter()
                .filter(|cand| pep_version_satisfies(c, cand))
                .all(|cand| {
                    non_wildcards
                        .iter()
                        .all(|(_, other)| pep_version_satisfies(other, cand))
                })
        });

        ConstraintCompatibility::Compatible {
            suggested_resolution: best_constraint,
        }
    } else {
        let conflicting_members = member_declarations
            .iter()
            .map(|&(m, c)| (m.to_string(), c.to_string()))
            .collect();
        let summary = member_declarations
            .iter()
            .map(|(m, c)| format!("'{}' declares '{}'", m, c))
            .collect::<Vec<_>>()
            .join(", ");
        ConstraintCompatibility::Incompatible {
            conflicting_members,
            reason: format!(
                "No compatible version satisfies all declared constraints ({})",
                summary
            ),
        }
    }
}

/// Discovers Python workspace members defined in pyproject.toml ([tool.uv.workspace] or poetry) or subdirectories.
pub fn discover_python_workspace_members(
    root: &Path,
    pyproject: Option<&toml::Value>,
) -> Vec<WorkspaceMemberInfo> {
    let mut members = Vec::new();
    let mut discovered_manifests = std::collections::HashSet::new();

    let mut globs: Vec<String> = Vec::new();

    if let Some(val) = pyproject {
        // 1. [tool.uv.workspace] members = [...]
        if let Some(uv_members) = val
            .get("tool")
            .and_then(|t| t.get("uv"))
            .and_then(|u| u.get("workspace"))
            .and_then(|w| w.get("members"))
            .and_then(|m| m.as_array())
        {
            for m in uv_members {
                if let Some(s) = m.as_str() {
                    globs.push(s.to_string());
                }
            }
        }

        // 2. [tool.poetry.dependencies] local paths
        if let Some(poetry_deps) = val
            .get("tool")
            .and_then(|t| t.get("poetry"))
            .and_then(|p| p.get("dependencies"))
            .and_then(|d| d.as_table())
        {
            for (_, dep_val) in poetry_deps {
                if let Some(path_str) = dep_val.get("path").and_then(|p| p.as_str()) {
                    globs.push(path_str.to_string());
                }
            }
        }
    }

    // Fallback conventions if no explicit workspace config
    if globs.is_empty() {
        let conventions = ["packages/*", "services/*", "apps/*", "libs/*", "modules/*"];
        for conv in conventions {
            let parent = conv.trim_end_matches("/*");
            if root.join(parent).is_dir() {
                globs.push(conv.to_string());
            }
        }
    }

    let root_manifest_path = root.join("pyproject.toml");

    let mut add_member_from_dir = |dir: &Path| {
        let manifest_path = dir.join("pyproject.toml");
        if manifest_path.is_file() && manifest_path != root_manifest_path {
            let canonical = manifest_path
                .canonicalize()
                .unwrap_or_else(|_| manifest_path.clone());
            if !discovered_manifests.insert(canonical) {
                return;
            }
            if let Ok(content) = fs::read_to_string(&manifest_path) {
                if let Ok(val) = toml::from_str::<toml::Value>(&content) {
                    let fallback_name = dir
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .to_string();
                    let name = val
                        .get("project")
                        .and_then(|p| p.get("name"))
                        .and_then(|n| n.as_str())
                        .or_else(|| {
                            val.get("tool")
                                .and_then(|t| t.get("poetry"))
                                .and_then(|p| p.get("name"))
                                .and_then(|n| n.as_str())
                        })
                        .unwrap_or(&fallback_name);
                    let norm_name = normalize_package_name(name);

                    let version = val
                        .get("project")
                        .and_then(|p| p.get("version"))
                        .and_then(|v| v.as_str())
                        .or_else(|| {
                            val.get("tool")
                                .and_then(|t| t.get("poetry"))
                                .and_then(|p| p.get("version"))
                                .and_then(|v| v.as_str())
                        })
                        .map(|s| s.to_string());

                    let parsed = crate::parse_pyproject_toml(&content, &manifest_path).ok();
                    let (dependencies, dev_dependencies) = parsed
                        .map(|p| (p.direct_dependencies, p.dev_dependencies))
                        .unwrap_or_default();

                    members.push(WorkspaceMemberInfo {
                        name: norm_name,
                        version,
                        manifest_path,
                        root_dir: dir.to_path_buf(),
                        dependencies,
                        dev_dependencies,
                        peer_dependencies: HashMap::new(),
                        optional_dependencies: HashMap::new(),
                        scripts: HashMap::new(),
                    });
                }
            }
        }
    };

    for pattern in globs {
        let pattern_clean = pattern.trim_end_matches('/').replace('\\', "/");
        if pattern_clean.ends_with("/*") {
            let parent_dir = &pattern_clean[..pattern_clean.len() - 2];
            let target_parent = root.join(parent_dir);
            if let Ok(entries) = fs::read_dir(target_parent) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        let name = path.file_name().unwrap_or_default().to_string_lossy();
                        if !matches!(
                            name.as_ref(),
                            ".venv" | "venv" | "__pycache__" | ".git" | "target" | "dist" | "build"
                        ) {
                            add_member_from_dir(&path);
                        }
                    }
                }
            }
        } else {
            let target_dir = root.join(&pattern_clean);
            if target_dir.is_dir() {
                add_member_from_dir(&target_dir);
            }
        }
    }

    members.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.manifest_path.cmp(&b.manifest_path))
    });
    members
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies uv package versions and normalized workspace package names are retained.
    #[test]
    fn test_parse_uv_lock() {
        let content = r#"
version = 1
revision = 1

[[package]]
name = "requests"
version = "2.28.2"

[[package]]
name = "pydantic"
version = "2.6.0"

[[package]]
name = "local_pkg"
version = "0.1.0"
source = { workspace = true }
"#;

        let data = parse_uv_lock(content);
        assert_eq!(
            data.locked_packages.get("requests").map(|s| s.as_str()),
            Some("2.28.2")
        );
        assert_eq!(
            data.locked_packages.get("pydantic").map(|s| s.as_str()),
            Some("2.6.0")
        );
        assert_eq!(
            data.workspace_packages.get("local-pkg").map(|s| s.as_str()),
            Some("0.1.0")
        );
    }

    /// Verifies Poetry versions and development workspace packages are retained.
    #[test]
    fn test_parse_poetry_lock() {
        let content = r#"
[[package]]
name = "fastapi"
version = "0.110.0"

[[package]]
name = "shared_lib"
version = "1.0.0"
develop = true
"#;

        let data = parse_poetry_lock(content);
        assert_eq!(
            data.locked_packages.get("fastapi").map(|s| s.as_str()),
            Some("0.110.0")
        );
        assert_eq!(
            data.workspace_packages
                .get("shared-lib")
                .map(|s| s.as_str()),
            Some("1.0.0")
        );
    }

    /// Verifies Python bounds, exact pins, and compatible release constraints.
    #[test]
    fn test_pep_version_satisfies() {
        assert!(pep_version_satisfies(">=2.28.0", "2.28.2"));
        assert!(pep_version_satisfies(">=2.28.0", "2.28.0"));
        assert!(!pep_version_satisfies(">=2.28.0", "2.27.9"));

        assert!(pep_version_satisfies(">=2.28.0, <3.0.0", "2.31.0"));
        assert!(!pep_version_satisfies(">=2.28.0, <3.0.0", "3.0.1"));

        assert!(pep_version_satisfies("==0.100.0", "0.100.0"));
        assert!(!pep_version_satisfies("==0.100.0", "0.100.1"));

        assert!(pep_version_satisfies("~=1.4.5", "1.4.9"));
        assert!(!pep_version_satisfies("~=1.4.5", "1.5.0"));

        assert!(pep_version_satisfies("^1.2.0", "1.3.0"));
        assert!(!pep_version_satisfies("^1.2.0", "2.0.0"));

        // Wildcard boundaries must not match 1.20.0 for ==1.2.*
        assert!(pep_version_satisfies("==1.2.*", "1.2.0"));
        assert!(pep_version_satisfies("==1.2.*", "1.2.9"));
        assert!(pep_version_satisfies("==1.2.*", "1.2"));
        assert!(!pep_version_satisfies("==1.2.*", "1.20.0"));
        assert!(pep_version_satisfies("!=1.2.*", "1.20.0"));
        assert!(!pep_version_satisfies("!=1.2.*", "1.2.5"));

        // PEP 440 pre-release ordering (rc/a/b/dev/post)
        assert_eq!(
            compare_numeric_versions("1.2.3rc1", "1.2.3"),
            Ordering::Less
        );
        assert_eq!(
            compare_numeric_versions("1.2.3rc1", "1.2.0"),
            Ordering::Greater
        );
        assert_eq!(
            compare_numeric_versions("1.2.3a1", "1.2.3b1"),
            Ordering::Less
        );
        assert_eq!(
            compare_numeric_versions("1.2.3.dev1", "1.2.3a1"),
            Ordering::Less
        );
        assert_eq!(
            compare_numeric_versions("1.2.3", "1.2.3.post1"),
            Ordering::Less
        );
        // PEP 440 exclusive bounds exclude pre-releases of final upper bounds and post-releases of non-post lower bounds
        assert!(!pep_version_satisfies(">=1.2.3rc1,<1.2.3", "1.2.3rc2"));
        assert!(pep_version_satisfies(">=1.2.3rc1,<1.2.3rc3", "1.2.3rc2"));
        assert!(!pep_version_satisfies(">=1.2.3,<2.0.0", "1.2.3rc1"));
        assert!(!pep_version_satisfies(">1.0.0", "1.0.0.post1"));
        assert!(!pep_version_satisfies(">1.0.0rc1", "1.0.0rc1.post1"));
        assert!(pep_version_satisfies(">1.0.0rc1.post1", "1.0.0rc1.post2"));
        // PEP 440 local labels & numeric local segment normalization
        assert!(pep_version_satisfies("==1.0.0+cpu", "1.0.0+cpu"));
        assert!(pep_version_satisfies("==1.0.0+cpu.01", "1.0.0+cpu.1"));
        assert!(!pep_version_satisfies("!=1.0.0+cpu.01", "1.0.0+cpu.1"));
        assert!(!pep_version_satisfies("==1.0.0+cpu", "1.0.0+gpu"));
        assert!(pep_version_satisfies("!=1.0.0+cpu", "1.0.0+gpu"));
        assert!(pep_version_satisfies("==1.0.0", "1.0.0+gpu"));

        // Adjacent PEP 440 pre/post/dev suffixes within one dot-segment
        assert!(pep_version_satisfies("==1.0rc1post1", "1.0rc1.post1"));
        assert!(pep_version_satisfies("==1.0rc1dev1", "1.0rc1.dev1"));
        assert!(pep_version_satisfies("==1.0.post1dev2", "1.0.post1.dev2"));

        // PEP 440 exclusive `<V` on post-releases, dev-releases, and pre-releases
        assert!(!pep_version_satisfies("<1.0.post1", "1.0rc1"));
        assert!(!pep_version_satisfies("<1.0.post1", "1.0.post1.dev1"));
        assert!(pep_version_satisfies("<1.0.post1", "1.0"));
        assert!(pep_version_satisfies("<1.0.post1", "1.0.post0"));
        assert!(pep_version_satisfies("<1.0.post1.dev2", "1.0.post1.dev1"));
        assert!(!pep_version_satisfies("<1.0", "1.0.dev1"));
        assert!(pep_version_satisfies("<1.0rc2", "1.0rc2.dev1"));

        // Implicit PEP 440 numeric post-release (`1.0-1` == `1.0.post1`, not `1.0.1`)
        assert!(pep_version_satisfies("==1.0-1", "1.0.post1"));
        assert!(!pep_version_satisfies("==1.0-1", "1.0.1"));
        assert!(pep_version_satisfies("==1.0rc1-2", "1.0rc1.post2"));
    }

    #[test]
    fn test_pr77_pep_epochs_take_precedence_over_release_segments() {
        for (constraint, version, expected) in [
            (">=1!1.0", "999.0", false),
            (">=1!1.0", "1!1.0.0", true),
            (">=1!1.0", "2!0.1", true),
            ("==1!1.2.*", "1!1.2.9", true),
            ("==1!1.2.*", "1.2.9", false),
            ("==1!1.2.*", "1!1.20", false),
        ] {
            assert_eq!(
                pep_version_satisfies(constraint, version),
                expected,
                "{constraint} against {version}"
            );
        }
    }

    #[test]
    fn test_check_pep_constraints_compatibility() {
        // Compatible ranges
        let decls = [("api", ">=2.0.0,<3.0.0"), ("worker", ">=2.5.0,<3.0.0")];
        let res = check_pep_constraints_compatibility(&decls);
        assert!(matches!(res, ConstraintCompatibility::Compatible { .. }));

        // Incompatible ranges
        let conflict = [("api", ">=2.0.0,<3.0.0"), ("worker", ">=1.10.0,<2.0.0")];
        let res_conflict = check_pep_constraints_compatibility(&conflict);
        assert!(matches!(
            res_conflict,
            ConstraintCompatibility::Incompatible { .. }
        ));

        // Compatible with wildcard
        let with_wc = [("api", "*"), ("worker", ">=1.0.0")];
        let res_wc = check_pep_constraints_compatibility(&with_wc);
        assert!(matches!(res_wc, ConstraintCompatibility::Compatible { .. }));

        // Compatible with two-part versions and padded candidates
        let two_part = [("api", ">=2.25"), ("worker", ">=2.25.0,<3.0.0")];
        let res_two_part = check_pep_constraints_compatibility(&two_part);
        assert!(matches!(
            res_two_part,
            ConstraintCompatibility::Compatible { .. }
        ));

        // Rejection of looser constraint when one has != exclusion
        let with_exclusion = [("api", ">=2.0.0"), ("worker", ">=2.0.0, !=2.1.0")];
        let res_excl = check_pep_constraints_compatibility(&with_exclusion);
        if let ConstraintCompatibility::Compatible {
            suggested_resolution,
        } = res_excl
        {
            assert_eq!(suggested_resolution.as_deref(), Some(">=2.0.0, !=2.1.0"));
        } else {
            panic!("Expected compatible with exclusion resolution");
        }

        // Differing lower bounds pick the tighter lower bound
        let diff_lower = [("api", ">=2.0.0"), ("worker", ">=2.4.0")];
        let res_lower = check_pep_constraints_compatibility(&diff_lower);
        if let ConstraintCompatibility::Compatible {
            suggested_resolution,
        } = res_lower
        {
            assert_eq!(suggested_resolution.as_deref(), Some(">=2.4.0"));
        } else {
            panic!("Expected compatible with tighter lower bound");
        }

        // Upper and lower bound overlap where neither alone is a subset
        let upper_lower = [("api", ">=1.0.0"), ("worker", "<=3.0.0")];
        let res_ul = check_pep_constraints_compatibility(&upper_lower);
        if let ConstraintCompatibility::Compatible {
            suggested_resolution,
        } = res_ul
        {
            assert_eq!(suggested_resolution, None);
        } else {
            panic!("Expected compatible with None suggested_resolution");
        }

        // Direct URL conflicts must be flagged Incompatible rather than recommending one URL
        let url_conflict = [
            ("api", "@ https://example.com/a.whl"),
            ("worker", "@ https://example.com/b.whl"),
        ];
        assert!(matches!(
            check_pep_constraints_compatibility(&url_conflict),
            ConstraintCompatibility::Incompatible { .. }
        ));

        // Mixed direct URL + conflicting version ranges must still flag version conflicts
        let mixed_conflict = [
            ("api", ">=2.0.0"),
            ("worker", "<2.0.0"),
            ("web", "@ https://example.com/pkg.whl"),
        ];
        assert!(matches!(
            check_pep_constraints_compatibility(&mixed_conflict),
            ConstraintCompatibility::Incompatible { .. }
        ));

        // Local label pin in one member + looser lower bound in another must stay compatible
        let local_label_compat = [("api", "==1.0+cpu"), ("worker", ">=1.0")];
        assert!(matches!(
            check_pep_constraints_compatibility(&local_label_compat),
            ConstraintCompatibility::Compatible { .. }
        ));
    }
}
