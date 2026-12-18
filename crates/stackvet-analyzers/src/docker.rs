use anyhow::Result;
use stackvet_core::{
    Analyzer, Diagnostic, DiagnosticLocation, LanguageTarget, ProjectContext, Severity, TextSpan,
};
use std::fs;
use std::path::Path;

pub struct DockerAnalyzer;

impl Default for DockerAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

/// Joins backslash-continued lines in a Dockerfile into logical instructions paired with
/// their 1-based starting line number, skipping standalone `#` comment lines.
fn parse_dockerfile_instructions(content: &str) -> Vec<(usize, String)> {
    let mut instructions = Vec::new();
    let mut current = String::new();
    let mut start_line: Option<usize> = None;
    let mut continuing = false;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_num = idx + 1;
        let trimmed = raw_line.trim();

        if trimmed.is_empty() {
            if !continuing && !current.is_empty() {
                instructions.push((start_line.unwrap_or(line_num), std::mem::take(&mut current)));
                start_line = None;
            }
            continue;
        }

        // Dockerfile comments inside or outside continuations do not participate in instructions
        if trimmed.starts_with('#') {
            continue;
        }

        if start_line.is_none() {
            start_line = Some(line_num);
        }

        let has_continuation = trimmed.ends_with('\\');
        let piece = if has_continuation {
            trimmed.trim_end_matches('\\').trim_end()
        } else {
            trimmed
        };

        if !current.is_empty() && !piece.is_empty() {
            current.push(' ');
        }
        current.push_str(piece);

        if has_continuation {
            continuing = true;
        } else {
            continuing = false;
            instructions.push((start_line.unwrap_or(line_num), std::mem::take(&mut current)));
            start_line = None;
        }
    }

    if !current.is_empty() {
        instructions.push((start_line.unwrap_or(1), current));
    }

    instructions
}

fn is_root_user_spec(user_arg: &str) -> bool {
    let first_tok = user_arg.split_whitespace().next().unwrap_or("").trim();
    let user_part = first_tok.split(':').next().unwrap_or(first_tok);
    user_part.eq_ignore_ascii_case("root") || user_part == "0"
}

impl DockerAnalyzer {
    pub fn new() -> Self {
        Self
    }

    fn analyze_dockerfile(
        &self,
        path: &Path,
        content: &str,
        diags: &mut Vec<Diagnostic>,
        root: &Path,
    ) {
        let instructions = parse_dockerfile_instructions(content);
        let mut final_stage_has_non_root_user = false;
        let mut has_healthcheck = false;
        let mut has_expose = false;
        let mut has_copy_before_deps = false;
        let mut found_copy_in_stage = false;
        let mut found_web_server = false;
        let mut uses_python = false;
        let mut has_python_unbuffered = false;
        let mut has_python_dontwritebytecode = false;

        let web_keywords = [
            "uvicorn", "gunicorn", "fastapi", "flask", "django", "next", "vite",
        ];

        // DOC-003: Missing .dockerignore
        let dockerignore = path.parent().unwrap_or(root).join(".dockerignore");
        let root_dockerignore = root.join(".dockerignore");
        if !dockerignore.is_file() && !root_dockerignore.is_file() {
            diags.push(
                Diagnostic::builder("DOC-003", Severity::Warning, LanguageTarget::Docker)
                    .message("Missing .dockerignore file in project directory")
                    .file(path)
                    .explanation(
                        "Without a .dockerignore file, sensitive files (.env, .git, venv, node_modules) may be copied into the container build context, bloating image size and leaking secrets.",
                    )
                    .remediation("Create a .dockerignore excluding .git, .env, __pycache__, node_modules, and virtual environments.")
                    .build(),
            );
        }

        for &(line_num, ref instr) in &instructions {
            let trimmed = instr.trim();
            let upper = trimmed.to_uppercase();

            // Multi-stage build boundary: reset per-stage state
            if upper.starts_with("FROM ") {
                found_copy_in_stage = false;
                final_stage_has_non_root_user = false;
            }

            // Track final-stage USER status (USER root resets back to root execution)
            if let Some(rest) = upper.strip_prefix("USER ") {
                let raw_arg = trimmed[5..].trim();
                final_stage_has_non_root_user =
                    !rest.trim().is_empty() && !is_root_user_spec(raw_arg);
            }
            if upper.starts_with("HEALTHCHECK ") {
                has_healthcheck = true;
            }
            if upper.starts_with("EXPOSE ") {
                has_expose = true;
            }

            let lower = trimmed.to_ascii_lowercase();
            if lower.contains("python") || lower.contains("pip ") || lower.contains("pip3 ") {
                uses_python = true;
            }

            for kw in web_keywords {
                if lower.contains(kw) {
                    found_web_server = true;
                    break;
                }
            }

            if upper.contains("PYTHONUNBUFFERED") {
                has_python_unbuffered = true;
            }
            if upper.contains("PYTHONDONTWRITEBYTECODE") {
                has_python_dontwritebytecode = true;
            }

            // DOC-002: Unpinned base image tag (skipping --platform=... flags, scratch, and ARG variables)
            if upper.starts_with("FROM ") {
                let parts: Vec<&str> = trimmed.split_whitespace().collect();
                if let Some(&image) = parts[1..].iter().find(|tok| !tok.starts_with("--")) {
                    if !image.eq_ignore_ascii_case("scratch") && !image.starts_with('$') {
                        let has_digest = image.contains("@sha256:") || image.contains("@sha512:");
                        let tag_part = image.split('@').next().unwrap_or(image);
                        if !has_digest && (!tag_part.contains(':') || tag_part.ends_with(":latest"))
                        {
                            diags.push(
                                Diagnostic::builder("DOC-002", Severity::Warning, LanguageTarget::Docker)
                                    .message(format!("Unpinned base image tag '{}'", image))
                                    .location(DiagnosticLocation::new(path.to_path_buf()).with_span(TextSpan::single_line(line_num, 1, 1)))
                                    .explanation("Using untagged or ':latest' base images makes builds non-reproducible and vulnerable to breaking upstream changes.")
                                    .remediation("Pin image to a specific version or digest, e.g. 'python:3.12-slim'.")
                                    .build(),
                            );
                        }
                    }
                }
            }

            // DOC-006: Secrets in ARG / ENV
            if upper.starts_with("ARG ") || upper.starts_with("ENV ") {
                for secret_word in ["PASSWORD", "SECRET", "TOKEN", "API_KEY", "PRIVATE_KEY"] {
                    if upper.contains(secret_word) && !upper.contains("ARG_NAME") {
                        diags.push(
                            Diagnostic::builder("DOC-006", Severity::Critical, LanguageTarget::Docker)
                                .message(format!("Potential sensitive secret defined in Dockerfile: '{}'", secret_word))
                                .location(DiagnosticLocation::new(path.to_path_buf()).with_span(TextSpan::single_line(line_num, 1, 1)))
                                .explanation("Values in ARG and ENV instructions are permanently embedded in Docker image layer metadata and visible via 'docker inspect'.")
                                .remediation("Use Docker BuildKit secrets mount (--mount=type=secret) or runtime environment variables.")
                                .build(),
                        );
                        break;
                    }
                }
            }

            // DOC-007: apt-get without clean
            if upper.contains("APT-GET INSTALL") && !upper.contains("/VAR/LIB/APT/LISTS") {
                diags.push(
                    Diagnostic::builder("DOC-007", Severity::Warning, LanguageTarget::Docker)
                        .message("apt-get install without cleaning /var/lib/apt/lists/*")
                        .location(
                            DiagnosticLocation::new(path.to_path_buf())
                                .with_span(TextSpan::single_line(line_num, 1, 1)),
                        )
                        .explanation(
                            "Uncleaned apt package lists bloat the Docker image layer cache.",
                        )
                        .remediation(
                            "Append '&& rm -rf /var/lib/apt/lists/*' to the apt-get RUN command.",
                        )
                        .build(),
                );
            }

            // DOC-008: pip install without --no-cache-dir
            if upper.contains("PIP INSTALL")
                && !upper.contains("--NO-CACHE-DIR")
                && !upper.contains("PIP_NO_CACHE_DIR")
            {
                diags.push(
                    Diagnostic::builder("DOC-008", Severity::Warning, LanguageTarget::Docker)
                        .message("pip install without --no-cache-dir")
                        .location(DiagnosticLocation::new(path.to_path_buf()).with_span(TextSpan::single_line(line_num, 1, 1)))
                        .explanation("Pip stores downloaded wheel caches inside the layer, needlessly inflating container size.")
                        .remediation("Add '--no-cache-dir' to pip install or set 'ENV PIP_NO_CACHE_DIR=1'.")
                        .build(),
                );
            }

            // DOC-012: ADD used instead of COPY
            if upper.starts_with("ADD ")
                && !trimmed.contains(".tar")
                && !trimmed.contains(".gz")
                && !trimmed.contains("http://")
                && !trimmed.contains("https://")
            {
                diags.push(
                    Diagnostic::builder("DOC-012", Severity::Warning, LanguageTarget::Docker)
                        .message("Use COPY instead of ADD for local files")
                        .location(DiagnosticLocation::new(path.to_path_buf()).with_span(TextSpan::single_line(line_num, 1, 1)))
                        .explanation("ADD has unexpected behaviors such as automatic tar extraction and remote URL fetching. Docker best practice recommends COPY for local files.")
                        .remediation("Replace 'ADD' with 'COPY'.")
                        .build(),
                );
            }

            // DOC-013: sudo installed or used
            if upper.contains("SUDO ") || upper.contains("APT-GET INSTALL SUDO") {
                diags.push(
                    Diagnostic::builder("DOC-013", Severity::Error, LanguageTarget::Docker)
                        .message("Insecure sudo installed or executed in container")
                        .location(DiagnosticLocation::new(path.to_path_buf()).with_span(TextSpan::single_line(line_num, 1, 1)))
                        .explanation("Installing sudo in containers increases attack surface and introduces privilege escalation vulnerabilities.")
                        .remediation("Remove sudo and configure permissions directly using the USER instruction.")
                        .build(),
                );
            }

            // DOC-001: Layer caching check (COPY . . before pip/pnpm/npm install within same stage)
            if upper.starts_with("COPY ") && !upper.contains("--FROM=") {
                let copy_args: Vec<&str> = trimmed
                    .split_whitespace()
                    .skip(1)
                    .filter(|t| !t.starts_with("--"))
                    .collect();
                if copy_args
                    .first()
                    .is_some_and(|&src| src == "." || src == "./")
                {
                    found_copy_in_stage = true;
                }
            }
            if found_copy_in_stage
                && (upper.contains("PIP INSTALL")
                    || upper.contains("PNPM INSTALL")
                    || upper.contains("NPM INSTALL"))
            {
                has_copy_before_deps = true;
            }
        }

        // DOC-001: Layer Caching
        if has_copy_before_deps {
            diags.push(
                Diagnostic::builder("DOC-001", Severity::Warning, LanguageTarget::Docker)
                    .message("Source code copied before package dependency installation invalidating build cache")
                    .file(path)
                    .explanation("Copying the entire repository before installing requirements causes any source code change to invalidate the dependency install cache layer.")
                    .remediation("Copy requirement manifests first (e.g. 'COPY requirements.txt .'), install dependencies, then copy source code.")
                    .build(),
            );
        }

        // DOC-004: Root user execution
        if !final_stage_has_non_root_user {
            diags.push(
                Diagnostic::builder("DOC-004", Severity::Error, LanguageTarget::Docker)
                    .message("Container executes as root user (missing non-root USER instruction)")
                    .file(path)
                    .explanation("Running containers as root violates the principle of least privilege. In the event of a container breakout, the attacker gains host root privileges.")
                    .remediation("Create and switch to a non-root user (e.g. 'USER appuser' or 'USER 1001').")
                    .build(),
            );
        }

        // DOC-005: Missing HEALTHCHECK
        if found_web_server && !has_healthcheck {
            diags.push(
                Diagnostic::builder("DOC-005", Severity::Warning, LanguageTarget::Docker)
                    .message("Web application container missing HEALTHCHECK instruction")
                    .file(path)
                    .explanation("Container orchestrators (Docker Swarm, Kubernetes, ECS) rely on HEALTHCHECK to detect hung or unresponsive web processes.")
                    .remediation("Add a HEALTHCHECK instruction, e.g. 'HEALTHCHECK CMD curl -f http://localhost:8000/health || exit 1'.")
                    .build(),
            );
        }

        // DOC-011: Web server without EXPOSE
        if found_web_server && !has_expose {
            diags.push(
                Diagnostic::builder("DOC-011", Severity::Warning, LanguageTarget::Docker)
                    .message("Web server detected but no EXPOSE instruction declared")
                    .file(path)
                    .explanation("Declaring EXPOSE documents intended communication ports for documentation and automatic port mapping.")
                    .remediation("Add 'EXPOSE 8000' or appropriate port.")
                    .build(),
            );
        }

        // DOC-009: Missing PYTHONUNBUFFERED
        if uses_python && !has_python_unbuffered {
            diags.push(
                Diagnostic::builder("DOC-009", Severity::Info, LanguageTarget::Docker)
                    .message("Python container missing ENV PYTHONUNBUFFERED=1")
                    .file(path)
                    .explanation("Without PYTHONUNBUFFERED=1, Python buffers stdout/stderr, delaying container log streaming in docker logs and cloud log aggregators.")
                    .remediation("Add 'ENV PYTHONUNBUFFERED=1' near top of Dockerfile.")
                    .build(),
            );
        }

        // DOC-010: Missing PYTHONDONTWRITEBYTECODE
        if uses_python && !has_python_dontwritebytecode {
            diags.push(
                Diagnostic::builder("DOC-010", Severity::Info, LanguageTarget::Docker)
                    .message("Python container missing ENV PYTHONDONTWRITEBYTECODE=1")
                    .file(path)
                    .explanation("Prevents Python from writing unnecessary .pyc files to the container filesystem.")
                    .remediation("Add 'ENV PYTHONDONTWRITEBYTECODE=1'.")
                    .build(),
            );
        }
    }
}

impl Analyzer for DockerAnalyzer {
    fn name(&self) -> &'static str {
        "DockerAnalyzer"
    }

    fn language(&self) -> LanguageTarget {
        LanguageTarget::Docker
    }

    fn analyze(&self, ctx: &ProjectContext) -> Result<Vec<Diagnostic>> {
        let mut diagnostics = Vec::new();
        for dockerfile in &ctx.dockerfiles {
            if let Ok(content) = fs::read_to_string(dockerfile) {
                self.analyze_dockerfile(dockerfile, &content, &mut diagnostics, &ctx.root);
            }
        }
        Ok(diagnostics)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pr77_docker_reports_continued_unpinned_image_at_from_line() {
        let source = concat!(
            "FROM --platform=linux/amd64 \\\n",
            "# image follows\n",
            "  alpine:latest AS builder\n",
            "FROM $RUNTIME_IMAGE\n",
            "# python and pip are absent from the instructions\n",
            "USER 0:1000\n",
            "USER 1000:0\n",
        );
        let mut diags = Vec::new();
        DockerAnalyzer::new().analyze_dockerfile(
            Path::new("Dockerfile"),
            source,
            &mut diags,
            Path::new("."),
        );
        let unpinned: Vec<_> = diags.iter().filter(|d| d.rule_id.0 == "DOC-002").collect();
        assert_eq!(unpinned.len(), 1);
        assert_eq!(unpinned[0].location.span.unwrap().start_line, 1);
        assert!(unpinned[0].message.contains("alpine:latest"));
        assert!(!diags
            .iter()
            .any(|d| matches!(d.rule_id.0.as_str(), "DOC-004" | "DOC-009" | "DOC-010")));
    }

    #[test]
    fn test_docker_multiline_continuations_platform_scratch_multistage_and_user_root() {
        let dir = std::env::temp_dir().join("stackvet_docker_ast_improvements");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(".dockerignore"), ".git\n").unwrap();

        let dockerfile = dir.join("Dockerfile");
        let content = r#"
FROM --platform=linux/amd64 python:3.12-slim AS builder
COPY . /src
RUN apt-get update && \
    apt-get install -y curl && \
    rm -rf /var/lib/apt/lists/*
RUN python -m compileall /src

FROM scratch AS final_scratch
COPY --from=builder /src /app

FROM python:3.12-slim AS runtime
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1
COPY requirements.txt .
RUN pip install \
    --no-cache-dir -r requirements.txt
USER appuser
USER root
"#;
        let mut diags = Vec::new();
        DockerAnalyzer::new().analyze_dockerfile(&dockerfile, content, &mut diags, &dir);
        let ids: Vec<&str> = diags.iter().map(|d| d.rule_id.0.as_str()).collect();

        // Must NOT trigger false DOC-002 (--platform or scratch), DOC-007 (multiline rm -rf),
        // DOC-008 (multiline --no-cache-dir), or DOC-001 (builder COPY before runtime pip install)
        assert!(!ids.contains(&"DOC-002"), "unexpected DOC-002: {:?}", ids);
        assert!(!ids.contains(&"DOC-007"), "unexpected DOC-007: {:?}", ids);
        assert!(!ids.contains(&"DOC-008"), "unexpected DOC-008: {:?}", ids);
        assert!(!ids.contains(&"DOC-001"), "unexpected DOC-001: {:?}", ids);
        // Must trigger DOC-004 because final stage switches back to `USER root`
        assert!(
            ids.contains(&"DOC-004"),
            "expected DOC-004 for USER root: {:?}",
            ids
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
