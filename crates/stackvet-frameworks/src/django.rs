use anyhow::Result;
use ruff_python_ast::visitor::{walk_stmt, Visitor};
use ruff_python_ast::{Decorator, Expr, Stmt};
use ruff_python_parser::parse_module;
use stackvet_core::{
    byte_range_to_span, Analyzer, Diagnostic, DiagnosticLocation, LanguageTarget, ProjectContext,
    Severity, TextSpan,
};
use std::fs;
use std::path::Path;

pub struct DjangoAnalyzer;

impl Default for DjangoAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

struct DjangoVisitor<'a> {
    path: &'a Path,
    content: &'a str,
    is_settings: bool,
    scope_depth: usize,
    has_debug_true: bool,
    allowed_hosts_wildcard_spans: Vec<TextSpan>,
    has_insecure_cookie: bool,
    insecure_cookie_span: Option<TextSpan>,
    diags: Vec<Diagnostic>,
}

fn is_csrf_exempt_decorator(dec: &Decorator) -> bool {
    match &dec.expression {
        Expr::Name(name) => name.id.as_str() == "csrf_exempt",
        Expr::Attribute(attr) => attr.attr.as_str() == "csrf_exempt",
        Expr::Call(call) => match &*call.func {
            Expr::Name(name) => name.id.as_str() == "csrf_exempt",
            Expr::Attribute(attr) => attr.attr.as_str() == "csrf_exempt",
            _ => false,
        },
        _ => false,
    }
}

fn seq_contains_star_literal(expr: &Expr) -> bool {
    let elts = match expr {
        Expr::List(list) => &list.elts,
        Expr::Tuple(tuple) => &tuple.elts,
        _ => return false,
    };
    elts.iter()
        .any(|elt| matches!(elt, Expr::StringLiteral(s) if s.value.to_str() == "*"))
}

impl<'b> DjangoVisitor<'b> {
    fn inspect_assignment(&mut self, target_name: &str, value: &Expr, span: TextSpan) {
        if !self.is_settings || self.scope_depth > 0 {
            return;
        }

        match target_name {
            "DEBUG" => {
                if let Expr::BooleanLiteral(b) = value {
                    self.has_debug_true = b.value;
                    if b.value {
                        self.diags.push(
                            Diagnostic::builder("DJG-001", Severity::Warning, LanguageTarget::Python)
                                .message("Hardcoded DEBUG = True in Django settings")
                                .location(DiagnosticLocation::new(self.path.to_path_buf()).with_span(span))
                                .explanation("Running with DEBUG=True in production exposes full stack traces, server environment variables, and database queries to end users.")
                                .remediation("Use 'DEBUG = os.getenv(\"DJANGO_DEBUG\", \"False\").lower() == \"true\"'.")
                                .build(),
                        );
                    }
                }
            }
            "SECRET_KEY" => {
                if let Expr::StringLiteral(s) = value {
                    let literal = s.value.to_str();
                    if literal.contains("django-insecure-") || literal.len() < 30 {
                        self.diags.push(
                            Diagnostic::builder("DJG-002", Severity::Critical, LanguageTarget::Python)
                                .message("Insecure default or hardcoded SECRET_KEY in Django settings")
                                .location(DiagnosticLocation::new(self.path.to_path_buf()).with_span(span))
                                .explanation("The default django-insecure SECRET_KEY is publicly known. An attacker can forge cryptographic signatures, session cookies, and password reset tokens.")
                                .remediation("Load SECRET_KEY securely from environment variables.")
                                .build(),
                        );
                    }
                }
            }
            "ALLOWED_HOSTS" => {
                if seq_contains_star_literal(value) {
                    self.allowed_hosts_wildcard_spans.push(span);
                }
            }
            "SESSION_COOKIE_SECURE" | "CSRF_COOKIE_SECURE" => {
                if let Expr::BooleanLiteral(b) = value {
                    if !b.value {
                        self.has_insecure_cookie = true;
                        if self.insecure_cookie_span.is_none() {
                            self.insecure_cookie_span = Some(span);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

impl<'a, 'b> Visitor<'a> for DjangoVisitor<'b> {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::Assign(assign) => {
                let span = byte_range_to_span(
                    self.content,
                    usize::from(assign.range.start()),
                    usize::from(assign.range.end()),
                );
                for target in &assign.targets {
                    if let Expr::Name(name) = target {
                        self.inspect_assignment(name.id.as_str(), &assign.value, span);
                    }
                }
            }
            Stmt::AnnAssign(ann) => {
                if let (Expr::Name(name), Some(value)) = (&*ann.target, &ann.value) {
                    let span = byte_range_to_span(
                        self.content,
                        usize::from(ann.range.start()),
                        usize::from(ann.range.end()),
                    );
                    self.inspect_assignment(name.id.as_str(), value, span);
                }
            }
            Stmt::FunctionDef(func) => {
                for dec in &func.decorator_list {
                    if is_csrf_exempt_decorator(dec) {
                        let span = byte_range_to_span(
                            self.content,
                            usize::from(dec.range.start()),
                            usize::from(dec.range.end()),
                        );
                        self.diags.push(
                            Diagnostic::builder("DJG-006", Severity::Warning, LanguageTarget::Python)
                                .message("@csrf_exempt decorator applied to view handler")
                                .location(DiagnosticLocation::new(self.path.to_path_buf()).with_span(span))
                                .explanation("Exempting views from CSRF protection allows unauthorized cross-origin requests to trigger state-changing mutations on behalf of authenticated users.")
                                .remediation("Ensure CSRF tokens are validated, or verify authentication tokens via Authorization headers.")
                                .build(),
                        );
                    }
                }
                self.scope_depth += 1;
                walk_stmt(self, stmt);
                self.scope_depth -= 1;
                return;
            }
            Stmt::ClassDef(cls) => {
                for dec in &cls.decorator_list {
                    if is_csrf_exempt_decorator(dec) {
                        let span = byte_range_to_span(
                            self.content,
                            usize::from(dec.range.start()),
                            usize::from(dec.range.end()),
                        );
                        self.diags.push(
                            Diagnostic::builder("DJG-006", Severity::Warning, LanguageTarget::Python)
                                .message("@csrf_exempt decorator applied to view handler")
                                .location(DiagnosticLocation::new(self.path.to_path_buf()).with_span(span))
                                .explanation("Exempting views from CSRF protection allows unauthorized cross-origin requests to trigger state-changing mutations on behalf of authenticated users.")
                                .remediation("Ensure CSRF tokens are validated, or verify authentication tokens via Authorization headers.")
                                .build(),
                        );
                    }
                }
                self.scope_depth += 1;
                walk_stmt(self, stmt);
                self.scope_depth -= 1;
                return;
            }
            _ => {}
        }
        walk_stmt(self, stmt);
    }
}

impl DjangoAnalyzer {
    pub fn new() -> Self {
        Self
    }

    fn check_django_file(&self, path: &Path, content: &str, diags: &mut Vec<Diagnostic>) {
        let Ok(parsed) = parse_module(content) else {
            return;
        };

        let is_settings = path.to_string_lossy().contains("settings");
        let mut visitor = DjangoVisitor {
            path,
            content,
            is_settings,
            scope_depth: 0,
            has_debug_true: false,
            allowed_hosts_wildcard_spans: Vec::new(),
            has_insecure_cookie: false,
            insecure_cookie_span: None,
            diags: Vec::new(),
        };

        let module = parsed.into_syntax();
        visitor.visit_body(&module.body);

        if !visitor.has_debug_true {
            if let Some(span) = visitor.allowed_hosts_wildcard_spans.into_iter().next() {
                visitor.diags.push(
                    Diagnostic::builder("DJG-003", Severity::Error, LanguageTarget::Python)
                        .message("Wildcard ALLOWED_HOSTS = ['*'] configured in production")
                        .location(DiagnosticLocation::new(path.to_path_buf()).with_span(span))
                        .explanation("Wildcard host headers allow HTTP Host header poisoning, password reset poisoning, and cache poisoning attacks.")
                        .remediation("Specify explicit trusted domain names in ALLOWED_HOSTS.")
                        .build(),
                );
            }
        }

        if visitor.has_insecure_cookie {
            let mut builder =
                Diagnostic::builder("DJG-004", Severity::Error, LanguageTarget::Python)
                    .message("Insecure cookie configuration: Secure flag disabled for session or CSRF cookies")
                    .explanation("Disabling the Secure flag allows cookies to be transmitted over plaintext HTTP, susceptible to man-in-the-middle sniffing.")
                    .remediation("Set 'SESSION_COOKIE_SECURE = True' and 'CSRF_COOKIE_SECURE = True' in production.");
            builder = if let Some(span) = visitor.insecure_cookie_span {
                builder.location(DiagnosticLocation::new(path.to_path_buf()).with_span(span))
            } else {
                builder.file(path)
            };
            visitor.diags.push(builder.build());
        }

        diags.extend(visitor.diags);
    }
}

impl Analyzer for DjangoAnalyzer {
    fn name(&self) -> &'static str {
        "DjangoAnalyzer"
    }

    fn language(&self) -> LanguageTarget {
        LanguageTarget::Python
    }

    fn analyze(&self, ctx: &ProjectContext) -> Result<Vec<Diagnostic>> {
        let mut diagnostics = Vec::new();
        for file in &ctx.source_files {
            if file.extension().and_then(|s| s.to_str()) == Some("py") {
                if let Ok(content) = fs::read_to_string(file) {
                    if content.contains("django")
                        || file.to_string_lossy().contains("settings")
                        || file.to_string_lossy().contains("urls")
                    {
                        self.check_django_file(file, &content, &mut diagnostics);
                    }
                }
            }
        }
        Ok(diagnostics)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_django_ast_ignores_comments_and_handles_multiline_lists() {
        let settings_py = r#"
import os

# DEBUG = True
# SESSION_COOKIE_SECURE = False
note = "CSRF_COOKIE_SECURE = False @csrf_exempt"
SECRET_KEY = os.getenv("SECRET_KEY", "dev-fallback")
ALLOWED_HOSTS = [
    "example.com",
    "*",
]
"#;
        let mut diags = Vec::new();
        DjangoAnalyzer::new().check_django_file(Path::new("settings.py"), settings_py, &mut diags);
        let ids: Vec<&str> = diags.iter().map(|d| d.rule_id.0.as_str()).collect();
        // Commented `DEBUG = True` and `SESSION_COOKIE_SECURE = False` must be ignored,
        // `SECRET_KEY = os.getenv(...)` must NOT false-positive,
        // and multiline `ALLOWED_HOSTS` with "*" must be caught as DJG-003!
        assert_eq!(ids, vec!["DJG-003"]);
    }

    #[test]
    fn test_pr77_django_marks_function_and_class_decorators_only() {
        let source = r#"from django.views.decorators import csrf
@csrf.csrf_exempt
async def endpoint(request):
    pass

@csrf_exempt
class View:
    pass

@not_csrf_exempt
def safe_endpoint(request):
    return "csrf_exempt"
"#;
        let path = Path::new("views.py");
        let mut diags = Vec::new();
        DjangoAnalyzer::new().check_django_file(path, source, &mut diags);
        let actual: Vec<_> = diags
            .iter()
            .map(|d| {
                (
                    d.rule_id.0.as_str(),
                    d.location.span.as_ref().unwrap().start_line,
                )
            })
            .collect();
        assert_eq!(actual, [("DJG-006", 2), ("DJG-006", 6)]);
    }

    #[test]
    fn test_django_ast_ignores_local_scope_settings_and_uses_last_debug_value() {
        let settings_py = r#"
def helper():
    DEBUG = True
    SECRET_KEY = "short"
    SESSION_COOKIE_SECURE = False

DEBUG = True
DEBUG = False
ALLOWED_HOSTS = ["*"]
"#;
        let mut diags = Vec::new();
        DjangoAnalyzer::new().check_django_file(Path::new("settings.py"), settings_py, &mut diags);
        let ids: Vec<&str> = diags.iter().map(|d| d.rule_id.0.as_str()).collect();
        // Local `SECRET_KEY` / `SESSION_COOKIE_SECURE` ignored; final effective `DEBUG` is False -> DJG-003 fires
        assert!(ids.contains(&"DJG-003"), "expected DJG-003: {:?}", ids);
        assert!(
            !ids.contains(&"DJG-002"),
            "unexpected local DJG-002: {:?}",
            ids
        );
        assert!(
            !ids.contains(&"DJG-004"),
            "unexpected local DJG-004: {:?}",
            ids
        );
    }
}
