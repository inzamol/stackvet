use anyhow::Result;
use ruff_python_ast::visitor::{walk_expr, walk_stmt, Visitor};
use ruff_python_ast::{Expr, Stmt};
use ruff_python_parser::parse_module;
use stackvet_core::{
    byte_range_to_span, Analyzer, Diagnostic, DiagnosticLocation, LanguageTarget, ProjectContext,
    Severity,
};
use std::fs;
use std::path::Path;

pub struct CeleryAnalyzer;

impl Default for CeleryAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

struct CeleryVisitor<'a> {
    path: &'a Path,
    content: &'a str,
    is_test_file: bool,
    has_celery_context: bool,
    task_diags: Vec<Diagnostic>,
    apply_diags: Vec<Diagnostic>,
}

fn is_celery_task_decorator(expr: &Expr) -> (bool, Vec<String>) {
    match expr {
        Expr::Name(name) if name.id.as_str() == "shared_task" => (true, Vec::new()),
        Expr::Attribute(attr) if attr.attr.as_str() == "task" => (true, Vec::new()),
        Expr::Call(call) => {
            let is_task_target = match &*call.func {
                Expr::Name(name) => name.id.as_str() == "shared_task",
                Expr::Attribute(attr) => attr.attr.as_str() == "task",
                _ => false,
            };
            if is_task_target {
                let kwargs = call
                    .arguments
                    .keywords
                    .iter()
                    .filter_map(|kw| kw.arg.as_ref().map(|a| a.as_str().to_string()))
                    .collect();
                (true, kwargs)
            } else {
                (false, Vec::new())
            }
        }
        _ => (false, Vec::new()),
    }
}

impl<'a, 'b> Visitor<'a> for CeleryVisitor<'b> {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::Import(imp) => {
                if imp
                    .names
                    .iter()
                    .any(|a| a.name.as_str() == "celery" || a.name.as_str().starts_with("celery."))
                {
                    self.has_celery_context = true;
                }
            }
            Stmt::ImportFrom(imp) => {
                if imp
                    .module
                    .as_ref()
                    .is_some_and(|m| m.as_str() == "celery" || m.as_str().starts_with("celery."))
                {
                    self.has_celery_context = true;
                }
            }
            Stmt::FunctionDef(func) => {
                for dec in &func.decorator_list {
                    let (is_task, kwargs) = is_celery_task_decorator(&dec.expression);
                    if !is_task {
                        continue;
                    }
                    self.has_celery_context = true;
                    let span = byte_range_to_span(
                        self.content,
                        usize::from(dec.range.start()),
                        usize::from(dec.range.end()),
                    );

                    // CEL-003: Task missing retry configuration
                    let has_retry = kwargs
                        .iter()
                        .any(|k| k == "autoretry_for" || k == "max_retries");
                    if !has_retry {
                        self.task_diags.push(
                            Diagnostic::builder(
                                "CEL-003",
                                Severity::Info,
                                LanguageTarget::Python,
                            )
                            .message("Celery task definition missing automated retry configuration (autoretry_for)")
                            .location(DiagnosticLocation::new(self.path.to_path_buf()).with_span(span))
                            .explanation("Tasks performing network calls or third-party operations should configure autoretry_for=(Exception,) and retry_backoff=True to handle transient failures gracefully.")
                            .remediation("Add 'autoretry_for=(Exception,), retry_backoff=True' to task decorator.")
                            .build(),
                        );
                    }

                    // CEL-004: Task missing time limit
                    let has_time_limit = kwargs
                        .iter()
                        .any(|k| k == "time_limit" || k == "soft_time_limit");
                    if !has_time_limit {
                        self.task_diags.push(
                            Diagnostic::builder(
                                "CEL-004",
                                Severity::Info,
                                LanguageTarget::Python,
                            )
                            .message("Celery task missing time_limit or soft_time_limit constraint")
                            .location(DiagnosticLocation::new(self.path.to_path_buf()).with_span(span))
                            .explanation("Without a time limit, runaway or blocked worker tasks can consume worker concurrency indefinitely.")
                            .remediation("Specify 'time_limit=300' or configure CELERY_TASK_TIME_LIMIT in settings.")
                            .build(),
                        );
                    }
                }
            }
            _ => {}
        }
        walk_stmt(self, stmt);
    }

    fn visit_expr(&mut self, expr: &'a Expr) {
        if !self.is_test_file {
            if let Expr::Call(call) = expr {
                if let Expr::Attribute(attr) = &*call.func {
                    if attr.attr.as_str() == "apply" {
                        let span = byte_range_to_span(
                            self.content,
                            usize::from(call.range.start()),
                            usize::from(call.range.end()),
                        );
                        self.apply_diags.push(
                            Diagnostic::builder(
                                "CEL-001",
                                Severity::Warning,
                                LanguageTarget::Python,
                            )
                            .message("Synchronous task execution using task.apply() instead of asynchronous .delay() or .apply_async()")
                            .location(DiagnosticLocation::new(self.path.to_path_buf()).with_span(span))
                            .explanation("Calling task.apply() runs the task synchronously in the local thread rather than sending it to background workers.")
                            .remediation("Use 'task.delay(...)' or 'task.apply_async(...)'.")
                            .build(),
                        );
                    }
                }
            }
        }
        walk_expr(self, expr);
    }
}

impl CeleryAnalyzer {
    pub fn new() -> Self {
        Self
    }

    fn check_celery_file(&self, path: &Path, content: &str, diags: &mut Vec<Diagnostic>) {
        let Ok(parsed) = parse_module(content) else {
            return;
        };

        let is_test_file = path
            .file_name()
            .map(|s| s.to_string_lossy())
            .is_some_and(|name| {
                name.starts_with("test_") || name.ends_with("_test.py") || name == "tests.py"
            });

        let mut visitor = CeleryVisitor {
            path,
            content,
            is_test_file,
            has_celery_context: false,
            task_diags: Vec::new(),
            apply_diags: Vec::new(),
        };

        let module = parsed.into_syntax();
        visitor.visit_body(&module.body);

        if visitor.has_celery_context {
            diags.extend(visitor.task_diags);
            diags.extend(visitor.apply_diags);
        }
    }
}

impl Analyzer for CeleryAnalyzer {
    fn name(&self) -> &'static str {
        "CeleryAnalyzer"
    }

    fn language(&self) -> LanguageTarget {
        LanguageTarget::Python
    }

    fn analyze(&self, ctx: &ProjectContext) -> Result<Vec<Diagnostic>> {
        let mut diagnostics = Vec::new();
        for file in &ctx.source_files {
            if file.extension().and_then(|s| s.to_str()) == Some("py") {
                if let Ok(content) = fs::read_to_string(file) {
                    self.check_celery_file(file, &content, &mut diagnostics);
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
    fn test_celery_ast_handles_multiline_decorators_and_ignores_comments() {
        let content = r#"
from celery import shared_task

# @shared_task without retry should NOT trigger in comment
# process.apply(args=[1])
note = "process.apply()"

@shared_task(
    bind=True,
    autoretry_for=(Exception,),
    time_limit=120,
)
def clean_task():
    return 1
"#;
        let mut diags = Vec::new();
        CeleryAnalyzer::new().check_celery_file(Path::new("tasks.py"), content, &mut diags);
        assert!(
            diags.is_empty(),
            "Expected 0 diagnostics on multiline task & comments, got: {:?}",
            diags
        );
    }

    #[test]
    fn test_pr77_celery_reports_missing_task_options_and_only_runtime_apply() {
        let source = "from celery import shared_task\n\
                      @shared_task\n\
                      async def send():\n    pass\n\
                      send.apply()\n\
                      send.apply_async()\n";
        for (file, expected) in [
            (
                "tasks.py",
                vec![("CEL-003", 2), ("CEL-004", 2), ("CEL-001", 5)],
            ),
            ("test_tasks.py", vec![("CEL-003", 2), ("CEL-004", 2)]),
        ] {
            let mut diags = Vec::new();
            CeleryAnalyzer::new().check_celery_file(Path::new(file), source, &mut diags);
            let actual: Vec<_> = diags
                .iter()
                .map(|d| {
                    (
                        d.rule_id.0.as_str(),
                        d.location.span.as_ref().unwrap().start_line,
                    )
                })
                .collect();
            assert_eq!(actual, expected, "{file}");
        }
    }

    #[test]
    fn test_celery_ast_ignores_non_celery_pandas_apply() {
        let content = r#"
import pandas as pd

def run():
    df = pd.DataFrame({"a": [1, 2]})
    return df.apply(lambda x: x + 1)
"#;
        let mut diags = Vec::new();
        CeleryAnalyzer::new().check_celery_file(Path::new("transform.py"), content, &mut diags);
        assert!(diags.is_empty());
    }
}
