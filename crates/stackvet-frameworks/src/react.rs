use anyhow::Result;
use oxc_allocator::Allocator;
use oxc_ast::ast::*;
use oxc_ast::visit::walk;
use oxc_ast::visit::Visit;
use oxc_parser::Parser;
use oxc_span::SourceType;
use oxc_syntax::scope::ScopeFlags;
use stackvet_core::{
    byte_range_to_span, Analyzer, Diagnostic, DiagnosticLocation, LanguageTarget, ProjectContext,
    Severity,
};
use std::fs;
use std::path::Path;

pub struct ReactAnalyzer;

impl Default for ReactAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

struct ReactAstVisitor<'a> {
    path: &'a Path,
    content: &'a str,
    is_app_router: bool,
    is_jsx_or_tsx: bool,
    has_use_client: bool,
    emitted_nxt001: bool,
    conditional_depth: usize,
    diags: Vec<Diagnostic>,
}

impl<'a> ReactAstVisitor<'a> {
    fn span_for(&self, span: oxc_span::Span) -> stackvet_core::TextSpan {
        byte_range_to_span(self.content, span.start as usize, span.end as usize)
    }

    fn emit_nxt001(&mut self, span: oxc_span::Span) {
        if self.emitted_nxt001 || !self.is_app_router || self.has_use_client || !self.is_jsx_or_tsx
        {
            return;
        }
        self.emitted_nxt001 = true;
        let ts = self.span_for(span);
        self.diags.push(
            Diagnostic::builder("NXT-001", Severity::Error, LanguageTarget::Node)
                .message(format!(
                    "Client hook or browser API used in Server Component without '\"use client\"' directive at line {}",
                    ts.start_line
                ))
                .location(DiagnosticLocation::new(self.path.to_path_buf()).with_span(ts))
                .explanation("In Next.js App Router, components are Server Components by default. Hooks and browser globals cannot execute during server-side rendering.")
                .remediation("Add '\"use client\";' at the top of the file, or move interactive logic to a client component.")
                .build(),
        );
    }

    fn is_client_hook_name(name: &str) -> bool {
        matches!(
            name,
            "useState" | "useEffect" | "useCallback" | "useRef" | "useMemo"
        )
    }

    fn callee_name<'b>(expr: &'b Expression<'a>) -> Option<&'b str> {
        match expr {
            Expression::Identifier(id) => Some(id.name.as_str()),
            Expression::StaticMemberExpression(member) => Some(member.property.name.as_str()),
            _ => None,
        }
    }

    fn unwrap_expr<'b>(mut expr: &'b Expression<'a>) -> &'b Expression<'a> {
        loop {
            match expr {
                Expression::ParenthesizedExpression(p) => expr = &p.expression,
                _ => return expr,
            }
        }
    }

    fn property_key_is_key(key: &PropertyKey<'a>) -> bool {
        match key {
            PropertyKey::StaticIdentifier(id) => id.name.as_str() == "key",
            PropertyKey::StringLiteral(s) => s.value.as_str() == "key",
            _ => false,
        }
    }

    fn spread_may_provide_key(expr: &Expression<'a>) -> bool {
        match Self::unwrap_expr(expr) {
            Expression::ObjectExpression(obj) => obj.properties.iter().any(|prop| match prop {
                ObjectPropertyKind::ObjectProperty(p) => Self::property_key_is_key(&p.key),
                ObjectPropertyKind::SpreadProperty(inner) => {
                    Self::spread_may_provide_key(&inner.argument)
                }
            }),
            _ => true,
        }
    }

    fn jsx_element_has_key(el: &JSXElement<'a>) -> bool {
        el.opening_element.attributes.iter().any(|attr| match attr {
            JSXAttributeItem::Attribute(a) => match &a.name {
                JSXAttributeName::Identifier(id) => id.name.as_str() == "key",
                _ => false,
            },
            JSXAttributeItem::SpreadAttribute(spread) => {
                Self::spread_may_provide_key(&spread.argument)
            }
        })
    }

    fn find_returned_jsx_missing_key(expr: &Expression<'a>) -> bool {
        match Self::unwrap_expr(expr) {
            Expression::JSXElement(el) => !Self::jsx_element_has_key(el),
            Expression::JSXFragment(_) => true,
            Expression::ConditionalExpression(cond) => {
                Self::find_returned_jsx_missing_key(&cond.consequent)
                    || Self::find_returned_jsx_missing_key(&cond.alternate)
            }
            Expression::LogicalExpression(log) => Self::find_returned_jsx_missing_key(&log.right),
            _ => false,
        }
    }

    fn stmt_has_jsx_missing_key(stmt: &Statement<'a>, allow_expr_return: bool) -> bool {
        match stmt {
            Statement::ExpressionStatement(es) if allow_expr_return => {
                Self::find_returned_jsx_missing_key(&es.expression)
            }
            Statement::ReturnStatement(ret) => ret
                .argument
                .as_ref()
                .is_some_and(Self::find_returned_jsx_missing_key),
            Statement::BlockStatement(block) => block
                .body
                .iter()
                .any(|s| Self::stmt_has_jsx_missing_key(s, false)),
            Statement::IfStatement(if_stmt) => {
                Self::stmt_has_jsx_missing_key(&if_stmt.consequent, false)
                    || if_stmt
                        .alternate
                        .as_ref()
                        .is_some_and(|alt| Self::stmt_has_jsx_missing_key(alt, false))
            }
            Statement::SwitchStatement(sw) => sw.cases.iter().any(|c| {
                c.consequent
                    .iter()
                    .any(|s| Self::stmt_has_jsx_missing_key(s, false))
            }),
            Statement::ForStatement(f) => Self::stmt_has_jsx_missing_key(&f.body, false),
            Statement::ForInStatement(f) => Self::stmt_has_jsx_missing_key(&f.body, false),
            Statement::ForOfStatement(f) => Self::stmt_has_jsx_missing_key(&f.body, false),
            Statement::WhileStatement(w) => Self::stmt_has_jsx_missing_key(&w.body, false),
            Statement::DoWhileStatement(d) => Self::stmt_has_jsx_missing_key(&d.body, false),
            Statement::LabeledStatement(l) => Self::stmt_has_jsx_missing_key(&l.body, false),
            Statement::TryStatement(t) => {
                t.block
                    .body
                    .iter()
                    .any(|s| Self::stmt_has_jsx_missing_key(s, false))
                    || t.handler.as_ref().is_some_and(|h| {
                        h.body
                            .body
                            .iter()
                            .any(|s| Self::stmt_has_jsx_missing_key(s, false))
                    })
                    || t.finalizer.as_ref().is_some_and(|fin| {
                        fin.body
                            .iter()
                            .any(|s| Self::stmt_has_jsx_missing_key(s, false))
                    })
            }
            _ => false,
        }
    }

    fn callback_body_has_jsx_missing_key(body: &FunctionBody<'a>, is_arrow_expr: bool) -> bool {
        body.statements
            .iter()
            .any(|stmt| Self::stmt_has_jsx_missing_key(stmt, is_arrow_expr))
    }
}

impl<'a> Visit<'a> for ReactAstVisitor<'a> {
    fn visit_import_declaration(&mut self, decl: &ImportDeclaration<'a>) {
        if !decl.import_kind.is_type() {
            let src = decl.source.value.as_str();
            if src == "@mui/material" || src == "lodash" {
                let ts = self.span_for(decl.span);
                self.diags.push(
                    Diagnostic::builder("RCT-005", Severity::Warning, LanguageTarget::Node)
                        .message("Import from top-level barrel file causes bundle bloat")
                        .location(DiagnosticLocation::new(self.path.to_path_buf()).with_span(ts))
                        .explanation("Importing directly from library root packages without path imports or babel transform plugins degrades build speeds and bundles unused code.")
                        .remediation("Import from specific modular subpaths, e.g. '@mui/material/Button' or 'lodash-es'.")
                        .build(),
                );
            }
        }
        walk::walk_import_declaration(self, decl);
    }

    fn visit_function(&mut self, func: &Function<'a>, flags: Option<ScopeFlags>) {
        // Reset conditional depth at function/component boundaries (params and body)
        // so surrounding branches or ternaries do not mark hooks in a component as conditional.
        let prev_depth = self.conditional_depth;
        self.conditional_depth = 0;
        walk::walk_function(self, func, flags);
        self.conditional_depth = prev_depth;
    }

    fn visit_arrow_expression(&mut self, expr: &ArrowFunctionExpression<'a>) {
        let prev_depth = self.conditional_depth;
        self.conditional_depth = 0;
        walk::walk_arrow_expression(self, expr);
        self.conditional_depth = prev_depth;
    }

    fn visit_static_member_expression(&mut self, expr: &StaticMemberExpression<'a>) {
        // NXT-001: window.*, localStorage.*, globalThis.window, globalThis.localStorage
        let is_browser_global = match &expr.object {
            Expression::Identifier(obj) => {
                matches!(obj.name.as_str(), "window" | "localStorage")
                    || (obj.name.as_str() == "globalThis"
                        && matches!(expr.property.name.as_str(), "window" | "localStorage"))
            }
            Expression::StaticMemberExpression(inner) => {
                matches!(&inner.object, Expression::Identifier(root) if root.name.as_str() == "globalThis")
                    && matches!(inner.property.name.as_str(), "window" | "localStorage")
            }
            _ => false,
        };
        if is_browser_global {
            self.emit_nxt001(expr.span);
        }

        // NXT-002: process.env.<VAR> in Client Component
        if self.has_use_client {
            if let Expression::StaticMemberExpression(inner) = &expr.object {
                if inner.property.name.as_str() == "env" {
                    if let Expression::Identifier(proc_id) = &inner.object {
                        if proc_id.name.as_str() == "process" {
                            let var_name = expr.property.name.as_str();
                            if !var_name.starts_with("NEXT_PUBLIC_") && var_name != "NODE_ENV" {
                                let ts = self.span_for(expr.span);
                                self.diags.push(
                                    Diagnostic::builder("NXT-002", Severity::Critical, LanguageTarget::Node)
                                        .message(format!(
                                            "Private environment variable 'process.env.{}' accessed in Client Component",
                                            var_name
                                        ))
                                        .location(DiagnosticLocation::new(self.path.to_path_buf()).with_span(ts))
                                        .explanation(
                                            "Server secrets (API keys, database credentials) must never be accessed in client code. Only NEXT_PUBLIC_* variables are bundled safely.",
                                        )
                                        .remediation(format!("Prefix variable with NEXT_PUBLIC_{} if intended for the browser, or move to server action/API route.", var_name))
                                        .build(),
                                );
                            }
                        }
                    }
                }
            }
        }

        walk::walk_static_member_expression(self, expr);
    }

    fn visit_if_statement(&mut self, stmt: &IfStatement<'a>) {
        self.visit_expression(&stmt.test);
        self.conditional_depth += 1;
        self.visit_statement(&stmt.consequent);
        if let Some(alt) = &stmt.alternate {
            self.visit_statement(alt);
        }
        self.conditional_depth -= 1;
    }

    fn visit_conditional_expression(&mut self, expr: &ConditionalExpression<'a>) {
        self.visit_expression(&expr.test);
        self.conditional_depth += 1;
        self.visit_expression(&expr.consequent);
        self.visit_expression(&expr.alternate);
        self.conditional_depth -= 1;
    }

    fn visit_call_expression(&mut self, expr: &CallExpression<'a>) {
        if let Some(name) = Self::callee_name(&expr.callee) {
            // NXT-001: Client hooks in Next.js App Router Server Component
            if matches!(name, "useState" | "useEffect" | "useCallback" | "useRef") {
                self.emit_nxt001(expr.span);
            }

            // RCT-002: React Hook invoked conditionally
            if self.conditional_depth > 0 && Self::is_client_hook_name(name) {
                let ts = self.span_for(expr.span);
                self.diags.push(
                    Diagnostic::builder("RCT-002", Severity::Error, LanguageTarget::Node)
                        .message("React Hook invoked conditionally inside if-statement")
                        .location(DiagnosticLocation::new(self.path.to_path_buf()).with_span(ts))
                        .explanation("Rules of Hooks: React hooks must be invoked unconditionally at the top level of component functions to preserve call order.")
                        .remediation("Move hook invocation out of conditional branches.")
                        .build(),
                );
            }
        }

        // RCT-004: Missing key in .map() returning JSX
        if let Expression::StaticMemberExpression(member) = &expr.callee {
            if member.property.name.as_str() == "map" {
                if let Some(first_arg) = expr.arguments.first() {
                    let missing_key = match first_arg.as_expression() {
                        Some(Expression::ArrowFunctionExpression(arrow)) => {
                            Self::callback_body_has_jsx_missing_key(&arrow.body, arrow.expression)
                        }
                        Some(Expression::FunctionExpression(func)) => func
                            .body
                            .as_ref()
                            .is_some_and(|b| Self::callback_body_has_jsx_missing_key(b, false)),
                        _ => false,
                    };
                    if missing_key {
                        let ts = self.span_for(expr.span);
                        self.diags.push(
                            Diagnostic::builder("RCT-004", Severity::Warning, LanguageTarget::Node)
                                .message("JSX element in .map() loop is missing a unique 'key' prop")
                                .location(DiagnosticLocation::new(self.path.to_path_buf()).with_span(ts))
                                .explanation("React relies on key props to identify which items have changed, added, or removed in lists. Missing keys trigger UI rendering bugs and reconcile thrashing.")
                                .remediation("Provide a stable unique identifier as the key prop (e.g. key={item.id}).")
                                .build(),
                        );
                    }
                }
            }
        }

        walk::walk_call_expression(self, expr);
    }
}

impl ReactAnalyzer {
    pub fn new() -> Self {
        Self
    }

    fn check_react_file(&self, path: &Path, content: &str, diags: &mut Vec<Diagnostic>) {
        let ext = path.extension().and_then(|s| s.to_str());
        let is_jsx_or_tsx = matches!(ext, Some("tsx" | "jsx"));
        let is_app_router = path.to_string_lossy().replace('\\', "/").contains("/app/");

        let allocator = Allocator::default();
        let source_type = match ext {
            Some("js") => SourceType::default().with_jsx(true).with_module(true),
            _ => SourceType::from_path(path).unwrap_or_default(),
        };
        let ret = Parser::new(&allocator, content, source_type).parse();

        let has_use_client = ret
            .program
            .directives
            .iter()
            .any(|d| d.directive.as_str() == "use client");

        let mut visitor = ReactAstVisitor {
            path,
            content,
            is_app_router,
            is_jsx_or_tsx,
            has_use_client,
            emitted_nxt001: false,
            conditional_depth: 0,
            diags: Vec::new(),
        };
        visitor.visit_program(&ret.program);
        diags.extend(visitor.diags);
    }
}

impl Analyzer for ReactAnalyzer {
    fn name(&self) -> &'static str {
        "ReactAnalyzer"
    }

    fn language(&self) -> LanguageTarget {
        LanguageTarget::Node
    }

    fn analyze(&self, ctx: &ProjectContext) -> Result<Vec<Diagnostic>> {
        let mut diagnostics = Vec::new();

        for file in &ctx.source_files {
            if let Some(ext) = file.extension().and_then(|s| s.to_str()) {
                if matches!(ext, "tsx" | "jsx" | "ts" | "js") {
                    if let Ok(content) = fs::read_to_string(file) {
                        self.check_react_file(file, &content, &mut diagnostics);
                    }
                }
            }
        }

        Ok(diagnostics)
    }
}
