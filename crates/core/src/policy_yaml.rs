//! Compile the documented "YAML scopes" subset into Cedar policy text.
//!
//! The generated Cedar text is consumed by
//! [`crate::policy::cedar_adapter::CedarPolicyEngine::compile`] and relies on the
//! adapter's context mapping (`context.action_name`, `context.resource_id`).
//!
//! # Supported subset
//!
//! Matches `policies/examples/allow-readonly.yaml`:
//!
//! ```yaml
//! version: 1                 # required, must be 1
//! name: allow-readonly       # optional metadata (ignored)
//! description: ...           # optional metadata (ignored)
//! subjects:                  # optional; if non-empty, permits only listed `Principal::"<id>"`
//!   - id: example-agent      # wildcards (`*`) are rejected; `roles` are rejected fail-closed
//! tools:
//!   allow:                   # required, at least one entry
//!     - server: "*"          # only "*" is supported
//!       tool: ["read_*"]     # string or list of string patterns
//!   deny:                    # optional
//!     - server: "*"
//!       tool: ["write_*"]
//! resources:
//!   allow: ["docs/*"]        # optional string patterns
//!   deny: ["*"]              # "*" means default-deny and is elided
//! conditions:
//!   default: deny            # only `deny` is supported
//! audit:                     # accepted, validated, NOT compiled
//!   log_decisions: true
//! ```
//!
//! Tool items may also be plain strings (`- "read_*"`). Patterns allow ASCII
//! alphanumerics plus `_ - . : / @ *`; `*` is the only wildcard.
//!
//! Everything else is rejected (unknown keys, unsupported shapes, tabs, anchors,
//! block scalars, duplicate keys, `conditions.default: allow`, empty allow list).
//! Compilation is deny-by-default: `permit` rules are emitted only for
//! `tools.allow`; `forbid` overrides `permit` in Cedar, as required by the PRD.
//!
//! # Gaps
//!
//! A non-empty `subjects` list limits permits to the listed `Principal::"<id>"` values.
//! Omitting `subjects` or setting `subjects: []` emits `permit(principal, ...)`,
//! so any principal can perform otherwise allowed operations.
//! Non-empty `roles` are rejected at compile time. `audit` is
//! validated but has no runtime effect yet, and only the subset above is supported
//! (no full YAML or Cedar parity).

use std::fmt;

/// Error returned when YAML scopes cannot be compiled to Cedar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum YamlCompileError {
    /// Malformed YAML (unsupported syntax, bad indentation, duplicate keys).
    Yaml { line: usize, message: String },
    /// Well-formed YAML that does not match the supported schema.
    Schema { path: String, message: String },
    /// The document compiles to no `permit` rules (fail closed).
    EmptyPolicy,
}

impl YamlCompileError {
    fn yaml(line: usize, message: impl Into<String>) -> Self {
        Self::Yaml {
            line,
            message: message.into(),
        }
    }

    fn schema(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Schema {
            path: path.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for YamlCompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Yaml { line, message } => write!(f, "yaml error at line {line}: {message}"),
            Self::Schema { path, message } => {
                write!(f, "policy schema error at `{path}`: {message}")
            }
            Self::EmptyPolicy => write!(
                f,
                "policy compiles to no permit rules; refusing to emit empty policy"
            ),
        }
    }
}

impl std::error::Error for YamlCompileError {}

/// Compile the supported YAML scopes subset into Cedar policy text.
///
/// Fails closed: any unknown key, unsupported shape, malformed YAML, or an empty
/// permit set is an error rather than a permissive policy.
pub fn compile_yaml_scopes_to_cedar(yaml: &str) -> Result<String, YamlCompileError> {
    let document = parse_document(yaml)?;
    let scopes = validate(document)?;
    render(&scopes)
}

#[derive(Debug, Default)]
struct Scopes {
    subjects: Vec<String>,
    allow_tools: Vec<String>,
    deny_tools: Vec<String>,
    allow_resources: Vec<String>,
    deny_resources: Vec<String>,
}

fn render(scopes: &Scopes) -> Result<String, YamlCompileError> {
    if scopes.allow_tools.is_empty() {
        return Err(YamlCompileError::EmptyPolicy);
    }

    let resource_condition = if scopes.allow_resources.is_empty() {
        None
    } else {
        let any = scopes
            .allow_resources
            .iter()
            .map(|pattern| format!("context.resource_id like \"{pattern}\""))
            .collect::<Vec<_>>()
            .join(" || ");
        Some(format!("({any})"))
    };

    let mut out =
        String::from("// Generated from YAML scopes. Deny-by-default; forbid overrides permit.\n");

    let principals: Vec<String> = if scopes.subjects.is_empty() {
        vec!["principal".to_string()]
    } else {
        scopes
            .subjects
            .iter()
            .map(|id| format!("principal == Principal::\"{id}\""))
            .collect()
    };

    for principal in &principals {
        for tool in &scopes.allow_tools {
            let mut condition = format!("context.action_name like \"{tool}\"");
            if let Some(resource) = resource_condition.as_ref() {
                condition.push_str(" && ");
                condition.push_str(resource);
            }
            out.push_str(&format!("permit({principal}, action, resource)\nwhen {{ "));
            out.push_str(&condition);
            out.push_str(" };\n");
        }
    }

    for tool in &scopes.deny_tools {
        out.push_str("forbid(principal, action, resource)\nwhen { context.action_name like \"");
        out.push_str(tool);
        out.push_str("\" };\n");
    }

    for resource in &scopes.deny_resources {
        // `*` expresses default-deny, which Cedar already enforces; emitting a
        // blanket forbid would override every permit and deny everything.
        if resource == "*" {
            continue;
        }
        out.push_str("forbid(principal, action, resource)\nwhen { context.resource_id like \"");
        out.push_str(resource);
        out.push_str("\" };\n");
    }

    Ok(out)
}

// --- Minimal, strict YAML subset parser -------------------------------------

#[derive(Debug, PartialEq)]
enum Yaml {
    Scalar(String),
    Seq(Vec<Yaml>),
    Map(Vec<(String, Yaml)>),
}

struct Line {
    number: usize,
    indent: usize,
    text: String,
}

fn parse_document(src: &str) -> Result<Yaml, YamlCompileError> {
    let lines = lex(src)?;
    if lines.is_empty() {
        return Err(YamlCompileError::yaml(1, "empty document"));
    }
    if lines[0].indent != 0 {
        return Err(YamlCompileError::yaml(
            lines[0].number,
            "document must start at column 0",
        ));
    }
    let mut parser = Parser { lines, pos: 0 };
    let document = parser.parse_block(0)?;
    if let Some(line) = parser.current() {
        return Err(YamlCompileError::yaml(
            line.number,
            "unexpected indentation or trailing content",
        ));
    }
    Ok(document)
}

fn lex(src: &str) -> Result<Vec<Line>, YamlCompileError> {
    let mut lines = Vec::new();
    for (idx, raw) in src.lines().enumerate() {
        let number = idx + 1;
        if raw.contains('\t') {
            return Err(YamlCompileError::yaml(
                number,
                "tab characters are not supported",
            ));
        }
        let indent = raw.len() - raw.trim_start_matches(' ').len();
        let body = strip_comment(&raw[indent..]).trim_end();
        if body.trim().is_empty() {
            continue;
        }
        lines.push(Line {
            number,
            indent,
            text: body.trim().to_string(),
        });
    }
    Ok(lines)
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == '#'
            && line[..idx]
                .chars()
                .next_back()
                .is_none_or(char::is_whitespace)
        {
            return &line[..idx];
        }
    }
    line
}

struct Parser {
    lines: Vec<Line>,
    pos: usize,
}

impl Parser {
    fn current(&self) -> Option<&Line> {
        self.lines.get(self.pos)
    }

    fn parse_block(&mut self, indent: usize) -> Result<Yaml, YamlCompileError> {
        match self.current() {
            Some(line) if line.indent == indent => {
                if is_seq_item(&line.text) {
                    self.parse_seq(indent)
                } else {
                    self.parse_map(indent, Vec::new())
                }
            }
            Some(line) => Err(YamlCompileError::yaml(
                line.number,
                "unexpected indentation",
            )),
            None => Err(YamlCompileError::yaml(
                self.lines.last().map(|l| l.number).unwrap_or(1),
                "unexpected end of document",
            )),
        }
    }

    fn parse_map(
        &mut self,
        indent: usize,
        mut pairs: Vec<(String, Yaml)>,
    ) -> Result<Yaml, YamlCompileError> {
        while let Some(line) = self.current() {
            if line.indent < indent {
                break;
            }
            if line.indent > indent {
                return Err(YamlCompileError::yaml(
                    line.number,
                    "unexpected indentation",
                ));
            }
            if is_seq_item(&line.text) {
                return Err(YamlCompileError::yaml(
                    line.number,
                    "unexpected sequence item in mapping",
                ));
            }
            let number = line.number;
            let text = line.text.clone();
            let (key, rest) = split_key(&text, number)?;
            if pairs.iter().any(|(existing, _)| existing == &key) {
                return Err(YamlCompileError::yaml(
                    number,
                    format!("duplicate key `{key}`"),
                ));
            }
            self.pos += 1;
            let value = if rest.is_empty() {
                match self.current() {
                    Some(next) if next.indent > indent => {
                        let child_indent = next.indent;
                        self.parse_block(child_indent)?
                    }
                    _ => {
                        return Err(YamlCompileError::yaml(
                            number,
                            format!("missing value for `{key}`"),
                        ))
                    }
                }
            } else {
                parse_inline_value(&rest, number)?
            };
            pairs.push((key, value));
        }
        Ok(Yaml::Map(pairs))
    }

    fn parse_seq(&mut self, indent: usize) -> Result<Yaml, YamlCompileError> {
        let mut items = Vec::new();
        while let Some(line) = self.current() {
            if line.indent < indent {
                break;
            }
            if line.indent > indent {
                return Err(YamlCompileError::yaml(
                    line.number,
                    "unexpected indentation",
                ));
            }
            if !is_seq_item(&line.text) {
                break;
            }
            let number = line.number;
            let rest = line.text[1..].trim().to_string();
            self.pos += 1;

            if rest.is_empty() {
                match self.current() {
                    Some(next) if next.indent > indent => {
                        let child_indent = next.indent;
                        items.push(self.parse_block(child_indent)?);
                    }
                    _ => {
                        return Err(YamlCompileError::yaml(
                            number,
                            "sequence item requires a value",
                        ))
                    }
                }
                continue;
            }

            match split_key(&rest, number) {
                Ok((key, value)) => {
                    let first_value = if value.is_empty() {
                        match self.current() {
                            Some(next) if next.indent > indent => {
                                let child_indent = next.indent;
                                self.parse_block(child_indent)?
                            }
                            _ => {
                                return Err(YamlCompileError::yaml(
                                    number,
                                    format!("missing value for `{key}`"),
                                ))
                            }
                        }
                    } else {
                        parse_inline_value(&value, number)?
                    };
                    let pairs = vec![(key, first_value)];
                    let item = match self.current() {
                        Some(next) if next.indent > indent => self.parse_map(next.indent, pairs)?,
                        _ => Yaml::Map(pairs),
                    };
                    items.push(item);
                }
                Err(_) => items.push(Yaml::Scalar(parse_scalar(&rest, number)?)),
            }
        }
        Ok(Yaml::Seq(items))
    }
}

fn is_seq_item(text: &str) -> bool {
    text == "-" || text.starts_with("- ")
}

fn is_key(key: &str) -> bool {
    let mut chars = key.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn split_key(text: &str, number: usize) -> Result<(String, String), YamlCompileError> {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in text.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == ':' {
            let rest = &text[idx + 1..];
            if rest.is_empty() || rest.starts_with(' ') {
                let key = text[..idx].trim();
                if !is_key(key) {
                    return Err(YamlCompileError::yaml(
                        number,
                        format!("invalid mapping key `{key}`"),
                    ));
                }
                return Ok((key.to_string(), rest.trim().to_string()));
            }
        }
    }
    Err(YamlCompileError::yaml(number, "expected `key: value`"))
}

fn parse_inline_value(raw: &str, number: usize) -> Result<Yaml, YamlCompileError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(YamlCompileError::yaml(number, "empty value"));
    }
    if raw.starts_with('[') {
        if !raw.ends_with(']') {
            return Err(YamlCompileError::yaml(number, "unterminated flow sequence"));
        }
        let inner = &raw[1..raw.len() - 1];
        if inner.trim().is_empty() {
            return Ok(Yaml::Seq(Vec::new()));
        }
        let mut items = Vec::new();
        for part in split_flow(inner, number)? {
            items.push(Yaml::Scalar(parse_scalar(part.trim(), number)?));
        }
        return Ok(Yaml::Seq(items));
    }
    Ok(Yaml::Scalar(parse_scalar(raw, number)?))
}

fn split_flow(inner: &str, number: usize) -> Result<Vec<&str>, YamlCompileError> {
    let mut parts = Vec::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut start = 0;
    for (idx, ch) in inner.char_indices() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            continue;
        }
        match ch {
            '"' => in_quotes = true,
            '[' | ']' | '{' | '}' => {
                return Err(YamlCompileError::yaml(
                    number,
                    "nested flow collections are not supported",
                ))
            }
            ',' => {
                parts.push(&inner[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if in_quotes {
        return Err(YamlCompileError::yaml(number, "unterminated string"));
    }
    parts.push(&inner[start..]);
    if parts.iter().any(|p| p.trim().is_empty()) {
        return Err(YamlCompileError::yaml(number, "empty flow sequence item"));
    }
    Ok(parts)
}

fn parse_scalar(raw: &str, number: usize) -> Result<String, YamlCompileError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(YamlCompileError::yaml(number, "empty scalar"));
    }
    if raw.starts_with('"') {
        if raw.len() < 2 || !raw.ends_with('"') {
            return Err(YamlCompileError::yaml(number, "unterminated string"));
        }
        let inner = &raw[1..raw.len() - 1];
        let mut out = String::new();
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            match ch {
                '\\' => match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        return Err(YamlCompileError::yaml(
                            number,
                            format!("unsupported escape `\\{other}`"),
                        ))
                    }
                    None => return Err(YamlCompileError::yaml(number, "unterminated escape")),
                },
                '"' => return Err(YamlCompileError::yaml(number, "unescaped quote in string")),
                other => out.push(other),
            }
        }
        return Ok(out);
    }
    if raw.starts_with(['{', '&', '*', '|', '>', '\'']) {
        return Err(YamlCompileError::yaml(
            number,
            "unsupported YAML feature (quote the value or use the supported subset)",
        ));
    }
    if raw.contains(['{', '}', '[', ']']) {
        return Err(YamlCompileError::yaml(number, "unexpected flow collection"));
    }
    Ok(raw.to_string())
}

// --- Schema validation ------------------------------------------------------

fn validate(document: Yaml) -> Result<Scopes, YamlCompileError> {
    let Yaml::Map(pairs) = document else {
        return Err(YamlCompileError::schema("<root>", "expected a mapping"));
    };
    let mut scopes = Scopes::default();
    let mut saw_version = false;

    for (key, value) in pairs {
        match key.as_str() {
            "version" => {
                let version = as_scalar(&value, "version")?;
                if version != "1" {
                    return Err(YamlCompileError::schema(
                        "version",
                        "only version 1 is supported",
                    ));
                }
                saw_version = true;
            }
            "name" | "description" => {
                as_scalar(&value, &key)?;
            }
            "subjects" => validate_subjects(&value, &mut scopes)?,
            "tools" => validate_tools(&value, &mut scopes)?,
            "resources" => validate_resources(&value, &mut scopes)?,
            "conditions" => validate_conditions(&value)?,
            "audit" => validate_audit(&value)?,
            other => {
                return Err(YamlCompileError::schema(other, "unknown key"));
            }
        }
    }

    if !saw_version {
        return Err(YamlCompileError::schema("version", "missing required key"));
    }
    Ok(scopes)
}

fn validate_subjects(value: &Yaml, scopes: &mut Scopes) -> Result<(), YamlCompileError> {
    for (idx, item) in as_seq(value, "subjects")?.iter().enumerate() {
        let path = format!("subjects[{idx}]");
        let mut id_val: Option<String> = None;
        for (key, value) in as_map(item, &path)? {
            match key.as_str() {
                "id" => {
                    let id = as_scalar(value, &format!("{path}.id"))?;
                    let checked = check_pattern(id, &format!("{path}.id"))?;
                    if checked.contains('*') {
                        return Err(YamlCompileError::schema(
                            format!("{path}.id"),
                            "wildcards (`*`) are not allowed in subject ids",
                        ));
                    }
                    id_val = Some(checked);
                }
                "roles" => {
                    let roles = as_seq(value, &format!("{path}.roles"))?;
                    if !roles.is_empty() {
                        return Err(YamlCompileError::schema(
                            format!("{path}.roles"),
                            "roles are not supported yet; omit `roles` or leave empty",
                        ));
                    }
                }
                other => {
                    return Err(YamlCompileError::schema(
                        format!("{path}.{other}"),
                        "unknown key",
                    ))
                }
            }
        }
        match id_val {
            Some(id) => scopes.subjects.push(id),
            None => {
                return Err(YamlCompileError::schema(
                    format!("{path}.id"),
                    "missing required key",
                ));
            }
        }
    }
    Ok(())
}

fn validate_tools(value: &Yaml, scopes: &mut Scopes) -> Result<(), YamlCompileError> {
    let pairs = as_map(value, "tools")?;
    if pairs.is_empty() {
        return Err(YamlCompileError::schema(
            "tools",
            "expected `allow` and/or `deny`",
        ));
    }
    for (key, value) in pairs {
        let target = match key.as_str() {
            "allow" => &mut scopes.allow_tools,
            "deny" => &mut scopes.deny_tools,
            other => {
                return Err(YamlCompileError::schema(
                    format!("tools.{other}"),
                    "unknown key",
                ))
            }
        };
        for item in as_seq(value, &format!("tools.{key}"))? {
            collect_tool_item(item, &format!("tools.{key}"), target)?;
        }
    }
    Ok(())
}

fn collect_tool_item(
    item: &Yaml,
    path: &str,
    out: &mut Vec<String>,
) -> Result<(), YamlCompileError> {
    match item {
        Yaml::Scalar(pattern) => out.push(check_pattern(pattern, path)?),
        Yaml::Map(pairs) => {
            let mut has_server = false;
            let mut tools: Option<Vec<String>> = None;
            for (key, value) in pairs {
                match key.as_str() {
                    "server" => {
                        let server = as_scalar(value, &format!("{path}.server"))?;
                        if server != "*" {
                            return Err(YamlCompileError::schema(
                                format!("{path}.server"),
                                "only `*` is supported",
                            ));
                        }
                        has_server = true;
                    }
                    "tool" => {
                        let mut names = Vec::new();
                        match value {
                            Yaml::Scalar(name) => {
                                names.push(check_pattern(name, &format!("{path}.tool"))?)
                            }
                            Yaml::Seq(items) => {
                                if items.is_empty() {
                                    return Err(YamlCompileError::schema(
                                        format!("{path}.tool"),
                                        "expected at least one tool pattern",
                                    ));
                                }
                                for item in items {
                                    let name = as_scalar(item, &format!("{path}.tool"))?;
                                    names.push(check_pattern(name, &format!("{path}.tool"))?);
                                }
                            }
                            _ => {
                                return Err(YamlCompileError::schema(
                                    format!("{path}.tool"),
                                    "expected a string or list of strings",
                                ))
                            }
                        }
                        tools = Some(names);
                    }
                    other => {
                        return Err(YamlCompileError::schema(
                            format!("{path}.{other}"),
                            "unknown key",
                        ))
                    }
                }
            }
            if !has_server {
                return Err(YamlCompileError::schema(
                    format!("{path}.server"),
                    "missing required key",
                ));
            }
            match tools {
                Some(names) => out.extend(names),
                None => {
                    return Err(YamlCompileError::schema(
                        format!("{path}.tool"),
                        "missing required key",
                    ))
                }
            }
        }
        _ => {
            return Err(YamlCompileError::schema(
                path,
                "expected a string or `{ server, tool }` mapping",
            ))
        }
    }
    Ok(())
}

fn validate_resources(value: &Yaml, scopes: &mut Scopes) -> Result<(), YamlCompileError> {
    for (key, value) in as_map(value, "resources")? {
        let target = match key.as_str() {
            "allow" => &mut scopes.allow_resources,
            "deny" => &mut scopes.deny_resources,
            other => {
                return Err(YamlCompileError::schema(
                    format!("resources.{other}"),
                    "unknown key",
                ))
            }
        };
        for item in as_seq(value, &format!("resources.{key}"))? {
            let pattern = as_scalar(item, &format!("resources.{key}"))?;
            target.push(check_pattern(pattern, &format!("resources.{key}"))?);
        }
    }
    Ok(())
}

fn validate_conditions(value: &Yaml) -> Result<(), YamlCompileError> {
    for (key, value) in as_map(value, "conditions")? {
        match key.as_str() {
            "default" => {
                let default = as_scalar(value, "conditions.default")?;
                if default != "deny" {
                    return Err(YamlCompileError::schema(
                        "conditions.default",
                        "only `deny` is supported",
                    ));
                }
            }
            other => {
                return Err(YamlCompileError::schema(
                    format!("conditions.{other}"),
                    "unknown key",
                ))
            }
        }
    }
    Ok(())
}

fn validate_audit(value: &Yaml) -> Result<(), YamlCompileError> {
    for (key, value) in as_map(value, "audit")? {
        match key.as_str() {
            "log_decisions" | "redact_arguments" => {
                let flag = as_scalar(value, &format!("audit.{key}"))?;
                if flag != "true" && flag != "false" {
                    return Err(YamlCompileError::schema(
                        format!("audit.{key}"),
                        "expected `true` or `false`",
                    ));
                }
            }
            other => {
                return Err(YamlCompileError::schema(
                    format!("audit.{other}"),
                    "unknown key",
                ))
            }
        }
    }
    Ok(())
}

fn check_pattern(pattern: &str, path: &str) -> Result<String, YamlCompileError> {
    if pattern.is_empty() {
        return Err(YamlCompileError::schema(path, "empty pattern"));
    }
    let valid = pattern
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '/' | '@' | '*'));
    if !valid {
        return Err(YamlCompileError::schema(
            path,
            format!("unsupported character in pattern `{pattern}`"),
        ));
    }
    Ok(pattern.to_string())
}

fn as_map<'a>(value: &'a Yaml, path: &str) -> Result<&'a [(String, Yaml)], YamlCompileError> {
    match value {
        Yaml::Map(pairs) => Ok(pairs),
        _ => Err(YamlCompileError::schema(path, "expected a mapping")),
    }
}

fn as_seq<'a>(value: &'a Yaml, path: &str) -> Result<&'a [Yaml], YamlCompileError> {
    match value {
        Yaml::Seq(items) => Ok(items),
        _ => Err(YamlCompileError::schema(path, "expected a list")),
    }
}

fn as_scalar<'a>(value: &'a Yaml, path: &str) -> Result<&'a str, YamlCompileError> {
    match value {
        Yaml::Scalar(scalar) => Ok(scalar),
        _ => Err(YamlCompileError::schema(path, "expected a scalar value")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::cedar_adapter::CedarPolicyEngine;
    use crate::policy::{PolicyDecision, PolicyRequest};

    const EXAMPLE: &str = include_str!("../../../policies/examples/allow-readonly.yaml");

    #[test]
    fn example_compiles_to_evaluable_cedar() {
        let cedar = compile_yaml_scopes_to_cedar(EXAMPLE).expect("compile example scopes");
        assert!(!cedar.trim().is_empty());
        assert!(cedar.contains("permit("));

        let engine = CedarPolicyEngine::compile(&cedar).expect("cedar text compiles");

        // Allowed tool + allowed resource.
        assert_eq!(
            engine
                .evaluate(&PolicyRequest::new(
                    "example-agent",
                    "read_file",
                    "docs/readme.md"
                ))
                .decision,
            PolicyDecision::Permit
        );
        assert_eq!(
            engine
                .evaluate(&PolicyRequest::new(
                    "example-agent",
                    "list_items",
                    "data/public/a"
                ))
                .decision,
            PolicyDecision::Permit
        );

        // Denied tool.
        assert_eq!(
            engine
                .evaluate(&PolicyRequest::new(
                    "example-agent",
                    "write_file",
                    "docs/readme.md"
                ))
                .decision,
            PolicyDecision::Forbid
        );

        // Allowed tool outside allowed resources.
        assert_eq!(
            engine
                .evaluate(&PolicyRequest::new(
                    "example-agent",
                    "read_file",
                    "secrets/key"
                ))
                .decision,
            PolicyDecision::Forbid
        );
    }

    #[test]
    fn resources_deny_wildcard_is_default_deny_not_blanket_forbid() {
        let cedar = compile_yaml_scopes_to_cedar(EXAMPLE).expect("compile example scopes");
        assert!(!cedar.contains("context.resource_id like \"*\""));
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let err = compile_yaml_scopes_to_cedar(
            "version: 1\ntools:\n  allow:\n    - \"read_*\"\nextra: true\n",
        )
        .expect_err("unknown top-level key must fail");
        assert!(matches!(err, YamlCompileError::Schema { .. }));

        let err = compile_yaml_scopes_to_cedar(
            "version: 1\ntools:\n  allow:\n    - server: \"*\"\n      tool: [\"read_*\"]\n      shell: true\n",
        )
        .expect_err("unknown tool key must fail");
        assert!(matches!(err, YamlCompileError::Schema { .. }));

        let err = compile_yaml_scopes_to_cedar("version: 1\nresources:\n  read: [\"docs/*\"]\n")
            .expect_err("unknown resource key must fail");
        assert!(matches!(err, YamlCompileError::Schema { .. }));
    }

    #[test]
    fn malformed_yaml_is_rejected() {
        for bad in [
            "version: 1\ntools:\n\tallow: [\"read_*\"]\n",
            "version: 1\ntools:\n   allow: [\"read_*\"]\n  deny: [\"write_*\"]\n",
            "version: 1\ntools:\n  allow: [\"read_*\"]\n  allow: [\"list_*\"]\n",
            "version: 1\ntools:\n  allow: [\"read_*\n",
            "version: 1\ntools:\n  allow: [\"read_*\",]\n",
            "",
        ] {
            assert!(
                compile_yaml_scopes_to_cedar(bad).is_err(),
                "expected rejection for: {bad:?}"
            );
        }
    }

    #[test]
    fn unsupported_shapes_are_rejected() {
        // Empty permit set.
        let err = compile_yaml_scopes_to_cedar("version: 1\ntools:\n  allow: []\n")
            .expect_err("empty allow list must fail");
        assert_eq!(err, YamlCompileError::EmptyPolicy);

        // Allow-by-default is not supported.
        let err = compile_yaml_scopes_to_cedar(
            "version: 1\ntools:\n  allow: [\"read_*\"]\nconditions:\n  default: allow\n",
        )
        .expect_err("allow default must fail");
        assert!(matches!(err, YamlCompileError::Schema { .. }));

        // Non-wildcard server binding is not implemented.
        let err = compile_yaml_scopes_to_cedar(
            "version: 1\ntools:\n  allow:\n    - server: github\n      tool: [\"read_*\"]\n",
        )
        .expect_err("specific server must fail");
        assert!(matches!(err, YamlCompileError::Schema { .. }));

        // Unsupported glob characters.
        let err = compile_yaml_scopes_to_cedar("version: 1\ntools:\n  allow: [\"read_?\"]\n")
            .expect_err("`?` wildcard must fail");
        assert!(matches!(err, YamlCompileError::Schema { .. }));

        // Missing version.
        assert!(compile_yaml_scopes_to_cedar("tools:\n  allow: [\"read_*\"]\n").is_err());
    }

    #[test]
    fn plain_string_tool_entries_and_resource_deny_are_supported() {
        let cedar = compile_yaml_scopes_to_cedar(
            "version: 1\ntools:\n  allow: [\"read_*\"]\n  deny: [\"delete_*\"]\nresources:\n  deny: [\"secrets/*\"]\n",
        )
        .expect("compile");
        let engine = CedarPolicyEngine::compile(&cedar).expect("cedar text compiles");

        assert_eq!(
            engine
                .evaluate(&PolicyRequest::new("a", "read_x", "docs/x"))
                .decision,
            PolicyDecision::Permit
        );
        assert_eq!(
            engine
                .evaluate(&PolicyRequest::new("a", "delete_x", "docs/x"))
                .decision,
            PolicyDecision::Forbid
        );
        assert_eq!(
            engine
                .evaluate(&PolicyRequest::new("a", "read_x", "secrets/x"))
                .decision,
            PolicyDecision::Forbid
        );
    }

    #[test]
    fn declared_subjects_permit_only_listed_principals() {
        let cedar = compile_yaml_scopes_to_cedar(include_str!(
            "../../../policies/examples/allow-readonly.yaml"
        ))
        .expect("compile example");
        let engine = CedarPolicyEngine::compile(&cedar).expect("cedar text compiles");

        assert_eq!(
            engine
                .evaluate(&PolicyRequest::new("example-agent", "read_file", "docs/x"))
                .decision,
            PolicyDecision::Permit
        );
        assert_eq!(
            engine
                .evaluate(&PolicyRequest::new("mallory", "read_file", "docs/x"))
                .decision,
            PolicyDecision::Forbid
        );
    }

    #[test]
    fn non_empty_roles_fail_closed() {
        let err = compile_yaml_scopes_to_cedar(
            "version: \"1\"\nsubjects:\n  - id: a\n    roles:\n      - reader\ntools:\n  allow:\n    - read_*\n",
        )
        .expect_err("roles must fail closed");
        assert!(err.to_string().contains("roles"), "{err}");
    }

    #[test]
    fn repeated_inline_subject_id_is_rejected_at_the_duplicate_line() {
        let err = compile_yaml_scopes_to_cedar(
            "version: 1\nsubjects:\n  - id: alice\n    id: mallory\ntools:\n  allow:\n    - read_file\n",
        )
        .expect_err("a continuation cannot replace an inline subject id");
        assert!(matches!(
            err,
            YamlCompileError::Yaml { line: 4, message } if message == "duplicate key `id`"
        ));
    }

    #[test]
    fn wildcard_in_subject_id_fails_closed() {
        let err = compile_yaml_scopes_to_cedar(
            "version: \"1\"\nsubjects:\n  - id: \"agent-*\"\ntools:\n  allow:\n    - read_*\n",
        )
        .expect_err("wildcard subject id must fail closed");
        assert!(err.to_string().contains("subjects[0].id"), "{err}");
    }
}
