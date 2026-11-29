//! A deliberately bounded KQL subset. Every identifier comes from the schema; every value is bound.
//! Unsupported syntax is rejected, never sent to SQLite as SQL.
use basyrix_http::Bind;

pub const COLUMNS: &[&str] = &[
    "TimeGenerated",
    "EventId",
    "Source",
    "RecordType",
    "Computer",
    "Account",
    "SourceIP",
    "DestinationIP",
    "Title",
    "Severity",
    "Message",
    "RawData",
];
pub fn column(name: &str) -> Option<&'static str> {
    Some(match name {
        "TimeGenerated" => "time_ms",
        "EventId" => "id",
        "Source" => "source",
        "RecordType" => "record_type",
        "Computer" => "computer",
        "Account" => "account",
        "SourceIP" => "source_ip",
        "DestinationIP" => "destination_ip",
        "Title" => "title",
        "Severity" => "severity",
        "Message" => "message",
        "RawData" => "data_json",
        _ => return None,
    })
}
#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    Word(String),
    String(String),
    Number(i64),
    Symbol(char),
    Operator(String),
}
fn tokens(text: &str) -> Result<Vec<Token>, String> {
    if text.len() > 8192 {
        return Err("Query exceeds 8 KiB".into());
    }
    let mut chars = text.chars().peekable();
    let mut out = Vec::new();
    while let Some(c) = chars.next() {
        if c.is_whitespace() {
            continue;
        }
        if c == '\'' || c == '"' {
            let mut value = String::new();
            let mut closed = false;
            while let Some(n) = chars.next() {
                if n == c {
                    closed = true;
                    break;
                }
                if n == '\\' {
                    let n = chars.next().ok_or("Unfinished string escape")?;
                    value.push(match n {
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        '\\' | '\'' | '"' => n,
                        _ => return Err("Unsupported string escape".into()),
                    });
                } else {
                    value.push(n);
                }
            }
            if !closed {
                return Err("Unclosed quoted string".into());
            }
            out.push(Token::String(value));
        } else if c.is_ascii_digit() {
            let mut value = c.to_string();
            while chars.peek().is_some_and(char::is_ascii_digit) {
                value.push(chars.next().unwrap());
            }
            out.push(Token::Number(value.parse().map_err(|_| "Number is too large")?));
        } else if c.is_ascii_alphabetic() || c == '_' {
            let mut value = c.to_string();
            while chars.peek().is_some_and(|n| n.is_ascii_alphanumeric() || *n == '_') {
                value.push(chars.next().unwrap());
            }
            out.push(Token::Word(value));
        } else if ['|', '(', ')', ','].contains(&c) {
            out.push(Token::Symbol(c));
        } else if ['=', '!', '<', '>'].contains(&c) {
            let mut value = c.to_string();
            if chars.peek() == Some(&'=') || matches!(c, '=' | '!') && chars.peek() == Some(&'~') {
                value.push(chars.next().unwrap());
            }
            if !["==", "!=", "=~", "!~", "<", ">", "<=", ">="].contains(&value.as_str()) {
                return Err("Use a supported comparison operator".into());
            }
            out.push(Token::Operator(value));
        } else {
            return Err(format!("Unsupported query character: {c}"));
        }
        if out.len() > 512 {
            return Err("Query is too complex".into());
        }
    }
    Ok(out)
}
struct Parser {
    tokens: Vec<Token>,
    at: usize,
    binds: Vec<Bind>,
    now: i64,
}
impl Parser {
    fn word(&mut self) -> Result<String, String> {
        match self.tokens.get(self.at).cloned() {
            Some(Token::Word(v)) => {
                self.at += 1;
                Ok(v)
            }
            _ => Err("Expected an identifier".into()),
        }
    }
    fn eat(&mut self, expected: &Token) -> bool {
        if self.tokens.get(self.at) == Some(expected) {
            self.at += 1;
            true
        } else {
            false
        }
    }
    fn symbol(&mut self, c: char) -> Result<(), String> {
        if self.eat(&Token::Symbol(c)) {
            Ok(())
        } else {
            Err(format!("Expected {c}"))
        }
    }
    fn number(&mut self) -> Result<i64, String> {
        match self.tokens.get(self.at).cloned() {
            Some(Token::Number(n)) => {
                self.at += 1;
                Ok(n)
            }
            _ => Err("Expected a whole number".into()),
        }
    }
    fn duration(&mut self) -> Result<i64, String> {
        let n = self.number()?;
        let unit = match self.word()?.as_str() {
            "s" => 1000,
            "m" => 60_000,
            "h" => 3_600_000,
            "d" => 86_400_000,
            _ => return Err("Duration units are s, m, h and d".into()),
        };
        n.checked_mul(unit).filter(|n| *n > 0 && *n <= 7 * 86_400_000).ok_or("Duration must be between 1 second and 7 days".into())
    }
    fn value(&mut self, time: bool) -> Result<String, String> {
        let token = self.tokens.get(self.at).cloned().ok_or("Expected a value")?;
        self.at += 1;
        let bind = match token {
            Token::String(s) if !time => Bind::text(s),
            Token::Number(n) if !time => Bind::int(n),
            Token::Word(w) if time && w == "ago" => {
                self.symbol('(')?;
                let ms = self.duration()?;
                self.symbol(')')?;
                Bind::int(self.now - ms)
            }
            _ => return Err("Use a quoted string, number, or ago(duration) for time comparisons".into()),
        };
        self.binds.push(bind);
        Ok("?".into())
    }
    fn literal(&mut self) -> Result<String, String> {
        let Some(Token::String(value)) = self.tokens.get(self.at).cloned() else {
            return Err("Expected quoted text".into());
        };
        self.at += 1;
        Ok(value)
    }
    fn search(&mut self) -> Result<String, String> {
        let needle = self.literal()?;
        if needle.trim().is_empty() {
            return Err("Search needs nonempty text".into());
        }
        self.binds.push(Bind::text(needle));
        // Bind the literal once, including when several fields are searched. A match cannot span fields.
        let fields = ["source", "record_type", "computer", "account", "source_ip", "destination_ip", "title", "severity", "message"];
        let matches = fields.map(|field| format!("instr(lower({field}), needle) > 0")).join(" OR ");
        Ok(format!("EXISTS (SELECT 1 FROM (SELECT lower(?) AS needle) WHERE {matches})"))
    }
    fn predicate(&mut self, depth: usize) -> Result<String, String> {
        if depth > 12 {
            return Err("Predicate nesting exceeds 12 levels".into());
        }
        let mut clauses = vec![self.conjunction(depth)?];
        while self.eat(&Token::Word("or".into())) {
            clauses.push(self.conjunction(depth)?);
        }
        Ok(format!("({})", clauses.join(" OR ")))
    }
    fn conjunction(&mut self, depth: usize) -> Result<String, String> {
        let mut clauses = vec![self.atom(depth)?];
        while self.eat(&Token::Word("and".into())) {
            clauses.push(self.atom(depth)?);
        }
        Ok(format!("({})", clauses.join(" AND ")))
    }
    fn atom(&mut self, depth: usize) -> Result<String, String> {
        if self.eat(&Token::Symbol('(')) {
            let result = self.predicate(depth + 1)?;
            self.symbol(')')?;
            return Ok(result);
        }
        let name = self.word()?;
        let col = column(&name).ok_or_else(|| format!("Unknown column: {name}"))?;
        let time = name == "TimeGenerated";
        let op = self.tokens.get(self.at).cloned().ok_or("Expected a comparison")?;
        self.at += 1;
        match op {
            Token::Operator(op) if op == "=~" || op == "!~" => {
                if time {
                    return Err("Case-insensitive equality requires a text column".into());
                }
                let value = self.literal()?;
                self.binds.push(Bind::text(value));
                let sql = if op == "=~" { "=" } else { "!=" };
                Ok(format!("{col} COLLATE NOCASE {sql} ?"))
            }
            Token::Operator(op) => {
                let sql = if op == "==" { "=" } else { &op };
                let value = self.value(time)?;
                Ok(format!("{col} {sql} {value}"))
            }
            Token::Word(op) if !time && ["contains", "contains_cs", "startswith", "endswith"].contains(&op.as_str()) => {
                let value = self.literal()?;
                self.binds.push(Bind::text(value));
                Ok(match op.as_str() {
                    "contains" => format!("instr(lower({col}), lower(?)) > 0"),
                    "contains_cs" => format!("instr({col}, ?) > 0"),
                    "startswith" => format!("instr(lower({col}), lower(?)) = 1"),
                    _ => {
                        // Use one bind twice through a scalar SELECT; no LIKE wildcard interpretation.
                        format!("EXISTS (SELECT 1 FROM (SELECT lower(?) AS needle) WHERE substr(lower({col}), -length(needle)) = needle OR needle='')")
                    }
                })
            }
            _ => Err("Supported comparisons: == != =~ !~ < <= > >= contains contains_cs startswith endswith".into()),
        }
    }
}
#[derive(Debug)]
pub struct Query {
    pub sql: String,
    pub binds: Vec<Bind>,
    pub limit: usize,
    pub columns: Vec<String>,
    pub start_ms: i64,
    pub end_ms: i64,
}
/// Explicit API time bounds are mandatory and intersect all KQL predicates. Tenant scope cannot
/// be removed by a pipeline, a projection, an aggregate, or a string containing SQL.
pub fn compile(text: &str, tenant: &str, now: i64, start: i64, end: i64) -> Result<Query, String> {
    compile_inner(text, tenant, now, start, end, false)
}
pub fn compile_detection(text: &str, tenant: &str, now: i64, start: i64, end: i64) -> Result<Query, String> {
    compile_inner(text, tenant, now, start, end, true)
}
fn compile_inner(text: &str, tenant: &str, now: i64, start: i64, end: i64, detection: bool) -> Result<Query, String> {
    let earliest = now - 7 * 86_400_000;
    if start >= end || end > now + 60_000 || start < earliest - 60_000 {
        return Err("Choose a valid search window within the last 7 days".into());
    }
    // Network delay and small client clock differences must not make the seven-day picker fail.
    // Tolerance applies to validation only; the executed interval stays inside the server bounds.
    let start = start.max(earliest);
    let end = end.min(now);
    if start >= end {
        return Err("Choose a valid search window within the last 7 days".into());
    }
    let mut p = Parser { tokens: tokens(text)?, at: 0, binds: vec![Bind::text(tenant), Bind::int(start), Bind::int(end)], now };
    if !["SecurityEvent", "Logs"].contains(&p.word()?.as_str()) {
        return Err("Start with SecurityEvent or Logs".into());
    }
    let mut select = COLUMNS.iter().map(|s| format!("{} AS \"{s}\"", column(s).unwrap())).collect::<Vec<_>>().join(",");
    let mut columns = COLUMNS.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    let mut filter = vec!["tenant_id=?".to_owned(), "time_ms>=?".to_owned(), "time_ms<?".to_owned()];
    if detection {
        filter.push("source NOT LIKE 'connector:scheduled-detection:%'".to_owned());
    }
    let mut order = "time_ms DESC,id DESC".to_owned();
    let mut group = String::new();
    let mut limit = 1000_usize;
    let mut terminal = false;
    let mut aggregated = false;
    while p.at < p.tokens.len() {
        p.symbol('|')?;
        let operator = p.word()?;
        match operator.as_str() {
            "search" if !terminal => filter.push(p.search()?),
            "where" | "filter" if !terminal => filter.push(p.predicate(0)?),
            "project" if !terminal => {
                let mut fields = Vec::new();
                columns.clear();
                loop {
                    let name = p.word()?;
                    let col = column(&name).ok_or_else(|| format!("Unknown column: {name}"))?;
                    if columns.contains(&name) {
                        return Err("Projection contains duplicate columns".into());
                    }
                    fields.push(format!("{col} AS \"{name}\""));
                    columns.push(name);
                    if !p.eat(&Token::Symbol(',')) {
                        break;
                    }
                }
                select = fields.join(",");
                terminal = true;
            }
            "summarize" if !terminal => {
                if p.word()? != "count" {
                    return Err("Only summarize count() is supported".into());
                }
                p.symbol('(')?;
                p.symbol(')')?;
                let mut groups = Vec::new();
                columns = vec!["Count".into()];
                select = "count(*) AS Count".into();
                if p.eat(&Token::Word("by".into())) {
                    loop {
                        let name = p.word()?;
                        let (expression, alias) = if name == "bin" {
                            p.symbol('(')?;
                            if p.word()? != "TimeGenerated" {
                                return Err("bin() supports TimeGenerated only".into());
                            }
                            p.symbol(',')?;
                            let ms = p.duration()?;
                            p.symbol(')')?;
                            (format!("(time_ms / {ms}) * {ms}"), "TimeGenerated".to_owned())
                        } else {
                            (column(&name).ok_or_else(|| format!("Unknown column: {name}"))?.to_owned(), name)
                        };
                        if columns.contains(&alias) {
                            return Err("Duplicate group column".into());
                        }
                        select.push_str(&format!(",{expression} AS \"{alias}\""));
                        groups.push(expression);
                        columns.push(alias);
                        if !p.eat(&Token::Symbol(',')) {
                            break;
                        }
                    }
                }
                if !groups.is_empty() {
                    group = format!(" GROUP BY {}", groups.join(","));
                }
                order = "Count DESC".into();
                terminal = true;
                aggregated = true;
            }
            "sort" | "order" => {
                if p.word()? != "by" {
                    return Err("Expected order by Column asc/desc".into());
                }
                let name = p.word()?;
                if !columns.contains(&name) {
                    return Err("Sort column must be present in the result".into());
                }
                let direction = if p.eat(&Token::Word("asc".into())) {
                    "ASC"
                } else {
                    p.eat(&Token::Word("desc".into()));
                    "DESC"
                };
                order =
                    if aggregated { format!("\"{name}\" {direction}") } else { format!("{} {direction},id DESC", column(&name).unwrap()) };
                // Do not reorder predicates/projections around sort, which would change KQL semantics.
                terminal = true;
            }
            "take" | "limit" => {
                let n = p.number()?;
                if !(1..=1000).contains(&n) {
                    return Err("take must be between 1 and 1000".into());
                }
                limit = limit.min(n as usize);
                if p.at != p.tokens.len() {
                    return Err("take must be the final operator".into());
                }
            }
            _ => return Err(format!("Unsupported operator or pipeline order: {operator}")),
        }
    }
    if p.binds.len() > 64 {
        return Err("Query exceeds the 64-value parameter budget".into());
    }
    Ok(Query {
        sql: format!("SELECT {select} FROM siem_logs WHERE {}{group} ORDER BY {order} LIMIT {}", filter.join(" AND "), limit + 1),
        binds: p.binds,
        limit,
        columns,
        start_ms: start,
        end_ms: end,
    })
}
