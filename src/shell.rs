//! A small POSIX shell tokenizer: enough to find the simple commands in a command line.
//! It does not expand anything. Command substitutions (`$(...)`, backticks, `<(...)`) and
//! `sh -c` strings are parsed as further commands.

#[derive(Debug, Default, Clone, PartialEq)]
pub struct SimpleCommand {
    pub words: Vec<String>,
    /// Heredoc body or here-string.
    pub stdin_text: Option<String>,
    /// `< file`
    pub inputs: Vec<String>,
    /// `> file`, `>> file`
    pub outputs: Vec<String>,
}

#[derive(Clone, Copy)]
enum Redir {
    In,
    Out,
    HereString,
    HereDoc { strip_tabs: bool },
}

const MAX_DEPTH: usize = 8;

pub fn parse(src: &str) -> Vec<SimpleCommand> {
    let mut out = vec![];
    parse_into(src, &mut out, 0);
    out
}

fn parse_into(src: &str, out: &mut Vec<SimpleCommand>, depth: usize) {
    if depth > MAX_DEPTH {
        return;
    }
    let mut p = Parser { chars: src.chars().collect(), i: 0, cur: SimpleCommand::default(), word: String::new(), in_word: false, redir: None, skips: vec![], substs: vec![], done: vec![] };
    p.run();
    let substs = std::mem::take(&mut p.substs);
    out.extend(p.done);
    for s in substs {
        parse_into(&s, out, depth + 1);
    }
}

struct Parser {
    chars: Vec<char>,
    i: usize,
    cur: SimpleCommand,
    word: String,
    in_word: bool,
    redir: Option<Redir>,
    /// heredoc bodies to jump over: (start, end)
    skips: Vec<(usize, usize)>,
    substs: Vec<String>,
    done: Vec<SimpleCommand>,
}

impl Parser {
    fn peek(&self, k: usize) -> Option<char> {
        self.chars.get(self.i + k).copied()
    }

    fn end_word(&mut self) {
        if !self.in_word {
            return;
        }
        let w = std::mem::take(&mut self.word);
        self.in_word = false;
        match self.redir.take() {
            Some(Redir::In) => self.cur.inputs.push(w),
            Some(Redir::Out) => self.cur.outputs.push(w),
            Some(Redir::HereString) => self.cur.stdin_text = Some(w),
            Some(Redir::HereDoc { strip_tabs }) => {
                let body = self.heredoc(&w, strip_tabs);
                self.cur.stdin_text = Some(body);
            }
            None => self.cur.words.push(w),
        }
    }

    fn end_command(&mut self) {
        self.end_word();
        self.redir = None;
        let c = std::mem::take(&mut self.cur);
        if !c.words.is_empty() || !c.outputs.is_empty() || !c.inputs.is_empty() {
            self.done.push(c);
        }
    }

    /// Reads the heredoc body that starts on the line after the current position.
    fn heredoc(&mut self, delim: &str, strip_tabs: bool) -> String {
        let n = self.chars.len();
        let mut start = self.i;
        while start < n && self.chars[start] != '\n' {
            start += 1;
        }
        start += 1;
        // a second heredoc on the same line starts after the first one's body
        if let Some(&(_, e)) = self.skips.iter().filter(|(s, _)| *s == start).last() {
            start = e;
        }
        let mut body = String::new();
        let mut pos = start;
        while pos < n {
            let mut end = pos;
            while end < n && self.chars[end] != '\n' {
                end += 1;
            }
            let line: String = self.chars[pos..end].iter().collect();
            let line = if strip_tabs { line.trim_start_matches('\t').to_string() } else { line };
            pos = (end + 1).min(n);
            if line == delim {
                break;
            }
            body.push_str(&line);
            body.push('\n');
        }
        let first = self.chars.iter().enumerate().skip(self.i).find(|(_, c)| **c == '\n').map(|(k, _)| k + 1).unwrap_or(n);
        match self.skips.iter_mut().find(|(s, _)| *s == first) {
            Some(s) => s.1 = pos,
            None => self.skips.push((first, pos)),
        }
        body
    }

    /// From an opening `(` at `self.i`: the text inside the matching `)`; leaves `self.i` after it.
    fn capture_parens(&mut self) -> String {
        let mut depth = 0usize;
        let mut quote: Option<char> = None;
        let start = self.i + 1;
        while self.i < self.chars.len() {
            let c = self.chars[self.i];
            match quote {
                Some(q) if c == q => quote = None,
                Some(_) => {}
                None => match c {
                    '\'' | '"' => quote = Some(c),
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            let inner: String = self.chars[start..self.i].iter().collect();
                            self.i += 1;
                            return inner;
                        }
                    }
                    _ => {}
                },
            }
            self.i += 1;
        }
        self.chars[start.min(self.chars.len())..].iter().collect()
    }

    fn capture_backticks(&mut self) -> String {
        let start = self.i + 1;
        self.i += 1;
        while self.i < self.chars.len() && self.chars[self.i] != '`' {
            self.i += 1;
        }
        let inner: String = self.chars[start..self.i.min(self.chars.len())].iter().collect();
        self.i += 1;
        inner
    }

    fn run(&mut self) {
        let n = self.chars.len();
        while self.i < n {
            if let Some(&(_, e)) = self.skips.iter().find(|(s, _)| *s == self.i) {
                self.i = e;
                continue;
            }
            let c = self.chars[self.i];
            match c {
                '\'' => {
                    self.in_word = true;
                    self.i += 1;
                    while self.i < n && self.chars[self.i] != '\'' {
                        self.word.push(self.chars[self.i]);
                        self.i += 1;
                    }
                    self.i += 1;
                }
                '"' => {
                    self.in_word = true;
                    self.i += 1;
                    while self.i < n && self.chars[self.i] != '"' {
                        let ch = self.chars[self.i];
                        if ch == '\\' && matches!(self.peek(1), Some('"' | '\\' | '$' | '`')) {
                            self.word.push(self.chars[self.i + 1]);
                            self.i += 2;
                        } else if ch == '$' && self.peek(1) == Some('(') {
                            self.i += 1;
                            let inner = self.capture_parens();
                            self.word.push_str(&format!("$({inner})"));
                            self.substs.push(inner);
                        } else if ch == '`' {
                            let inner = self.capture_backticks();
                            self.word.push_str(&format!("`{inner}`"));
                            self.substs.push(inner);
                        } else {
                            self.word.push(ch);
                            self.i += 1;
                        }
                    }
                    self.i += 1;
                }
                '\\' => {
                    match self.peek(1) {
                        Some('\n') => {}
                        Some(x) => {
                            self.word.push(x);
                            self.in_word = true;
                        }
                        None => {}
                    }
                    self.i += 2;
                }
                '$' if self.peek(1) == Some('(') => {
                    self.i += 1;
                    let inner = self.capture_parens();
                    self.word.push_str(&format!("$({inner})"));
                    self.in_word = true;
                    self.substs.push(inner);
                }
                '`' => {
                    let inner = self.capture_backticks();
                    self.word.push_str(&format!("`{inner}`"));
                    self.in_word = true;
                    self.substs.push(inner);
                }
                '#' if !self.in_word => {
                    while self.i < n && self.chars[self.i] != '\n' {
                        self.i += 1;
                    }
                }
                ' ' | '\t' | '\r' => {
                    self.end_word();
                    self.i += 1;
                }
                '\n' | ';' => {
                    self.end_command();
                    self.i += 1;
                }
                '&' => {
                    if self.peek(1) == Some('>') {
                        self.end_word();
                        self.i += if self.peek(2) == Some('>') { 3 } else { 2 };
                        self.redir = Some(Redir::Out);
                    } else {
                        self.end_command();
                        self.i += if self.peek(1) == Some('&') { 2 } else { 1 };
                    }
                }
                '|' => {
                    self.end_command();
                    self.i += if matches!(self.peek(1), Some('|' | '&')) { 2 } else { 1 };
                }
                '(' | ')' if !self.in_word => {
                    self.end_command();
                    self.i += 1;
                }
                '<' => {
                    if self.peek(1) == Some('(') {
                        self.end_word();
                        self.i += 1;
                        let inner = self.capture_parens();
                        self.substs.push(inner);
                        continue;
                    }
                    self.end_word();
                    if self.peek(1) == Some('<') {
                        if self.peek(2) == Some('<') {
                            self.redir = Some(Redir::HereString);
                            self.i += 3;
                        } else {
                            let strip_tabs = self.peek(2) == Some('-');
                            self.redir = Some(Redir::HereDoc { strip_tabs });
                            self.i += if strip_tabs { 3 } else { 2 };
                        }
                    } else {
                        self.redir = Some(Redir::In);
                        self.i += 1;
                    }
                }
                '>' => {
                    // `2>file`: the digits are a file descriptor, not a word
                    if self.in_word && !self.word.is_empty() && self.word.chars().all(|d| d.is_ascii_digit()) {
                        self.word.clear();
                        self.in_word = false;
                    }
                    self.end_word();
                    self.i += if self.peek(1) == Some('>') { 2 } else { 1 };
                    if self.peek(0) == Some('&') {
                        // `>&2`: duplicating a descriptor writes no file
                        self.i += 1;
                        while self.i < n && (self.chars[self.i].is_ascii_digit() || self.chars[self.i] == '-') {
                            self.i += 1;
                        }
                    } else {
                        self.redir = Some(Redir::Out);
                    }
                }
                _ => {
                    self.word.push(c);
                    self.in_word = true;
                    self.i += 1;
                }
            }
        }
        self.end_command();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(src: &str) -> Vec<Vec<String>> {
        parse(src).into_iter().map(|c| c.words).collect()
    }

    #[test]
    fn splits_on_control_operators() {
        assert_eq!(words("a b && c 'd e' | f; g || h & i"), vec![vec!["a", "b"], vec!["c", "d e"], vec!["f"], vec!["g"], vec!["h"], vec!["i"]]);
    }

    #[test]
    fn quotes_and_escapes() {
        assert_eq!(words(r#"echo "a \"b\" c" 'x\y' z\ w"#), vec![vec!["echo", r#"a "b" c"#, r"x\y", "z w"]]);
        assert_eq!(words("echo \"\" end"), vec![vec!["echo", "", "end"]]);
    }

    #[test]
    fn redirects() {
        let c = &parse("cat < in.txt > out.txt 2>&1 >> log 2>/dev/null")[0];
        assert_eq!(c.words, vec!["cat"]);
        assert_eq!(c.inputs, vec!["in.txt"]);
        assert_eq!(c.outputs, vec!["out.txt", "log", "/dev/null"]);
    }

    #[test]
    fn substitutions_are_commands() {
        let w = words("echo $(cat .env) `whoami` \"$(git rev-parse HEAD)\"");
        assert!(w.contains(&vec!["cat".to_string(), ".env".to_string()]));
        assert!(w.contains(&vec!["whoami".to_string()]));
        assert!(w.contains(&vec!["git".to_string(), "rev-parse".to_string(), "HEAD".to_string()]));
    }

    #[test]
    fn heredoc_body_is_stdin() {
        let cs = parse("psql -h db <<'SQL'\nUPDATE t SET a = 1;\nSQL\necho done");
        assert_eq!(cs[0].words, vec!["psql", "-h", "db"]);
        assert_eq!(cs[0].stdin_text.as_deref(), Some("UPDATE t SET a = 1;\n"));
        assert_eq!(cs[1].words, vec!["echo", "done"]);
        let cs = parse("cat <<-EOF | grep x\n\tline\n\tEOF\n");
        assert_eq!(cs[0].stdin_text.as_deref(), Some("line\n"));
        assert_eq!(cs[1].words, vec!["grep", "x"]);
    }

    #[test]
    fn here_string_and_comments() {
        let cs = parse("mysql -h db <<< \"DELETE FROM t\" # trailing comment");
        assert_eq!(cs[0].stdin_text.as_deref(), Some("DELETE FROM t"));
        assert_eq!(cs[0].words, vec!["mysql", "-h", "db"]);
    }

    #[test]
    fn line_continuation() {
        assert_eq!(words("git push \\\n  --force origin main"), vec![vec!["git", "push", "--force", "origin", "main"]]);
    }
}
