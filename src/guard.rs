//! The guard directory, the approval store and the `daigo` process.

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DIR_NAME: &str = ".daigo-guard";
pub const GOAL: &str = "allow(\"tool_call\")";

pub struct Guard {
    pub dir: PathBuf,
}

impl Guard {
    pub fn policy(&self) -> PathBuf {
        self.dir.join("policy")
    }
    pub fn state(&self) -> PathBuf {
        self.dir.join("state")
    }
    pub fn key(&self) -> PathBuf {
        self.dir.join("guard.hex")
    }
    pub fn pubkey(&self) -> PathBuf {
        self.dir.join("guard.hex.pub")
    }
    pub fn approvals(&self) -> PathBuf {
        self.dir.join("approvals.json")
    }
    pub fn log(&self) -> PathBuf {
        self.dir.join("log.jsonl")
    }
    /// Sessions that have read a secret file: state/taint.json.
    pub fn taint(&self) -> PathBuf {
        self.state().join("taint.json")
    }

    /// `--dir`, then `$CLAUDE_PROJECT_DIR/.daigo-guard`, then the nearest `.daigo-guard` above `from`.
    pub fn find(explicit: Option<&Path>, from: Option<&Path>) -> Result<Guard> {
        if let Some(d) = explicit {
            let d = absolute(d);
            if !d.is_dir() {
                bail!("guard directory {} does not exist (run daigo-guard init)", d.display());
            }
            return Ok(Guard { dir: d });
        }
        if let Some(p) = std::env::var_os("CLAUDE_PROJECT_DIR") {
            let d = PathBuf::from(p).join(DIR_NAME);
            if d.is_dir() {
                return Ok(Guard { dir: d });
            }
        }
        let start = match from {
            Some(f) => absolute(f),
            None => std::env::current_dir()?,
        };
        let mut cur = Some(start.as_path());
        while let Some(c) = cur {
            let d = c.join(DIR_NAME);
            if d.is_dir() {
                return Ok(Guard { dir: d });
            }
            cur = c.parent();
        }
        bail!("no {DIR_NAME} directory found from {} (run daigo-guard init)", start.display())
    }
}

pub fn absolute(p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().map(|c| c.join(p)).unwrap_or_else(|_| p.to_path_buf())
    }
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// UTC time as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn rfc3339(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// `90s`, `15m`, `2h`, `1d`; a bare number is minutes.
pub fn parse_ttl(s: &str) -> Result<u64> {
    let s = s.trim();
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = num.parse().map_err(|_| anyhow!("bad TTL {s:?} (use e.g. 30s, 15m, 2h, 1d)"))?;
    let mul = match unit {
        "s" => 1,
        "" | "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => bail!("bad TTL unit in {s:?} (use s, m, h or d)"),
    };
    Ok(n * mul)
}

// ---- approvals ----

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Approval {
    pub key: String,
    pub value: Value,
    pub created: u64,
    pub expires: u64,
    /// The call hash this approval is limited to; none means any call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call: Option<String>,
    /// Consumed by the first call it lets through.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub once: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Approvals {
    pub approvals: Vec<Approval>,
}

impl Approvals {
    pub fn load(g: &Guard) -> Result<Approvals> {
        match std::fs::read_to_string(g.approvals()) {
            Ok(t) => serde_json::from_str(&t).with_context(|| format!("{} is not valid", g.approvals().display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Approvals::default()),
            Err(e) => Err(e).with_context(|| format!("cannot read {}", g.approvals().display())),
        }
    }

    pub fn save(&self, g: &Guard) -> Result<()> {
        write_private(&g.approvals(), &(serde_json::to_string_pretty(self)? + "\n"))
    }

    pub fn active(&self, at: u64) -> impl Iterator<Item = &Approval> {
        self.approvals.iter().filter(move |a| a.expires > at)
    }

    /// Hole answers and confirmed guesses (keys with a `:`) that apply to the call `hash`.
    /// An approval limited to this call wins over one for any call.
    pub fn split(&self, at: u64, hash: &str) -> (BTreeMap<String, Value>, BTreeMap<String, String>) {
        let mut answers = BTreeMap::new();
        let mut confirmed = BTreeMap::new();
        let applies = self.active(at).filter(|a| a.call.as_deref().map_or(true, |c| c == hash));
        let (scoped, any): (Vec<&Approval>, Vec<&Approval>) = applies.partition(|a| a.call.is_some());
        for a in any.into_iter().chain(scoped) {
            if a.key.contains(':') {
                confirmed.insert(a.key.clone(), a.value.as_str().map(String::from).unwrap_or_else(|| a.value.to_string()));
            } else {
                answers.insert(a.key.clone(), a.value.clone());
            }
        }
        (answers, confirmed)
    }

    pub fn set(&mut self, key: &str, value: Value, ttl: u64, at: u64, call: Option<&str>, once: bool) {
        self.approvals.retain(|a| !(a.key == key && a.call.as_deref() == call) && a.expires > at);
        self.approvals.push(Approval { key: key.into(), value, created: at, expires: at + ttl, call: call.map(String::from), once });
    }

    /// Removes the one-time approvals for the call `hash`; returns how many there were.
    pub fn consume(&mut self, hash: &str) -> usize {
        let before = self.approvals.len();
        self.approvals.retain(|a| !(a.once && a.call.as_deref() == Some(hash)));
        before - self.approvals.len()
    }
}

pub fn parse_value(s: &str) -> Value {
    match s {
        "true" => Value::Bool(true),
        "false" => Value::Bool(false),
        _ => s.parse::<i64>().map(Value::from).unwrap_or_else(|_| Value::String(s.to_string())),
    }
}

fn replace_file(from: &Path, to: &Path) -> Result<()> {
    #[cfg(not(windows))]
    {
        std::fs::rename(from, to).with_context(|| format!("cannot replace {}", to.display()))
    }
    #[cfg(windows)]
    {
        if std::fs::rename(from, to).is_ok() {
            return Ok(());
        }
        let bak = to.with_extension(format!("bak{}", std::process::id()));
        let _ = std::fs::remove_file(&bak);
        if to.exists() {
            std::fs::rename(to, &bak).with_context(|| format!("cannot back up {}", to.display()))?;
        }
        match std::fs::rename(from, to) {
            Ok(()) => {
                let _ = std::fs::remove_file(&bak);
                Ok(())
            }
            Err(e) => {
                if bak.exists() {
                    let _ = std::fs::rename(&bak, to);
                }
                Err(e).with_context(|| format!("cannot replace {}", to.display()))
            }
        }
    }
}

/// Like `write_atomic`, but the file is readable and writable by the owner only (0600 on Unix).
pub fn write_private(path: &Path, text: &str) -> Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(&tmp).with_context(|| format!("cannot write {}", tmp.display()))?;
    #[cfg(unix)]
    f.set_permissions(<std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600))?;
    f.write_all(text.as_bytes()).with_context(|| format!("cannot write {}", tmp.display()))?;
    drop(f);
    replace_file(&tmp, path)
}

/// Whether the session has read a secret file (recorded in state/taint.json).
pub fn tainted(g: &Guard, session: &str) -> bool {
    if session.is_empty() {
        return false;
    }
    let v: Value = std::fs::read_to_string(g.taint()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
    v.pointer("/sessions").and_then(|s| s.get(session)).is_some()
}

/// Records that the session read the secret files `paths`.
pub fn taint(g: &Guard, session: &str, paths: &[String], at: u64) -> Result<()> {
    if session.is_empty() {
        return Ok(());
    }
    let mut v: Value = std::fs::read_to_string(g.taint()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_else(|| serde_json::json!({ "sessions": {} }));
    if !v.get("sessions").map_or(false, |s| s.is_object()) {
        v = serde_json::json!({ "sessions": {} });
    }
    let sessions = v["sessions"].as_object_mut().expect("object");
    let e = sessions.entry(session.to_string()).or_insert_with(|| serde_json::json!({ "since": rfc3339(at), "paths": [] }));
    if let Some(list) = e.get_mut("paths").and_then(|p| p.as_array_mut()) {
        for p in paths {
            if !list.iter().any(|x| x.as_str() == Some(p)) {
                list.push(Value::String(p.clone()));
            }
        }
    }
    write_private(&g.taint(), &(serde_json::to_string_pretty(&v)? + "\n"))
}

pub fn write_atomic(path: &Path, text: &str) -> Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    std::fs::write(&tmp, text).with_context(|| format!("cannot write {}", tmp.display()))?;
    replace_file(&tmp, path)
}

/// Holes declared in the policy (`hole ?name : ...`), without the `?`.
pub fn declared_holes(policy: &Path) -> Vec<String> {
    let mut out = vec![];
    let files: Vec<PathBuf> = if policy.is_dir() {
        std::fs::read_dir(policy).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.extension().map_or(false, |e| e == "daigo")).collect()
    } else {
        vec![policy.to_path_buf()]
    };
    for f in files {
        for line in std::fs::read_to_string(f).unwrap_or_default().lines() {
            if let Some(rest) = line.trim_start().strip_prefix("hole ?") {
                let name: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.').collect();
                out.push(name);
            }
        }
    }
    out
}

// ---- daigo ----

pub struct Daigo {
    pub bin: PathBuf,
    pub cwd: PathBuf,
}

pub struct Out {
    pub code: i32,
    pub json: Option<Value>,
    pub stderr: String,
}

impl Out {
    pub fn result(&self) -> Option<&Value> {
        self.json.as_ref()?.get("result")
    }

    pub fn error(&self) -> String {
        if let Some(m) = self.json.as_ref().and_then(|j| j.pointer("/error/message")).and_then(|m| m.as_str()) {
            let code = self.json.as_ref().and_then(|j| j.pointer("/error/code")).and_then(|c| c.as_str()).unwrap_or("error");
            return format!("{code}: {m}");
        }
        let e = self.stderr.trim();
        if e.is_empty() {
            format!("exit code {}", self.code)
        } else {
            e.to_string()
        }
    }
}

fn find_sibling_daigo(exe: &Path, name: &str) -> Option<PathBuf> {
    let candidate = exe.parent()?.join(name);
    candidate.is_file().then_some(candidate)
}

pub fn locate_daigo() -> Result<PathBuf> {
    if let Some(b) = std::env::var_os("DAIGO_BIN") {
        let p = PathBuf::from(b);
        if p.is_file() {
            return Ok(p);
        }
        bail!("DAIGO_BIN is {}, which is not a file", p.display());
    }
    let exe = if cfg!(windows) { "daigo.exe" } else { "daigo" };
    if let Ok(cur) = std::env::current_exe() {
        if let Some(p) = find_sibling_daigo(&cur, exe) {
            return Ok(p);
        }
        if let Ok(real) = cur.canonicalize() {
            if real != cur {
                if let Some(p) = find_sibling_daigo(&real, exe) {
                    return Ok(p);
                }
            }
        }
    }
    for dir in std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()) {
        let p = dir.join(exe);
        if p.is_file() {
            return Ok(p);
        }
    }
    bail!("daigo not found: put it next to daigo-guard, on PATH, or set DAIGO_BIN")
}

impl Daigo {
    pub fn new(cwd: &Path) -> Result<Daigo> {
        Ok(Daigo { bin: locate_daigo()?, cwd: cwd.to_path_buf() })
    }

    pub fn run<S: AsRef<std::ffi::OsStr>>(&self, args: &[S], stdin: Option<&str>) -> Result<Out> {
        let mut child = Command::new(&self.bin)
            .args(args)
            .current_dir(&self.cwd)
            .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("cannot run {}", self.bin.display()))?;
        let writer = stdin.map(|s| {
            let mut pipe = child.stdin.take().expect("stdin is piped");
            let s = s.to_string();
            std::thread::spawn(move || pipe.write_all(s.as_bytes()))
        });
        let o = child.wait_with_output()?;
        if let Some(w) = writer {
            let _ = w.join();
        }
        Ok(Out {
            // killed by a signal: treat as a runtime error
            code: o.status.code().unwrap_or(3),
            json: serde_json::from_slice(&o.stdout).ok(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        })
    }

    /// Runs and requires one of the given exit codes and a JSON result.
    pub fn json<S: AsRef<std::ffi::OsStr>>(&self, args: &[S], stdin: Option<&str>, ok: &[i32]) -> Result<Out> {
        let o = self.run(args, stdin)?;
        if !ok.contains(&o.code) || o.result().is_none() {
            let first = args.first().map(|a| a.as_ref().to_string_lossy().into_owned()).unwrap_or_default();
            bail!("daigo {first} failed ({})", o.error());
        }
        Ok(o)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_format() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_798_761_599), "2026-12-31T23:59:59Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn ttl() {
        assert_eq!(parse_ttl("15m").unwrap(), 900);
        assert_eq!(parse_ttl("2h").unwrap(), 7200);
        assert_eq!(parse_ttl("30").unwrap(), 1800);
        assert!(parse_ttl("1w").is_err());
        assert!(parse_ttl("m").is_err());
    }

    #[test]
    fn approvals_expire_and_split() {
        let mut a = Approvals::default();
        a.set("oncall_ok", Value::Bool(true), 60, 1000, None, false);
        a.set("env:db7", Value::String("dev".into()), 60, 1000, None, false);
        a.set("change_rows", Value::from(5), 10, 1000, None, false);
        let (ans, conf) = a.split(1030, "h1");
        assert_eq!(ans.keys().collect::<Vec<_>>(), vec!["oncall_ok"]);
        assert_eq!(conf.get("env:db7").map(String::as_str), Some("dev"));
        a.set("oncall_ok", Value::Bool(false), 60, 1030, None, false);
        assert_eq!(a.approvals.iter().filter(|x| x.key == "oncall_ok").count(), 1);
        assert_eq!(parse_value("20"), Value::from(20));
        assert_eq!(parse_value("prod"), Value::String("prod".into()));
    }

    #[test]
    fn scoped_approvals_apply_to_one_call_and_are_consumed() {
        let mut a = Approvals::default();
        a.set("oncall_ok", Value::Bool(false), 60, 1000, None, false);
        a.set("oncall_ok", Value::Bool(true), 60, 1000, Some("aaaa"), true);
        a.set("change_rows", Value::from(3), 60, 1000, Some("bbbb"), true);
        let (ans, _) = a.split(1010, "aaaa");
        assert_eq!(ans.get("oncall_ok"), Some(&Value::Bool(true)));
        assert!(!ans.contains_key("change_rows"));
        let (ans, _) = a.split(1010, "cccc");
        assert_eq!(ans.get("oncall_ok"), Some(&Value::Bool(false)));
        assert_eq!(a.consume("aaaa"), 1);
        assert_eq!(a.consume("aaaa"), 0);
        assert_eq!(a.approvals.len(), 2);
    }

    #[test]
    fn sibling_daigo_and_overwrite() {
        let dir = std::env::temp_dir().join(format!("daigo-guard-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe_name = if cfg!(windows) { "daigo.exe" } else { "daigo" };
        let fake_guard = dir.join(if cfg!(windows) { "daigo-guard.exe" } else { "daigo-guard" });
        let fake_daigo = dir.join(exe_name);
        assert_eq!(find_sibling_daigo(&fake_guard, exe_name), None);
        write_atomic(&fake_daigo, "v1").unwrap();
        write_atomic(&fake_daigo, "v2").unwrap();
        assert_eq!(std::fs::read_to_string(&fake_daigo).unwrap(), "v2");
        assert_eq!(find_sibling_daigo(&fake_guard, exe_name), Some(fake_daigo));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
