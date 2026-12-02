//! In-app log: a small ring buffer every part of the app can write to (connect progress, results, scans, the output
//! of the Aether processes). It lives in memory only (nothing is written to disk) and is what the Log tab shows when
//! "Log" is turned on in Settings.

use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicI64, AtomicU64, Ordering},
        Mutex,
    },
    time::{SystemTime, UNIX_EPOCH},
};

const CAP: usize = 1500;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level {
    Info,
    Ok,
    Warn,
    Error,
}

impl Level {
    pub fn name(self) -> &'static str {
        match self {
            Level::Info => "Info",
            Level::Ok => "OK",
            Level::Warn => "Warn",
            Level::Error => "Error",
        }
    }

    pub fn css(self) -> &'static str {
        match self {
            Level::Info => "i",
            Level::Ok => "o",
            Level::Warn => "w",
            Level::Error => "e",
        }
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct Entry {
    pub id: u64,
    /// Unix seconds.
    pub ts: u64,
    pub level: Level,
    pub src: &'static str,
    pub msg: String,
    progress: bool,
}

static BUF: Mutex<VecDeque<Entry>> = Mutex::new(VecDeque::new());
static NEXT: AtomicU64 = AtomicU64::new(1);
static VERSION: AtomicU64 = AtomicU64::new(0);
/// Local time = UTC + this many seconds (set once from the webview, which knows the time zone).
static UTC_OFFSET: AtomicI64 = AtomicI64::new(0);

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn set_utc_offset_minutes(m: i64) {
    UTC_OFFSET.store(m * 60, Ordering::Relaxed);
}

/// `14:03:27` in local time.
pub fn clock(ts: u64) -> String {
    let t = (ts as i64 + UTC_OFFSET.load(Ordering::Relaxed)).rem_euclid(86_400);
    format!("{:02}:{:02}:{:02}", t / 3600, (t / 60) % 60, t % 60)
}

/// Removes terminal colour codes (`ESC [ … m`) that child processes may print.
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\u{1b}' {
            if it.peek() == Some(&'[') {
                it.next();
                for n in it.by_ref() {
                    if n.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        if c == '\r' {
            continue;
        }
        out.push(c);
    }
    out.trim().to_string()
}

fn add(level: Level, src: &'static str, msg: &str, progress: bool) {
    let msg = strip_ansi(msg);
    if msg.is_empty() {
        return;
    }
    let Ok(mut g) = BUF.lock() else { return };
    if let Some(last) = g.back_mut() {
        if last.src == src && last.msg == msg && last.level == level {
            return; // exact repeat
        }
        // "Testing bridges… 8/160 · 3 answered" → "… 16/160 · 5 answered": one line that updates, not a flood
        if progress && last.progress && last.src == src {
            let key = |s: &str| s.chars().filter(|c| !c.is_ascii_digit()).collect::<String>();
            if key(&last.msg) == key(&msg) {
                last.msg = msg;
                last.ts = now();
                VERSION.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
    }
    if g.len() >= CAP {
        g.pop_front();
    }
    g.push_back(Entry { id: NEXT.fetch_add(1, Ordering::Relaxed), ts: now(), level, src, msg, progress });
    VERSION.fetch_add(1, Ordering::Relaxed);
}

pub fn info(src: &'static str, msg: impl AsRef<str>) {
    add(Level::Info, src, msg.as_ref(), false);
}

pub fn ok(src: &'static str, msg: impl AsRef<str>) {
    add(Level::Ok, src, msg.as_ref(), false);
}

pub fn warn(src: &'static str, msg: impl AsRef<str>) {
    add(Level::Warn, src, msg.as_ref(), false);
}

pub fn error(src: &'static str, msg: impl AsRef<str>) {
    add(Level::Error, src, msg.as_ref(), false);
}

/// A status line that keeps changing (counters, seconds): consecutive ones replace each other.
pub fn progress(src: &'static str, msg: impl AsRef<str>) {
    add(Level::Info, src, msg.as_ref(), true);
}

/// A line printed by a child process; its level is guessed from the text.
pub fn line(src: &'static str, text: &str) {
    let l = text.to_ascii_lowercase();
    let level = if text.contains("[-]") || l.contains("error") || l.contains("fatal") || l.contains("panic") {
        Level::Error
    } else if text.contains("[!]") || l.contains("warn") || l.contains("fail") || l.contains("timeout") || l.contains("refused") {
        Level::Warn
    } else if text.contains("[+]") || l.contains(" ok ") || l.contains("connected") || l.contains("ready") {
        Level::Ok
    } else {
        Level::Info
    };
    add(level, src, text, false);
}

/// Changes whenever the buffer changes; the UI polls this instead of copying the buffer.
pub fn version() -> u64 {
    VERSION.load(Ordering::Relaxed)
}

pub fn snapshot() -> Vec<Entry> {
    BUF.lock().map(|g| g.iter().cloned().collect()).unwrap_or_default()
}

pub fn clear() {
    if let Ok(mut g) = BUF.lock() {
        g.clear();
    }
    VERSION.fetch_add(1, Ordering::Relaxed);
}

/// Plain text of the given entries, for the Copy button.
pub fn text(entries: &[Entry]) -> String {
    entries.iter().map(|e| format!("{} {:<5} {:<8} {}", clock(e.ts), e.level.name(), e.src, e.msg)).collect::<Vec<_>>().join("\n")
}
