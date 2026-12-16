use std::fmt::Write as _;
use std::io::{self, IsTerminal, Read, Write};

// 256-byte LUT for branchless ASCII byte classification
const CC_WS: u8 = 1 << 0; // ' ', '\t', '\r'
const CC_NL: u8 = 1 << 1; // '\n'
const CC_QUOTE: u8 = 1 << 2; // '"', '\'', '`'
const CC_SLASH: u8 = 1 << 3; // '/'
const CC_IDENT: u8 = 1 << 4; // A-Z, a-z, 0-9, '_', '$'
const CC_REGEX_PRE: u8 = 1 << 5; // tokens after which '/' starts a JS/TS regex literal

const CHAR_CLASS: [u8; 256] = {
    let mut lut = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        let mut flags = 0u8;
        if b == b' ' || b == b'\t' || b == b'\r' {
            flags |= CC_WS;
        }
        if b == b'\n' {
            flags |= CC_NL;
        }
        if b == b'"' || b == b'\'' || b == b'`' {
            flags |= CC_QUOTE;
        }
        if b == b'/' {
            flags |= CC_SLASH;
        }
        if b.is_ascii_alphanumeric() || b == b'_' || b == b'$' {
            flags |= CC_IDENT;
        }
        if matches!(
            b,
            b'(' | b','
                | b'='
                | b':'
                | b'['
                | b'!'
                | b'&'
                | b'|'
                | b'?'
                | b'{'
                | b'}'
                | b';'
                | b'+'
                | b'-'
                | b'*'
                | b'%'
                | b'^'
                | b'~'
                | b'<'
                | b'>'
        ) {
            flags |= CC_REGEX_PRE;
        }
        lut[i] = flags;
        i += 1;
    }
    lut
};

#[cfg(windows)]
mod win32_sys {
    use std::ffi::c_void;
    use std::io;
    use std::ptr;
    use std::thread;
    use std::time::Duration;

    const CF_UNICODETEXT: u32 = 13;
    const GMEM_MOVEABLE: u32 = 0x0002;
    const GMEM_ZEROINIT: u32 = 0x0040;
    const CP_UTF8: u32 = 65001;

    #[link(name = "user32")]
    extern "system" {
        fn OpenClipboard(hwnd_new_owner: isize) -> i32;
        fn CloseClipboard() -> i32;
        fn EmptyClipboard() -> i32;
        fn GetClipboardData(format: u32) -> *mut c_void;
        fn SetClipboardData(format: u32, hmem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalAlloc(flags: u32, bytes: usize) -> *mut c_void;
        fn GlobalLock(hmem: *mut c_void) -> *mut c_void;
        fn GlobalUnlock(hmem: *mut c_void) -> i32;
        fn GlobalFree(hmem: *mut c_void) -> *mut c_void;
        fn GetConsoleCP() -> u32;
        fn GetConsoleOutputCP() -> u32;
        fn SetConsoleCP(code_page_id: u32) -> i32;
        fn SetConsoleOutputCP(code_page_id: u32) -> i32;
    }

    pub struct ConsoleUtf8Guard {
        prev_in: u32,
        prev_out: u32,
    }

    impl ConsoleUtf8Guard {
        pub fn enable() -> Self {
            unsafe {
                let prev_in = GetConsoleCP();
                let prev_out = GetConsoleOutputCP();
                if prev_in != 0 && prev_in != CP_UTF8 {
                    SetConsoleCP(CP_UTF8);
                }
                if prev_out != 0 && prev_out != CP_UTF8 {
                    SetConsoleOutputCP(CP_UTF8);
                }
                Self { prev_in, prev_out }
            }
        }
    }

    impl Drop for ConsoleUtf8Guard {
        fn drop(&mut self) {
            unsafe {
                if self.prev_in != 0 && self.prev_in != CP_UTF8 {
                    SetConsoleCP(self.prev_in);
                }
                if self.prev_out != 0 && self.prev_out != CP_UTF8 {
                    SetConsoleOutputCP(self.prev_out);
                }
            }
        }
    }

    struct ClipboardGuard;
    impl Drop for ClipboardGuard {
        fn drop(&mut self) {
            unsafe {
                CloseClipboard();
            }
        }
    }

    // Exponential bounded backoff (1ms -> 2ms -> 4ms cap, up to 32ms total)
    fn open_clipboard_retry() -> io::Result<ClipboardGuard> {
        let mut delay_ms = 1u64;
        for attempt in 0..10 {
            if unsafe { OpenClipboard(0) } != 0 {
                return Ok(ClipboardGuard);
            }
            if attempt < 9 {
                thread::sleep(Duration::from_millis(delay_ms));
                delay_ms = (delay_ms * 2).min(4);
            }
        }
        Err(io::Error::last_os_error())
    }

    pub fn read_text() -> io::Result<String> {
        let _guard = open_clipboard_retry()?;
        unsafe {
            let handle = GetClipboardData(CF_UNICODETEXT);
            if handle.is_null() {
                return Ok(String::new());
            }
            let ptr = GlobalLock(handle) as *const u16;
            if ptr.is_null() {
                return Err(io::Error::last_os_error());
            }
            let mut len = 0usize;
            while *ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            let text = String::from_utf16_lossy(slice);
            GlobalUnlock(handle);
            Ok(text)
        }
    }

    pub fn write_text(text: &str) -> io::Result<()> {
        let mut wide: Vec<u16> = Vec::with_capacity(text.len() + 1);
        wide.extend(text.encode_utf16());
        wide.push(0);
        let byte_len = wide.len() * std::mem::size_of::<u16>();

        let _guard = open_clipboard_retry()?;
        unsafe {
            if EmptyClipboard() == 0 {
                return Err(io::Error::last_os_error());
            }
            let hmem = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, byte_len);
            if hmem.is_null() {
                return Err(io::Error::last_os_error());
            }
            let dst = GlobalLock(hmem) as *mut u16;
            if dst.is_null() {
                let err = io::Error::last_os_error();
                GlobalFree(hmem);
                return Err(err);
            }
            ptr::copy_nonoverlapping(wide.as_ptr(), dst, wide.len());
            GlobalUnlock(hmem);
            if SetClipboardData(CF_UNICODETEXT, hmem).is_null() {
                let err = io::Error::last_os_error();
                GlobalFree(hmem);
                return Err(err);
            }
            Ok(())
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum Lang {
    Rust,
    JsTs,
    CStyle,
    Hash,
    Sql,
    Html,
    Json,
    Plain,
}

impl Lang {
    fn from_tag_or_path(tag: &str, path: &str) -> Self {
        let ext = if !tag.is_empty() {
            tag.trim().to_ascii_lowercase()
        } else {
            path.rsplit('.')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        };
        match ext.as_str() {
            "rs" | "rust" => Lang::Rust,
            "ts" | "tsx" | "typescript" | "js" | "jsx" | "mjs" | "cjs" | "javascript" => {
                Lang::JsTs
            }
            "cs" | "csharp" | "cpp" | "cc" | "cxx" | "c" | "h" | "hpp" | "java" | "go"
            | "swift" | "kt" | "css" | "scss" | "less" | "wgsl" | "glsl" | "hlsl" | "vert"
            | "frag" => Lang::CStyle,
            "py" | "python" | "sh" | "bash" | "zsh" | "ps1" | "pwsh" | "toml" | "yaml"
            | "yml" | "rb" | "ruby" | "dockerfile" => Lang::Hash,
            "sql" => Lang::Sql,
            "html" | "htm" | "xml" | "svg" => Lang::Html,
            "json" | "jsonc" => Lang::Json,
            _ => Lang::Plain,
        }
    }

    #[inline]
    fn is_brace_lang(self) -> bool {
        matches!(self, Lang::Rust | Lang::JsTs | Lang::CStyle)
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum LexState {
    Normal,
    DoubleQuote,
    SingleQuote,
    Backtick,
    RawString(u8),
    Regex,
    RegexClass,
    LineComment,
    BlockComment,
    HtmlComment,
}

#[inline]
fn is_char_literal_start(bytes: &[u8], i: usize) -> bool {
    let rem = bytes.len() - i;
    if rem < 3 {
        return false;
    }
    if bytes[i + 1] == b'\\' {
        if rem >= 4 && bytes[i + 3] == b'\'' {
            return true;
        }
        if rem >= 6 && bytes[i + 2] == b'x' && bytes[i + 5] == b'\'' {
            return true;
        }
        if rem >= 6 && bytes[i + 2] == b'u' && bytes[i + 3] == b'{' {
            let max_scan = rem.min(12);
            for k in 4..max_scan {
                if bytes[i + k] == b'}' && i + k + 1 < bytes.len() && bytes[i + k + 1] == b'\'' {
                    return true;
                }
            }
        }
        false
    } else {
        bytes[i + 2] == b'\''
    }
}

#[inline]
fn match_rust_raw_string(bytes: &[u8], i: usize) -> Option<(u8, usize)> {
    let start =
        if (bytes[i] == b'b' || bytes[i] == b'c') && i + 1 < bytes.len() && bytes[i + 1] == b'r' {
            i + 2
        } else if bytes[i] == b'r' {
            i + 1
        } else {
            return None;
        };
    if i > 0 && (CHAR_CLASS[bytes[i - 1] as usize] & CC_IDENT) != 0 {
        return None;
    }
    let mut hashes = 0u8;
    let mut k = start;
    while k < bytes.len() && bytes[k] == b'#' && hashes < 255 {
        hashes += 1;
        k += 1;
    }
    if k < bytes.len() && bytes[k] == b'"' {
        Some((hashes, k + 1))
    } else {
        None
    }
}

#[inline]
fn can_start_js_regex(bytes: &[u8], last_sig_idx: Option<usize>) -> bool {
    let Some(idx) = last_sig_idx else {
        return true;
    };
    let b = bytes[idx];
    if (CHAR_CLASS[b as usize] & CC_REGEX_PRE) != 0 {
        return true;
    }
    if (CHAR_CLASS[b as usize] & CC_IDENT) != 0 {
        let mut start = idx;
        while start > 0 && (CHAR_CLASS[bytes[start - 1] as usize] & CC_IDENT) != 0 {
            start -= 1;
        }
        return matches!(
            &bytes[start..=idx],
            b"return"
                | b"typeof"
                | b"yield"
                | b"await"
                | b"delete"
                | b"void"
                | b"throw"
                | b"case"
                | b"in"
                | b"of"
                | b"else"
        );
    }
    false
}

fn strip_ansi_and_comments_into(input: &str, lang: Lang, keep_comments: bool, out: &mut String) {
    out.clear();
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut state = LexState::Normal;
    let mut i = 0usize;
    let mut chunk_start = 0usize;
    let mut last_sig_idx: Option<usize> = None;

    while i < len {
        let b = bytes[i];

        if b == 0x1B && i + 1 < len && bytes[i + 1] == b'[' {
            if chunk_start < i {
                out.push_str(&input[chunk_start..i]);
            }
            i += 2;
            while i < len && !(0x40..=0x7E).contains(&bytes[i]) {
                i += 1;
            }
            if i < len {
                i += 1;
            }
            chunk_start = i;
            continue;
        }

        if keep_comments {
            i += 1;
            continue;
        }

        match state {
            LexState::Normal => {
                if lang == Lang::Rust {
                    if let Some((hashes, next_i)) = match_rust_raw_string(bytes, i) {
                        state = LexState::RawString(hashes);
                        last_sig_idx = Some(next_i - 1);
                        i = next_i;
                        continue;
                    }
                }

                if (CHAR_CLASS[b as usize] & CC_QUOTE) != 0 {
                    if b == b'"' {
                        state = LexState::DoubleQuote;
                    } else if b == b'`' && matches!(lang, Lang::JsTs | Lang::CStyle | Lang::Rust) {
                        state = LexState::Backtick;
                    } else if b == b'\'' {
                        if matches!(lang, Lang::JsTs | Lang::Hash | Lang::Sql)
                            || (matches!(lang, Lang::Rust | Lang::CStyle)
                                && is_char_literal_start(bytes, i))
                        {
                            state = LexState::SingleQuote;
                        }
                    }
                    last_sig_idx = Some(i);
                    i += 1;
                } else if (lang.is_brace_lang() || lang == Lang::Json)
                    && (CHAR_CLASS[b as usize] & CC_SLASH) != 0
                {
                    if i + 1 < len && bytes[i + 1] == b'/' {
                        let is_url = i > 0 && bytes[i - 1] == b':';
                        if !is_url {
                            if chunk_start < i {
                                out.push_str(&input[chunk_start..i]);
                            }
                            state = LexState::LineComment;
                            i += 2;
                            chunk_start = i;
                        } else {
                            last_sig_idx = Some(i + 1);
                            i += 2;
                        }
                    } else if i + 1 < len && bytes[i + 1] == b'*' {
                        if chunk_start < i {
                            out.push_str(&input[chunk_start..i]);
                        }
                        state = LexState::BlockComment;
                        i += 2;
                        chunk_start = i;
                    } else if lang == Lang::JsTs && can_start_js_regex(bytes, last_sig_idx) {
                        state = LexState::Regex;
                        last_sig_idx = Some(i);
                        i += 1;
                    } else {
                        last_sig_idx = Some(i);
                        i += 1;
                    }
                } else if lang == Lang::Hash && b == b'#' {
                    let is_shebang = i == 0 && i + 1 < len && bytes[i + 1] == b'!';
                    if !is_shebang {
                        if chunk_start < i {
                            out.push_str(&input[chunk_start..i]);
                        }
                        state = LexState::LineComment;
                        i += 1;
                        chunk_start = i;
                    } else {
                        i += 2;
                    }
                } else if lang == Lang::Sql && b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
                    if chunk_start < i {
                        out.push_str(&input[chunk_start..i]);
                    }
                    state = LexState::LineComment;
                    i += 2;
                    chunk_start = i;
                } else if lang == Lang::Html
                    && b == b'<'
                    && i + 3 < len
                    && bytes[i + 1] == b'!'
                    && bytes[i + 2] == b'-'
                    && bytes[i + 3] == b'-'
                {
                    if chunk_start < i {
                        out.push_str(&input[chunk_start..i]);
                    }
                    state = LexState::HtmlComment;
                    i += 4;
                    chunk_start = i;
                } else {
                    if (CHAR_CLASS[b as usize] & (CC_WS | CC_NL)) == 0 {
                        last_sig_idx = Some(i);
                    }
                    i += 1;
                }
            }
            LexState::DoubleQuote => {
                if b == b'\\' && i + 1 < len {
                    i += 2;
                } else if b == b'"' {
                    state = LexState::Normal;
                    last_sig_idx = Some(i);
                    i += 1;
                } else {
                    i += 1;
                }
            }
            LexState::SingleQuote => {
                if b == b'\\' && i + 1 < len {
                    i += 2;
                } else if b == b'\'' {
                    state = LexState::Normal;
                    last_sig_idx = Some(i);
                    i += 1;
                } else {
                    i += 1;
                }
            }
            LexState::Backtick => {
                if b == b'\\' && i + 1 < len {
                    i += 2;
                } else if b == b'`' {
                    state = LexState::Normal;
                    last_sig_idx = Some(i);
                    i += 1;
                } else {
                    i += 1;
                }
            }
            LexState::RawString(hashes) => {
                if b == b'"' {
                    let mut matched = 0u8;
                    let mut k = i + 1;
                    while matched < hashes && k < len && bytes[k] == b'#' {
                        matched += 1;
                        k += 1;
                    }
                    if matched == hashes {
                        state = LexState::Normal;
                        last_sig_idx = Some(k - 1);
                        i = k;
                    } else {
                        i += 1;
                    }
                } else {
                    i += 1;
                }
            }
            LexState::Regex => {
                if b == b'\\' && i + 1 < len {
                    i += 2;
                } else if b == b'[' {
                    state = LexState::RegexClass;
                    i += 1;
                } else if b == b'/' {
                    state = LexState::Normal;
                    last_sig_idx = Some(i);
                    i += 1;
                } else if b == b'\n' {
                    state = LexState::Normal;
                    i += 1;
                } else {
                    i += 1;
                }
            }
            LexState::RegexClass => {
                if b == b'\\' && i + 1 < len {
                    i += 2;
                } else if b == b']' {
                    state = LexState::Regex;
                    i += 1;
                } else if b == b'\n' {
                    state = LexState::Normal;
                    i += 1;
                } else {
                    i += 1;
                }
            }
            LexState::LineComment => {
                if b == b'\n' {
                    state = LexState::Normal;
                    chunk_start = i;
                    i += 1;
                } else {
                    i += 1;
                }
            }
            LexState::BlockComment => {
                if b == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    state = LexState::Normal;
                    i += 2;
                    chunk_start = i;
                } else {
                    i += 1;
                }
            }
            LexState::HtmlComment => {
                if b == b'-' && i + 2 < len && bytes[i + 1] == b'-' && bytes[i + 2] == b'>' {
                    state = LexState::Normal;
                    i += 3;
                    chunk_start = i;
                } else {
                    i += 1;
                }
            }
        }
    }

    if matches!(
        state,
        LexState::Normal
            | LexState::DoubleQuote
            | LexState::SingleQuote
            | LexState::Backtick
            | LexState::RawString(_)
            | LexState::Regex
            | LexState::RegexClass
    ) && chunk_start < len
    {
        out.push_str(&input[chunk_start..len]);
    }
}

#[inline]
fn is_container_decl(trimmed: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "export default class ",
        "export class ",
        "abstract class ",
        "class ",
        "export interface ",
        "interface ",
        "pub struct ",
        "pub(crate) struct ",
        "struct ",
        "pub enum ",
        "pub(crate) enum ",
        "enum ",
        "pub trait ",
        "pub(crate) trait ",
        "trait ",
        "pub mod ",
        "mod ",
        "impl ",
        "impl<",
        "namespace ",
        "export namespace ",
    ];
    PREFIXES.iter().any(|p| trimmed.starts_with(p))
}

fn skeletonize_brace_lang_into(code: &str, lang: Lang, out: &mut String) {
    out.clear();
    let mut depth = 0i32;
    let mut container_depth = 0i32;
    let mut in_str: u8 = 0;
    let mut raw_hashes: Option<u8> = None;

    for raw_line in code.split('\n') {
        let line = raw_line.trim_end_matches([' ', '\t', '\r']);
        if line.is_empty() {
            continue;
        }
        let trimmed = line.trim_start();
        let prev_depth = depth;
        let bytes = line.as_bytes();
        let mut idx = 0usize;

        while idx < bytes.len() {
            let b = bytes[idx];
            if let Some(hashes) = raw_hashes {
                if b == b'"' {
                    let mut matched = 0u8;
                    let mut k = idx + 1;
                    while matched < hashes && k < bytes.len() && bytes[k] == b'#' {
                        matched += 1;
                        k += 1;
                    }
                    if matched == hashes {
                        raw_hashes = None;
                        idx = k;
                        continue;
                    }
                }
                idx += 1;
                continue;
            }
            if in_str != 0 {
                if b == b'\\' && idx + 1 < bytes.len() {
                    idx += 2;
                    continue;
                }
                if b == in_str {
                    in_str = 0;
                }
                idx += 1;
                continue;
            }

            if lang == Lang::Rust {
                if let Some((hashes, next_i)) = match_rust_raw_string(bytes, idx) {
                    raw_hashes = Some(hashes);
                    idx = next_i;
                    continue;
                }
            }

            if b == b'"' || b == b'`' {
                in_str = b;
            } else if b == b'\'' && (lang == Lang::JsTs || is_char_literal_start(bytes, idx)) {
                in_str = b;
            } else if b == b'{' {
                depth += 1;
            } else if b == b'}' {
                depth = (depth - 1).max(0);
                if depth < container_depth {
                    container_depth = depth;
                }
            }
            idx += 1;
        }

        let container_line = is_container_decl(trimmed);
        if prev_depth == container_depth && container_line && depth > prev_depth {
            container_depth = depth;
        }

        let in_header_or_container = prev_depth <= container_depth;
        let closes_container =
            prev_depth == container_depth && depth < prev_depth && trimmed.starts_with('}');

        if in_header_or_container || closes_container {
            if !out.is_empty() {
                out.push('\n');
            }
            if depth > container_depth && line.ends_with('{') {
                out.push_str(line);
                out.push_str(" ... }");
            } else {
                out.push_str(line);
            }
        }
    }
}

fn compact_lines_into(cleaned: &str, collapse_tabs: bool, out: &mut String) {
    out.clear();
    let mut prev_indent = 0usize;
    let mut prev_body: Option<&str> = None;
    let mut repeat_count = 1usize;

    let flush = |out: &mut String, indent: usize, body: Option<&str>, count: usize| {
        if let Some(b) = body {
            if !out.is_empty() {
                out.push('\n');
            }
            for _ in 0..indent {
                out.push('\t');
            }
            out.push_str(b);
            if count > 1 {
                let _ = write!(out, " (×{})", count);
            }
        }
    };

    for raw_line in cleaned.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed_end = line.trim_end_matches([' ', '\t']);
        if trimmed_end.is_empty() {
            continue;
        }

        let bytes = trimmed_end.as_bytes();
        let mut idx = 0usize;
        let mut space_run = 0usize;
        let mut tabs = 0usize;

        if collapse_tabs {
            while idx < bytes.len() {
                match bytes[idx] {
                    b'\t' => {
                        if space_run > 0 {
                            tabs += (space_run + 1) / 2;
                            space_run = 0;
                        }
                        tabs += 1;
                        idx += 1;
                    }
                    b' ' => {
                        space_run += 1;
                        idx += 1;
                    }
                    _ => break,
                }
            }
            if space_run > 0 {
                tabs += if space_run >= 4 && space_run % 4 == 0 {
                    space_run / 4
                } else {
                    (space_run + 1) / 2
                };
            }
        }

        let body = &trimmed_end[idx..];
        if body.is_empty() {
            continue;
        }

        if prev_body == Some(body) && prev_indent == tabs {
            repeat_count += 1;
        } else {
            flush(out, prev_indent, prev_body, repeat_count);
            prev_indent = tabs;
            prev_body = Some(body);
            repeat_count = 1;
        }
    }

    flush(out, prev_indent, prev_body, repeat_count);
}

#[derive(Clone)]
struct CliOpts {
    keep_comments: bool,
    raw_output: bool,
    skel_all: bool,
    targets: Vec<String>,
    excludes: Vec<String>,
    budget_bytes: Option<usize>,
    force_clip: bool,
    force_stdio: bool,
    help: bool,
}

fn parse_budget(spec: &str) -> Option<usize> {
    let s = spec.trim().to_ascii_lowercase();
    if let Some(num) = s.strip_suffix("kb").or_else(|| s.strip_suffix('k')) {
        num.parse::<usize>().ok().map(|v| v * 1024)
    } else if let Some(num) = s.strip_suffix('t') {
        num.parse::<usize>().ok().map(|v| v * 4)
    } else if let Some(num) = s.strip_suffix('b') {
        num.parse::<usize>().ok()
    } else {
        s.parse::<usize>()
            .ok()
            .map(|v| if v >= 1024 { v } else { v * 4 })
    }
}

fn parse_args() -> CliOpts {
    let mut opts = CliOpts {
        keep_comments: false,
        raw_output: false,
        skel_all: false,
        targets: Vec::new(),
        excludes: Vec::new(),
        budget_bytes: None,
        force_clip: false,
        force_stdio: false,
        help: false,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let norm = arg.trim_start_matches(['-', '/']).to_ascii_lowercase();
        match norm.as_str() {
            "h" | "?" | "help" => opts.help = true,
            "keep-comments" | "kc" | "comments" => opts.keep_comments = true,
            "raw" | "r" => opts.raw_output = true,
            "skel" | "skeleton" | "s" => opts.skel_all = true,
            "clip" | "c" => opts.force_clip = true,
            "stdio" | "pipe" | "p" => opts.force_stdio = true,
            "target" | "t" => {
                if let Some(pat) = args.next() {
                    opts.targets
                        .push(pat.replace('\\', "/").to_ascii_lowercase());
                }
            }
            "budget" | "b" => {
                if let Some(val) = args.next() {
                    opts.budget_bytes = parse_budget(&val);
                }
            }
            _ => {
                if let Some(rest) = norm
                    .strip_prefix("target:")
                    .or_else(|| norm.strip_prefix("target="))
                {
                    opts.targets.push(rest.replace('\\', "/"));
                } else if let Some(rest) = norm
                    .strip_prefix("budget:")
                    .or_else(|| norm.strip_prefix("budget="))
                {
                    opts.budget_bytes = parse_budget(rest);
                } else if !arg.starts_with(['-', '/']) {
                    let clean = arg.replace('\\', "/").to_ascii_lowercase();
                    if let Some(ex) = clean.strip_prefix('!') {
                        if !ex.is_empty() {
                            opts.excludes.push(ex.to_string());
                        }
                    } else {
                        opts.targets.push(clean);
                    }
                }
            }
        }
    }
    opts
}

fn print_help() {
    eprintln!(
        "clipcompact — zero-dependency Win32 LLM clipboard & bundle compactor (clipin/clipout compatible)\n\
         \n\
         USAGE:\n\
         \x20 clipcompact [OPTIONS] [TARGET_SUBSTR...] [!EXCLUDE_SUBSTR...]\n\
         \n\
         OPTIONS (supports -, --, or / prefixes):\n\
         \x20 /raw, --raw               Strip outer markdown code fences (matches clipin --raw)\n\
         \x20 /keep-comments, /kc       Preserve comments (safe for clippatch unified diffs)\n\
         \x20 /skel, --skel             Skeletonize all brace-language files to declarations/signatures\n\
         \x20 /target <pat>, -t <pat>   Keep matching files full; skeletonize all other bundle files\n\
         \x20 !pat                      Drop matching files completely from a multi-file bundle\n\
         \x20 /budget <N[k|t|b]>        Auto-escalate skeletonization to fit byte/token ceiling (e.g. 32k, 8000t)\n\
         \x20 /clip, -c                 Force reading from & writing to Win32 clipboard\n\
         \x20 /stdio, -p                Force reading from stdin & writing to stdout\n\
         \x20 /?, -h, --help            Show this help message"
    );
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum FileDisposition {
    Drop,
    Skeleton,
    Full,
}

fn classify_file(path: &str, opts: &CliOpts, escalation_tier: u8) -> FileDisposition {
    let norm = path.replace('\\', "/").to_ascii_lowercase();
    if opts.excludes.iter().any(|ex| norm.contains(ex.as_str())) {
        return FileDisposition::Drop;
    }
    if opts.skel_all || escalation_tier >= 2 {
        return FileDisposition::Skeleton;
    }
    if opts.targets.is_empty() {
        return FileDisposition::Full;
    }
    if opts.targets.iter().any(|t| norm.contains(t.as_str())) {
        FileDisposition::Full
    } else {
        FileDisposition::Skeleton
    }
}

struct Scratch {
    a: String,
    b: String,
    c: String,
}

impl Scratch {
    fn with_capacity(cap: usize) -> Self {
        Self {
            a: String::with_capacity(cap),
            b: String::with_capacity(cap),
            c: String::with_capacity(cap),
        }
    }

    fn compact_segment(
        &mut self,
        text: &str,
        lang: Lang,
        skeletonize: bool,
        keep_comments: bool,
    ) -> &str {
        strip_ansi_and_comments_into(text, lang, keep_comments, &mut self.a);
        let collapse_tabs = lang != Lang::Hash;
        if skeletonize && lang.is_brace_lang() {
            skeletonize_brace_lang_into(&self.a, lang, &mut self.b);
            compact_lines_into(&self.b, collapse_tabs, &mut self.c);
        } else {
            compact_lines_into(&self.a, collapse_tabs, &mut self.c);
        }
        &self.c
    }
}

fn collect_line_bounds(bytes: &[u8]) -> Vec<(usize, usize)> {
    let mut bounds = Vec::with_capacity((bytes.len() / 36) + 16);
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            let end = if i > start && bytes[i - 1] == b'\r' {
                i - 1
            } else {
                i
            };
            bounds.push((start, end));
            start = i + 1;
        }
        i += 1;
    }
    if start <= bytes.len() {
        let end = if bytes.len() > start && bytes[bytes.len() - 1] == b'\r' {
            bytes.len() - 1
        } else {
            bytes.len()
        };
        bounds.push((start, end));
    }
    bounds
}

fn process_payload(
    input: &str,
    bounds: &[(usize, usize)],
    opts: &CliOpts,
    escalation_tier: u8,
    scratch: &mut Scratch,
    out: &mut String,
) {
    out.clear();
    let mut i = 0usize;
    let mut found_fence = false;

    let line_at = |idx: usize| -> &str {
        let (s, e) = bounds[idx];
        &input[s..e]
    };

    while i < bounds.len() {
        let line = line_at(i).trim_end();

        if i + 1 < bounds.len() {
            let next_trimmed = line_at(i + 1).trim_start();
            if next_trimmed.starts_with("```") && !line.is_empty() && !line.starts_with("```") {
                let fence_ticks = next_trimmed.bytes().take_while(|&b| b == b'`').count();
                if fence_ticks >= 3 {
                    found_fence = true;
                    let file_path = line.trim();
                    let lang_tag = next_trimmed[fence_ticks..].trim();
                    let lang = Lang::from_tag_or_path(lang_tag, file_path);

                    let body_start = i + 2;
                    let mut body_end = body_start;
                    while body_end < bounds.len() {
                        let candidate = line_at(body_end).trim();
                        let close_ticks = candidate.bytes().take_while(|&b| b == b'`').count();
                        if close_ticks >= fence_ticks && candidate.len() == close_ticks {
                            break;
                        }
                        body_end += 1;
                    }

                    let disp = classify_file(file_path, opts, escalation_tier);
                    if disp != FileDisposition::Drop {
                        let skeletonize = disp == FileDisposition::Skeleton;
                        let raw_slice = if body_start < body_end {
                            let s = bounds[body_start].0;
                            let e = bounds[body_end - 1].1;
                            &input[s..e]
                        } else {
                            ""
                        };
                        let compacted_body = scratch.compact_segment(
                            raw_slice,
                            lang,
                            skeletonize,
                            opts.keep_comments,
                        );

                        if !out.is_empty() {
                            out.push('\n');
                        }
                        out.push_str(file_path);
                        if skeletonize {
                            out.push_str(" [skeleton]");
                        }
                        out.push('\n');

                        if opts.raw_output {
                            out.push_str(compacted_body);
                            out.push('\n');
                        } else {
                            for _ in 0..fence_ticks {
                                out.push('`');
                            }
                            out.push_str(lang_tag);
                            out.push('\n');
                            out.push_str(compacted_body);
                            out.push('\n');
                            for _ in 0..fence_ticks {
                                out.push('`');
                            }
                            out.push('\n');
                        }
                    }

                    i = if body_end < bounds.len() {
                        body_end + 1
                    } else {
                        body_end
                    };
                    continue;
                }
            }
        }

        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            let fence_ticks = trimmed.bytes().take_while(|&b| b == b'`').count();
            if fence_ticks >= 3 {
                found_fence = true;
                let lang_tag = trimmed[fence_ticks..].trim();
                let lang = Lang::from_tag_or_path(lang_tag, "");
                let body_start = i + 1;
                let mut body_end = body_start;
                while body_end < bounds.len() {
                    let candidate = line_at(body_end).trim();
                    let close_ticks = candidate.bytes().take_while(|&b| b == b'`').count();
                    if close_ticks >= fence_ticks && candidate.len() == close_ticks {
                        break;
                    }
                    body_end += 1;
                }
                let raw_slice = if body_start < body_end {
                    let s = bounds[body_start].0;
                    let e = bounds[body_end - 1].1;
                    &input[s..e]
                } else {
                    ""
                };
                let skeletonize = opts.skel_all || escalation_tier >= 2;
                let compacted_body =
                    scratch.compact_segment(raw_slice, lang, skeletonize, opts.keep_comments);

                if !out.is_empty() {
                    out.push('\n');
                }
                if opts.raw_output {
                    out.push_str(compacted_body);
                    out.push('\n');
                } else {
                    for _ in 0..fence_ticks {
                        out.push('`');
                    }
                    out.push_str(lang_tag);
                    out.push('\n');
                    out.push_str(compacted_body);
                    out.push('\n');
                    for _ in 0..fence_ticks {
                        out.push('`');
                    }
                    out.push('\n');
                }

                i = if body_end < bounds.len() {
                    body_end + 1
                } else {
                    body_end
                };
                continue;
            }
        }

        let plain_start = i;
        while i < bounds.len() {
            let cur = line_at(i).trim_start();
            if cur.starts_with("```") {
                break;
            }
            if i + 1 < bounds.len() && line_at(i + 1).trim_start().starts_with("```") && !cur.is_empty()
            {
                break;
            }
            i += 1;
        }
        let raw_slice = if plain_start < i {
            let s = bounds[plain_start].0;
            let e = bounds[i - 1].1;
            &input[s..e]
        } else {
            ""
        };
        let inferred_lang = if !found_fence
            && (raw_slice.contains("fn ")
                || raw_slice.contains("function ")
                || raw_slice.contains("const "))
        {
            Lang::Rust
        } else {
            Lang::Plain
        };
        let skeletonize = opts.skel_all || escalation_tier >= 2;
        let compacted_chunk =
            scratch.compact_segment(raw_slice, inferred_lang, skeletonize, opts.keep_comments);
        if !compacted_chunk.is_empty() {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(compacted_chunk);
            out.push('\n');
        }
    }

    while out.ends_with('\n') {
        out.pop();
    }
}

fn read_input(opts: &CliOpts, stdin_tty: bool) -> io::Result<(String, bool)> {
    if opts.force_clip {
        #[cfg(windows)]
        return Ok((win32_sys::read_text()?, true));
        #[cfg(not(windows))]
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "clipboard mode is Windows-only; pass /stdio",
        ));
    }

    if opts.force_stdio {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        return Ok((buf, false));
    }

    if stdin_tty {
        #[cfg(windows)]
        return Ok((win32_sys::read_text()?, true));
        #[cfg(not(windows))]
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "clipboard mode is Windows-only; pass /stdio",
        ));
    }

    // Piped stdin: if upstream command (e.g. `clipin src/ | clipcompact`) wrote to clipboard
    // and closed stdout with 0 bytes, automatically fall back to Win32 clipboard.
    let mut buf = String::new();
    io::stdin().read_to_string(&mut buf)?;
    if buf.is_empty() {
        #[cfg(windows)]
        return Ok((win32_sys::read_text()?, true));
    }
    Ok((buf, false))
}

fn main() -> io::Result<()> {
    #[cfg(windows)]
    let _console_utf8 = win32_sys::ConsoleUtf8Guard::enable();

    let opts = parse_args();
    if opts.help {
        print_help();
        return Ok(());
    }

    let stdin_tty = io::stdin().is_terminal();
    let stdout_tty = io::stdout().is_terminal();

    let (raw, read_from_clip) = read_input(&opts, stdin_tty)?;
    if raw.is_empty() {
        eprintln!("[clipcompact] empty input");
        return Ok(());
    }

    let bounds = collect_line_bounds(raw.as_bytes());
    let mut scratch = Scratch::with_capacity(raw.len().min(65536));
    let mut compacted = String::with_capacity(raw.len());

    process_payload(&raw, &bounds, &opts, 0, &mut scratch, &mut compacted);
    let mut tier_used = 0u8;
    if let Some(budget) = opts.budget_bytes {
        if compacted.len() > budget {
            tier_used = 2;
            process_payload(&raw, &bounds, &opts, tier_used, &mut scratch, &mut compacted);
        }
    }

    let orig_bytes = raw.len();
    let new_bytes = compacted.len();
    let est_tokens = (new_bytes + 3) / 4;
    let pct = 100usize.saturating_sub((new_bytes * 100) / orig_bytes.max(1));

    if let Some(budget) = opts.budget_bytes {
        eprintln!(
            "[clipcompact] {} -> {} B (~{} tok, -{}%) [budget={} B, tier={}]",
            orig_bytes, new_bytes, est_tokens, pct, budget, tier_used
        );
    } else {
        eprintln!(
            "[clipcompact] {} -> {} B (~{} tok, -{}%)",
            orig_bytes, new_bytes, est_tokens, pct
        );
    }

    let write_to_clip = if opts.force_clip {
        true
    } else if opts.force_stdio {
        false
    } else {
        stdout_tty || read_from_clip
    };

    if write_to_clip {
        #[cfg(windows)]
        {
            win32_sys::write_text(&compacted)?;
        }
        #[cfg(not(windows))]
        {
            io::stdout().write_all(compacted.as_bytes())?;
        }
    } else {
        io::stdout().write_all(compacted.as_bytes())?;
    }

    Ok(())
}