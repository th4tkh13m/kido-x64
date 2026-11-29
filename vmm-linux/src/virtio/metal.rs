use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::memory::GuestMemory;
use crate::pci::PCI_DEVICE_VIRTIO_METAL;
use crate::virtio::metal_trace::{trace_now_ns, MetalTracer};
use crate::virtio::pci::VirtioPciDevice;
use crate::virtio::queue::{QueueError, VirtQueue};
use crate::virtio::{
    QueueOutcome, VirtioDevice, VIRTIO_F_VERSION_1, VIRTIO_RING_F_INDIRECT_DESC,
};

pub const KMTL_MAGIC: u32 = 0x4B4D_544C;
pub const KMTL_PROTO_VERSION: u32 = 1;
pub const KMTL_VIRTIO_DEVICE_ID: u16 = 0x0050;
pub const KMTL_PCI_CLASS_CODE: u32 = 0x030200;

pub const KMTL_OP_GET_DEVICE_INFO: u32 = 1;
pub const KMTL_OP_COMMIT_COMMAND_BUFFER: u32 = 40;

pub const KMTL_FEAT_DMA_COHERENT: u32 = 1 << 4;

pub const KMTL_FRAME_GUEST_RPC: u8 = 0;
pub const KMTL_FRAME_VMM_RESET: u8 = 1;
pub const KMTL_FRAME_GUEST_RPC_PREFLUSHED: u8 = 2;

pub trait ShmDirtySync: Send + Sync {
    /// Clean and invalidate all guest-dirtied BAR4 SHM pages to the ARM64 Point
    /// of Coherency and re-arm dirty tracking. Returns true iff dirty tracking
    /// is active and every guest write to SHM is now coherent at PoC.
    fn sync_dirty_to_poc(&self) -> bool;
}

pub const KMTL_ERR_NOMEM: i32 = -12;
pub const KMTL_ERR_INVAL: i32 = -22;
pub const KMTL_ERR_IO: i32 = -5;
pub const KMTL_ERR_UNSUPP: i32 = -95;

pub const KMTL_REQ_HDR_LEN: usize = 40;
pub const KMTL_RESP_HDR_LEN: usize = 32;
pub const KMTL_DEV_CFG_LEN: usize = 64;
pub const KMTL_DEV_INFO_LEN: usize = 256;

pub const KMTL_MAX_IN_PAYLOAD: usize = 64 * 1024 * 1024;
pub const KMTL_MAX_OUT_PAYLOAD: usize = 1024 * 1024;
pub const KMTL_MAX_INFLIGHT_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_LINUX_GPU_MIB: usize = 512;
pub const MIN_GPU_MIB: usize = 64;
pub const MAX_GPU_MIB: usize = 131_072;

const QUEUE_MAX_SIZE: u16 = 128;
const MAX_QUEUED_JOBS: usize = 64;

pub struct ShmBacking {
    ptr: usize,
    size: u64,
    #[cfg(target_os = "linux")]
    fd: i32,
}

impl ShmBacking {
    pub fn host_ptr(&self) -> *mut u8 {
        self.ptr as *mut u8
    }

    pub fn size(&self) -> u64 {
        self.size
    }
}

impl Drop for ShmBacking {
    fn drop(&mut self) {
        if self.ptr != 0 && self.size > 0 {
            unsafe {
                libc::munmap(self.ptr as *mut libc::c_void, self.size as usize);
            }
            self.ptr = 0;
        }
        #[cfg(target_os = "linux")]
        if self.fd >= 0 {
            unsafe {
                libc::close(self.fd);
            }
            self.fd = -1;
        }
    }
}

struct InflightBudgetGuard {
    counter: Arc<AtomicUsize>,
    bytes: usize,
}

impl Drop for InflightBudgetGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

enum MetalJob {
    Rpc {
        head_index: u16,
        expected_gen: u64,
        req_hdr: [u8; KMTL_REQ_HDR_LEN],
        in_payload: Vec<u8>,
        out_segs: Vec<(u64, u32)>,
        out_cap: u32,
        _budget: InflightBudgetGuard,
    },
    WakeReset,
}

fn read_u32_le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn read_u64_le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

pub fn make_device_config_from_info(info: &[u8], shm_size: u64) -> Result<[u8; KMTL_DEV_CFG_LEN], String> {
    if info.len() < KMTL_DEV_INFO_LEN {
        return Err(format!(
            "worker device info too short ({} bytes, expected {KMTL_DEV_INFO_LEN})",
            info.len()
        ));
    }
    let registry_id = read_u64_le(info, 128);
    let max_buffer_length = read_u64_le(info, 136).min(shm_size);
    let rec_ws = read_u64_le(info, 144).min(shm_size);
    let max_tg_x = read_u32_le(info, 168);
    let max_tg_y = read_u32_le(info, 172);
    let max_tg_z = read_u32_le(info, 176);
    let max_tg_mem = read_u32_le(info, 180);
    let host_page_size = read_u32_le(info, 184).max(16384);
    let flags = read_u32_le(info, 188);

    let mut cfg = [0u8; KMTL_DEV_CFG_LEN];
    cfg[0..4].copy_from_slice(&KMTL_MAGIC.to_le_bytes());
    cfg[4..8].copy_from_slice(&KMTL_PROTO_VERSION.to_le_bytes());
    cfg[8..12].copy_from_slice(&host_page_size.to_le_bytes());
    cfg[12..16].copy_from_slice(&flags.to_le_bytes());
    cfg[16..24].copy_from_slice(&max_buffer_length.to_le_bytes());
    cfg[24..32].copy_from_slice(&rec_ws.to_le_bytes());
    cfg[32..40].copy_from_slice(&shm_size.to_le_bytes());
    cfg[40..44].copy_from_slice(&max_tg_x.to_le_bytes());
    cfg[44..48].copy_from_slice(&max_tg_y.to_le_bytes());
    cfg[48..52].copy_from_slice(&max_tg_z.to_le_bytes());
    cfg[52..56].copy_from_slice(&max_tg_mem.to_le_bytes());
    cfg[56..64].copy_from_slice(&registry_id.to_le_bytes());
    Ok(cfg)
}

fn make_error_resp(status: i32) -> [u8; KMTL_RESP_HDR_LEN] {
    let mut resp = [0u8; KMTL_RESP_HDR_LEN];
    resp[0..4].copy_from_slice(&status.to_le_bytes());
    resp
}

fn exchange_frame(
    sock: &mut UnixStream,
    kind: u8,
    req_hdr: &[u8; KMTL_REQ_HDR_LEN],
    in_payload: &[u8],
    out_cap: u32,
) -> io::Result<([u8; KMTL_RESP_HDR_LEN], Vec<u8>)> {
    let mut frame_hdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
    frame_hdr[0] = kind;
    frame_hdr[1..1 + KMTL_REQ_HDR_LEN].copy_from_slice(req_hdr);
    frame_hdr[1 + KMTL_REQ_HDR_LEN..1 + KMTL_REQ_HDR_LEN + 4]
        .copy_from_slice(&(in_payload.len() as u32).to_le_bytes());
    frame_hdr[1 + KMTL_REQ_HDR_LEN + 4..1 + KMTL_REQ_HDR_LEN + 8]
        .copy_from_slice(&out_cap.to_le_bytes());
    sock.write_all(&frame_hdr)?;
    if !in_payload.is_empty() {
        sock.write_all(in_payload)?;
    }

    let mut resp_hdr = [0u8; KMTL_RESP_HDR_LEN];
    sock.read_exact(&mut resp_hdr)?;
    let extra_len = u32::from_le_bytes(resp_hdr[4..8].try_into().unwrap());
    if extra_len > out_cap || extra_len as usize > KMTL_MAX_OUT_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("worker extra_len {extra_len} exceeds cap {out_cap}"),
        ));
    }
    let mut extra = vec![0u8; extra_len as usize];
    if extra_len > 0 {
        sock.read_exact(&mut extra)?;
    }
    Ok((resp_hdr, extra))
}

fn scatter_write(mem: &GuestMemory, segs: &[(u64, u32)], data: &[u8]) -> u32 {
    let mut written = 0usize;
    for &(gpa, len) in segs {
        if written >= data.len() {
            break;
        }
        let chunk = (len as usize).min(data.len() - written);
        if chunk > 0 {
            if mem.write_slice(gpa, &data[written..written + chunk]).is_err() {
                break;
            }
            written += chunk;
        }
    }
    written as u32
}

pub const METAL_WORKER_API_VERSION: i64 = 1;
pub const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
pub const WORKER_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_MANIFEST_NAME_LEN: usize = 64;
const MAX_JSON_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetalWorkerManifest {
    pub name: String,
    pub exec: PathBuf,
    pub priority: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerSelection {
    Explicit { path: PathBuf, source: &'static str },
    Plugin(MetalWorkerManifest),
    DefaultFallback(PathBuf),
}

impl WorkerSelection {
    pub fn path(&self) -> &Path {
        match self {
            WorkerSelection::Explicit { path, .. } => path,
            WorkerSelection::Plugin(m) => &m.exec,
            WorkerSelection::DefaultFallback(path) => path,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProbeOutcome {
    Ready,
    NotAvailable,
    TimedOut,
    SpawnError(String),
}

fn is_executable_file(p: &Path) -> bool {
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
}

fn is_valid_manifest_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_MANIFEST_NAME_LEN
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn validate_manifest_exec(exec: &Path) -> Result<(), String> {
    if !exec.is_absolute() {
        return Err(format!("exec '{}' must be an absolute path", exec.display()));
    }
    if let Some(parent) = exec.parent() {
        let pmeta = std::fs::metadata(parent)
            .map_err(|e| format!("cannot stat parent of '{}': {e}", exec.display()))?;
        let pmode = pmeta.permissions().mode();
        if (pmode & 0o002) != 0 && (pmode & 0o1000) == 0 {
            return Err(format!(
                "exec parent directory '{}' is world-writable without sticky bit",
                parent.display()
            ));
        }
    }
    let resolved = std::fs::canonicalize(exec)
        .map_err(|e| format!("cannot resolve exec '{}': {e}", exec.display()))?;
    let meta = std::fs::metadata(&resolved)
        .map_err(|e| format!("cannot stat exec '{}': {e}", resolved.display()))?;
    if !meta.is_file() {
        return Err(format!("exec '{}' is not a regular file", exec.display()));
    }
    let mode = meta.permissions().mode();
    if (mode & 0o111) == 0 {
        return Err(format!("exec '{}' is not executable", exec.display()));
    }
    if (mode & 0o002) != 0 {
        return Err(format!("exec '{}' must not be world-writable", exec.display()));
    }
    if let Some(parent) = resolved.parent() {
        let pmeta = std::fs::metadata(parent)
            .map_err(|e| format!("cannot stat parent of '{}': {e}", resolved.display()))?;
        let pmode = pmeta.permissions().mode();
        if (pmode & 0o002) != 0 && (pmode & 0o1000) == 0 {
            return Err(format!(
                "exec parent directory '{}' is world-writable without sticky bit",
                parent.display()
            ));
        }
    }
    Ok(())
}

struct JsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(b) => Err(format!(
                "expected '{}' at byte {}, got '{}'",
                expected as char, self.pos, b as char
            )),
            None => Err(format!("unexpected end of JSON, expected '{}'", expected as char)),
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated \\u escape".to_string());
        }
        let hex = &self.src[self.pos..self.pos + 4];
        let val = u16::from_str_radix(hex, 16)
            .map_err(|_| format!("invalid \\u escape '{hex}'"))?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err(format!("unescaped control byte 0x{b:02x} in string"));
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self
                    .peek()
                    .ok_or_else(|| "unterminated escape sequence".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.pos + 2 > self.bytes.len()
                                || self.bytes[self.pos] != b'\\'
                                || self.bytes[self.pos + 1] != b'u'
                            {
                                return Err("unpaired high UTF-16 surrogate".to_string());
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid low UTF-16 surrogate".to_string());
                            }
                            let cp = 0x10000
                                + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            let ch = char::from_u32(cp)
                                .ok_or_else(|| "invalid Unicode scalar value".to_string())?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err("unexpected low UTF-16 surrogate".to_string());
                        } else {
                            let ch = char::from_u32(code as u32)
                                .ok_or_else(|| "invalid Unicode scalar value".to_string())?;
                            out.push(ch);
                        }
                    }
                    other => return Err(format!("invalid string escape '\\{}'", other as char)),
                }
            } else {
                let rest = &self.src[self.pos..];
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| "unexpected end of string".to_string())?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_integer(&mut self) -> Result<i64, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err("leading zeros are not valid in JSON numbers".to_string());
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("expected integer at byte {}", self.pos)),
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err("expected integer, got floating-point number".to_string());
        }
        self.src[start..self.pos]
            .parse::<i64>()
            .map_err(|_| format!("integer out of range: '{}'", &self.src[start..self.pos]))
    }

    fn skip_number(&mut self) -> Result<(), String> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err("leading zeros are not valid in JSON numbers".to_string());
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("invalid JSON number at byte {}", self.pos)),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("expected digit after decimal point".to_string());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("expected digit in exponent".to_string());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(())
    }

    fn skip_literal(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("unexpected token at byte {}", self.pos))
        }
    }

    fn skip_value(&mut self, depth: usize) -> Result<(), String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeded".to_string());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'"') => {
                let _ = self.parse_string()?;
                Ok(())
            }
            Some(b'{') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_ws();
                    let _ = self.parse_string()?;
                    self.skip_ws();
                    self.expect_byte(b':')?;
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
                    }
                }
            }
            Some(b't') => self.skip_literal(b"true"),
            Some(b'f') => self.skip_literal(b"false"),
            Some(b'n') => self.skip_literal(b"null"),
            Some(b'-' | b'0'..=b'9') => self.skip_number(),
            _ => Err(format!("unexpected token at byte {}", self.pos)),
        }
    }
}

pub fn parse_manifest_json(input: &str) -> Result<MetalWorkerManifest, String> {
    let mut parser = JsonParser::new(input);
    parser.skip_ws();
    parser.expect_byte(b'{')?;
    parser.skip_ws();

    let mut api_version: Option<i64> = None;
    let mut name: Option<String> = None;
    let mut exec: Option<String> = None;
    let mut priority: Option<i32> = None;

    if parser.peek() != Some(b'}') {
        loop {
            parser.skip_ws();
            let key = parser.parse_string()?;
            parser.skip_ws();
            parser.expect_byte(b':')?;
            parser.skip_ws();
            match key.as_str() {
                "api_version" => {
                    if api_version.is_some() {
                        return Err("duplicate field 'api_version'".to_string());
                    }
                    api_version = Some(parser.parse_integer()?);
                }
                "name" => {
                    if name.is_some() {
                        return Err("duplicate field 'name'".to_string());
                    }
                    name = Some(parser.parse_string()?);
                }
                "exec" => {
                    if exec.is_some() {
                        return Err("duplicate field 'exec'".to_string());
                    }
                    exec = Some(parser.parse_string()?);
                }
                "priority" => {
                    if priority.is_some() {
                        return Err("duplicate field 'priority'".to_string());
                    }
                    let raw = parser.parse_integer()?;
                    let p = i32::try_from(raw)
                        .map_err(|_| format!("priority {raw} out of i32 range"))?;
                    priority = Some(p);
                }
                _ => {
                    parser.skip_value(1)?;
                }
            }
            parser.skip_ws();
            match parser.peek() {
                Some(b',') => parser.pos += 1,
                Some(b'}') => break,
                _ => return Err(format!("expected ',' or '}}' at byte {}", parser.pos)),
            }
        }
    }
    parser.expect_byte(b'}')?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("unexpected trailing content at byte {}", parser.pos));
    }

    match api_version {
        Some(METAL_WORKER_API_VERSION) => {}
        Some(other) => {
            return Err(format!(
                "unsupported api_version {other} (expected {METAL_WORKER_API_VERSION})"
            ));
        }
        None => return Err("missing required field 'api_version'".to_string()),
    }

    let name = name.ok_or_else(|| "missing required field 'name'".to_string())?;
    if !is_valid_manifest_name(&name) {
        return Err(format!(
            "invalid worker name '{name}' (must be 1..={MAX_MANIFEST_NAME_LEN} ASCII [A-Za-z0-9._-])"
        ));
    }

    let exec = exec.ok_or_else(|| "missing required field 'exec'".to_string())?;
    if exec.is_empty() || exec.contains('\0') {
        return Err("invalid empty or NUL-containing 'exec' path".to_string());
    }

    Ok(MetalWorkerManifest {
        name,
        exec: PathBuf::from(exec),
        priority: priority.unwrap_or(0),
    })
}

fn default_manifest_dirs_from(xdg_config_home: Option<&str>, home: Option<&str>) -> Vec<PathBuf> {
    let mut dirs = Vec::with_capacity(4);
    if let Some(xdg) = xdg_config_home.filter(|s| !s.is_empty() && Path::new(s).is_absolute()) {
        dirs.push(PathBuf::from(xdg).join("kido").join("metal-workers.d"));
    } else if let Some(h) = home.filter(|s| !s.is_empty() && Path::new(s).is_absolute()) {
        dirs.push(
            PathBuf::from(h)
                .join(".config")
                .join("kido")
                .join("metal-workers.d"),
        );
    }
    dirs.push(PathBuf::from("/etc/kido/metal-workers.d"));
    dirs.push(PathBuf::from("/usr/local/share/kido/metal-workers.d"));
    dirs.push(PathBuf::from("/usr/share/kido/metal-workers.d"));
    dirs
}

pub fn default_manifest_dirs() -> Vec<PathBuf> {
    let xdg = std::env::var("XDG_CONFIG_HOME").ok();
    let home = std::env::var("HOME").ok();
    default_manifest_dirs_from(xdg.as_deref(), home.as_deref())
}

fn load_manifest_file(path: &Path) -> Result<MetalWorkerManifest, String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("cannot stat '{}': {e}", path.display()))?;
    if !meta.is_file() {
        return Err("not a regular file".to_string());
    }
    if meta.len() > MAX_MANIFEST_BYTES {
        return Err(format!(
            "manifest exceeds maximum size of {MAX_MANIFEST_BYTES} bytes"
        ));
    }
    if (meta.permissions().mode() & 0o002) != 0 {
        return Err("manifest file must not be world-writable".to_string());
    }
    let file = File::open(path).map_err(|e| format!("open failed: {e}"))?;
    let mut buf = Vec::new();
    file.take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read failed: {e}"))?;
    if buf.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(format!(
            "manifest exceeds maximum size of {MAX_MANIFEST_BYTES} bytes"
        ));
    }
    let text = String::from_utf8(buf).map_err(|_| "manifest is not valid UTF-8".to_string())?;
    let manifest = parse_manifest_json(&text)?;
    validate_manifest_exec(&manifest.exec)?;
    Ok(manifest)
}

fn discover_manifest_candidates(dirs: &[PathBuf]) -> Vec<MetalWorkerManifest> {
    let mut by_name: HashMap<String, MetalWorkerManifest> = HashMap::new();
    for dir in dirs {
        let Ok(rd) = std::fs::read_dir(dir) else {
            continue;
        };
        let mut json_paths: Vec<PathBuf> = rd
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|s| s.ends_with(".json"))
            })
            .map(|e| e.path())
            .collect();
        json_paths.sort();

        for path in json_paths {
            match load_manifest_file(&path) {
                Ok(manifest) => {
                    by_name.entry(manifest.name.clone()).or_insert(manifest);
                }
                Err(err) => {
                    eprintln!(
                        "kido-vmm: skipping invalid metal worker manifest '{}': {err}",
                        path.display()
                    );
                }
            }
        }
    }

    let mut candidates: Vec<MetalWorkerManifest> = by_name.into_values().collect();
    candidates.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.name.cmp(&b.name))
    });
    candidates
}

fn probe_worker_with_timeout(exec: &Path, timeout: Duration) -> ProbeOutcome {
    let mut cmd = Command::new(exec);
    cmd.arg("--probe")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        cmd.pre_exec(|| {
            let mut empty: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut empty);
            libc::pthread_sigmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            let _ = libc::setpgid(0, 0);
            Ok(())
        });
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return ProbeOutcome::SpawnError(e.to_string()),
    };

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return if status.success() {
                    ProbeOutcome::Ready
                } else {
                    ProbeOutcome::NotAvailable
                };
            }
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let pid = child.id() as libc::pid_t;
                    if pid > 0 {
                        unsafe {
                            libc::kill(-pid, libc::SIGKILL);
                        }
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    return ProbeOutcome::TimedOut;
                }
                let remaining = deadline.saturating_duration_since(now);
                thread::sleep(remaining.min(Duration::from_millis(10)));
            }
            Err(e) => {
                let pid = child.id() as libc::pid_t;
                if pid > 0 {
                    unsafe {
                        libc::kill(-pid, libc::SIGKILL);
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
                return ProbeOutcome::SpawnError(e.to_string());
            }
        }
    }
}

fn default_fallback_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            dirs.push(dir.to_path_buf());
            dirs.push(dir.join("..").join("libexec").join("kido"));
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        dirs.extend(std::env::split_paths(&path_var));
    }
    dirs
}

struct WorkerResolveEnv<'a> {
    explicit: Option<(&'static str, &'a Path)>,
    env_metal_worker: Option<&'a str>,
    env_vk_worker: Option<&'a str>,
    manifest_dirs: &'a [PathBuf],
    fallback_dirs: &'a [PathBuf],
    probe_timeout: Duration,
}

fn resolve_metal_worker_with_env(env: &WorkerResolveEnv<'_>) -> Result<WorkerSelection, String> {
    if let Some((flag, p)) = env.explicit {
        if is_executable_file(p) {
            return Ok(WorkerSelection::Explicit {
                path: p.to_path_buf(),
                source: flag,
            });
        }
        return Err(format!("{flag} '{}' is not an executable file", p.display()));
    }
    if let Some(env_p) = env.env_metal_worker.filter(|s| !s.is_empty()) {
        let p = PathBuf::from(env_p);
        if is_executable_file(&p) {
            return Ok(WorkerSelection::Explicit {
                path: p,
                source: "KIDO_METAL_WORKER",
            });
        }
        return Err(format!(
            "KIDO_METAL_WORKER '{}' is not an executable file",
            p.display()
        ));
    }
    if let Some(env_p) = env.env_vk_worker.filter(|s| !s.is_empty()) {
        let p = PathBuf::from(env_p);
        if is_executable_file(&p) {
            return Ok(WorkerSelection::Explicit {
                path: p,
                source: "KIDO_VK_WORKER",
            });
        }
        return Err(format!(
            "KIDO_VK_WORKER '{}' is not an executable file",
            p.display()
        ));
    }

    for candidate in discover_manifest_candidates(env.manifest_dirs) {
        match probe_worker_with_timeout(&candidate.exec, env.probe_timeout) {
            ProbeOutcome::Ready => {
                eprintln!(
                    "kido-vmm: selected metal worker '{}' ({}, priority {})",
                    candidate.name,
                    candidate.exec.display(),
                    candidate.priority
                );
                return Ok(WorkerSelection::Plugin(candidate));
            }
            ProbeOutcome::TimedOut => {
                eprintln!(
                    "kido-vmm: metal worker '{}' ({}) probe timed out after {} ms, skipping",
                    candidate.name,
                    candidate.exec.display(),
                    env.probe_timeout.as_millis()
                );
            }
            ProbeOutcome::SpawnError(err) => {
                eprintln!(
                    "kido-vmm: metal worker '{}' ({}) probe failed to start: {err}, skipping",
                    candidate.name,
                    candidate.exec.display()
                );
            }
            ProbeOutcome::NotAvailable => {}
        }
    }

    for dir in env.fallback_dirs {
        let c = dir.join("kido-vk-worker");
        if is_executable_file(&c) {
            return Ok(WorkerSelection::DefaultFallback(c));
        }
    }

    Err(
        "no usable Metal GPU worker found (install a worker manifest in metal-workers.d, \
         install kido-vk-worker next to kido-vmm or in PATH, set KIDO_METAL_WORKER, \
         or pass --gpu-worker)"
            .to_string(),
    )
}

pub fn resolve_metal_worker(
    explicit: Option<(&'static str, &Path)>,
) -> Result<WorkerSelection, String> {
    let env_metal = std::env::var("KIDO_METAL_WORKER").ok();
    let env_vk = std::env::var("KIDO_VK_WORKER").ok();
    let manifest_dirs = default_manifest_dirs();
    let fallback_dirs = default_fallback_dirs();
    resolve_metal_worker_with_env(&WorkerResolveEnv {
        explicit,
        env_metal_worker: env_metal.as_deref(),
        env_vk_worker: env_vk.as_deref(),
        manifest_dirs: &manifest_dirs,
        fallback_dirs: &fallback_dirs,
        probe_timeout: WORKER_PROBE_TIMEOUT,
    })
}

pub struct VirtioMetal {
    dev_config: [u8; KMTL_DEV_CFG_LEN],
    shm: Arc<ShmBacking>,
    #[cfg(target_os = "linux")]
    child: Mutex<Option<std::process::Child>>,
    sock: Mutex<Option<UnixStream>>,
    sock_shutdown: Mutex<Option<UnixStream>>,
    shutdown_flag: Arc<AtomicBool>,
    desired_reset_gen: Arc<AtomicU64>,
    inflight_bytes: Arc<AtomicUsize>,
    vpci: Mutex<Option<Weak<VirtioPciDevice>>>,
    tx: Mutex<Option<SyncSender<MetalJob>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
    tracer: Mutex<Option<MetalTracer>>,
}

impl VirtioMetal {
    #[cfg(target_os = "linux")]
    pub fn launch(
        shm_bytes: u64,
        worker_override: Option<(&'static str, &Path)>,
        trace_path: Option<&Path>,
    ) -> Result<Arc<Self>, String> {
        use std::os::unix::io::FromRawFd;

        if shm_bytes < (MIN_GPU_MIB as u64) << 20 || (shm_bytes & 0x3fff) != 0 {
            return Err(format!("invalid GPU SHM size {shm_bytes:#x}"));
        }
        let selection = resolve_metal_worker(worker_override)?;
        let worker_path = selection.path().to_path_buf();
        match &selection {
            WorkerSelection::Explicit { path, source } => {
                eprintln!(
                    "kido-vmm: using metal worker '{}' (via {source})",
                    path.display()
                );
            }
            WorkerSelection::Plugin(_) => {}
            WorkerSelection::DefaultFallback(path) => {
                eprintln!("kido-vmm: using default metal worker '{}'", path.display());
            }
        }

        let shm_fd = unsafe {
            libc::syscall(
                libc::SYS_memfd_create,
                c"kido-gpu-shm".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            ) as i32
        };
        if shm_fd < 0 {
            return Err(format!(
                "memfd_create(kido-gpu-shm) failed: {}",
                io::Error::last_os_error()
            ));
        }
        if unsafe { libc::ftruncate(shm_fd, shm_bytes as libc::off_t) } != 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(shm_fd) };
            return Err(format!("ftruncate GPU SHM ({shm_bytes} B) failed: {err}"));
        }
        let _ = unsafe { libc::fcntl(shm_fd, libc::F_ADD_SEALS, libc::F_SEAL_SHRINK) };

        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                shm_bytes as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                shm_fd,
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            let err = io::Error::last_os_error();
            unsafe { libc::close(shm_fd) };
            return Err(format!("mmap GPU SHM ({shm_bytes} B) failed: {err}"));
        }
        let shm = Arc::new(ShmBacking {
            ptr: mapped as usize,
            size: shm_bytes,
            fd: shm_fd,
        });

        let mut sv = [-1i32; 2];
        if unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                sv.as_mut_ptr(),
            )
        } != 0
        {
            return Err(format!("socketpair failed: {}", io::Error::last_os_error()));
        }
        let parent_sock_fd = sv[0];
        let child_sock_fd = sv[1];

        let parent_pid = unsafe { libc::getpid() };
        let mut cmd = Command::new(&worker_path);
        cmd.stdin(Stdio::null());
        cmd.args([
            "--sock-fd",
            &child_sock_fd.to_string(),
            "--shm-fd",
            &shm_fd.to_string(),
            "--shm-bytes",
            &shm_bytes.to_string(),
        ]);
        unsafe {
            cmd.pre_exec(move || {
                // Restore default signal mask and SIGPIPE so worker & glslangValidator are killable.
                let mut empty: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut empty);
                libc::pthread_sigmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
                libc::signal(libc::SIGPIPE, libc::SIG_DFL);
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != parent_pid {
                    libc::_exit(1);
                }
                // Clear CLOEXEC directly on the two passed FDs without clobbering low FDs.
                if libc::fcntl(child_sock_fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::fcntl(shm_fd, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let child_res = cmd.spawn();
        unsafe { libc::close(child_sock_fd) };
        let mut child = match child_res {
            Ok(c) => c,
            Err(e) => {
                unsafe { libc::close(parent_sock_fd) };
                return Err(format!("spawn '{}': {e}", worker_path.display()));
            }
        };

        let mut parent_sock = unsafe { UnixStream::from_raw_fd(parent_sock_fd) };
        let _ = parent_sock.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = parent_sock.set_write_timeout(Some(Duration::from_secs(10)));

        let mut info_req = [0u8; KMTL_REQ_HDR_LEN];
        info_req[0..4].copy_from_slice(&KMTL_MAGIC.to_le_bytes());
        info_req[4..8].copy_from_slice(&KMTL_PROTO_VERSION.to_le_bytes());
        info_req[8..12].copy_from_slice(&KMTL_OP_GET_DEVICE_INFO.to_le_bytes());

        let (dev_config, device_name) = match exchange_frame(
            &mut parent_sock,
            KMTL_FRAME_GUEST_RPC,
            &info_req,
            &[],
            KMTL_DEV_INFO_LEN as u32,
        ) {
            Ok((resp_hdr, extra)) => {
                let status = i32::from_le_bytes(resp_hdr[0..4].try_into().unwrap());
                if status != 0 {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("metal worker GET_DEVICE_INFO failed (status {status})"));
                }
                match make_device_config_from_info(&extra, shm_bytes) {
                    Ok(cfg) => {
                        let name_end = extra
                            .iter()
                            .take(128)
                            .position(|&b| b == 0)
                            .unwrap_or(128.min(extra.len()));
                        let name = String::from_utf8_lossy(&extra[..name_end]).into_owned();
                        let coherent = (read_u32_le(&cfg, 12) & KMTL_FEAT_DMA_COHERENT) != 0;
                        eprintln!(
                            "kido-vmm: virtio-metal ready: {} (shm {} MiB, dma-coherent={})",
                            name,
                            shm_bytes >> 20,
                            if coherent { "yes" } else { "no" }
                        );
                        (cfg, name)
                    }
                    Err(e) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(e);
                    }
                }
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("metal worker handshake failed: {e}"));
            }
        };

        let tracer = match trace_path {
            Some(p) => match MetalTracer::open(p, &device_name) {
                Ok(t) => {
                    eprintln!("kido-vmm: virtio-metal gpu-trace enabled: {}", p.display());
                    Some(t)
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(e);
                }
            },
            None => None,
        };

        let _ = parent_sock.set_read_timeout(None);
        let _ = parent_sock.set_write_timeout(None);
        let sock_shutdown = parent_sock.try_clone().ok();

        Ok(Arc::new(Self {
            dev_config,
            shm,
            child: Mutex::new(Some(child)),
            sock: Mutex::new(Some(parent_sock)),
            sock_shutdown: Mutex::new(sock_shutdown),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            desired_reset_gen: Arc::new(AtomicU64::new(0)),
            inflight_bytes: Arc::new(AtomicUsize::new(0)),
            vpci: Mutex::new(None),
            tx: Mutex::new(None),
            worker: Mutex::new(None),
            tracer: Mutex::new(tracer),
        }))
    }

    /// The device configuration space the guest reads (from the worker's GET_DEVICE_INFO).
    pub fn device_config(&self) -> [u8; KMTL_DEV_CFG_LEN] {
        self.dev_config
    }

    /// The GPU shared memory's memfd, which a vhost-user front-end maps into the guest.
    #[cfg(target_os = "linux")]
    pub fn shm_fd(&self) -> i32 {
        self.shm.fd
    }

    /// One guest request answered on the calling thread, for the vhost-user backend: the response
    /// header followed by its payload, or an error response.
    pub fn rpc_sync(&self, req_hdr: &[u8; KMTL_REQ_HDR_LEN], payload: &[u8], out_cap: u32) -> Vec<u8> {
        if read_u32_le(req_hdr, 8) >= 0xFFFF_0000 {
            return make_error_resp(KMTL_ERR_UNSUPP).to_vec();
        }
        let mut guard = self.sock.lock().unwrap();
        let Some(sock) = guard.as_mut() else {
            return make_error_resp(KMTL_ERR_IO).to_vec();
        };
        let start = trace_now_ns();
        match exchange_frame(sock, KMTL_FRAME_GUEST_RPC, req_hdr, payload, out_cap) {
            Ok((resp_hdr, extra)) => {
                if let Some(t) = self.tracer.lock().unwrap().as_mut() {
                    t.record_rpc(req_hdr, payload, &resp_hdr, &extra, start, trace_now_ns());
                }
                let mut out = Vec::with_capacity(KMTL_RESP_HDR_LEN + extra.len());
                out.extend_from_slice(&resp_hdr);
                out.extend_from_slice(&extra);
                out
            }
            Err(e) => {
                eprintln!("kido-vmm: metal worker RPC I/O error: {e}");
                *guard = None;
                make_error_resp(KMTL_ERR_IO).to_vec()
            }
        }
    }

    /// Tells the worker the guest reset the device, so it drops that guest's GPU objects.
    pub fn reset_sync(&self) {
        let mut guard = self.sock.lock().unwrap();
        if let Some(sock) = guard.as_mut() {
            let mut req = [0u8; KMTL_REQ_HDR_LEN];
            req[0..4].copy_from_slice(&KMTL_MAGIC.to_le_bytes());
            req[4..8].copy_from_slice(&KMTL_PROTO_VERSION.to_le_bytes());
            if exchange_frame(sock, KMTL_FRAME_VMM_RESET, &req, &[], 0).is_err() {
                *guard = None;
            }
        }
        if let Some(t) = self.tracer.lock().unwrap().as_mut() {
            t.on_reset();
        }
    }

    pub fn shm_backing(&self) -> Arc<ShmBacking> {
        Arc::clone(&self.shm)
    }

    pub fn shm_size(&self) -> u64 {
        self.shm.size()
    }

    pub fn is_dma_coherent(&self) -> bool {
        (read_u32_le(&self.dev_config, 12) & KMTL_FEAT_DMA_COHERENT) != 0
    }

    pub fn start_worker(
        self: &Arc<Self>,
        vpci: Arc<VirtioPciDevice>,
        _mem: Arc<GuestMemory>,
        dirty_sync: Option<Arc<dyn ShmDirtySync>>,
    ) -> Result<(), String> {
        let sock = self
            .sock
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| "VirtioMetal worker already started".to_string())?;
        *self.vpci.lock().unwrap() = Some(Arc::downgrade(&vpci));
        let (tx, rx) = mpsc::sync_channel::<MetalJob>(MAX_QUEUED_JOBS);
        *self.tx.lock().unwrap() = Some(tx);

        let vpci_weak = Arc::downgrade(&vpci);
        let shutdown_flag = Arc::clone(&self.shutdown_flag);
        let desired_reset_gen = Arc::clone(&self.desired_reset_gen);
        let tracer = self.tracer.lock().unwrap().take();
        let handle = thread::Builder::new()
            .name("metal-rpc".to_string())
            .spawn(move || {
                metal_worker_loop(
                    sock,
                    rx,
                    vpci_weak,
                    shutdown_flag,
                    desired_reset_gen,
                    dirty_sync,
                    tracer,
                );
            })
            .map_err(|e| format!("spawn metal-rpc thread: {e}"))?;
        *self.worker.lock().unwrap() = Some(handle);
        Ok(())
    }

    pub fn shutdown(&self) {
        self.shutdown_flag.store(true, Ordering::Release);
        drop(self.tx.lock().unwrap().take());
        if let Some(s) = self.sock_shutdown.lock().unwrap().take() {
            let _ = s.shutdown(Shutdown::Both);
        }
        #[cfg(target_os = "linux")]
        if let Some(mut child) = self.child.lock().unwrap().take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(h) = self.worker.lock().unwrap().take() {
            let _ = h.join();
        }
        if let Some(mut t) = self.tracer.lock().unwrap().take() {
            t.finish();
        }
    }
}

impl Drop for VirtioMetal {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn metal_worker_loop(
    mut sock: UnixStream,
    rx: Receiver<MetalJob>,
    vpci_weak: Weak<VirtioPciDevice>,
    shutdown_flag: Arc<AtomicBool>,
    desired_reset_gen: Arc<AtomicU64>,
    dirty_sync: Option<Arc<dyn ShmDirtySync>>,
    mut tracer: Option<MetalTracer>,
) {
    let mut sock_dead = false;
    let mut applied_reset_gen = 0u64;

    let sync_reset = |sock: &mut UnixStream,
                      sock_dead: &mut bool,
                      applied: &mut u64,
                      tracer: &mut Option<MetalTracer>| {
        let want = desired_reset_gen.load(Ordering::Acquire);
        if want > *applied {
            *applied = want;
            if let Some(ref mut t) = tracer {
                t.on_reset();
            }
            if !*sock_dead {
                let mut reset_req = [0u8; KMTL_REQ_HDR_LEN];
                reset_req[0..4].copy_from_slice(&KMTL_MAGIC.to_le_bytes());
                reset_req[4..8].copy_from_slice(&KMTL_PROTO_VERSION.to_le_bytes());
                if exchange_frame(sock, KMTL_FRAME_VMM_RESET, &reset_req, &[], 0).is_err() {
                    *sock_dead = true;
                }
            }
        }
    };

    while let Ok(job) = rx.recv() {
        if shutdown_flag.load(Ordering::Acquire) {
            break;
        }
        sync_reset(&mut sock, &mut sock_dead, &mut applied_reset_gen, &mut tracer);
        match job {
            MetalJob::WakeReset => {}
            MetalJob::Rpc {
                head_index,
                expected_gen,
                req_hdr,
                in_payload,
                out_segs,
                out_cap,
                _budget,
            } => {
                let Some(vpci) = vpci_weak.upgrade() else {
                    break;
                };
                if vpci.reset_generation() != expected_gen || shutdown_flag.load(Ordering::Acquire) {
                    continue;
                }
                let trace_start_ns = if tracer.is_some() { trace_now_ns() } else { 0 };
                let (resp_hdr, extra) = if sock_dead {
                    (make_error_resp(KMTL_ERR_IO), Vec::new())
                } else {
                    let opcode = read_u32_le(&req_hdr, 8);
                    let frame_kind = if opcode == KMTL_OP_COMMIT_COMMAND_BUFFER
                        && dirty_sync.as_ref().is_some_and(|ds| ds.sync_dirty_to_poc())
                    {
                        KMTL_FRAME_GUEST_RPC_PREFLUSHED
                    } else {
                        KMTL_FRAME_GUEST_RPC
                    };
                    match exchange_frame(&mut sock, frame_kind, &req_hdr, &in_payload, out_cap) {
                        Ok(r) => r,
                        Err(e) => {
                            if !shutdown_flag.load(Ordering::Acquire) {
                                eprintln!("kido-vmm: metal worker RPC I/O error: {e}");
                            }
                            sock_dead = true;
                            (make_error_resp(KMTL_ERR_IO), Vec::new())
                        }
                    }
                };
                if let Some(ref mut t) = tracer {
                    let trace_end_ns = trace_now_ns();
                    t.record_rpc(&req_hdr, &in_payload, &resp_hdr, &extra, trace_start_ns, trace_end_ns);
                }
                if shutdown_flag.load(Ordering::Acquire) {
                    break;
                }
                let mut combined = Vec::with_capacity(KMTL_RESP_HDR_LEN + extra.len());
                combined.extend_from_slice(&resp_hdr);
                combined.extend_from_slice(&extra);
                vpci.complete_used_with_write(0, head_index, expected_gen, &out_segs, &combined);
            }
        }
    }
    if let Some(ref mut t) = tracer {
        t.finish();
    }
}

pub struct VirtioMetalAdapter(pub Arc<VirtioMetal>);

impl VirtioDevice for VirtioMetalAdapter {
    fn pci_device_id(&self) -> u16 {
        PCI_DEVICE_VIRTIO_METAL
    }

    fn pci_subsystem_id(&self) -> u16 {
        KMTL_VIRTIO_DEVICE_ID
    }

    fn pci_class_code(&self) -> u32 {
        KMTL_PCI_CLASS_CODE
    }

    fn features(&self) -> u64 {
        VIRTIO_F_VERSION_1 | VIRTIO_RING_F_INDIRECT_DESC
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &[QUEUE_MAX_SIZE, QUEUE_MAX_SIZE]
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        for (i, b) in data.iter_mut().enumerate() {
            let idx = offset as usize + i;
            *b = self.0.dev_config.get(idx).copied().unwrap_or(0);
        }
    }

    fn process_queue(
        &self,
        queue_index: u16,
        queue: &mut VirtQueue,
        mem: &GuestMemory,
    ) -> QueueOutcome {
        if queue_index != 0 {
            let mut raise_irq = false;
            while let Ok(Some(chain)) = queue.pop_avail(mem) {
                if queue.push_used(mem, chain.head_index, 0) {
                    raise_irq = true;
                }
            }
            return QueueOutcome {
                raise_irq,
                needs_reset: false,
            };
        }
        let expected_gen = self
            .0
            .vpci
            .lock()
            .unwrap()
            .as_ref()
            .and_then(Weak::upgrade)
            .map_or(0, |v| v.reset_generation());
        let mut raise_irq = false;

        loop {
            let chain = match queue.pop_avail(mem) {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(QueueError::NotReady) => break,
                Err(e) => {
                    eprintln!("kido-vmm: virtio-metal queue pop error: {e:?}");
                    return QueueOutcome {
                        raise_irq,
                        needs_reset: true,
                    };
                }
            };

            let mut total_read: usize = 0;
            let mut total_write: usize = 0;
            let mut read_segs = Vec::new();
            let mut out_segs = Vec::new();
            let mut bad_chain = false;

            for d in &chain.descriptors {
                if d.is_write() {
                    out_segs.push((d.addr, d.len));
                    total_write = total_write.saturating_add(d.len as usize);
                } else {
                    if !out_segs.is_empty() {
                        bad_chain = true;
                        break;
                    }
                    total_read = total_read.saturating_add(d.len as usize);
                    if total_read > KMTL_REQ_HDR_LEN + KMTL_MAX_IN_PAYLOAD {
                        bad_chain = true;
                        break;
                    }
                    read_segs.push((d.addr, d.len));
                }
            }

            if bad_chain || total_read < KMTL_REQ_HDR_LEN || total_write < KMTL_RESP_HDR_LEN {
                let err_resp = make_error_resp(KMTL_ERR_INVAL);
                let written = scatter_write(mem, &out_segs, &err_resp);
                if queue.push_used(mem, chain.head_index, written) {
                    raise_irq = true;
                }
                continue;
            }

            let payload_len = total_read - KMTL_REQ_HDR_LEN;
            let reserved = payload_len.max(1);
            let mut budget_ok = false;
            loop {
                let cur = self.0.inflight_bytes.load(Ordering::Acquire);
                if cur.saturating_add(reserved) > KMTL_MAX_INFLIGHT_BYTES {
                    break;
                }
                if self
                    .0
                    .inflight_bytes
                    .compare_exchange_weak(cur, cur + reserved, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    budget_ok = true;
                    break;
                }
            }
            if !budget_ok {
                let err_resp = make_error_resp(KMTL_ERR_NOMEM);
                let written = scatter_write(mem, &out_segs, &err_resp);
                if queue.push_used(mem, chain.head_index, written) {
                    raise_irq = true;
                }
                continue;
            }
            let budget_guard = InflightBudgetGuard {
                counter: Arc::clone(&self.0.inflight_bytes),
                bytes: reserved,
            };

            let mut req_hdr = [0u8; KMTL_REQ_HDR_LEN];
            let mut in_payload = vec![0u8; payload_len];
            let mut off = 0usize;
            let mut read_ok = true;
            for (gpa, len) in read_segs {
                let mut seg_off = 0usize;
                let seg_len = len as usize;
                while seg_off < seg_len {
                    if off < KMTL_REQ_HDR_LEN {
                        let take = (KMTL_REQ_HDR_LEN - off).min(seg_len - seg_off);
                        if mem
                            .read_slice(gpa + seg_off as u64, &mut req_hdr[off..off + take])
                            .is_err()
                        {
                            read_ok = false;
                            break;
                        }
                        off += take;
                        seg_off += take;
                    } else {
                        let p_off = off - KMTL_REQ_HDR_LEN;
                        let take = (payload_len - p_off).min(seg_len - seg_off);
                        if mem
                            .read_slice(gpa + seg_off as u64, &mut in_payload[p_off..p_off + take])
                            .is_err()
                        {
                            read_ok = false;
                            break;
                        }
                        off += take;
                        seg_off += take;
                    }
                }
                if !read_ok {
                    break;
                }
            }
            if !read_ok {
                let err_resp = make_error_resp(KMTL_ERR_INVAL);
                let written = scatter_write(mem, &out_segs, &err_resp);
                if queue.push_used(mem, chain.head_index, written) {
                    raise_irq = true;
                }
                continue;
            }

            let opcode = read_u32_le(&req_hdr, 8);
            if opcode >= 0xFFFF_0000 {
                let err_resp = make_error_resp(KMTL_ERR_UNSUPP);
                let written = scatter_write(mem, &out_segs, &err_resp);
                if queue.push_used(mem, chain.head_index, written) {
                    raise_irq = true;
                }
                continue;
            }

            let out_cap = (total_write - KMTL_RESP_HDR_LEN).min(KMTL_MAX_OUT_PAYLOAD) as u32;
            let send_status = match self.0.tx.lock().unwrap().as_ref() {
                Some(tx) => match tx.try_send(MetalJob::Rpc {
                    head_index: chain.head_index,
                    expected_gen,
                    req_hdr,
                    in_payload,
                    out_segs: out_segs.clone(),
                    out_cap,
                    _budget: budget_guard,
                }) {
                    Ok(()) => Ok(()),
                    Err(mpsc::TrySendError::Full(_)) => Err(KMTL_ERR_NOMEM),
                    Err(mpsc::TrySendError::Disconnected(_)) => Err(KMTL_ERR_IO),
                },
                None => Err(KMTL_ERR_IO),
            };
            if let Err(err_code) = send_status {
                let err_resp = make_error_resp(err_code);
                let written = scatter_write(mem, &out_segs, &err_resp);
                if queue.push_used(mem, chain.head_index, written) {
                    raise_irq = true;
                }
            }
        }

        QueueOutcome {
            raise_irq,
            needs_reset: false,
        }
    }

    fn reset(&self) {
        self.0.desired_reset_gen.fetch_add(1, Ordering::AcqRel);
        if let Some(tx) = self.0.tx.lock().unwrap().as_ref() {
            let _ = tx.try_send(MetalJob::WakeReset);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_config_builds_from_worker_info() {
        let mut info = [0u8; KMTL_DEV_INFO_LEN];
        info[0..13].copy_from_slice(b"Mali-G610 MC4");
        info[128..136].copy_from_slice(&0x1234_5678u64.to_le_bytes());
        info[136..144].copy_from_slice(&(1u64 << 30).to_le_bytes());
        info[144..152].copy_from_slice(&(1u64 << 30).to_le_bytes());
        info[168..172].copy_from_slice(&1024u32.to_le_bytes());
        info[172..176].copy_from_slice(&1024u32.to_le_bytes());
        info[176..180].copy_from_slice(&64u32.to_le_bytes());
        info[180..184].copy_from_slice(&32768u32.to_le_bytes());
        info[184..188].copy_from_slice(&4096u32.to_le_bytes());
        info[188..192].copy_from_slice(&1u32.to_le_bytes());

        let shm = 512 * 1024 * 1024u64;
        let cfg = make_device_config_from_info(&info, shm).unwrap();
        assert_eq!(read_u32_le(&cfg, 0), KMTL_MAGIC);
        assert_eq!(read_u32_le(&cfg, 4), KMTL_PROTO_VERSION);
        assert_eq!(read_u32_le(&cfg, 8), 16384);
        assert_eq!(read_u32_le(&cfg, 12), 1);
        assert_eq!(read_u64_le(&cfg, 16), shm);
        assert_eq!(read_u64_le(&cfg, 24), shm);
        assert_eq!(read_u64_le(&cfg, 32), shm);
        assert_eq!(read_u32_le(&cfg, 40), 1024);
        assert_eq!(read_u32_le(&cfg, 52), 32768);
        assert_eq!(read_u64_le(&cfg, 56), 0x1234_5678);

        // Verify KMTL_FEAT_DMA_COHERENT propagates through device config flags.
        info[188..192].copy_from_slice(&(1u32 | KMTL_FEAT_DMA_COHERENT).to_le_bytes());
        let cfg_coh = make_device_config_from_info(&info, shm).unwrap();
        assert_ne!(read_u32_le(&cfg_coh, 12) & KMTL_FEAT_DMA_COHERENT, 0);
    }

    #[test]
    fn rpc_framing_roundtrips_over_unix_socketpair() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        let t = thread::spawn(move || {
            let mut hdr = [0u8; 1 + KMTL_REQ_HDR_LEN + 8];
            b.read_exact(&mut hdr).unwrap();
            assert_eq!(hdr[0], KMTL_FRAME_GUEST_RPC);
            let in_len = u32::from_le_bytes(hdr[41..45].try_into().unwrap()) as usize;
            let mut payload = vec![0u8; in_len];
            b.read_exact(&mut payload).unwrap();
            assert_eq!(&payload, b"hello");

            let mut resp = [0u8; KMTL_RESP_HDR_LEN];
            resp[0..4].copy_from_slice(&0i32.to_le_bytes());
            resp[4..8].copy_from_slice(&5u32.to_le_bytes());
            resp[8..16].copy_from_slice(&42u64.to_le_bytes());
            b.write_all(&resp).unwrap();
            b.write_all(b"world").unwrap();
        });

        let mut req = [0u8; KMTL_REQ_HDR_LEN];
        req[0..4].copy_from_slice(&KMTL_MAGIC.to_le_bytes());
        req[4..8].copy_from_slice(&KMTL_PROTO_VERSION.to_le_bytes());
        req[8..12].copy_from_slice(&1u32.to_le_bytes());
        let (resp, extra) = exchange_frame(&mut a, KMTL_FRAME_GUEST_RPC, &req, b"hello", 64).unwrap();
        assert_eq!(read_u64_le(&resp, 8), 42);
        assert_eq!(&extra, b"world");
        t.join().unwrap();
    }

    struct TempTestDir(PathBuf);

    impl TempTestDir {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "kido-metal-plugin-test-{}-{}-{}",
                label,
                std::process::id(),
                id
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn write_script(path: &Path, body: &str, mode: u32) {
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn write_manifest(path: &Path, body: &str, mode: u32) {
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn json_escape_path(p: &Path) -> String {
        p.to_str()
            .unwrap()
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
    }

    #[test]
    fn default_manifest_dirs_follow_xdg_and_system_precedence() {
        let with_xdg = default_manifest_dirs_from(Some("/custom/xdg"), Some("/opt/test-home"));
        assert_eq!(
            with_xdg,
            vec![
                PathBuf::from("/custom/xdg/kido/metal-workers.d"),
                PathBuf::from("/etc/kido/metal-workers.d"),
                PathBuf::from("/usr/local/share/kido/metal-workers.d"),
                PathBuf::from("/usr/share/kido/metal-workers.d"),
            ]
        );

        let with_home = default_manifest_dirs_from(None, Some("/opt/test-home"));
        assert_eq!(
            with_home,
            vec![
                PathBuf::from("/opt/test-home/.config/kido/metal-workers.d"),
                PathBuf::from("/etc/kido/metal-workers.d"),
                PathBuf::from("/usr/local/share/kido/metal-workers.d"),
                PathBuf::from("/usr/share/kido/metal-workers.d"),
            ]
        );

        let relative_xdg =
            default_manifest_dirs_from(Some("relative/xdg"), Some("/opt/test-home"));
        assert_eq!(
            relative_xdg[0],
            PathBuf::from("/opt/test-home/.config/kido/metal-workers.d")
        );

        let system_only = default_manifest_dirs_from(None, None);
        assert_eq!(
            system_only,
            vec![
                PathBuf::from("/etc/kido/metal-workers.d"),
                PathBuf::from("/usr/local/share/kido/metal-workers.d"),
                PathBuf::from("/usr/share/kido/metal-workers.d"),
            ]
        );
    }

    #[test]
    fn manifest_json_parsing_and_validation() {
        let ok = parse_manifest_json(
            r#"{
                "api_version": 1,
                "name": "example.native_metal-1",
                "exec": "/usr/libexec/example/metal-worker",
                "priority": 100,
                "description": "forward compatible extra field",
                "meta": {"nested": [true, false, null, 3.14e-2, -42]}
            }"#,
        )
        .unwrap();
        assert_eq!(ok.name, "example.native_metal-1");
        assert_eq!(ok.exec, PathBuf::from("/usr/libexec/example/metal-worker"));
        assert_eq!(ok.priority, 100);

        let default_prio = parse_manifest_json(
            r#"{"api_version": 1, "name": "minimal", "exec": "/bin/true"}"#,
        )
        .unwrap();
        assert_eq!(default_prio.priority, 0);

        let negative_prio = parse_manifest_json(
            r#"{"api_version": 1, "name": "low", "exec": "/bin/true", "priority": -5}"#,
        )
        .unwrap();
        assert_eq!(negative_prio.priority, -5);

        let escaped = parse_manifest_json(
            r#"{"api_version": 1, "name": "esc", "exec": "/usr\/bin\/\u0074rue"}"#,
        )
        .unwrap();
        assert_eq!(escaped.exec, PathBuf::from("/usr/bin/true"));

        let long_name = format!(
            r#"{{"api_version": 1, "name": "{}", "exec": "/bin/true"}}"#,
            "a".repeat(65)
        );
        let bad_cases = [
            "",
            "[]",
            r#"{"api_version": 1, "name": "a", "exec": "/bin/true"} trailing"#,
            r#"{"api_version": 2, "name": "a", "exec": "/bin/true"}"#,
            r#"{"api_version": 0, "name": "a", "exec": "/bin/true"}"#,
            r#"{"name": "a", "exec": "/bin/true"}"#,
            r#"{"api_version": 1, "exec": "/bin/true"}"#,
            r#"{"api_version": 1, "name": "a"}"#,
            r#"{"api_version": 1, "name": "", "exec": "/bin/true"}"#,
            r#"{"api_version": 1, "name": "..", "exec": "/bin/true"}"#,
            r#"{"api_version": 1, "name": "bad/name", "exec": "/bin/true"}"#,
            r#"{"api_version": 1, "name": "bad name", "exec": "/bin/true"}"#,
            r#"{"api_version": 1, "name": "dup", "name": "dup2", "exec": "/bin/true"}"#,
            r#"{"api_version": 1, "name": "f", "exec": "/bin/true", "priority": 1.5}"#,
            r#"{"api_version": 1, "name": "f", "exec": "/bin/true", "priority": 01}"#,
            r#"{"api_version": 1, "name": "nul", "exec": "/bin/\u0000evil"}"#,
            long_name.as_str(),
        ];
        for bad in bad_cases {
            assert!(
                parse_manifest_json(bad).is_err(),
                "expected invalid manifest to fail: {bad}"
            );
        }
    }

    #[test]
    fn explicit_cli_and_env_precedence() {
        let root = TempTestDir::new("precedence");
        let bin_dir = root.path().join("bin");
        let manifests_dir = root.path().join("manifests");
        let fallback_dir = root.path().join("fallback");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&manifests_dir).unwrap();
        std::fs::create_dir_all(&fallback_dir).unwrap();

        let cli_worker = bin_dir.join("cli-worker");
        let env_metal = bin_dir.join("env-metal-worker");
        let env_vk = bin_dir.join("env-vk-worker");
        let plugin_worker = bin_dir.join("plugin-worker");
        let default_vk = fallback_dir.join("kido-vk-worker");
        let non_exec = bin_dir.join("non-exec");

        for p in [&cli_worker, &env_metal, &env_vk, &plugin_worker, &default_vk] {
            write_script(p, "#!/bin/sh\nexit 0\n", 0o755);
        }
        write_script(&non_exec, "#!/bin/sh\nexit 0\n", 0o644);
        write_manifest(
            &manifests_dir.join("10-plugin.json"),
            &format!(
                r#"{{"api_version":1,"name":"plugin","exec":"{}","priority":100}}"#,
                json_escape_path(&plugin_worker)
            ),
            0o644,
        );

        let mdirs = vec![manifests_dir.clone()];
        let fdirs = vec![fallback_dir.clone()];

        // CLI --gpu-worker beats KIDO_METAL_WORKER, KIDO_VK_WORKER, and plugins.
        let sel = resolve_metal_worker_with_env(&WorkerResolveEnv {
            explicit: Some(("--gpu-worker", &cli_worker)),
            env_metal_worker: Some(env_metal.to_str().unwrap()),
            env_vk_worker: Some(env_vk.to_str().unwrap()),
            manifest_dirs: &mdirs,
            fallback_dirs: &fdirs,
            probe_timeout: Duration::from_secs(1),
        })
        .unwrap();
        assert_eq!(
            sel,
            WorkerSelection::Explicit {
                path: cli_worker.clone(),
                source: "--gpu-worker",
            }
        );

        // CLI --vk-worker alias works and reports --vk-worker on invalid file.
        let err = resolve_metal_worker_with_env(&WorkerResolveEnv {
            explicit: Some(("--vk-worker", &non_exec)),
            env_metal_worker: Some(env_metal.to_str().unwrap()),
            env_vk_worker: None,
            manifest_dirs: &mdirs,
            fallback_dirs: &fdirs,
            probe_timeout: Duration::from_secs(1),
        })
        .unwrap_err();
        assert!(err.contains("--vk-worker"));

        // KIDO_METAL_WORKER beats KIDO_VK_WORKER and plugins.
        let sel = resolve_metal_worker_with_env(&WorkerResolveEnv {
            explicit: None,
            env_metal_worker: Some(env_metal.to_str().unwrap()),
            env_vk_worker: Some(env_vk.to_str().unwrap()),
            manifest_dirs: &mdirs,
            fallback_dirs: &fdirs,
            probe_timeout: Duration::from_secs(1),
        })
        .unwrap();
        assert_eq!(
            sel,
            WorkerSelection::Explicit {
                path: env_metal.clone(),
                source: "KIDO_METAL_WORKER",
            }
        );

        // Empty KIDO_METAL_WORKER falls through to KIDO_VK_WORKER.
        let sel = resolve_metal_worker_with_env(&WorkerResolveEnv {
            explicit: None,
            env_metal_worker: Some(""),
            env_vk_worker: Some(env_vk.to_str().unwrap()),
            manifest_dirs: &mdirs,
            fallback_dirs: &fdirs,
            probe_timeout: Duration::from_secs(1),
        })
        .unwrap();
        assert_eq!(
            sel,
            WorkerSelection::Explicit {
                path: env_vk.clone(),
                source: "KIDO_VK_WORKER",
            }
        );

        // Non-executable KIDO_METAL_WORKER fails cleanly without silent fallback.
        let err = resolve_metal_worker_with_env(&WorkerResolveEnv {
            explicit: None,
            env_metal_worker: Some(non_exec.to_str().unwrap()),
            env_vk_worker: Some(env_vk.to_str().unwrap()),
            manifest_dirs: &mdirs,
            fallback_dirs: &fdirs,
            probe_timeout: Duration::from_secs(1),
        })
        .unwrap_err();
        assert!(err.contains("KIDO_METAL_WORKER"));
    }

    #[test]
    fn manifest_discovery_overrides_sorts_and_hardens_security() {
        let root = TempTestDir::new("discovery");
        let bin_dir = root.path().join("bin");
        let high_dir = root.path().join("etc");
        let low_dir = root.path().join("usr_share");
        let unsticky_dir = root.path().join("unsticky");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&high_dir).unwrap();
        std::fs::create_dir_all(&low_dir).unwrap();
        std::fs::create_dir_all(&unsticky_dir).unwrap();
        std::fs::set_permissions(&unsticky_dir, std::fs::Permissions::from_mode(0o777)).unwrap();

        let worker_override = bin_dir.join("worker-override");
        let worker_orig = bin_dir.join("worker-orig");
        let worker_alpha = bin_dir.join("worker-alpha");
        let worker_beta = bin_dir.join("worker-beta");
        let worker_non_exec = bin_dir.join("worker-non-exec");
        let worker_world_writable = bin_dir.join("worker-world-writable");
        let worker_in_unsticky = unsticky_dir.join("worker-unsticky");
        let exec_subdir = bin_dir.join("exec-is-dir");
        std::fs::create_dir_all(&exec_subdir).unwrap();

        for p in [
            &worker_override,
            &worker_orig,
            &worker_alpha,
            &worker_beta,
            &worker_in_unsticky,
        ] {
            write_script(p, "#!/bin/sh\nexit 0\n", 0o755);
        }
        write_script(&worker_non_exec, "#!/bin/sh\nexit 0\n", 0o644);
        write_script(&worker_world_writable, "#!/bin/sh\nexit 0\n", 0o777);

        // Higher-precedence dir overrides same name "shared-worker".
        write_manifest(
            &high_dir.join("50-shared.json"),
            &format!(
                r#"{{"api_version":1,"name":"shared-worker","exec":"{}","priority":50}}"#,
                json_escape_path(&worker_override)
            ),
            0o644,
        );
        write_manifest(
            &low_dir.join("50-shared.json"),
            &format!(
                r#"{{"api_version":1,"name":"shared-worker","exec":"{}","priority":200}}"#,
                json_escape_path(&worker_orig)
            ),
            0o644,
        );

        // Equal priority tie-broken lexicographically by name: alpha before beta.
        write_manifest(
            &low_dir.join("01-beta.json"),
            &format!(
                r#"{{"api_version":1,"name":"beta","exec":"{}","priority":80}}"#,
                json_escape_path(&worker_beta)
            ),
            0o644,
        );
        write_manifest(
            &low_dir.join("02-alpha.json"),
            &format!(
                r#"{{"api_version":1,"name":"alpha","exec":"{}","priority":80}}"#,
                json_escape_path(&worker_alpha)
            ),
            0o644,
        );

        // Non-.json file must be ignored.
        write_manifest(
            &high_dir.join("99-ignored.txt"),
            &format!(
                r#"{{"api_version":1,"name":"ignored","exec":"{}","priority":999}}"#,
                json_escape_path(&worker_alpha)
            ),
            0o644,
        );

        // Broken & insecure manifests that must all be skipped without failing discovery.
        write_manifest(&high_dir.join("bad-json.json"), "{not valid json", 0o644);
        write_manifest(
            &high_dir.join("bad-version.json"),
            &format!(
                r#"{{"api_version":99,"name":"v99","exec":"{}","priority":500}}"#,
                json_escape_path(&worker_alpha)
            ),
            0o644,
        );
        write_manifest(
            &high_dir.join("bad-relative.json"),
            r#"{"api_version":1,"name":"rel","exec":"relative/worker","priority":500}"#,
            0o644,
        );
        write_manifest(
            &high_dir.join("bad-non-exec.json"),
            &format!(
                r#"{{"api_version":1,"name":"noexec","exec":"{}","priority":500}}"#,
                json_escape_path(&worker_non_exec)
            ),
            0o644,
        );
        write_manifest(
            &high_dir.join("bad-dir-exec.json"),
            &format!(
                r#"{{"api_version":1,"name":"direxec","exec":"{}","priority":500}}"#,
                json_escape_path(&exec_subdir)
            ),
            0o644,
        );
        write_manifest(
            &high_dir.join("bad-world-writable.json"),
            &format!(
                r#"{{"api_version":1,"name":"ww","exec":"{}","priority":500}}"#,
                json_escape_path(&worker_world_writable)
            ),
            0o644,
        );
        write_manifest(
            &high_dir.join("bad-unsticky-parent.json"),
            &format!(
                r#"{{"api_version":1,"name":"unsticky","exec":"{}","priority":500}}"#,
                json_escape_path(&worker_in_unsticky)
            ),
            0o644,
        );
        write_manifest(
            &high_dir.join("bad-ww-manifest.json"),
            &format!(
                r#"{{"api_version":1,"name":"wwm","exec":"{}","priority":500}}"#,
                json_escape_path(&worker_alpha)
            ),
            0o666,
        );
        let oversized = format!(
            r#"{{"api_version":1,"name":"big","exec":"{}","pad":"{}"}}"#,
            json_escape_path(&worker_alpha),
            "x".repeat((MAX_MANIFEST_BYTES as usize) + 128)
        );
        write_manifest(&high_dir.join("bad-oversized.json"), &oversized, 0o644);

        let candidates = discover_manifest_candidates(&[high_dir, low_dir]);
        assert_eq!(candidates.len(), 3);
        assert_eq!(candidates[0].name, "alpha");
        assert_eq!(candidates[0].priority, 80);
        assert_eq!(candidates[1].name, "beta");
        assert_eq!(candidates[1].priority, 80);
        assert_eq!(candidates[2].name, "shared-worker");
        assert_eq!(candidates[2].priority, 50);
        assert_eq!(candidates[2].exec, worker_override);
    }

    #[test]
    fn probe_selects_skips_times_out_and_falls_back() {
        let root = TempTestDir::new("probe");
        let bin_dir = root.path().join("bin");
        let fallback_dir = root.path().join("fallback");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&fallback_dir).unwrap();

        let worker_ok = bin_dir.join("worker-ok");
        let worker_fail = bin_dir.join("worker-fail");
        let worker_hang = bin_dir.join("worker-hang");
        let default_vk = fallback_dir.join("kido-vk-worker");

        write_script(
            &worker_ok,
            "#!/bin/sh\nif [ \"$1\" = \"--probe\" ]; then exit 0; fi\nexit 1\n",
            0o755,
        );
        write_script(
            &worker_fail,
            "#!/bin/sh\nexit 1\n",
            0o755,
        );
        write_script(
            &worker_hang,
            "#!/bin/sh\nsleep 30\nexit 0\n",
            0o755,
        );
        write_script(&default_vk, "#!/bin/sh\nexit 0\n", 0o755);

        // Case 1: High-priority failing worker skipped, lower-priority ready worker selected.
        let m1 = root.path().join("m1");
        std::fs::create_dir_all(&m1).unwrap();
        write_manifest(
            &m1.join("10-fail.json"),
            &format!(
                r#"{{"api_version":1,"name":"high-fail","exec":"{}","priority":200}}"#,
                json_escape_path(&worker_fail)
            ),
            0o644,
        );
        write_manifest(
            &m1.join("20-ok.json"),
            &format!(
                r#"{{"api_version":1,"name":"low-ok","exec":"{}","priority":50}}"#,
                json_escape_path(&worker_ok)
            ),
            0o644,
        );
        let sel = resolve_metal_worker_with_env(&WorkerResolveEnv {
            explicit: None,
            env_metal_worker: None,
            env_vk_worker: None,
            manifest_dirs: &[m1],
            fallback_dirs: std::slice::from_ref(&fallback_dir),
            probe_timeout: Duration::from_secs(1),
        })
        .unwrap();
        assert_eq!(
            sel,
            WorkerSelection::Plugin(MetalWorkerManifest {
                name: "low-ok".to_string(),
                exec: worker_ok.clone(),
                priority: 50,
            })
        );

        // Case 2: Hanging worker is timed out, killed promptly, and skipped to next candidate.
        let m2 = root.path().join("m2");
        std::fs::create_dir_all(&m2).unwrap();
        write_manifest(
            &m2.join("10-hang.json"),
            &format!(
                r#"{{"api_version":1,"name":"high-hang","exec":"{}","priority":300}}"#,
                json_escape_path(&worker_hang)
            ),
            0o644,
        );
        write_manifest(
            &m2.join("20-ok.json"),
            &format!(
                r#"{{"api_version":1,"name":"fallback-plugin","exec":"{}","priority":10}}"#,
                json_escape_path(&worker_ok)
            ),
            0o644,
        );
        let start = Instant::now();
        let sel = resolve_metal_worker_with_env(&WorkerResolveEnv {
            explicit: None,
            env_metal_worker: None,
            env_vk_worker: None,
            manifest_dirs: &[m2],
            fallback_dirs: std::slice::from_ref(&fallback_dir),
            probe_timeout: Duration::from_millis(200),
        })
        .unwrap();
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "hanging probe took too long: {elapsed:?}"
        );
        assert_eq!(
            sel,
            WorkerSelection::Plugin(MetalWorkerManifest {
                name: "fallback-plugin".to_string(),
                exec: worker_ok.clone(),
                priority: 10,
            })
        );

        // Case 3: All manifest probes fail -> falls back to built-in kido-vk-worker.
        let m3 = root.path().join("m3");
        std::fs::create_dir_all(&m3).unwrap();
        write_manifest(
            &m3.join("10-fail.json"),
            &format!(
                r#"{{"api_version":1,"name":"only-fail","exec":"{}","priority":100}}"#,
                json_escape_path(&worker_fail)
            ),
            0o644,
        );
        let sel = resolve_metal_worker_with_env(&WorkerResolveEnv {
            explicit: None,
            env_metal_worker: None,
            env_vk_worker: None,
            manifest_dirs: std::slice::from_ref(&m3),
            fallback_dirs: &[fallback_dir],
            probe_timeout: Duration::from_secs(1),
        })
        .unwrap();
        assert_eq!(sel, WorkerSelection::DefaultFallback(default_vk));

        // Case 4: No ready plugins and no default worker -> clean error.
        let err = resolve_metal_worker_with_env(&WorkerResolveEnv {
            explicit: None,
            env_metal_worker: None,
            env_vk_worker: None,
            manifest_dirs: &[m3],
            fallback_dirs: &[],
            probe_timeout: Duration::from_secs(1),
        })
        .unwrap_err();
        assert!(err.contains("no usable Metal GPU worker found"));
    }
}
