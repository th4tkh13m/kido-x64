//! vhost-user virtio-fs backend: serves kido's own FUSE server (`virtio::fs::VirtioFs`, the one the
//! KVM VMM attaches as its virtio-fs device) to QEMU's `vhost-user-fs-pci` device.
//!
//! This gives the QEMU backend live `-v` mounts with the same `kido:<share>` naming, read-only
//! shares and limits as kido-vmm. It matters most on x86_64 hosts, where KVM cannot run the arm64
//! guest and every container runs under QEMU TCG.
//!
//!     kido-vmm --vhost-user-fs --socket PATH [--share NAME=DIR] [--share-ro NAME=DIR] ...
//!
//! It listens on PATH, serves exactly one front-end (QEMU) and exits when that connection closes.
//! QEMU must back guest RAM with shared memory (`memory-backend-memfd,share=on`), whose fds arrive
//! in VHOST_USER_SET_MEM_TABLE. Requests are served synchronously in one thread: a poll loop over
//! the socket and the queues' kick eventfds.

use std::io;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{fence, Ordering};
use std::sync::Arc;

use crate::virtio::fs::{parse_share_spec, ShareConfig, VirtioFs, DEFAULT_FS_TAG};
use crate::virtio::{VIRTIO_F_VERSION_1, VIRTIO_RING_F_INDIRECT_DESC};

// Front-end requests (vhost-user specification).
const GET_FEATURES: u32 = 1;
const SET_FEATURES: u32 = 2;
const SET_OWNER: u32 = 3;
const RESET_OWNER: u32 = 4;
const SET_MEM_TABLE: u32 = 5;
const SET_VRING_NUM: u32 = 8;
const SET_VRING_ADDR: u32 = 9;
const SET_VRING_BASE: u32 = 10;
const GET_VRING_BASE: u32 = 11;
const SET_VRING_KICK: u32 = 12;
const SET_VRING_CALL: u32 = 13;
const SET_VRING_ERR: u32 = 14;
const GET_PROTOCOL_FEATURES: u32 = 15;
const SET_PROTOCOL_FEATURES: u32 = 16;
const GET_QUEUE_NUM: u32 = 17;
const SET_VRING_ENABLE: u32 = 18;
const RESET_DEVICE: u32 = 34;

const FLAG_VERSION: u32 = 0x1;
const FLAG_REPLY: u32 = 0x4;
const FLAG_NEED_REPLY: u32 = 0x8;
const VRING_NOFD: u64 = 0x100;
const VRING_IDX_MASK: u64 = 0xff;

const F_PROTOCOL_FEATURES: u64 = 1 << 30;
const PROTO_MQ: u64 = 1 << 0;
const PROTO_REPLY_ACK: u64 = 1 << 3;

const HDR_LEN: usize = 12;
const MAX_PAYLOAD: usize = 4096;
const MAX_FDS: usize = 8;
const MAX_REGIONS: usize = 8;
/// hiprio + one request queue, as QEMU's vhost-user-fs-pci has by default.
const NUM_QUEUES: usize = 2;

const DESC_F_NEXT: u16 = 1;
const DESC_F_WRITE: u16 = 2;
const DESC_F_INDIRECT: u16 = 4;
/// A FUSE request is at most a header, a write header and max_write bytes; anything far larger is
/// a broken or hostile driver.
const MAX_REQ_BYTES: usize = 4 << 20;
const MAX_CHAIN: usize = 1024;

pub fn main(args: &[String]) -> i32 {
    match parse(args).and_then(|(socket, shares)| serve(&socket, &shares)) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("kido-vmm --vhost-user-fs: {e}");
            1
        }
    }
}

fn parse(args: &[String]) -> Result<(PathBuf, Vec<ShareConfig>), String> {
    let mut socket = None;
    let mut shares = Vec::new();
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let val = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--socket" => socket = Some(PathBuf::from(val)),
            "--share" => shares.push(parse_share_spec(val, false)?),
            "--share-ro" => shares.push(parse_share_spec(val, true)?),
            _ => return Err(format!("unknown option {flag}")),
        }
    }
    let socket = socket.ok_or("--socket PATH is required")?;
    if shares.is_empty() {
        return Err("at least one --share or --share-ro is required".into());
    }
    Ok((socket, shares))
}

fn serve(socket: &PathBuf, shares: &[ShareConfig]) -> Result<(), String> {
    let fs = VirtioFs::new(DEFAULT_FS_TAG, shares)?;
    let _ = std::fs::remove_file(socket);
    let listener =
        UnixListener::bind(socket).map_err(|e| format!("bind {}: {e}", socket.display()))?;
    let (stream, _) = listener.accept().map_err(|e| format!("accept: {e}"))?;
    drop(listener);
    let _ = std::fs::remove_file(socket);
    Backend::new(fs).run(stream)
}

struct Region {
    gpa: u64,
    size: u64,
    uva: u64,
    host: *mut u8,
    map: *mut libc::c_void,
    map_len: usize,
}

impl Drop for Region {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.map, self.map_len);
        }
    }
}

#[derive(Default)]
struct Vring {
    num: u16,
    desc_uva: u64,
    avail_uva: u64,
    used_uva: u64,
    addrs_set: bool,
    last_avail: u16,
    used_idx: u16,
    kick: Option<OwnedFd>,
    call: Option<OwnedFd>,
    enabled: bool,
}

struct Backend {
    fs: Arc<VirtioFs>,
    regions: Vec<Region>,
    rings: [Vring; NUM_QUEUES],
    acked_protocol: u64,
    protocol_negotiated: bool,
}

#[derive(Clone, Copy)]
struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

impl Backend {
    fn new(fs: Arc<VirtioFs>) -> Self {
        Self {
            fs,
            regions: Vec::new(),
            rings: Default::default(),
            acked_protocol: 0,
            protocol_negotiated: false,
        }
    }

    fn run(&mut self, stream: UnixStream) -> Result<(), String> {
        let sock = stream.as_raw_fd();
        loop {
            let mut pfds = vec![libc::pollfd { fd: sock, events: libc::POLLIN, revents: 0 }];
            let mut ring_of = Vec::new();
            for (i, r) in self.rings.iter().enumerate() {
                if let Some(k) = &r.kick {
                    pfds.push(libc::pollfd { fd: k.as_raw_fd(), events: libc::POLLIN, revents: 0 });
                    ring_of.push(i);
                }
            }
            let n = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, -1) };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(format!("poll: {e}"));
            }
            for (j, &ri) in ring_of.iter().enumerate() {
                if pfds[j + 1].revents & libc::POLLIN != 0 {
                    if let Some(k) = &self.rings[ri].kick {
                        let mut v = 0u64;
                        unsafe { libc::read(k.as_raw_fd(), (&mut v as *mut u64).cast(), 8) };
                    }
                    self.process(ri);
                }
            }
            if pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                match recv_msg(sock)? {
                    None => return Ok(()), // QEMU went away
                    Some((hdr, payload, fds)) => self.handle(sock, hdr, &payload, fds)?,
                }
            }
        }
    }

    fn handle(&mut self, sock: RawFd, hdr: [u32; 3], p: &[u8], mut fds: Vec<OwnedFd>) -> Result<(), String> {
        let (req, flags) = (hdr[0], hdr[1]);
        let mut ok = true;
        match req {
            GET_FEATURES => {
                let f = VIRTIO_F_VERSION_1 | VIRTIO_RING_F_INDIRECT_DESC | F_PROTOCOL_FEATURES;
                return send_reply(sock, req, &f.to_le_bytes());
            }
            SET_FEATURES => {
                self.protocol_negotiated = u64_at(p, 0) & F_PROTOCOL_FEATURES != 0;
            }
            GET_PROTOCOL_FEATURES => {
                return send_reply(sock, req, &(PROTO_MQ | PROTO_REPLY_ACK).to_le_bytes());
            }
            SET_PROTOCOL_FEATURES => self.acked_protocol = u64_at(p, 0),
            GET_QUEUE_NUM => return send_reply(sock, req, &(NUM_QUEUES as u64).to_le_bytes()),
            SET_OWNER => {}
            RESET_OWNER | RESET_DEVICE => {
                self.rings = Default::default();
            }
            SET_MEM_TABLE => ok = self.set_mem_table(p, fds.drain(..).collect()).is_ok(),
            SET_VRING_NUM => match self.ring(p) {
                Some(r) => {
                    let num = u32_at(p, 4);
                    if num == 0 || num > 32768 || !num.is_power_of_two() {
                        ok = false;
                    } else {
                        r.num = num as u16;
                    }
                }
                None => ok = false,
            },
            SET_VRING_ADDR => match self.ring(p) {
                Some(r) => {
                    r.desc_uva = u64_at(p, 8);
                    r.used_uva = u64_at(p, 16);
                    r.avail_uva = u64_at(p, 24);
                    r.addrs_set = true;
                }
                None => ok = false,
            },
            SET_VRING_BASE => match self.ring(p) {
                Some(r) => {
                    r.last_avail = u32_at(p, 4) as u16;
                    r.used_idx = r.last_avail;
                }
                None => ok = false,
            },
            GET_VRING_BASE => {
                let idx = u32_at(p, 0);
                let base = match self.ring(p) {
                    Some(r) => {
                        // Stops the ring: no more kicks until the front-end sets it up again.
                        r.kick = None;
                        r.enabled = false;
                        r.last_avail
                    }
                    None => 0,
                };
                let mut out = [0u8; 8];
                out[..4].copy_from_slice(&idx.to_le_bytes());
                out[4..].copy_from_slice(&u32::from(base).to_le_bytes());
                return send_reply(sock, req, &out);
            }
            SET_VRING_KICK | SET_VRING_CALL | SET_VRING_ERR => {
                let v = u64_at(p, 0);
                let idx = (v & VRING_IDX_MASK) as usize;
                let fd = if v & VRING_NOFD != 0 { None } else { fds.pop() };
                match self.rings.get_mut(idx) {
                    Some(r) if req == SET_VRING_KICK => {
                        r.kick = fd;
                        // Without VHOST_USER_F_PROTOCOL_FEATURES a ring starts with its kick fd.
                        if !self.protocol_negotiated {
                            r.enabled = true;
                        }
                    }
                    Some(r) if req == SET_VRING_CALL => r.call = fd,
                    Some(_) => {} // errors are not reported back
                    None => ok = false,
                }
                // The guest may have queued requests before the kick fd arrived.
                if req == SET_VRING_KICK && idx < NUM_QUEUES {
                    self.process(idx);
                }
            }
            SET_VRING_ENABLE => match self.ring(p) {
                Some(r) => r.enabled = u32_at(p, 4) != 0,
                None => ok = false,
            },
            _ => {
                eprintln!("kido-vmm --vhost-user-fs: ignoring request {req}");
                ok = flags & FLAG_NEED_REPLY == 0;
            }
        }
        if flags & FLAG_NEED_REPLY != 0 && self.acked_protocol & PROTO_REPLY_ACK != 0 {
            send_reply(sock, req, &u64::from(!ok).to_le_bytes())?;
        }
        Ok(())
    }

    fn ring(&mut self, p: &[u8]) -> Option<&mut Vring> {
        self.rings.get_mut(u32_at(p, 0) as usize)
    }

    fn set_mem_table(&mut self, p: &[u8], fds: Vec<OwnedFd>) -> Result<(), ()> {
        let n = u32_at(p, 0) as usize;
        if n == 0 || n > MAX_REGIONS || n != fds.len() || p.len() < 8 + n * 32 {
            return Err(());
        }
        let mut regions = Vec::with_capacity(n);
        for (i, fd) in fds.iter().enumerate() {
            let o = 8 + i * 32;
            let (gpa, size, uva, off) = (u64_at(p, o), u64_at(p, o + 8), u64_at(p, o + 16), u64_at(p, o + 24));
            let map_len = size.checked_add(off).ok_or(())? as usize;
            let map = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    map_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    fd.as_raw_fd(),
                    0,
                )
            };
            if map == libc::MAP_FAILED {
                eprintln!("kido-vmm --vhost-user-fs: mmap region {i}: {}", io::Error::last_os_error());
                return Err(());
            }
            let host = unsafe { map.cast::<u8>().add(off as usize) };
            regions.push(Region { gpa, size, uva, host, map, map_len });
        }
        self.regions = regions; // the fds can close: the mappings keep the memory
        Ok(())
    }

    fn gpa(&self, gpa: u64, len: u64) -> Option<*mut u8> {
        self.regions.iter().find_map(|r| {
            let off = gpa.checked_sub(r.gpa)?;
            (off.checked_add(len)? <= r.size).then(|| unsafe { r.host.add(off as usize) })
        })
    }

    fn uva(&self, uva: u64, len: u64) -> Option<*mut u8> {
        self.regions.iter().find_map(|r| {
            let off = uva.checked_sub(r.uva)?;
            (off.checked_add(len)? <= r.size).then(|| unsafe { r.host.add(off as usize) })
        })
    }

    /// Serves every request the driver has made available on ring `ri`.
    fn process(&mut self, ri: usize) {
        let r = &self.rings[ri];
        if !r.enabled || !r.addrs_set || r.num == 0 || r.kick.is_none() {
            return;
        }
        let num = u64::from(r.num);
        let (Some(desc), Some(avail), Some(used)) = (
            self.uva(r.desc_uva, 16 * num),
            self.uva(r.avail_uva, 4 + 2 * num),
            self.uva(r.used_uva, 4 + 8 * num),
        ) else {
            return;
        };
        let mut last_avail = r.last_avail;
        let mut used_idx = r.used_idx;
        let mut pushed = false;
        loop {
            let avail_idx = unsafe { std::ptr::read_volatile(avail.add(2).cast::<u16>()) };
            if avail_idx == last_avail {
                break;
            }
            fence(Ordering::Acquire);
            let slot = usize::from(last_avail % r.num);
            let head = unsafe { std::ptr::read_volatile(avail.add(4 + 2 * slot).cast::<u16>()) };
            last_avail = last_avail.wrapping_add(1);
            let written = self.serve_chain(desc, r.num, head).unwrap_or(0);
            let uslot = usize::from(used_idx % r.num);
            unsafe {
                let e = used.add(4 + 8 * uslot);
                std::ptr::write_volatile(e.cast::<u32>(), u32::from(head));
                std::ptr::write_volatile(e.add(4).cast::<u32>(), written);
            }
            used_idx = used_idx.wrapping_add(1);
            fence(Ordering::Release);
            unsafe { std::ptr::write_volatile(used.add(2).cast::<u16>(), used_idx) };
            pushed = true;
        }
        let r = &mut self.rings[ri];
        r.last_avail = last_avail;
        r.used_idx = used_idx;
        if pushed {
            fence(Ordering::SeqCst);
            if let Some(c) = &r.call {
                let one = 1u64;
                unsafe { libc::write(c.as_raw_fd(), (&one as *const u64).cast(), 8) };
            }
        }
    }

    /// Reads one descriptor chain's request, runs it and writes the reply into the chain's
    /// device-writable buffers. Returns the number of bytes written, or None for a bad chain.
    fn serve_chain(&self, desc: *mut u8, num: u16, head: u16) -> Option<u32> {
        let mut table = desc;
        let mut table_len = u32::from(num);
        let mut idx = u32::from(head);
        let mut indirect = false;
        let mut req = Vec::new();
        let mut out: Vec<(*mut u8, usize)> = Vec::new();
        let mut out_cap = 0usize;
        for _ in 0..MAX_CHAIN {
            if idx >= table_len {
                return None;
            }
            let d = unsafe { read_desc(table, idx) };
            if d.flags & DESC_F_INDIRECT != 0 {
                if indirect || d.len % 16 != 0 || d.len == 0 {
                    return None;
                }
                table = self.gpa(d.addr, u64::from(d.len))?;
                table_len = d.len / 16;
                idx = 0;
                indirect = true;
                continue;
            }
            let p = self.gpa(d.addr, u64::from(d.len))?;
            if d.flags & DESC_F_WRITE != 0 {
                out.push((p, d.len as usize));
                out_cap += d.len as usize;
            } else {
                if !out.is_empty() || req.len() + d.len as usize > MAX_REQ_BYTES {
                    return None;
                }
                req.extend_from_slice(unsafe { std::slice::from_raw_parts(p, d.len as usize) });
            }
            if d.flags & DESC_F_NEXT == 0 {
                let Some(reply) = self.fs.dispatch_fuse_bytes(&req, out_cap) else {
                    return Some(0); // FORGET and BATCH_FORGET have no reply
                };
                let mut done = 0usize;
                for (p, len) in out {
                    if done == reply.len() {
                        break;
                    }
                    let n = len.min(reply.len() - done);
                    unsafe { std::ptr::copy_nonoverlapping(reply.as_ptr().add(done), p, n) };
                    done += n;
                }
                return Some(done as u32);
            }
            idx = u32::from(d.next);
        }
        None
    }
}

unsafe fn read_desc(table: *mut u8, idx: u32) -> Desc {
    let p = table.add(16 * idx as usize);
    Desc {
        addr: std::ptr::read_volatile(p.cast::<u64>()),
        len: std::ptr::read_volatile(p.add(8).cast::<u32>()),
        flags: std::ptr::read_volatile(p.add(12).cast::<u16>()),
        next: std::ptr::read_volatile(p.add(14).cast::<u16>()),
    }
}

fn u32_at(p: &[u8], o: usize) -> u32 {
    p.get(o..o + 4).map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap()))
}

fn u64_at(p: &[u8], o: usize) -> u64 {
    p.get(o..o + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap()))
}

/// Receives one message: its header, payload and any fds sent with it. None at end of stream.
fn recv_msg(sock: RawFd) -> Result<Option<([u32; 3], Vec<u8>, Vec<OwnedFd>)>, String> {
    let mut hdr = [0u8; HDR_LEN];
    let mut cmsg = [0u8; 256];
    let mut iov = libc::iovec { iov_base: hdr.as_mut_ptr().cast(), iov_len: HDR_LEN };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg.as_mut_ptr().cast();
    msg.msg_controllen = cmsg.len() as _;
    let n = loop {
        let n = unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC | libc::MSG_WAITALL) };
        if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        break n;
    };
    if n == 0 {
        return Ok(None);
    }
    if n < 0 {
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::ConnectionReset {
            return Ok(None);
        }
        return Err(format!("recvmsg: {e}"));
    }
    let mut fds = Vec::new();
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let data = libc::CMSG_DATA(c).cast::<RawFd>();
                let count = ((*c).cmsg_len as usize - libc::CMSG_LEN(0) as usize) / std::mem::size_of::<RawFd>();
                for i in 0..count.min(MAX_FDS) {
                    fds.push(OwnedFd::from_raw_fd(std::ptr::read_unaligned(data.add(i))));
                }
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
    }
    if (n as usize) < HDR_LEN {
        return Err("short vhost-user header".into());
    }
    let h = [
        u32::from_le_bytes(hdr[0..4].try_into().unwrap()),
        u32::from_le_bytes(hdr[4..8].try_into().unwrap()),
        u32::from_le_bytes(hdr[8..12].try_into().unwrap()),
    ];
    let size = h[2] as usize;
    if size > MAX_PAYLOAD {
        return Err(format!("vhost-user payload of {size} bytes"));
    }
    let mut payload = vec![0u8; size];
    let mut got = 0;
    while got < size {
        let r = unsafe { libc::recv(sock, payload[got..].as_mut_ptr().cast(), size - got, 0) };
        if r < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if r <= 0 {
            return Err("vhost-user payload cut short".into());
        }
        got += r as usize;
    }
    Ok(Some((h, payload, fds)))
}

fn send_reply(sock: RawFd, req: u32, payload: &[u8]) -> Result<(), String> {
    let mut buf = Vec::with_capacity(HDR_LEN + payload.len());
    buf.extend_from_slice(&req.to_le_bytes());
    buf.extend_from_slice(&(FLAG_VERSION | FLAG_REPLY).to_le_bytes());
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(payload);
    let mut sent = 0;
    while sent < buf.len() {
        let r = unsafe { libc::send(sock, buf[sent..].as_ptr().cast(), buf.len() - sent, libc::MSG_NOSIGNAL) };
        if r < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if r <= 0 {
            return Err(format!("send reply: {}", io::Error::last_os_error()));
        }
        sent += r as usize;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_requires_socket_and_share() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(parse(&s(&["--share", "m0=/tmp"])).is_err());
        assert!(parse(&s(&["--socket", "/tmp/x.sock"])).is_err());
        let (sock, shares) = parse(&s(&["--socket", "/tmp/x.sock", "--share", "m0=/tmp", "--share-ro", "m1=/"])).unwrap();
        assert_eq!(sock, PathBuf::from("/tmp/x.sock"));
        assert_eq!(shares.len(), 2);
        assert!(shares[1].read_only);
    }
}
