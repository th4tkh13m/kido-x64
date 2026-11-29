//! vhost-user backends that serve kido-vmm's own virtio devices to QEMU, for the QEMU backend
//! (x86_64 hosts, where KVM cannot run the arm64 guest, and native x86_64 guests, which kido-vmm's
//! KVM VMM does not run):
//!
//!     kido-vmm --vhost-user-fs --socket PATH [--share NAME=DIR] [--share-ro NAME=DIR] ...
//!     kido-vmm --vhost-user-metal --socket PATH [--gpu-memory MIB] [--gpu-trace FILE]
//!
//! virtio-fs serves kido's FUSE server (`virtio::fs::VirtioFs`) to QEMU's vhost-user-fs-pci, for
//! live `-v` mounts. virtio-metal serves kido's Metal device (`virtio::metal::VirtioMetal`, backed
//! by kido-vk-worker) to QEMU's generic vhost-user-test-device-pci (virtio-id 30, PCI 1af4:105e,
//! because QEMU accepts only virtio IDs it can name): its GPU shared memory is VIRTIO Shared Memory
//! Region 0, which QEMU exposes as a BAR and this backend maps with VHOST_USER_BACKEND_SHMEM_MAP
//! each time the device starts.
//!
//! A backend listens on PATH, serves exactly one front-end and exits when that connection closes.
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

/// A virtio device as a vhost-user backend serves it.
pub trait VhostDevice {
    fn num_queues(&self) -> usize;
    /// Virtio feature bits (VHOST_USER_F_PROTOCOL_FEATURES is added).
    fn features(&self) -> u64;
    /// Protocol features beyond MQ and REPLY_ACK.
    fn protocol_features(&self) -> u64 {
        0
    }
    /// The device configuration space (VHOST_USER_GET_CONFIG).
    fn config(&self) -> Vec<u8> {
        Vec::new()
    }
    /// VIRTIO Shared Memory Region sizes, by shmid (VHOST_USER_GET_SHMEM_CONFIG).
    fn shmem_sizes(&self) -> Vec<u64> {
        Vec::new()
    }
    /// The largest request a chain may carry.
    fn max_request(&self) -> usize;
    /// Runs one request (a chain's readable bytes) and returns the reply for its writable buffers,
    /// at most out_cap bytes, or None when the request has none.
    fn serve(&self, queue: usize, req: &[u8], out_cap: usize) -> Option<Vec<u8>>;
    /// The driver started the device; `backend` reaches the front-end (for SHMEM_MAP).
    fn started(&self, _backend: &mut BackendChannel) {}
    /// The device stopped (the driver reset it): QEMU has dropped its shared memory mappings.
    fn stopped(&self) {}
}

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
const SET_BACKEND_REQ_FD: u32 = 21;
const GET_CONFIG: u32 = 24;
const SET_CONFIG: u32 = 25;
const RESET_DEVICE: u32 = 34;
const GET_SHMEM_CONFIG: u32 = 44;
// backend-to-front-end requests
const BACKEND_SHMEM_MAP: u32 = 9;

const FLAG_VERSION: u32 = 0x1;
const FLAG_REPLY: u32 = 0x4;
const FLAG_NEED_REPLY: u32 = 0x8;
const VRING_NOFD: u64 = 0x100;
const VRING_IDX_MASK: u64 = 0xff;

const F_PROTOCOL_FEATURES: u64 = 1 << 30;
const PROTO_MQ: u64 = 1 << 0;
const PROTO_REPLY_ACK: u64 = 1 << 3;
pub const PROTO_BACKEND_REQ: u64 = 1 << 5;
pub const PROTO_CONFIG: u64 = 1 << 9;
pub const PROTO_SHMEM: u64 = 1 << 22;
const MAX_SHMEM_REGIONS: usize = 256;

const HDR_LEN: usize = 12;
const MAX_PAYLOAD: usize = 4096;
const MAX_QUEUES: usize = 8;
const MAX_FDS: usize = 8;
const MAX_REGIONS: usize = 8;

const DESC_F_NEXT: u16 = 1;
const DESC_F_WRITE: u16 = 2;
const DESC_F_INDIRECT: u16 = 4;
const MAX_CHAIN: usize = 1024;

pub fn main_fs(args: &[String]) -> i32 {
    match parse(args).and_then(|(socket, shares)| serve_fs(&socket, &shares)) {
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

fn serve_fs(socket: &PathBuf, shares: &[ShareConfig]) -> Result<(), String> {
    let fs = VirtioFs::new(DEFAULT_FS_TAG, shares)?;
    serve(socket, Arc::new(FsDevice(fs)))
}

/// Accepts the one front-end on socket and serves dev to it until it disconnects.
fn serve(socket: &PathBuf, dev: Arc<dyn VhostDevice>) -> Result<(), String> {
    let _ = std::fs::remove_file(socket);
    let listener =
        UnixListener::bind(socket).map_err(|e| format!("bind {}: {e}", socket.display()))?;
    let (stream, _) = listener.accept().map_err(|e| format!("accept: {e}"))?;
    drop(listener);
    let _ = std::fs::remove_file(socket);
    Backend::new(dev).run(stream)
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
    dev: Arc<dyn VhostDevice>,
    regions: Vec<Region>,
    rings: Vec<Vring>,
    acked_protocol: u64,
    protocol_negotiated: bool,
    backend: Option<OwnedFd>,
    pending_backend_replies: usize,
    started: bool,
}

#[derive(Clone, Copy)]
struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

impl Backend {
    fn new(dev: Arc<dyn VhostDevice>) -> Self {
        let n = dev.num_queues().min(MAX_QUEUES);
        Self {
            dev,
            regions: Vec::new(),
            rings: (0..n).map(|_| Vring::default()).collect(),
            acked_protocol: 0,
            protocol_negotiated: false,
            backend: None,
            pending_backend_replies: 0,
            started: false,
        }
    }

    // queue 0 running is the device running: map its shared memory then, and again after a reset.
    // Backend requests cannot block for a reply here because QEMU calls SET_VRING_ENABLE/CALL
    // synchronously under the BQL and cannot service the backend channel until vhost_dev_start
    // returns; replies are drained asynchronously in run().
    fn check_started(&mut self) {
        let running = self.rings.first().is_some_and(|r| r.enabled && r.kick.is_some());
        if running && !self.started {
            self.started = true;
            let mut ch = BackendChannel {
                fd: self.backend.as_ref().map(|f| f.as_raw_fd()),
                reply_ack: self.acked_protocol & PROTO_REPLY_ACK != 0,
                pending_replies: &mut self.pending_backend_replies,
            };
            self.dev.started(&mut ch);
        }
    }

    fn stop(&mut self) {
        if self.started {
            self.started = false;
            self.dev.stopped();
        }
    }

    fn run(&mut self, stream: UnixStream) -> Result<(), String> {
        let sock = stream.as_raw_fd();
        loop {
            let mut pfds = vec![libc::pollfd { fd: sock, events: libc::POLLIN, revents: 0 }];
            let backend_pfd = self.backend.as_ref().map(|b| {
                pfds.push(libc::pollfd { fd: b.as_raw_fd(), events: libc::POLLIN, revents: 0 });
                pfds.len() - 1
            });
            let mut ring_of = Vec::new();
            // Hold off processing queue kicks until pending backend requests (e.g. SHMEM_MAP)
            // have been acknowledged by QEMU.
            if self.pending_backend_replies == 0 {
                for (i, r) in self.rings.iter().enumerate() {
                    if let Some(k) = &r.kick {
                        pfds.push(libc::pollfd { fd: k.as_raw_fd(), events: libc::POLLIN, revents: 0 });
                        ring_of.push(i);
                    }
                }
            }
            let ring_start = 1 + usize::from(backend_pfd.is_some());
            let n = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, -1) };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(format!("poll: {e}"));
            }
            if let Some(bi) = backend_pfd {
                if pfds[bi].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                    let bfd = self.backend.as_ref().unwrap().as_raw_fd();
                    match recv_msg(bfd) {
                        Ok(Some((hdr, p, _))) => {
                            if u64_at(&p, 0) != 0 {
                                eprintln!(
                                    "kido-vmm --vhost-user: backend request {} failed (status={})",
                                    hdr[0],
                                    u64_at(&p, 0)
                                );
                            }
                            self.pending_backend_replies =
                                self.pending_backend_replies.saturating_sub(1);
                            if self.pending_backend_replies == 0 {
                                for ri in 0..self.rings.len() {
                                    self.process(ri);
                                }
                            }
                        }
                        Ok(None) | Err(_) => {
                            if self.pending_backend_replies > 0 {
                                eprintln!(
                                    "kido-vmm --vhost-user: backend channel closed with {} pending replies",
                                    self.pending_backend_replies
                                );
                            }
                            self.backend = None;
                            self.pending_backend_replies = 0;
                        }
                    }
                }
            }
            for (j, &ri) in ring_of.iter().enumerate() {
                if pfds[ring_start + j].revents & libc::POLLIN != 0 {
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
                let f = self.dev.features() | F_PROTOCOL_FEATURES;
                return send_reply(sock, req, &f.to_le_bytes());
            }
            SET_FEATURES => {
                self.protocol_negotiated = u64_at(p, 0) & F_PROTOCOL_FEATURES != 0;
            }
            GET_PROTOCOL_FEATURES => {
                let f = PROTO_MQ | PROTO_REPLY_ACK | self.dev.protocol_features();
                return send_reply(sock, req, &f.to_le_bytes());
            }
            SET_PROTOCOL_FEATURES => self.acked_protocol = u64_at(p, 0),
            GET_QUEUE_NUM => return send_reply(sock, req, &(self.rings.len() as u64).to_le_bytes()),
            GET_CONFIG => {
                // VhostUserConfig: offset, size, flags, then size bytes of the config space
                let (off, size) = (u32_at(p, 0) as usize, (u32_at(p, 4) as usize).min(MAX_PAYLOAD - 12));
                let cfg = self.dev.config();
                let mut out = p.get(..12).map(<[u8]>::to_vec).unwrap_or_else(|| vec![0; 12]);
                out.extend((0..size).map(|i| cfg.get(off + i).copied().unwrap_or(0)));
                return send_reply(sock, req, &out);
            }
            SET_CONFIG => {} // the config space is read-only
            GET_SHMEM_CONFIG => {
                // VhostUserShMemConfig: nregions, padding, then a size for each of 256 shmids
                let sizes = self.dev.shmem_sizes();
                let mut out = Vec::with_capacity(8 + 8 * MAX_SHMEM_REGIONS);
                out.extend_from_slice(&(sizes.iter().filter(|&&s| s != 0).count() as u32).to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                for i in 0..MAX_SHMEM_REGIONS {
                    out.extend_from_slice(&sizes.get(i).copied().unwrap_or(0).to_le_bytes());
                }
                return send_reply(sock, req, &out);
            }
            SET_BACKEND_REQ_FD => {
                self.backend = fds.pop();
                self.pending_backend_replies = 0;
            }
            SET_OWNER => {}
            RESET_OWNER | RESET_DEVICE => {
                self.stop();
                self.rings = (0..self.rings.len()).map(|_| Vring::default()).collect();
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
                if idx == 0 {
                    self.stop();
                }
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
                if req == SET_VRING_KICK && idx < self.rings.len() {
                    self.check_started();
                    if self.pending_backend_replies == 0 {
                        self.process(idx);
                    }
                }
            }
            SET_VRING_ENABLE => match self.ring(p) {
                Some(r) => {
                    r.enabled = u32_at(p, 4) != 0;
                    self.check_started();
                }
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
            let written = self.serve_chain(ri, desc, r.num, head).unwrap_or(0);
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
    fn serve_chain(&self, queue: usize, desc: *mut u8, num: u16, head: u16) -> Option<u32> {
        let max_req = self.dev.max_request();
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
                if !out.is_empty() || req.len() + d.len as usize > max_req {
                    return None;
                }
                req.extend_from_slice(unsafe { std::slice::from_raw_parts(p, d.len as usize) });
            }
            if d.flags & DESC_F_NEXT == 0 {
                let Some(reply) = self.dev.serve(queue, &req, out_cap) else {
                    return Some(0); // FUSE's FORGET and BATCH_FORGET have no reply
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

/// The backend-to-front-end channel (VHOST_USER_SET_BACKEND_REQ_FD).
pub struct BackendChannel<'a> {
    fd: Option<RawFd>,
    reply_ack: bool,
    pending_replies: &'a mut usize,
}

impl BackendChannel<'_> {
    /// VHOST_USER_BACKEND_SHMEM_MAP: maps len bytes of fd at fd_offset into VIRTIO Shared Memory
    /// Region shmid at shm_offset, read-write. Replies are collected asynchronously in the poll
    /// loop so we never deadlock with QEMU holding the BQL during vhost_dev_start.
    pub fn shmem_map(&mut self, shmid: u8, fd: RawFd, fd_offset: u64, shm_offset: u64, len: u64) -> Result<(), String> {
        let ch = self.fd.ok_or("the front-end gave no backend channel")?;
        let mut payload = [0u8; 40];
        payload[0] = shmid;
        payload[8..16].copy_from_slice(&fd_offset.to_le_bytes());
        payload[16..24].copy_from_slice(&shm_offset.to_le_bytes());
        payload[24..32].copy_from_slice(&len.to_le_bytes());
        payload[32..40].copy_from_slice(&1u64.to_le_bytes()); // VHOST_USER_FLAG_MAP_RW
        let flags = FLAG_VERSION | if self.reply_ack { FLAG_NEED_REPLY } else { 0 };
        send_with_fd(ch, BACKEND_SHMEM_MAP, flags, &payload, fd)?;
        if self.reply_ack {
            *self.pending_replies += 1;
        }
        Ok(())
    }
}

fn send_with_fd(sock: RawFd, req: u32, flags: u32, payload: &[u8], fd: RawFd) -> Result<(), String> {
    let mut buf = Vec::with_capacity(HDR_LEN + payload.len());
    buf.extend_from_slice(&req.to_le_bytes());
    buf.extend_from_slice(&flags.to_le_bytes());
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(payload);
    let mut cmsg = [0u8; 64];
    let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg.as_mut_ptr().cast();
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as _;
    unsafe {
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<RawFd>(), fd);
    }
    let n = unsafe { libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL) };
    if n < 0 || n as usize != buf.len() {
        return Err(format!("backend channel: {}", io::Error::last_os_error()));
    }
    Ok(())
}

/// kido's FUSE server as a virtio-fs device: hiprio + one request queue, as QEMU's
/// vhost-user-fs-pci has by default.
struct FsDevice(Arc<VirtioFs>);

impl VhostDevice for FsDevice {
    fn num_queues(&self) -> usize {
        2
    }
    fn features(&self) -> u64 {
        VIRTIO_F_VERSION_1 | VIRTIO_RING_F_INDIRECT_DESC
    }
    // a FUSE request is at most a header, a write header and max_write bytes
    fn max_request(&self) -> usize {
        4 << 20
    }
    fn serve(&self, _queue: usize, req: &[u8], out_cap: usize) -> Option<Vec<u8>> {
        self.0.dispatch_fuse_bytes(req, out_cap)
    }
}

/// kido's Metal device (VirtioMetal and its kido-vk-worker): a command queue and an event queue,
/// the 64-byte config space from the worker, and the GPU shared memory as shmid 0.
struct MetalDevice {
    metal: Arc<crate::virtio::metal::VirtioMetal>,
    shm_bytes: u64,
}

impl VhostDevice for MetalDevice {
    fn num_queues(&self) -> usize {
        2
    }
    fn features(&self) -> u64 {
        VIRTIO_F_VERSION_1 | VIRTIO_RING_F_INDIRECT_DESC
    }
    fn protocol_features(&self) -> u64 {
        PROTO_CONFIG | PROTO_BACKEND_REQ | PROTO_SHMEM
    }
    fn config(&self) -> Vec<u8> {
        self.metal.device_config().to_vec()
    }
    fn shmem_sizes(&self) -> Vec<u64> {
        vec![self.shm_bytes]
    }
    fn max_request(&self) -> usize {
        crate::virtio::metal::KMTL_REQ_HDR_LEN + crate::virtio::metal::KMTL_MAX_IN_PAYLOAD
    }
    fn serve(&self, queue: usize, req: &[u8], out_cap: usize) -> Option<Vec<u8>> {
        use crate::virtio::metal::{KMTL_REQ_HDR_LEN, KMTL_RESP_HDR_LEN};
        let mut err = [0u8; KMTL_RESP_HDR_LEN];
        err[0..4].copy_from_slice(&(-22i32).to_le_bytes()); // KMTL_ERR_INVAL
        if queue != 0 || req.len() < KMTL_REQ_HDR_LEN || out_cap < KMTL_RESP_HDR_LEN {
            return Some(err[..out_cap.min(KMTL_RESP_HDR_LEN)].to_vec());
        }
        let hdr: [u8; KMTL_REQ_HDR_LEN] = req[..KMTL_REQ_HDR_LEN].try_into().unwrap();
        let cap = (out_cap - KMTL_RESP_HDR_LEN).min(1 << 20) as u32;
        Some(self.metal.rpc_sync(&hdr, &req[KMTL_REQ_HDR_LEN..], cap))
    }
    fn started(&self, backend: &mut BackendChannel) {
        if let Err(e) = backend.shmem_map(0, self.metal.shm_fd(), 0, 0, self.shm_bytes) {
            eprintln!("kido-vmm --vhost-user-metal: map GPU shared memory: {e}");
        }
    }
    fn stopped(&self) {
        self.metal.reset_sync();
    }
}

pub fn main_metal(args: &[String]) -> i32 {
    let mut socket = None;
    let mut mib: u64 = 256;
    let mut trace: Option<PathBuf> = None;
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let Some(val) = it.next() else {
            eprintln!("kido-vmm --vhost-user-metal: {flag} needs a value");
            return 2;
        };
        match flag.as_str() {
            "--socket" => socket = Some(PathBuf::from(val)),
            "--gpu-memory" => match val.parse() {
                Ok(v) => mib = v,
                Err(_) => {
                    eprintln!("kido-vmm --vhost-user-metal: --gpu-memory {val}: not a number");
                    return 2;
                }
            },
            "--gpu-trace" => trace = Some(PathBuf::from(val)),
            _ => {
                eprintln!("kido-vmm --vhost-user-metal: unknown option {flag}");
                return 2;
            }
        }
    }
    let Some(socket) = socket else {
        eprintln!("kido-vmm --vhost-user-metal: --socket PATH is required");
        return 2;
    };
    let shm_bytes = mib << 20;
    let metal = match crate::virtio::metal::VirtioMetal::launch(shm_bytes, None, trace.as_deref()) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("kido-vmm --vhost-user-metal: {e}");
            return 1;
        }
    };
    let dev = Arc::new(MetalDevice { metal: Arc::clone(&metal), shm_bytes });
    let ret = match serve(&socket, dev) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("kido-vmm --vhost-user-metal: {e}");
            1
        }
    };
    metal.shutdown();
    ret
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

    #[test]
    fn shmem_map_does_not_block_vring_enable_reply() {
        struct ShmemDev {
            fd: OwnedFd,
        }
        impl VhostDevice for ShmemDev {
            fn num_queues(&self) -> usize { 2 }
            fn features(&self) -> u64 { VIRTIO_F_VERSION_1 }
            fn protocol_features(&self) -> u64 { PROTO_BACKEND_REQ | PROTO_SHMEM }
            fn shmem_sizes(&self) -> Vec<u64> { vec![4096] }
            fn max_request(&self) -> usize { 64 }
            fn serve(&self, _: usize, _: &[u8], _: usize) -> Option<Vec<u8>> { None }
            fn started(&self, backend: &mut BackendChannel) {
                backend.shmem_map(0, self.fd.as_raw_fd(), 0, 0, 4096).unwrap();
            }
        }

        let shm_raw = unsafe { libc::memfd_create(c"test-shm".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(shm_raw >= 0);
        let shm_fd = unsafe { OwnedFd::from_raw_fd(shm_raw) };
        let kick_raw = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
        assert!(kick_raw >= 0);
        let kick_fd = unsafe { OwnedFd::from_raw_fd(kick_raw) };

        let (fe_main, be_main) = UnixStream::pair().unwrap();
        let (fe_back, be_back) = UnixStream::pair().unwrap();
        fe_main.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
        fe_back.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();

        let dev = Arc::new(ShmemDev { fd: shm_fd });
        let t = std::thread::spawn(move || Backend::new(dev).run(be_main));

        let send_plain = |sock: RawFd, req: u32, flags: u32, payload: &[u8]| {
            let mut buf = Vec::with_capacity(HDR_LEN + payload.len());
            buf.extend_from_slice(&req.to_le_bytes());
            buf.extend_from_slice(&flags.to_le_bytes());
            buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            buf.extend_from_slice(payload);
            let n = unsafe { libc::send(sock, buf.as_ptr().cast(), buf.len(), 0) };
            assert_eq!(n as usize, buf.len());
        };

        let main_fd = fe_main.as_raw_fd();
        let back_fd = fe_back.as_raw_fd();

        // Negotiate REPLY_ACK + BACKEND_REQ + SHMEM, then register the backend channel.
        let pfeat = PROTO_MQ | PROTO_REPLY_ACK | PROTO_BACKEND_REQ | PROTO_SHMEM;
        send_plain(main_fd, SET_PROTOCOL_FEATURES, FLAG_VERSION, &pfeat.to_le_bytes());
        send_with_fd(main_fd, SET_BACKEND_REQ_FD, FLAG_VERSION | FLAG_NEED_REPLY, &[], be_back.as_raw_fd()).unwrap();
        drop(be_back);
        let (_, ack, _) = recv_msg(main_fd).unwrap().unwrap();
        assert_eq!(u64_at(&ack, 0), 0);

        // Give queue 0 its kick fd and enable it with NEED_REPLY. QEMU holds BQL here and waits
        // for SET_VRING_ENABLE's reply before its main loop can read fe_back.
        send_with_fd(main_fd, SET_VRING_KICK, FLAG_VERSION, &0u64.to_le_bytes(), kick_fd.as_raw_fd()).unwrap();
        let mut enable = [0u8; 8];
        enable[4..8].copy_from_slice(&1u32.to_le_bytes());
        send_plain(main_fd, SET_VRING_ENABLE, FLAG_VERSION | FLAG_NEED_REPLY, &enable);

        // Must get SET_VRING_ENABLE's reply BEFORE reading/acknowledging SHMEM_MAP on fe_back.
        let (hdr, ack, _) = recv_msg(main_fd).unwrap().unwrap();
        assert_eq!(hdr[0], SET_VRING_ENABLE);
        assert_eq!(u64_at(&ack, 0), 0);

        // Now QEMU's main loop handles SHMEM_MAP on the backend channel and sends its reply.
        let (bhdr, bpay, bfds) = recv_msg(back_fd).unwrap().unwrap();
        assert_eq!(bhdr[0], BACKEND_SHMEM_MAP);
        assert_eq!(bpay.len(), 40);
        assert_eq!(u64_at(&bpay, 24), 4096);
        assert_eq!(bfds.len(), 1);
        send_reply(back_fd, BACKEND_SHMEM_MAP, &0u64.to_le_bytes()).unwrap();

        drop(fe_main);
        drop(fe_back);
        t.join().unwrap().unwrap();
    }
}
