//! Safe Rust wrapper over the OpenVPN3 core C ABI (`native/ovpn_ffi.h`)
//! with the userspace memory TUN backend.

use anyhow::{Result, anyhow};
use std::ffi::{CStr, CString, c_void};
use std::net::Ipv4Addr;
use std::os::raw::{c_char, c_int};
use std::ptr;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

#[repr(C)]
struct RawClient {
    _private: [u8; 0],
}

type LogCb = extern "C" fn(*mut c_void, *const c_char);
type EventCb = extern "C" fn(*mut c_void, c_int, c_int, *const c_char, *const c_char);
type TunUpCb = extern "C" fn(*mut c_void, *const c_char, c_int, *const c_char, c_int);
type PktCb = extern "C" fn(*mut c_void, *const u8, usize);

unsafe extern "C" {
    fn ovpn_client_new(
        user: *mut c_void,
        log_cb: LogCb,
        event_cb: EventCb,
        tun_up_cb: TunUpCb,
        pkt_cb: PktCb,
    ) -> *mut RawClient;
    fn ovpn_client_free(client: *mut RawClient);
    fn ovpn_client_prepare(
        client: *mut RawClient,
        profile: *const c_char,
        username: *const c_char,
        password: *const c_char,
        peer_keys: *const *const c_char,
        peer_vals: *const *const c_char,
        peer_count: c_int,
        msg_out: *mut *mut c_char,
    ) -> c_int;
    fn ovpn_client_connect(client: *mut RawClient, msg_out: *mut *mut c_char) -> c_int;
    fn ovpn_client_send_packet(client: *mut RawClient, data: *const u8, len: usize) -> c_int;
    fn ovpn_client_stop(client: *mut RawClient);
    fn ovpn_platform() -> *mut c_char;
    fn ovpn_string_free(s: *mut c_char);
}

#[derive(Debug, Clone)]
pub struct Event {
    #[allow(dead_code)]
    pub error: bool,
    pub fatal: bool,
    pub name: String,
    pub info: String,
}

#[derive(Debug, Clone)]
pub struct TunConfig {
    pub ipv4: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway: Ipv4Addr,
    pub mtu: usize,
}

#[derive(Debug, Clone)]
pub enum Msg {
    Log(String),
    Event(Event),
    TunUp(TunConfig),
}

struct Sink {
    msg_tx: UnboundedSender<Msg>,
    pkt_tx: UnboundedSender<Vec<u8>>,
}

/// Thread-safe handle to the underlying OpenVPN3 client for driving `connect`,
/// `stop`, and `send_packet` from separate threads.
#[derive(Clone, Copy)]
pub struct Handle(*mut RawClient);
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Handle {
    pub fn send_packet(self, packet: &[u8]) -> bool {
        if packet.is_empty() {
            return false;
        }
        unsafe { ovpn_client_send_packet(self.0, packet.as_ptr(), packet.len()) == 0 }
    }

    #[allow(dead_code)]
    pub fn stop(self) {
        unsafe { ovpn_client_stop(self.0) }
    }
}

pub struct Vpn {
    raw: *mut RawClient,
    _sink: Box<Sink>,
}

extern "C" fn log_trampoline(user: *mut c_void, text: *const c_char) {
    if user.is_null() || text.is_null() {
        return;
    }
    let sink = unsafe { &*(user as *const Sink) };
    let line = unsafe { CStr::from_ptr(text) }
        .to_string_lossy()
        .into_owned();
    let _ = sink.msg_tx.send(Msg::Log(line));
}

extern "C" fn event_trampoline(
    user: *mut c_void,
    error: c_int,
    fatal: c_int,
    name: *const c_char,
    info: *const c_char,
) {
    if user.is_null() {
        return;
    }
    let sink = unsafe { &*(user as *const Sink) };
    let to_str = |p: *const c_char| {
        if p.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
        }
    };
    let _ = sink.msg_tx.send(Msg::Event(Event {
        error: error != 0,
        fatal: fatal != 0,
        name: to_str(name),
        info: to_str(info),
    }));
}

extern "C" fn tun_up_trampoline(
    user: *mut c_void,
    ipv4: *const c_char,
    prefix_len: c_int,
    gateway: *const c_char,
    mtu: c_int,
) {
    if user.is_null() || ipv4.is_null() {
        return;
    }
    let sink = unsafe { &*(user as *const Sink) };
    let ip_str = unsafe { CStr::from_ptr(ipv4) }.to_string_lossy();
    let Ok(ip) = ip_str.parse::<Ipv4Addr>() else {
        return;
    };
    let gw = if gateway.is_null() {
        ip
    } else {
        unsafe { CStr::from_ptr(gateway) }
            .to_string_lossy()
            .parse::<Ipv4Addr>()
            .unwrap_or(ip)
    };
    let prefix = u8::try_from(prefix_len).unwrap_or(24).clamp(1, 32);
    let mtu = usize::try_from(mtu).unwrap_or(1500).clamp(576, 9000);
    let _ = sink.msg_tx.send(Msg::TunUp(TunConfig {
        ipv4: ip,
        prefix_len: prefix,
        gateway: gw,
        mtu,
    }));
}

extern "C" fn pkt_trampoline(user: *mut c_void, data: *const u8, len: usize) {
    if user.is_null() || data.is_null() || len == 0 {
        return;
    }
    let sink = unsafe { &*(user as *const Sink) };
    let slice = unsafe { std::slice::from_raw_parts(data, len) };
    let _ = sink.pkt_tx.send(slice.to_vec());
}

impl Vpn {
    pub fn new() -> Result<(Vpn, UnboundedReceiver<Msg>, UnboundedReceiver<Vec<u8>>)> {
        let (msg_tx, msg_rx) = unbounded_channel();
        let (pkt_tx, pkt_rx) = unbounded_channel();
        let sink = Box::new(Sink { msg_tx, pkt_tx });
        let user = (&*sink as *const Sink) as *mut c_void;
        let raw = unsafe {
            ovpn_client_new(
                user,
                log_trampoline,
                event_trampoline,
                tun_up_trampoline,
                pkt_trampoline,
            )
        };
        if raw.is_null() {
            return Err(anyhow!("ovpn_client_new returned null"));
        }
        Ok((Vpn { raw, _sink: sink }, msg_rx, pkt_rx))
    }

    pub fn prepare(
        &self,
        profile: &str,
        username: &str,
        password: &str,
        peer_info: &[(String, String)],
    ) -> Result<()> {
        let profile = CString::new(profile)?;
        let username = CString::new(username)?;
        let password = CString::new(password)?;

        let keys: Vec<CString> = peer_info
            .iter()
            .map(|(k, _)| CString::new(k.as_str()))
            .collect::<std::result::Result<_, _>>()?;
        let vals: Vec<CString> = peer_info
            .iter()
            .map(|(_, v)| CString::new(v.as_str()))
            .collect::<std::result::Result<_, _>>()?;
        let key_ptrs: Vec<*const c_char> = keys.iter().map(|s| s.as_ptr()).collect();
        let val_ptrs: Vec<*const c_char> = vals.iter().map(|s| s.as_ptr()).collect();

        let mut msg: *mut c_char = ptr::null_mut();
        let rc = unsafe {
            ovpn_client_prepare(
                self.raw,
                profile.as_ptr(),
                username.as_ptr(),
                password.as_ptr(),
                key_ptrs.as_ptr(),
                val_ptrs.as_ptr(),
                key_ptrs.len() as c_int,
                &mut msg,
            )
        };
        check(rc, msg, "prepare")
    }

    pub fn handle(&self) -> Handle {
        Handle(self.raw)
    }

    pub fn stop(&self) {
        unsafe { ovpn_client_stop(self.raw) }
    }
}

impl Drop for Vpn {
    fn drop(&mut self) {
        unsafe { ovpn_client_free(self.raw) }
    }
}

pub fn run_connect(handle: Handle) -> Result<()> {
    let mut msg: *mut c_char = ptr::null_mut();
    let rc = unsafe { ovpn_client_connect(handle.0, &mut msg) };
    check(rc, msg, "connect")
}

pub fn platform() -> String {
    let p = unsafe { ovpn_platform() };
    if p.is_null() {
        return String::new();
    }
    let s = unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned();
    unsafe { ovpn_string_free(p) };
    s
}

fn check(rc: c_int, msg: *mut c_char, what: &str) -> Result<()> {
    if rc == 0 {
        if !msg.is_null() {
            unsafe { ovpn_string_free(msg) };
        }
        return Ok(());
    }
    let detail = if msg.is_null() {
        String::new()
    } else {
        let s = unsafe { CStr::from_ptr(msg) }
            .to_string_lossy()
            .into_owned();
        unsafe { ovpn_string_free(msg) };
        s
    };
    Err(anyhow!("OpenVPN3 {what} failed: {detail}"))
}
