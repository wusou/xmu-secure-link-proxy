//! Userspace IPv4 TCP/IP + DNS stack built on `smoltcp`, bridged directly to
//! the OpenVPN3 memory TUN callbacks. Runs with zero kernel drivers, zero
//! administrator privileges, and zero OS routing table edits.

use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant as StdInstant};

use anyhow::{Context, Result, anyhow, bail};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{dns, tcp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{DnsQueryType, HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use tokio::sync::{Notify, mpsc, oneshot};

use crate::ovpn3::{self, TunConfig};

const TCP_RX_BUF: usize = 64 * 1024;
const TCP_TX_BUF: usize = 64 * 1024;
const MAX_DNS_QUERIES: usize = 32;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DNS_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Clone)]
pub struct NetStackHandle {
    cmd_tx: mpsc::UnboundedSender<StackCmd>,
    wakeup: Arc<Notify>,
}

impl NetStackHandle {
    pub async fn resolve_ipv4(&self, host: String) -> Result<Ipv4Addr> {
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            return Ok(ip);
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(StackCmd::Resolve {
                host: host.clone(),
                reply: reply_tx,
            })
            .map_err(|_| anyhow!("VPN userspace stack is not running"))?;
        self.wakeup.notify_one();
        tokio::time::timeout(DNS_TIMEOUT, reply_rx)
            .await
            .with_context(|| format!("DNS lookup timed out for {host}"))?
            .map_err(|_| anyhow!("VPN userspace stack closed during DNS lookup"))?
    }

    pub async fn connect_tcp(&self, remote: SocketAddrV4) -> Result<TunnelTcpStream> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(StackCmd::ConnectTcp {
                remote,
                reply: reply_tx,
            })
            .map_err(|_| anyhow!("VPN userspace stack is not running"))?;
        self.wakeup.notify_one();
        tokio::time::timeout(CONNECT_TIMEOUT, reply_rx)
            .await
            .with_context(|| format!("TCP connect timed out to {remote}"))?
            .map_err(|_| anyhow!("VPN userspace stack closed during TCP connect"))?
    }
}

pub struct TunnelTcpStream {
    pub rx: mpsc::Receiver<Vec<u8>>,
    pub tx: mpsc::Sender<Vec<u8>>,
    wakeup: Arc<Notify>,
}

impl TunnelTcpStream {
    pub fn into_split(self) -> (mpsc::Receiver<Vec<u8>>, mpsc::Sender<Vec<u8>>, Arc<Notify>) {
        (self.rx, self.tx, self.wakeup)
    }

    pub async fn send_chunk(&self, data: Vec<u8>) -> Result<()> {
        self.tx
            .send(data)
            .await
            .map_err(|_| anyhow!("tunnel TCP stream closed"))?;
        self.wakeup.notify_one();
        Ok(())
    }
}

enum StackCmd {
    Resolve {
        host: String,
        reply: oneshot::Sender<Result<Ipv4Addr>>,
    },
    ConnectTcp {
        remote: SocketAddrV4,
        reply: oneshot::Sender<Result<TunnelTcpStream>>,
    },
}

struct PendingDns {
    handle: dns::QueryHandle,
    host: String,
    started: StdInstant,
    reply: oneshot::Sender<Result<Ipv4Addr>>,
}

struct TcpSession {
    remote: SocketAddrV4,
    started: StdInstant,
    connect_reply: Option<oneshot::Sender<Result<TunnelTcpStream>>>,
    from_client_rx: mpsc::Receiver<Vec<u8>>,
    to_client_tx: mpsc::Sender<Vec<u8>>,
    pending_tx: VecDeque<u8>,
    client_eof: bool,
    remote_eof: bool,
}

struct MemoryTunDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_handle: ovpn3::Handle,
}

impl MemoryTunDevice {
    fn new(mtu: usize, tx_handle: ovpn3::Handle) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::new(),
            tx_handle,
        }
    }
}

struct MemoryRxToken(Vec<u8>);

impl RxToken for MemoryRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&mut self.0)
    }
}

struct MemoryTxToken {
    tx_handle: ovpn3::Handle,
}

impl TxToken for MemoryTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        let _ = self.tx_handle.send_packet(&buf);
        result
    }
}

impl Device for MemoryTunDevice {
    type RxToken<'a> = MemoryRxToken;
    type TxToken<'a> = MemoryTxToken;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((
            MemoryRxToken(pkt),
            MemoryTxToken {
                tx_handle: self.tx_handle,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(MemoryTxToken {
            tx_handle: self.tx_handle,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

/// Spawn the userspace `smoltcp` stack task. It takes ownership of `pkt_rx`
/// (decrypted IP packets arriving from OpenVPN3) and returns a cloneable
/// [`NetStackHandle`] for the SOCKS5 proxy and health checks.
pub fn spawn(
    tun_cfg: TunConfig,
    vpn_handle: ovpn3::Handle,
    mut pkt_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    dns_servers: Vec<Ipv4Addr>,
) -> NetStackHandle {
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
    let wakeup = Arc::new(Notify::new());
    let wakeup_loop = wakeup.clone();

    tokio::spawn(async move {
        let start = StdInstant::now();
        let now_smol = |origin: StdInstant| -> SmolInstant {
            let elapsed = origin.elapsed();
            SmolInstant::from_millis(elapsed.as_millis() as i64)
        };

        let mut device = MemoryTunDevice::new(tun_cfg.mtu, vpn_handle);
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ip),
            &mut device,
            now_smol(start),
        );
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::from(tun_cfg.ipv4)),
                tun_cfg.prefix_len,
            ));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::from(tun_cfg.gateway));

        let mut sockets = SocketSet::new(vec![]);
        let dns_addrs: Vec<IpAddress> = dns_servers
            .into_iter()
            .map(|ip| IpAddress::Ipv4(Ipv4Address::from(ip)))
            .collect();
        let dns_queries: Vec<Option<dns::DnsQuery>> = (0..MAX_DNS_QUERIES).map(|_| None).collect();
        let dns_socket = dns::Socket::new(&dns_addrs, dns_queries);
        let dns_handle = sockets.add(dns_socket);

        let mut pending_dns: Vec<PendingDns> = Vec::new();
        let mut sessions: HashMap<SocketHandle, TcpSession> = HashMap::new();
        let mut next_port: u16 = 40_000;

        loop {
            // Drain all queued incoming VPN packets.
            while let Ok(pkt) = pkt_rx.try_recv() {
                if !pkt.is_empty() && (pkt[0] >> 4) == 4 {
                    device.rx_queue.push_back(pkt);
                }
            }

            // Drain all pending control commands.
            while let Ok(cmd) = cmd_rx.try_recv() {
                match cmd {
                    StackCmd::Resolve { host, reply } => {
                        let sock = sockets.get_mut::<dns::Socket>(dns_handle);
                        match sock.start_query(iface.context(), &host, DnsQueryType::A) {
                            Ok(qh) => {
                                pending_dns.push(PendingDns {
                                    handle: qh,
                                    host,
                                    started: StdInstant::now(),
                                    reply,
                                });
                            }
                            Err(err) => {
                                let _ = reply.send(Err(anyhow!("DNS query start failed: {err:?}")));
                            }
                        }
                    }
                    StackCmd::ConnectTcp { remote, reply } => {
                        let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_RX_BUF]);
                        let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_TX_BUF]);
                        let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                        sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
                        sock.set_timeout(Some(smoltcp::time::Duration::from_secs(60)));

                        let local_port = next_port;
                        next_port = if next_port >= 64_999 {
                            40_000
                        } else {
                            next_port + 1
                        };
                        let remote_ep = (
                            IpAddress::Ipv4(Ipv4Address::from(*remote.ip())),
                            remote.port(),
                        );
                        match sock.connect(iface.context(), remote_ep, local_port) {
                            Ok(()) => {
                                let handle = sockets.add(sock);
                                let (to_client_tx, _) = mpsc::channel(1);
                                let (_, from_client_rx) = mpsc::channel(1);
                                sessions.insert(
                                    handle,
                                    TcpSession {
                                        remote,
                                        started: StdInstant::now(),
                                        connect_reply: Some(reply),
                                        from_client_rx,
                                        to_client_tx,
                                        pending_tx: VecDeque::new(),
                                        client_eof: false,
                                        remote_eof: false,
                                    },
                                );
                            }
                            Err(err) => {
                                let _ = reply.send(Err(anyhow!("TCP connect failed: {err:?}")));
                            }
                        }
                    }
                }
            }

            // Poll smoltcp until quiescent.
            let timestamp = now_smol(start);
            iface.poll(timestamp, &mut device, &mut sockets);

            // Process DNS query results.
            if !pending_dns.is_empty() {
                let dns_sock = sockets.get_mut::<dns::Socket>(dns_handle);
                let mut i = 0;
                while i < pending_dns.len() {
                    let expired = pending_dns[i].started.elapsed() > DNS_TIMEOUT;
                    match dns_sock.get_query_result(pending_dns[i].handle) {
                        Ok(addrs) => {
                            let item = pending_dns.swap_remove(i);
                            let v4 = addrs.iter().find_map(|a| match a {
                                IpAddress::Ipv4(ip) => Some(Ipv4Addr::from(*ip)),
                            });
                            match v4 {
                                Some(ip) => {
                                    let _ = item.reply.send(Ok(ip));
                                }
                                None => {
                                    let _ = item.reply.send(Err(anyhow!(
                                        "DNS returned no IPv4 address for {}",
                                        item.host
                                    )));
                                }
                            }
                        }
                        Err(dns::GetQueryResultError::Pending) if !expired => {
                            i += 1;
                        }
                        Err(err) => {
                            let item = pending_dns.swap_remove(i);
                            let _ = item
                                .reply
                                .send(Err(anyhow!("DNS lookup failed for {}: {err:?}", item.host)));
                        }
                    }
                }
            }

            // Pump all active TCP sessions.
            let mut to_remove = Vec::new();
            for (&handle, session) in sessions.iter_mut() {
                let sock = sockets.get_mut::<tcp::Socket>(handle);
                let state = sock.state();

                // 1. Resolve pending connect handshake.
                if session.connect_reply.is_some() {
                    if state == tcp::State::Established || sock.may_send() {
                        let (to_client_tx, to_client_rx) = mpsc::channel(64);
                        let (from_client_tx, from_client_rx) = mpsc::channel(64);
                        session.to_client_tx = to_client_tx;
                        session.from_client_rx = from_client_rx;
                        let stream = TunnelTcpStream {
                            rx: to_client_rx,
                            tx: from_client_tx,
                            wakeup: wakeup_loop.clone(),
                        };
                        if let Some(reply) = session.connect_reply.take() {
                            if reply.send(Ok(stream)).is_err() {
                                sock.abort();
                                to_remove.push(handle);
                                continue;
                            }
                        }
                    } else if state == tcp::State::Closed
                        || session.started.elapsed() > CONNECT_TIMEOUT
                    {
                        if let Some(reply) = session.connect_reply.take() {
                            let _ = reply.send(Err(anyhow!(
                                "TCP connection to {} failed (state: {state:?})",
                                session.remote
                            )));
                        }
                        sock.abort();
                        to_remove.push(handle);
                        continue;
                    } else {
                        continue;
                    }
                }

                // 2. Read from tunnel TCP socket -> forward to local SOCKS5 client.
                while sock.can_recv() && session.to_client_tx.capacity() > 0 {
                    let mut chunk = Vec::new();
                    let _ = sock.recv(|data| {
                        let take = data.len().min(16 * 1024);
                        chunk.extend_from_slice(&data[..take]);
                        (take, ())
                    });
                    if chunk.is_empty() {
                        break;
                    }
                    if session.to_client_tx.try_send(chunk).is_err() {
                        // Local client dropped.
                        sock.abort();
                        to_remove.push(handle);
                        break;
                    }
                }

                if to_remove.last() == Some(&handle) {
                    continue;
                }

                // Detect remote half-close.
                if !session.remote_eof
                    && matches!(
                        state,
                        tcp::State::CloseWait
                            | tcp::State::LastAck
                            | tcp::State::Closing
                            | tcp::State::TimeWait
                            | tcp::State::Closed
                    )
                    && !sock.can_recv()
                {
                    session.remote_eof = true;
                    // Drop sender by replacing with a closed dummy channel so client sees EOF.
                    let (closed_tx, _) = mpsc::channel(1);
                    session.to_client_tx = closed_tx;
                }

                // 3. Read from local SOCKS5 client -> send into tunnel TCP socket.
                while session.pending_tx.len() < TCP_TX_BUF && !session.client_eof {
                    match session.from_client_rx.try_recv() {
                        Ok(bytes) => session.pending_tx.extend(bytes),
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            session.client_eof = true;
                            break;
                        }
                    }
                }

                while !session.pending_tx.is_empty() && sock.can_send() {
                    let (front, _) = session.pending_tx.as_slices();
                    if front.is_empty() {
                        break;
                    }
                    match sock.send_slice(front) {
                        Ok(0) => break,
                        Ok(n) => {
                            session.pending_tx.drain(..n);
                        }
                        Err(_) => {
                            sock.abort();
                            break;
                        }
                    }
                }

                if session.client_eof && session.pending_tx.is_empty() && sock.may_send() {
                    sock.close();
                }

                if sock.state() == tcp::State::Closed {
                    to_remove.push(handle);
                }
            }

            for handle in to_remove {
                sessions.remove(&handle);
                sockets.remove(handle);
            }

            // Re-poll once more so any newly queued TCP/DNS frames are emitted immediately.
            let timestamp = now_smol(start);
            iface.poll(timestamp, &mut device, &mut sockets);

            // Sleep until the next VPN packet, command, local write, or smoltcp timer.
            let delay = iface
                .poll_delay(timestamp, &sockets)
                .map(|d| Duration::from_millis(d.total_millis().max(1)))
                .unwrap_or(Duration::from_millis(50))
                .min(Duration::from_millis(50));

            tokio::select! {
                maybe_pkt = pkt_rx.recv() => {
                    match maybe_pkt {
                        Some(pkt) => {
                            if !pkt.is_empty() && (pkt[0] >> 4) == 4 {
                                device.rx_queue.push_back(pkt);
                            }
                        }
                        None => break,
                    }
                }
                maybe_cmd = cmd_rx.recv() => {
                    match maybe_cmd {
                        Some(cmd) => {
                            // Re-queue onto the channel? Handle directly by pushing back isn't possible,
                            // so handle inline on next turn via a tiny helper:
                            handle_cmd_inline(
                                cmd,
                                &mut iface,
                                &mut sockets,
                                dns_handle,
                                &mut pending_dns,
                                &mut sessions,
                                &mut next_port,
                            );
                        }
                        None => break,
                    }
                }
                _ = wakeup_loop.notified() => {}
                _ = tokio::time::sleep(delay) => {}
            }
        }
    });

    NetStackHandle { cmd_tx, wakeup }
}

fn handle_cmd_inline(
    cmd: StackCmd,
    iface: &mut Interface,
    sockets: &mut SocketSet<'_>,
    dns_handle: SocketHandle,
    pending_dns: &mut Vec<PendingDns>,
    sessions: &mut HashMap<SocketHandle, TcpSession>,
    next_port: &mut u16,
) {
    match cmd {
        StackCmd::Resolve { host, reply } => {
            let sock = sockets.get_mut::<dns::Socket>(dns_handle);
            match sock.start_query(iface.context(), &host, DnsQueryType::A) {
                Ok(qh) => {
                    pending_dns.push(PendingDns {
                        handle: qh,
                        host,
                        started: StdInstant::now(),
                        reply,
                    });
                }
                Err(err) => {
                    let _ = reply.send(Err(anyhow!("DNS query start failed: {err:?}")));
                }
            }
        }
        StackCmd::ConnectTcp { remote, reply } => {
            let rx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_RX_BUF]);
            let tx_buf = tcp::SocketBuffer::new(vec![0u8; TCP_TX_BUF]);
            let mut sock = tcp::Socket::new(rx_buf, tx_buf);
            sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
            sock.set_timeout(Some(smoltcp::time::Duration::from_secs(60)));

            let local_port = *next_port;
            *next_port = if *next_port >= 64_999 {
                40_000
            } else {
                *next_port + 1
            };
            let remote_ep = (
                IpAddress::Ipv4(Ipv4Address::from(*remote.ip())),
                remote.port(),
            );
            match sock.connect(iface.context(), remote_ep, local_port) {
                Ok(()) => {
                    let handle = sockets.add(sock);
                    let (to_client_tx, _) = mpsc::channel(1);
                    let (_, from_client_rx) = mpsc::channel(1);
                    sessions.insert(
                        handle,
                        TcpSession {
                            remote,
                            started: StdInstant::now(),
                            connect_reply: Some(reply),
                            from_client_rx,
                            to_client_tx,
                            pending_tx: VecDeque::new(),
                            client_eof: false,
                            remote_eof: false,
                        },
                    );
                }
                Err(err) => {
                    let _ = reply.send(Err(anyhow!("TCP connect failed: {err:?}")));
                }
            }
        }
    }
}

/// Perform a minimal HTTP GET inside the VPN tunnel to verify end-to-end
/// connectivity against `ip4.xmu.edu.cn/ip/checkip.js`.
pub async fn check_tunnel_http_ip(stack: &NetStackHandle) -> Result<String> {
    let ip = stack.resolve_ipv4("ip4.xmu.edu.cn".to_string()).await?;
    let mut stream = stack.connect_tcp(SocketAddrV4::new(ip, 80)).await?;
    let req = b"GET /ip/checkip.js HTTP/1.1\r\nHost: ip4.xmu.edu.cn\r\nUser-Agent: xmu_secure_link/0.2\r\nConnection: close\r\n\r\n";
    stream.send_chunk(req.to_vec()).await?;
    let mut response = Vec::new();
    while let Some(chunk) = stream.rx.recv().await {
        response.extend_from_slice(&chunk);
        if response.len() >= 16 * 1024 {
            break;
        }
    }
    let text = String::from_utf8_lossy(&response).into_owned();
    if text.is_empty() {
        bail!("empty HTTP response from ip4.xmu.edu.cn");
    }
    Ok(text)
}
