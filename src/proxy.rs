//! Local SOCKS5 proxy server (`CONNECT` over IPv4 and domain names with
//! in-tunnel campus DNS resolution) forwarding traffic into [`NetStackHandle`].

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::netstack::NetStackHandle;

pub async fn serve_socks5(listen: SocketAddr, stack: NetStackHandle) -> Result<()> {
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("could not bind local SOCKS5 proxy on {listen}"))?;
    println!(">> Local SOCKS5 proxy listening on socks5h://{listen}");

    loop {
        let (stream, _peer) = listener.accept().await?;
        let stack = stack.clone();
        tokio::spawn(async move {
            let _ = handle_client(stream, stack).await;
        });
    }
}

async fn handle_client(mut client: TcpStream, stack: NetStackHandle) -> Result<()> {
    client.set_nodelay(true).ok();

    // 1. Greeting: VER, NMETHODS, METHODS...
    let mut header = [0u8; 2];
    client.read_exact(&mut header).await?;
    if header[0] != 0x05 {
        bail!("unsupported SOCKS version {}", header[0]);
    }
    let nmethods = header[1] as usize;
    let mut methods = vec![0u8; nmethods];
    client.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        client.write_all(&[0x05, 0xFF]).await?;
        bail!("client does not support no-auth SOCKS5");
    }
    client.write_all(&[0x05, 0x00]).await?;

    // 2. Request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT
    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 0x05 {
        bail!("invalid SOCKS5 request version");
    }
    if req[1] != 0x01 {
        // Only CONNECT is supported.
        send_reply(&mut client, 0x07).await?;
        bail!("unsupported SOCKS5 command {}", req[1]);
    }

    let target_ip = match req[3] {
        0x01 => {
            let mut octets = [0u8; 4];
            client.read_exact(&mut octets).await?;
            Ipv4Addr::from(octets)
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            client.read_exact(&mut len_buf).await?;
            let mut host_buf = vec![0u8; len_buf[0] as usize];
            client.read_exact(&mut host_buf).await?;
            let host = String::from_utf8(host_buf).context("non-UTF8 domain name")?;
            match stack.resolve_ipv4(host).await {
                Ok(ip) => ip,
                Err(err) => {
                    let _ = send_reply(&mut client, 0x04).await;
                    return Err(err);
                }
            }
        }
        0x04 => {
            // IPv6 is not routed through the IPv4 SecureLink tunnel.
            let mut skip = [0u8; 18];
            let _ = client.read_exact(&mut skip).await;
            send_reply(&mut client, 0x08).await?;
            bail!("IPv6 target is not supported over IPv4 SecureLink tunnel");
        }
        other => {
            send_reply(&mut client, 0x08).await?;
            bail!("unsupported SOCKS5 address type {other}");
        }
    };

    let mut port_buf = [0u8; 2];
    client.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);

    // 3. Establish TCP connection inside the VPN tunnel.
    let tunnel = match stack.connect_tcp(SocketAddrV4::new(target_ip, port)).await {
        Ok(stream) => stream,
        Err(err) => {
            let _ = send_reply(&mut client, 0x05).await;
            return Err(err);
        }
    };

    send_reply(&mut client, 0x00).await?;

    // 4. Bidirectional relay between local TCP socket and smoltcp tunnel stream.
    let (mut local_rd, mut local_wr) = client.into_split();
    let (mut tunnel_rx, tunnel_tx, wakeup) = tunnel.into_split();

    let c2t = tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = match local_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            if tunnel_tx.send(buf[..n].to_vec()).await.is_err() {
                break;
            }
            wakeup.notify_one();
        }
        drop(tunnel_tx);
        wakeup.notify_one();
    });

    let t2c = tokio::spawn(async move {
        while let Some(chunk) = tunnel_rx.recv().await {
            if local_wr.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = local_wr.shutdown().await;
    });

    let _ = tokio::join!(c2t, t2c);
    Ok(())
}

async fn send_reply(client: &mut TcpStream, rep: u8) -> Result<()> {
    let reply = [0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    client.write_all(&reply).await?;
    Ok(())
}
