mod api;
mod config;
mod crypto;
mod netstack;
mod ovpn3;
mod proxy;
mod sparkle;
mod state;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Parser, Subcommand};
use ipnet::IpNet;

const DEFAULT_LISTEN: &str = "127.0.0.1:10808";
const DEFAULT_DNS_1: Ipv4Addr = Ipv4Addr::new(210, 34, 0, 18);
const DEFAULT_DNS_2: Ipv4Addr = Ipv4Addr::new(210, 34, 0, 14);

#[derive(Parser)]
#[command(
    name = "xmu_secure_link",
    version,
    about = "XMU SecureLink driverless OpenVPN3 local SOCKS5 bridge for Sparkle / Mihomo"
)]
struct Cli {
    /// Custom data directory for session, device_id, and Sparkle files
    /// (defaults to portable `<exe_dir>/data` if writable).
    #[arg(long, global = true, env = "XMU_SECURE_LINK_DATA_DIR")]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Start the driverless, admin-free OpenVPN3 local SOCKS5 proxy (default).
    Proxy(ProxyArgs),

    /// Export a standalone Mihomo `type: openvpn` YAML profile.
    Export(ExportArgs),

    /// Inspect local session, proxy port, and any legacy TAP route leftovers.
    Doctor {
        /// Local SOCKS5 listen address to check.
        #[arg(long, default_value = DEFAULT_LISTEN)]
        listen: SocketAddr,
    },

    /// Remove stale IPv4 routes left behind on disconnected legacy TAP/DCO adapters (Windows).
    Cleanup,

    /// Sign in via browser SSO and refresh the saved local session.
    Login,

    /// Remove the saved local SecureLink session.
    Logout,
}

#[derive(Args)]
struct ProxyArgs {
    /// Local address for the SOCKS5 proxy.
    #[arg(long, default_value = DEFAULT_LISTEN)]
    listen: SocketAddr,

    /// Campus DNS servers used inside the tunnel for domain resolution (repeatable).
    #[arg(long)]
    dns: Vec<Ipv4Addr>,

    /// Directory where Sparkle override/rules files are exported (defaults to app data dir).
    #[arg(long)]
    rules_dir: Option<PathBuf>,

    /// Force a fresh browser SSO login even if a cached session exists.
    #[arg(long)]
    login: bool,

    /// Skip the post-connect `ip.xmu.edu.cn` verification check.
    #[arg(long)]
    no_check: bool,

    /// Print verbose OpenVPN3 core logs.
    #[arg(short, long)]
    verbose: bool,
}

impl Default for ProxyArgs {
    fn default() -> Self {
        Self {
            listen: DEFAULT_LISTEN.parse().unwrap(),
            dns: Vec::new(),
            rules_dir: None,
            login: false,
            no_check: false,
            verbose: false,
        }
    }
}

#[derive(Args)]
struct ExportArgs {
    /// Send this exact domain through SecureLink (repeatable).
    #[arg(long, value_parser = parse_domain)]
    domain: Vec<String>,

    /// Send this IP prefix through SecureLink (repeatable).
    #[arg(long)]
    cidr: Vec<IpNet>,

    /// DNS server used inside the tunnel (repeatable).
    #[arg(long)]
    dns: Vec<IpAddr>,

    /// Path to write (defaults to securelink.yaml in the app data directory).
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Open browser SSO even if a cached session is available.
    #[arg(long)]
    login: bool,
}

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("\nError: {err:#}");
        pause_if_standalone_console();
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let cli = Cli::parse();
    let data_dir = state::resolve_data_dir(cli.data_dir.as_deref())?;
    match cli
        .command
        .unwrap_or_else(|| Command::Proxy(ProxyArgs::default()))
    {
        Command::Proxy(args) => run_proxy(args, &data_dir).await,
        Command::Export(args) => run_export(args, &data_dir).await,
        Command::Doctor { listen } => run_doctor(listen, &data_dir).await,
        Command::Cleanup => run_cleanup(),
        Command::Login => {
            let mut api = api::SecureLinkApi::new(&data_dir)?;
            api.login(true).await?;
            println!(
                "[session] Login succeeded and saved to {}",
                data_dir.display()
            );
            Ok(())
        }
        Command::Logout => {
            let mut api = api::SecureLinkApi::new(&data_dir)?;
            if api.logout()? {
                println!(
                    "[session] Saved session removed from {}.",
                    data_dir.display()
                );
            } else {
                println!(
                    "[session] No saved session found in {}.",
                    data_dir.display()
                );
            }
            Ok(())
        }
    }
}

async fn run_proxy(args: ProxyArgs, data_dir: &Path) -> Result<()> {
    println!("=======================================================");
    println!("  XMU SecureLink (Driverless Local SOCKS5 Bridge)");
    let platform = ovpn3::platform();
    if !platform.is_empty() {
        println!("  {platform}");
    }
    println!("  Mode: Userspace Memory TUN (no TAP driver, no UAC, no OS routes)");
    println!("  Data: {}", data_dir.display());
    println!("=======================================================");

    let dns_servers = if args.dns.is_empty() {
        vec![DEFAULT_DNS_1, DEFAULT_DNS_2]
    } else {
        args.dns
    };

    let rules_dir = args.rules_dir.unwrap_or_else(|| data_dir.to_path_buf());
    let mut api = api::SecureLinkApi::new(data_dir)?;
    let vpn_config = api.ensure_vpn_config(args.login).await?;
    let generated = config::generate_ovpn(&mut api, &vpn_config)?;

    println!(
        "[vpn] Remotes: {}",
        generated
            .remotes
            .iter()
            .map(|(h, p)| format!("{h}:{p}"))
            .collect::<Vec<_>>()
            .join(", ")
    );

    let (vpn, mut msg_rx, pkt_rx) = ovpn3::Vpn::new()?;
    vpn.prepare(
        &generated.profile,
        &generated.username,
        &generated.password,
        &generated.peer_info,
    )?;

    let handle = vpn.handle();
    let mut connect = tokio::task::spawn_blocking(move || ovpn3::run_connect(handle));

    println!("[vpn] Connecting... (press Ctrl+C to disconnect)");

    let mut pkt_rx_opt = Some(pkt_rx);
    let mut proxy_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut app_routes: Vec<String> = Vec::new();
    let mut stack_handle: Option<netstack::NetStackHandle> = None;
    let mut stopping = false;

    let outcome = loop {
        tokio::select! {
            res = &mut connect => break res,
            msg = msg_rx.recv() => match msg {
                Some(ovpn3::Msg::Log(line)) => {
                    for physical in line.split('\n') {
                        if let Some(cidr) = sparkle::parse_app_route(physical) {
                            app_routes.push(cidr);
                        }
                    }
                    if args.verbose {
                        println!("[ovpn] {line}");
                    }
                }
                Some(ovpn3::Msg::TunUp(tun_cfg)) => {
                    println!(
                        ">> Memory TUN up: {}/{} (gw {}, mtu {})",
                        tun_cfg.ipv4, tun_cfg.prefix_len, tun_cfg.gateway, tun_cfg.mtu
                    );
                    if let Some(rx) = pkt_rx_opt.take() {
                        let stack = netstack::spawn(
                            tun_cfg,
                            handle,
                            rx,
                            dns_servers.clone(),
                        );
                        let listen = args.listen;
                        let stack_for_proxy = stack.clone();
                        proxy_task = Some(tokio::spawn(async move {
                            if let Err(err) = proxy::serve_socks5(listen, stack_for_proxy).await {
                                eprintln!("[proxy] error: {err:#}");
                            }
                        }));
                        stack_handle = Some(stack);
                    }
                }
                Some(ovpn3::Msg::Event(ev)) => {
                    if args.verbose || ev.error || ev.fatal || matches!(ev.name.as_str(), "CONNECTED" | "DISCONNECTED" | "AUTH_FAILED") {
                        if ev.info.is_empty() {
                            println!("[event] {}", ev.name);
                        } else {
                            println!("[event] {} {}", ev.name, ev.info);
                        }
                    }
                    if ev.name == "CONNECTED" {
                        println!(">> VPN connected ({} app routes received)", app_routes.len());
                        match sparkle::export_sparkle_files(
                            &rules_dir,
                            args.listen,
                            &app_routes,
                            &generated.remotes,
                        ) {
                            Ok(exported) => {
                                println!(
                                    "[sparkle] Exported {} campus CIDRs:",
                                    exported.cidr_count
                                );
                                println!("  - Override JS : {}", exported.override_js.display());
                                println!("  - Rule Provider: {}", exported.rules_yaml.display());
                                println!("  - Standalone  : {}", exported.standalone_yaml.display());
                            }
                            Err(err) => {
                                eprintln!("[sparkle] Failed to export rules: {err:#}");
                            }
                        }
                        if !args.no_check
                            && let Some(stack) = stack_handle.clone()
                        {
                            tokio::spawn(async move {
                                match netstack::check_tunnel_http_ip(&stack).await {
                                    Ok(body) => {
                                        if let Some(ip) = extract_172_18_ip(&body) {
                                            println!(">> Tunnel verified via ip.xmu.edu.cn: {ip} (campus intranet OK)");
                                        } else {
                                            println!(">> Tunnel reached ip.xmu.edu.cn (HTTP response received)");
                                        }
                                    }
                                    Err(err) => {
                                        eprintln!("[check] ip.xmu.edu.cn probe failed: {err:#}");
                                    }
                                }
                            });
                        }
                    } else if ev.fatal && !stopping {
                        stopping = true;
                        vpn.stop();
                    }
                }
                None => break connect.await,
            },
            _ = tokio::signal::ctrl_c(), if !stopping => {
                println!("\n[vpn] Disconnecting...");
                stopping = true;
                vpn.stop();
            }
        }
    };

    if let Some(task) = proxy_task {
        task.abort();
    }

    match outcome {
        Ok(Ok(())) => {
            println!("[vpn] Disconnected cleanly (zero OS routes modified).");
            Ok(())
        }
        Ok(Err(err)) => Err(err),
        Err(join_err) => Err(anyhow!("VPN worker thread panicked: {join_err}")),
    }
}

async fn run_export(mut args: ExportArgs, data_dir: &Path) -> Result<()> {
    if args.domain.is_empty() && args.cidr.is_empty() {
        args.domain.push("ip.xmu.edu.cn".into());
    }
    if args.dns.is_empty() {
        args.dns
            .extend([IpAddr::V4(DEFAULT_DNS_1), IpAddr::V4(DEFAULT_DNS_2)]);
    }

    let output = args
        .output
        .unwrap_or_else(|| data_dir.join("securelink.yaml"));
    let output = std::path::absolute(output).context("could not resolve the output path")?;
    let extension = output.extension().and_then(|suffix| suffix.to_str());
    if !matches!(extension, Some("yaml" | "yml")) {
        bail!("The output file must have a .yaml or .yml extension");
    }

    let mut api = api::SecureLinkApi::new(data_dir)?;
    let vpn_config = api.ensure_vpn_config(args.login).await?;
    let profile = config::generate_mihomo_profile(
        &mut api,
        &vpn_config,
        &args.domain,
        &args.cidr,
        &args.dns,
    )?;
    write_profile(&output, &profile)?;
    println!("Mihomo profile: {}", output.display());
    Ok(())
}

async fn run_doctor(listen: SocketAddr, data_dir: &Path) -> Result<()> {
    let mut api = api::SecureLinkApi::new(data_dir)?;
    println!("=== xmu_secure_link doctor ===");
    println!("Data directory : {}", data_dir.display());
    println!("OpenVPN3 core  : {}", ovpn3::platform());
    println!("Session status : {}", api.session_summary());

    match tokio::net::TcpStream::connect(listen).await {
        Ok(_) => println!("SOCKS5 proxy   : RUNNING on {listen}"),
        Err(_) => println!("SOCKS5 proxy   : not listening on {listen}"),
    }

    for name in [
        "sparkle-override.js",
        "xmu-app-rules.yaml",
        "sparkle-local-proxy.yaml",
    ] {
        let path = data_dir.join(name);
        if path.exists() {
            println!("Sparkle file   : OK ({})", path.display());
        } else {
            println!("Sparkle file   : not generated yet ({name})");
        }
    }

    #[cfg(target_os = "windows")]
    {
        match count_stale_legacy_tap_routes() {
            Ok(0) => println!("Legacy TAP rts : 0 stale routes (clean)"),
            Ok(n) => println!(
                "Legacy TAP rts : {n} stale route(s) on disconnected TAP/DCO adapters -> run `xmu_secure_link cleanup`"
            ),
            Err(err) => println!("Legacy TAP rts : could not inspect ({err})"),
        }
    }

    Ok(())
}

fn run_cleanup() -> Result<()> {
    #[cfg(not(target_os = "windows"))]
    {
        println!("Legacy TAP route cleanup is only needed on Windows.");
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        let script = r#"
$adapters = @{}
foreach ($a in Get-NetAdapter -IncludeHidden) {
    if ($a.InterfaceDescription -match '^(TAP-Windows Adapter V9\b|OpenVPN Data Channel Offload\b|ovpn-dco\b)') {
        $adapters[[int]$a.ifIndex] = $a
    }
}
$stale = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore | Where-Object {
    $a = $adapters[[int]$_.InterfaceIndex]
    $null -ne $a -and $a.Status -eq 'Disconnected' -and $_.Protocol -eq 'NetMgmt' -and
    $_.NextHop -ne '0.0.0.0' -and $_.DestinationPrefix -notin @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1')
})
if ($stale.Count -eq 0) {
    Write-Output "No stale legacy TAP/DCO routes found."
    exit 0
}
$removed = 0
foreach ($r in $stale) {
    Remove-NetRoute -InputObject $r -Confirm:$false -ErrorAction Stop
    $removed++
}
Write-Output "Removed $removed stale legacy TAP/DCO route(s)."
"#;
        let output = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .output()
            .context("failed to invoke powershell.exe for route cleanup")?;
        print!("{}", String::from_utf8_lossy(&output.stdout));
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!(
                "Cleanup failed (note: removing Windows routes requires an elevated terminal): {}",
                stderr.trim()
            );
        }
        Ok(())
    }
}

#[cfg(target_os = "windows")]
fn count_stale_legacy_tap_routes() -> Result<usize> {
    let script = r#"
$adapters = @{}
foreach ($a in Get-NetAdapter -IncludeHidden) {
    if ($a.InterfaceDescription -match '^(TAP-Windows Adapter V9\b|OpenVPN Data Channel Offload\b|ovpn-dco\b)') {
        $adapters[[int]$a.ifIndex] = $a
    }
}
$stale = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore | Where-Object {
    $a = $adapters[[int]$_.InterfaceIndex]
    $null -ne $a -and $a.Status -eq 'Disconnected' -and $_.Protocol -eq 'NetMgmt' -and
    $_.NextHop -ne '0.0.0.0' -and $_.DestinationPrefix -notin @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1')
})
Write-Output $stale.Count
"#;
    let output = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()?;
    if !output.status.success() {
        bail!("powershell exited with {}", output.status);
    }
    let count: usize = String::from_utf8_lossy(&output.stdout).trim().parse()?;
    Ok(count)
}

fn extract_172_18_ip(text: &str) -> Option<String> {
    let idx = text.find("172.18.")?;
    let rest = &text[idx..];
    let end = rest
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(rest.len());
    let candidate = &rest[..end];
    candidate.parse::<Ipv4Addr>().ok().map(|ip| ip.to_string())
}

fn parse_domain(value: &str) -> Result<String, String> {
    let domain = value.trim_end_matches('.');
    let valid = domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if valid {
        Ok(domain.to_ascii_lowercase())
    } else {
        Err("expected a domain name without a scheme, path, or wildcard".into())
    }
}

fn write_profile(path: &Path, profile: &serde_json::Value) -> Result<()> {
    let parent = path.parent().context("output path must name a file")?;
    let mut file = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("could not create an output file in {}", parent.display()))?;
    serde_yaml_ng::to_writer(file.as_file_mut(), profile)?;
    file.persist(path)
        .map_err(|err| err.error)
        .with_context(|| format!("could not write {}", path.display()))?;
    Ok(())
}

/// If launched by double-clicking on Windows (no parent shell keeping the
/// console open), wait for Enter before exiting on error so the user can read it.
fn pause_if_standalone_console() {
    #[cfg(target_os = "windows")]
    {
        if std::env::var_os("WT_SESSION").is_none()
            && std::env::var_os("TERM").is_none()
            && std::env::var_os("PSModulePath").is_none()
        {
            eprint!("Press Enter to exit...");
            let mut line = String::new();
            let _ = std::io::stdin().read_line(&mut line);
        }
    }
}
