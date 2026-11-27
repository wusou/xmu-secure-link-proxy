use std::collections::BTreeMap;
use std::net::IpAddr;

use anyhow::{Context, Result, anyhow, bail};
use ipnet::IpNet;
use serde_json::{Value, json};

use crate::{api::SecureLinkApi, crypto};

const NODE_NAME: &str = "XMU SecureLink";

/// Everything the in-process OpenVPN3 client needs: the profile text, the
/// credentials, and the SecureLink `UV_*` peer-info pairs.
#[derive(Debug, Clone)]
pub struct OvpnConfig {
    pub profile: String,
    pub username: String,
    pub password: String,
    pub peer_info: Vec<(String, String)>,
    pub remotes: Vec<(String, u16)>,
}

/// Generate an OpenVPN3 profile + peer-info for the in-process memory TUN.
pub fn generate_ovpn(api: &mut SecureLinkApi, vpn_config: &Value) -> Result<OvpnConfig> {
    let network_config = vpn_config
        .pointer("/content/networkConfig")
        .or_else(|| vpn_config.pointer("/content/NetworkConfig"))
        .context("networkConfig missing")?;
    let client_conf = network_config
        .get("clientConf")
        .or_else(|| network_config.get("ClientConf"))
        .and_then(Value::as_str)
        .context("networkConfig.clientConf missing")?;
    let decoded = urlencoding::decode(client_conf)?.into_owned();
    let mut lines = Vec::new();
    let mut in_cert = false;

    for line in decoded.split('\n') {
        let normalized = if !in_cert || line.contains("BEGIN") || line.contains("END") {
            line.replace('+', " ")
        } else {
            line.to_string()
        };
        let normalized_trimmed = normalized.trim();
        if matches!(normalized_trimmed, "auth-user-pass" | "auth-nocache") {
            continue;
        }
        if normalized_trimmed.starts_with("dev-node ") {
            continue;
        }
        if normalized_trimmed.starts_with("fragment ") || normalized_trimmed == "mssfix 0" {
            continue;
        }
        if normalized_trimmed.starts_with("enable-confusion-proto")
            || normalized_trimmed.starts_with("ignore-unknown-option enable-confusion-proto")
        {
            continue;
        }
        if normalized_trimmed.starts_with("<ca>") {
            in_cert = true;
        } else if normalized_trimmed.starts_with("</ca>") {
            in_cert = false;
        }
        lines.push(normalized);
    }

    let remotes = collect_remote_targets(network_config);
    if remotes.is_empty() {
        return Err(anyhow!("No VPN remotes found in networkConfig"));
    }
    for (host, port) in &remotes {
        lines.push(format!("remote {host} {port}"));
    }

    let access_token = api.access_token()?.to_string();
    let claims = crypto::decode_jwt_payload(&access_token)?;
    let username = claims
        .get("username")
        .and_then(Value::as_str)
        .context("JWT username missing")?
        .to_string();
    let user_id = json_scalar_to_string(claims.get("userId")).unwrap_or_default();
    let device_id = json_scalar_to_string(claims.get("deviceId")).unwrap_or_default();
    let password = crypto::build_management_password(&username);
    let sl_server_type = api.sl_server_type()?;
    let server_ip = remotes
        .iter()
        .find(|(host, _)| is_ipv4(host))
        .map(|(host, _)| host.as_str())
        .unwrap_or(&remotes[0].0);

    lines.push("auth-user-pass".to_string());
    lines.push("data-ciphers AES-128-GCM:AES-256-GCM:CHACHA20-POLY1305:AES-256-CBC".to_string());
    lines.push("ignore-unknown-option app ctrl".to_string());
    lines.push("push-peer-info".to_string());

    let peer_info = vec![
        ("UV_CODE".to_string(), access_token),
        ("UV_ENCPASS".to_string(), "1".to_string()),
        ("UV_AUTH_TYPE".to_string(), "2".to_string()),
        ("UV_SL_VERSION".to_string(), "3.8.1".to_string()),
        ("UV_VERSION".to_string(), "3.8.1".to_string()),
        ("UV_LOCALE".to_string(), "zh_CN".to_string()),
        ("UV_SYSTEM_NAME".to_string(), "V2luZG93cyAxMA==".to_string()),
        (
            "UV_SYSTEM_MODEL".to_string(),
            "V2luZG93cyAxMA==".to_string(),
        ),
        ("UV_SYSTEM_BITS".to_string(), "NjQ=".to_string()),
        ("UV_DEVICE_MODEL".to_string(), "eDg2XzY0".to_string()),
        ("UV_DEVICE_NAME".to_string(), "UEM=".to_string()),
        ("UV_USERID".to_string(), user_id),
        ("UV_DEVICEID".to_string(), device_id),
        ("UV_SL_SERVERTYPE".to_string(), sl_server_type),
        (
            "UV_EXTRA_PARAM_1".to_string(),
            crypto::b64_json(json!({"system": 0})),
        ),
        (
            "UV_EXTRA_PARAM_2".to_string(),
            crypto::b64_json(json!({"authType": 5})),
        ),
        ("UV_SERVER_IP".to_string(), server_ip.to_string()),
    ];

    Ok(OvpnConfig {
        profile: lines.join("\n"),
        username,
        password,
        peer_info,
        remotes,
    })
}

/// Generate a standalone Mihomo `type: openvpn` YAML profile (`export` command).
pub fn generate_mihomo_profile(
    api: &mut SecureLinkApi,
    vpn_config: &Value,
    domains: &[String],
    cidrs: &[IpNet],
    dns: &[IpAddr],
) -> Result<Value> {
    let network_config = vpn_config
        .pointer("/content/networkConfig")
        .or_else(|| vpn_config.pointer("/content/NetworkConfig"))
        .context("networkConfig missing")?;
    let client_conf = network_config
        .get("clientConf")
        .or_else(|| network_config.get("ClientConf"))
        .and_then(Value::as_str)
        .context("networkConfig.clientConf missing")?;
    let decoded = urlencoding::decode(client_conf)?;
    let settings = ClientSettings::parse(&decoded)?;

    let (server, port) =
        preferred_remote(network_config).context("No VPN remotes found in networkConfig")?;

    let access_token = api.access_token()?.to_owned();
    let claims = crypto::decode_jwt_payload(&access_token)?;
    let username = claims
        .get("username")
        .and_then(Value::as_str)
        .context("JWT username missing")?;
    let user_id = json_scalar_to_string(claims.get("userId")).unwrap_or_default();
    let device_id = json_scalar_to_string(claims.get("deviceId")).unwrap_or_default();
    let password = crypto::build_management_password(username);
    let sl_server_type = api.sl_server_type()?;
    let peer_info = json!({
        "UV_CODE": access_token,
        "UV_ENCPASS": "1",
        "UV_AUTH_TYPE": "2",
        "UV_SL_VERSION": "3.8.1",
        "UV_VERSION": "3.8.1",
        "UV_LOCALE": "zh_CN",
        "UV_SYSTEM_NAME": "V2luZG93cyAxMA==",
        "UV_SYSTEM_MODEL": "V2luZG93cyAxMA==",
        "UV_SYSTEM_BITS": "NjQ=",
        "UV_DEVICE_MODEL": "eDg2XzY0",
        "UV_DEVICE_NAME": "UEM=",
        "UV_USERID": user_id,
        "UV_DEVICEID": device_id,
        "UV_SL_SERVERTYPE": sl_server_type,
        "UV_EXTRA_PARAM_1": crypto::b64_json(json!({"system": 0})),
        "UV_EXTRA_PARAM_2": crypto::b64_json(json!({"authType": 5})),
        "UV_SERVER_IP": server,
    });

    let mut data_ciphers = vec![
        "AES-128-GCM",
        "AES-256-GCM",
        "CHACHA20-POLY1305",
        "AES-256-CBC",
    ];
    if let Some(cipher) = settings.options.get("cipher") {
        data_ciphers.retain(|value| *value != cipher);
        data_ciphers.insert(0, cipher);
    }
    let mut proxy = json!({
        "name": NODE_NAME,
        "type": "openvpn",
        "server": server,
        "port": port,
        "proto": settings.proto()?,
        "ca": settings.ca,
        "username": username,
        "password": password,
        "peer-info": peer_info,
        "remote-dns-resolve": true,
        "dns": dns,
        "data-ciphers": data_ciphers,
        "auth": "SHA1",
        "handshake-timeout": 15,
        "udp": true
    });
    for (key, value) in settings.options {
        proxy[key] = Value::String(value);
    }

    let mut rules: Vec<String> = domains
        .iter()
        .map(|domain| format!("DOMAIN,{domain},{NODE_NAME}"))
        .collect();
    rules.extend(cidrs.iter().map(|cidr| {
        let kind = if matches!(cidr, IpNet::V4(_)) {
            "IP-CIDR"
        } else {
            "IP-CIDR6"
        };
        format!("{kind},{},{NODE_NAME},no-resolve", cidr.trunc())
    }));
    rules.push("MATCH,DIRECT".into());

    Ok(json!({
        "mode": "rule",
        "proxies": [proxy],
        "rules": rules,
    }))
}

struct ClientSettings {
    proto: String,
    ca: String,
    options: BTreeMap<String, String>,
}

impl ClientSettings {
    fn parse(profile: &str) -> Result<Self> {
        let mut settings = Self {
            proto: "tcp".into(),
            ca: String::new(),
            options: BTreeMap::new(),
        };
        let mut section = None::<String>;

        for raw in profile.lines() {
            let line = raw.trim();
            let with_spaces = line.replace('+', " ");
            let normalized = with_spaces.trim();
            if let Some(name) = &section {
                if normalized
                    .strip_prefix("</")
                    .and_then(|tag| tag.strip_suffix('>'))
                    == Some(name)
                {
                    section = None;
                } else {
                    let data = if name == "ca" {
                        &mut settings.ca
                    } else {
                        settings.options.entry(name.clone()).or_default()
                    };
                    let is_delimiter = normalized.starts_with("-----BEGIN ")
                        || normalized.starts_with("-----END ");
                    data.push_str(if is_delimiter { normalized } else { line });
                    data.push('\n');
                }
                continue;
            }
            if matches!(
                normalized,
                "<ca>" | "<tls-auth>" | "<tls-crypt>" | "<tls-crypt-v2>"
            ) {
                section = Some(normalized[1..normalized.len() - 1].to_owned());
                continue;
            }

            let mut words = normalized.split_whitespace();
            match (words.next(), words.next()) {
                (Some("proto"), Some(proto)) => settings.proto = proto.into(),
                (Some(key @ ("cipher" | "auth" | "comp-lzo" | "key-direction")), Some(value)) => {
                    settings.options.insert(key.into(), value.into());
                }
                _ => {}
            }
        }

        if let Some(name) = section {
            bail!("Missing closing tag for <{name}> in the VPN configuration");
        }
        if !settings.ca.contains("-----BEGIN CERTIFICATE-----") {
            bail!("SecureLink VPN configuration is missing an inline CA certificate");
        }

        Ok(settings)
    }

    fn proto(&self) -> Result<&str> {
        match self.proto.as_str() {
            "tcp" | "tcp-client" | "tcp4" | "tcp4-client" | "tcp6" | "tcp6-client" => Ok("tcp"),
            "udp" | "udp4" | "udp6" => Ok("udp"),
            other => bail!("Unsupported transport in SecureLink VPN configuration: {other}"),
        }
    }
}

fn collect_remote_targets(network_config: &Value) -> Vec<(String, u16)> {
    let mut targets = Vec::new();
    for key in ["priorServers", "alternateServers"] {
        if let Some(items) = network_config.get(key).and_then(Value::as_array) {
            for item in items {
                let Some(host) = item
                    .get("ip")
                    .or_else(|| item.get("host"))
                    .and_then(Value::as_str)
                else {
                    continue;
                };
                add_target(&mut targets, host, item.get("ports"));
            }
        }
    }
    if let Some(appa) = network_config.get("appaAccConf")
        && let Some(host) = appa.get("host").and_then(Value::as_str)
    {
        add_target(&mut targets, host, appa.get("ports"));
    }
    targets
}

fn add_target(targets: &mut Vec<(String, u16)>, host: &str, ports: Option<&Value>) {
    if let Some(port_items) = ports.and_then(Value::as_array) {
        for port in port_items {
            if let Some(port) = port.as_u64().and_then(|v| u16::try_from(v).ok()) {
                push_unique(targets, host, port);
            }
        }
    } else {
        push_unique(targets, host, 10000);
    }
}

fn push_unique(targets: &mut Vec<(String, u16)>, host: &str, port: u16) {
    let entry = (host.to_string(), port);
    if !targets.contains(&entry) {
        targets.push(entry);
    }
}

fn preferred_remote(network_config: &Value) -> Option<(&str, u16)> {
    let prioritized = ["priorServers", "alternateServers"]
        .into_iter()
        .filter_map(|key| network_config.get(key).and_then(Value::as_array))
        .flatten();
    let fallback = network_config.get("appaAccConf");

    prioritized.chain(fallback).find_map(|entry| {
        let host = entry
            .get("ip")
            .or_else(|| entry.get("host"))?
            .as_str()?
            .trim();
        if host.is_empty() {
            return None;
        }
        let port = match entry.get("ports").and_then(Value::as_array) {
            Some(ports) => ports.iter().find_map(|port| {
                port.as_u64()
                    .and_then(|value| u16::try_from(value).ok())
                    .filter(|value| *value != 0)
            })?,
            None => 10000,
        };
        Some((host, port))
    })
}

fn is_ipv4(host: &str) -> bool {
    host.split('.').count() == 4 && host.split('.').all(|p| p.parse::<u8>().is_ok())
}

fn json_scalar_to_string(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::ClientSettings;

    #[test]
    fn parses_form_encoded_pem_delimiters_without_changing_base64() {
        let profile = "proto+tcp-client\r\n<ca>\r\n-----BEGIN+CERTIFICATE-----\r\nAB+C\r\n-----END+CERTIFICATE-----\r\n</ca>";
        let settings = ClientSettings::parse(profile).unwrap();
        assert_eq!(settings.proto().unwrap(), "tcp");
        assert_eq!(
            settings.ca,
            "-----BEGIN CERTIFICATE-----\nAB+C\n-----END CERTIFICATE-----\n"
        );
    }
}
