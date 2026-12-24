use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::time::Duration;
use url::Url;

use crate::model::{new_uid, ServerNode};
use crate::win_api::DeviceIdentity;

#[derive(Debug, Clone)]
pub struct SubscriptionFetchResult {
    pub title: Option<String>,
    pub upload_bytes: Option<u64>,
    pub download_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    pub expire_timestamp: Option<i64>,
    pub update_interval_hours: Option<u32>,
    pub hwid_warning: Option<String>,
    pub nodes: Vec<ServerNode>,
}

pub fn decode_base64_flexible(input: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        return Err("Пустая строка Base64".to_string());
    }
    let unpadded = cleaned.trim_end_matches('=');
    STANDARD_NO_PAD
        .decode(unpadded)
        .or_else(|_| URL_SAFE_NO_PAD.decode(unpadded))
        .or_else(|_| STANDARD.decode(&cleaned))
        .or_else(|_| URL_SAFE.decode(&cleaned))
        .map_err(|e| format!("Ошибка декодирования Base64: {}", e))
}

fn decode_fragment(raw: Option<&str>, fallback: &str) -> String {
    match raw {
        Some(f) if !f.is_empty() => {
            let decoded = percent_decode_raw(f);
            let trimmed = decoded.trim();
            if trimmed.is_empty() {
                fallback.to_string()
            } else {
                trimmed.to_string()
            }
        }
        _ => fallback.to_string(),
    }
}

fn extract_userinfo(u: &Url) -> String {
    let user = percent_decode_raw(u.username());
    match u.password() {
        Some(pw) => format!("{}:{}", user, percent_decode_raw(pw)),
        None => user,
    }
}

fn percent_decode_raw(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn query_map(u: &Url) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for (k, v) in u.query_pairs() {
        map.insert(k.to_lowercase(), v.into_owned());
    }
    map
}

fn build_tls_object(params: &HashMap<String, String>, host: &str, default_tls: bool) -> (Option<Value>, String) {
    let sec = params
        .get("security")
        .map(|s| s.to_lowercase())
        .unwrap_or_else(|| if default_tls { "tls".to_string() } else { String::new() });

    if sec.is_empty() || sec == "none" {
        return (None, String::new());
    }

    let sni = params
        .get("sni")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| host.to_string());

    let insecure = params
        .get("allowinsecure")
        .or_else(|| params.get("insecure"))
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let mut tls = Map::new();
    tls.insert("enabled".into(), Value::Bool(true));
    if !sni.is_empty() {
        tls.insert("server_name".into(), Value::String(sni));
    }
    if insecure {
        tls.insert("insecure".into(), Value::Bool(true));
    }

    if let Some(alpn) = params.get("alpn").filter(|s| !s.is_empty()) {
        let arr: Vec<Value> = alpn
            .split(',')
            .map(|x| Value::String(x.trim().to_string()))
            .filter(|v| v.as_str().map(|s| !s.is_empty()).unwrap_or(false))
            .collect();
        if !arr.is_empty() {
            tls.insert("alpn".into(), Value::Array(arr));
        }
    }

    let fp = params
        .get("fp")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| "chrome".to_string());

    if sec == "reality" {
        let pbk = params.get("pbk").cloned().unwrap_or_default();
        let sid = params.get("sid").cloned().unwrap_or_default();
        tls.insert(
            "utls".into(),
            json!({
                "enabled": true,
                "fingerprint": fp
            }),
        );
        tls.insert(
            "reality".into(),
            json!({
                "enabled": true,
                "public_key": pbk,
                "short_id": sid
            }),
        );
        return (Some(Value::Object(tls)), "REALITY".to_string());
    }

    if let Some(fp_val) = params.get("fp").filter(|s| !s.is_empty()) {
        tls.insert(
            "utls".into(),
            json!({
                "enabled": true,
                "fingerprint": fp_val
            }),
        );
    }

    (Some(Value::Object(tls)), "TLS".to_string())
}

fn build_transport_object(params: &HashMap<String, String>) -> (Option<Value>, String) {
    let net = params
        .get("type")
        .map(|s| s.to_lowercase())
        .unwrap_or_else(|| "tcp".to_string());

    match net.as_str() {
        "ws" => {
            let path = params
                .get("path")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| "/".to_string());
            let mut tr = Map::new();
            tr.insert("type".into(), Value::String("ws".into()));
            tr.insert("path".into(), Value::String(path));
            if let Some(host) = params.get("host").filter(|s| !s.is_empty()) {
                tr.insert("headers".into(), json!({ "Host": host }));
            }
            (Some(Value::Object(tr)), "WS".to_string())
        }
        "grpc" => {
            let service_name = params
                .get("servicename")
                .or_else(|| params.get("path"))
                .cloned()
                .unwrap_or_default();
            (
                Some(json!({
                    "type": "grpc",
                    "service_name": service_name
                })),
                "gRPC".to_string(),
            )
        }
        "httpupgrade" => {
            let path = params
                .get("path")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| "/".to_string());
            let mut tr = Map::new();
            tr.insert("type".into(), Value::String("httpupgrade".into()));
            tr.insert("path".into(), Value::String(path));
            if let Some(host) = params.get("host").filter(|s| !s.is_empty()) {
                tr.insert("host".into(), Value::String(host.clone()));
            }
            (Some(Value::Object(tr)), "HTTPUpgrade".to_string())
        }
        "http" | "h2" => {
            let path = params
                .get("path")
                .filter(|s| !s.is_empty())
                .cloned()
                .unwrap_or_else(|| "/".to_string());
            let mut tr = Map::new();
            tr.insert("type".into(), Value::String("http".into()));
            tr.insert("path".into(), Value::String(path));
            if let Some(host) = params.get("host").filter(|s| !s.is_empty()) {
                let hosts: Vec<Value> = host
                    .split(',')
                    .map(|x| Value::String(x.trim().to_string()))
                    .collect();
                tr.insert("host".into(), Value::Array(hosts));
            }
            (Some(Value::Object(tr)), "HTTP".to_string())
        }
        _ => (None, "TCP".to_string()),
    }
}

fn clean_host(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string()
}

fn strip_scheme_ci<'a>(s: &'a str, scheme: &str) -> Option<&'a str> {
    if s.len() >= scheme.len()
        && s.is_char_boundary(scheme.len())
        && s[..scheme.len()].eq_ignore_ascii_case(scheme)
    {
        Some(&s[scheme.len()..])
    } else {
        None
    }
}

pub fn parse_uri(uri: &str, subscription_id: Option<String>) -> Result<ServerNode, String> {
    let trimmed = uri.trim_start_matches('\u{FEFF}').trim();
    if trimmed.is_empty() {
        return Err("Пустая ссылка".to_string());
    }
    let lower = trimmed.to_lowercase();
    if lower.starts_with("vless://") {
        parse_vless(trimmed, subscription_id)
    } else if lower.starts_with("vmess://") {
        parse_vmess(trimmed, subscription_id)
    } else if lower.starts_with("trojan://") {
        parse_trojan(trimmed, subscription_id)
    } else if lower.starts_with("ss://") {
        parse_ss(trimmed, subscription_id)
    } else if lower.starts_with("hysteria2://") || lower.starts_with("hy2://") {
        parse_hy2(trimmed, subscription_id)
    } else if lower.starts_with("tuic://") {
        parse_tuic(trimmed, subscription_id)
    } else {
        Err("Неподдерживаемый протокол ссылки".to_string())
    }
}

fn parse_vless(uri: &str, subscription_id: Option<String>) -> Result<ServerNode, String> {
    let u = Url::parse(uri).map_err(|e| format!("Неверный VLESS URI: {}", e))?;
    let host = clean_host(
        u.host_str()
            .ok_or_else(|| "Отсутствует хост в VLESS URI".to_string())?,
    );
    let port = u.port().unwrap_or(443);
    let uuid = percent_decode_raw(u.username());
    if uuid.is_empty() {
        return Err("Отсутствует UUID в VLESS URI".to_string());
    }

    let params = query_map(&u);
    let name = decode_fragment(u.fragment(), &format!("{}:{}", host, port));

    let mut out = Map::new();
    out.insert("type".into(), Value::String("vless".into()));
    out.insert("tag".into(), Value::String("proxy".into()));
    out.insert("server".into(), Value::String(host.clone()));
    out.insert("server_port".into(), Value::Number(port.into()));
    out.insert("uuid".into(), Value::String(uuid));

    if let Some(flow) = params.get("flow").filter(|s| !s.is_empty()) {
        let lower_flow = flow.to_lowercase();
        if lower_flow == "xtls-rprx-vision-udp443" {
            // sing-box 1.14 supports only "xtls-rprx-vision", rejecting the Xray "-udp443" suffix
            out.insert("flow".into(), Value::String("xtls-rprx-vision".into()));
        } else if lower_flow != "none" {
            out.insert("flow".into(), Value::String(flow.clone()));
        }
    }
    if let Some(pe) = params.get("packetencoding").filter(|s| !s.is_empty()) {
        out.insert("packet_encoding".into(), Value::String(pe.clone()));
    } else {
        out.insert("packet_encoding".into(), Value::String("xudp".into()));
    }

    let (tls_opt, security) = build_tls_object(&params, &host, false);
    if let Some(tls) = tls_opt {
        out.insert("tls".into(), tls);
    }

    let (tr_opt, transport) = build_transport_object(&params);
    if let Some(tr) = tr_opt {
        out.insert("transport".into(), tr);
    }

    Ok(ServerNode {
        id: new_uid(uri),
        name,
        protocol: "VLESS".to_string(),
        security,
        transport,
        server: host,
        port,
        raw_uri: uri.to_string(),
        outbound_json: Value::Object(out),
        subscription_id,
        favorite: false,
        ping_ms: None,
        ping_failed: false,
    })
}

fn parse_vmess(uri: &str, subscription_id: Option<String>) -> Result<ServerNode, String> {
    let rest = strip_scheme_ci(uri, "vmess://")
        .ok_or_else(|| "Неверный VMess URI".to_string())?
        .trim();
    let (b64, frag_opt) = match rest.split_once('#') {
        Some((b, f)) => (b.trim(), Some(f)),
        None => (rest, None),
    };
    let bytes = decode_base64_flexible(b64)?;
    let v: Value = serde_json::from_slice(&bytes)
        .map_err(|e| format!("Неверный JSON внутри VMess: {}", e))?;

    let host = clean_host(v.get("add").and_then(|x| x.as_str()).unwrap_or_default());
    if host.is_empty() {
        return Err("Отсутствует адрес сервера (add) в VMess".to_string());
    }
    let port: u16 = match v.get("port") {
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .filter(|&p| p > 0)
            .ok_or_else(|| "Некорректный порт в VMess".to_string())?,
        Some(Value::String(s)) => s
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| "Некорректный порт в VMess".to_string())?,
        _ => 443,
    };
    let uuid = v
        .get("id")
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .to_string();
    if uuid.is_empty() {
        return Err("Отсутствует id в VMess".to_string());
    }

    let aid: u64 = match v.get("aid") {
        Some(Value::Number(n)) => n.as_u64().unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse().unwrap_or(0),
        _ => 0,
    };
    let scy = v
        .get("scy")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("auto");

    let ps = v
        .get("ps")
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| decode_fragment(frag_opt, &format!("{}:{}", host, port)));

    let mut params = HashMap::new();
    if let Some(net) = v.get("net").and_then(|x| x.as_str()) {
        params.insert("type".to_string(), net.to_string());
    }
    if let Some(h) = v.get("host").and_then(|x| x.as_str()) {
        params.insert("host".to_string(), h.to_string());
    }
    if let Some(p) = v.get("path").and_then(|x| x.as_str()) {
        params.insert("path".to_string(), p.to_string());
    }
    if let Some(tls) = v.get("tls").and_then(|x| x.as_str()) {
        if !tls.is_empty() && tls != "none" {
            params.insert("security".to_string(), tls.to_string());
        }
    }
    if let Some(sni) = v.get("sni").and_then(|x| x.as_str()) {
        params.insert("sni".to_string(), sni.to_string());
    }
    if let Some(fp) = v.get("fp").and_then(|x| x.as_str()) {
        params.insert("fp".to_string(), fp.to_string());
    }
    if let Some(alpn) = v.get("alpn").and_then(|x| x.as_str()) {
        params.insert("alpn".to_string(), alpn.to_string());
    }

    let mut out = Map::new();
    out.insert("type".into(), Value::String("vmess".into()));
    out.insert("tag".into(), Value::String("proxy".into()));
    out.insert("server".into(), Value::String(host.clone()));
    out.insert("server_port".into(), Value::Number(port.into()));
    out.insert("uuid".into(), Value::String(uuid));
    out.insert("security".into(), Value::String(scy.into()));
    out.insert("alter_id".into(), Value::Number(aid.into()));

    let (tls_opt, security) = build_tls_object(&params, &host, false);
    if let Some(tls) = tls_opt {
        out.insert("tls".into(), tls);
    }

    let (tr_opt, transport) = build_transport_object(&params);
    if let Some(tr) = tr_opt {
        out.insert("transport".into(), tr);
    }

    Ok(ServerNode {
        id: new_uid(uri),
        name: ps,
        protocol: "VMess".to_string(),
        security,
        transport,
        server: host,
        port,
        raw_uri: uri.to_string(),
        outbound_json: Value::Object(out),
        subscription_id,
        favorite: false,
        ping_ms: None,
        ping_failed: false,
    })
}

fn parse_trojan(uri: &str, subscription_id: Option<String>) -> Result<ServerNode, String> {
    let u = Url::parse(uri).map_err(|e| format!("Неверный Trojan URI: {}", e))?;
    let host = clean_host(
        u.host_str()
            .ok_or_else(|| "Отсутствует хост в Trojan URI".to_string())?,
    );
    let port = u.port().unwrap_or(443);
    let password = extract_userinfo(&u);
    if password.is_empty() {
        return Err("Отсутствует пароль в Trojan URI".to_string());
    }

    let params = query_map(&u);
    let name = decode_fragment(u.fragment(), &format!("{}:{}", host, port));

    let mut out = Map::new();
    out.insert("type".into(), Value::String("trojan".into()));
    out.insert("tag".into(), Value::String("proxy".into()));
    out.insert("server".into(), Value::String(host.clone()));
    out.insert("server_port".into(), Value::Number(port.into()));
    out.insert("password".into(), Value::String(password));

    let (tls_opt, security) = build_tls_object(&params, &host, true);
    if let Some(tls) = tls_opt {
        out.insert("tls".into(), tls);
    }
    let (tr_opt, transport) = build_transport_object(&params);
    if let Some(tr) = tr_opt {
        out.insert("transport".into(), tr);
    }

    Ok(ServerNode {
        id: new_uid(uri),
        name,
        protocol: "Trojan".to_string(),
        security,
        transport,
        server: host,
        port,
        raw_uri: uri.to_string(),
        outbound_json: Value::Object(out),
        subscription_id,
        favorite: false,
        ping_ms: None,
        ping_failed: false,
    })
}

fn parse_ss(uri: &str, subscription_id: Option<String>) -> Result<ServerNode, String> {
    let rest = strip_scheme_ci(uri, "ss://").ok_or_else(|| "Неверный SS URI".to_string())?;

    let (main_part, frag_part) = match rest.split_once('#') {
        Some((m, f)) => (m, Some(f)),
        None => (rest, None),
    };
    let main_no_query = main_part.split('?').next().unwrap_or(main_part);

    let (method, password, host, port) = if let Some((userinfo_raw, hostport)) = main_no_query.rsplit_once('@') {
        let decoded = if userinfo_raw.contains(':') {
            percent_decode_raw(userinfo_raw)
        } else {
            let pct = percent_decode_raw(userinfo_raw);
            if pct.contains(':') {
                pct
            } else {
                let bytes = decode_base64_flexible(userinfo_raw)?;
                String::from_utf8_lossy(&bytes).to_string()
            }
        };
        let (m, p) = decoded
            .split_once(':')
            .ok_or_else(|| "Неверный формат userinfo в SS".to_string())?;
        if m.trim().is_empty() {
            return Err("Отсутствует метод шифрования в SS".to_string());
        }
        let parsed = Url::parse(&format!("http://{}", hostport))
            .map_err(|e| format!("Неверный хост:порт в SS: {}", e))?;
        let h = clean_host(
            parsed
                .host_str()
                .ok_or_else(|| "Отсутствует хост в SS".to_string())?,
        );
        let pt = parsed.port().unwrap_or(8388);
        if pt == 0 {
            return Err("Некорректный порт в SS".to_string());
        }
        (m.trim().to_string(), p.to_string(), h, pt)
    } else {
        let bytes = decode_base64_flexible(main_no_query)?;
        let full = String::from_utf8_lossy(&bytes).to_string();
        let (cred, hostport) = full
            .rsplit_once('@')
            .ok_or_else(|| "Неверный legacy SS URI".to_string())?;
        let (m, p) = cred
            .split_once(':')
            .ok_or_else(|| "Неверный метод:пароль в SS".to_string())?;
        if m.trim().is_empty() {
            return Err("Отсутствует метод шифрования в SS".to_string());
        }
        let parsed = Url::parse(&format!("http://{}", hostport))
            .map_err(|e| format!("Неверный хост:порт в SS: {}", e))?;
        let h = clean_host(
            parsed
                .host_str()
                .ok_or_else(|| "Отсутствует хост в SS".to_string())?,
        );
        let pt = parsed.port().unwrap_or(8388);
        if pt == 0 {
            return Err("Некорректный порт в SS".to_string());
        }
        (m.trim().to_string(), p.to_string(), h, pt)
    };

    let name = decode_fragment(frag_part, &format!("{}:{}", host, port));
    let out = json!({
        "type": "shadowsocks",
        "tag": "proxy",
        "server": host,
        "server_port": port,
        "method": method,
        "password": password,
    });

    Ok(ServerNode {
        id: new_uid(uri),
        name,
        protocol: "SS".to_string(),
        security: String::new(),
        transport: "TCP".to_string(),
        server: host,
        port,
        raw_uri: uri.to_string(),
        outbound_json: out,
        subscription_id,
        favorite: false,
        ping_ms: None,
        ping_failed: false,
    })
}

fn parse_hy2(uri: &str, subscription_id: Option<String>) -> Result<ServerNode, String> {
    let normalized = if let Some(rest) = strip_scheme_ci(uri, "hy2://") {
        format!("hysteria2://{}", rest)
    } else {
        uri.to_string()
    };
    let u = Url::parse(&normalized).map_err(|e| format!("Неверный Hysteria2 URI: {}", e))?;
    let host = clean_host(
        u.host_str()
            .ok_or_else(|| "Отсутствует хост в Hysteria2 URI".to_string())?,
    );
    let port = u.port().unwrap_or(443);
    let password = extract_userinfo(&u);
    let params = query_map(&u);
    let name = decode_fragment(u.fragment(), &format!("{}:{}", host, port));

    let mut out = Map::new();
    out.insert("type".into(), Value::String("hysteria2".into()));
    out.insert("tag".into(), Value::String("proxy".into()));
    out.insert("server".into(), Value::String(host.clone()));
    out.insert("server_port".into(), Value::Number(port.into()));
    if !password.is_empty() {
        out.insert("password".into(), Value::String(password));
    }
    if let Some(obfs_type) = params.get("obfs").filter(|s| !s.is_empty() && *s != "none") {
        let mut obfs = Map::new();
        obfs.insert("type".into(), Value::String(obfs_type.clone()));
        if let Some(opw) = params.get("obfs-password").filter(|s| !s.is_empty()) {
            obfs.insert("password".into(), Value::String(opw.clone()));
        }
        out.insert("obfs".into(), Value::Object(obfs));
    }

    let (tls_opt, security) = build_tls_object(&params, &host, true);
    if let Some(tls) = tls_opt {
        out.insert("tls".into(), tls);
    }

    Ok(ServerNode {
        id: new_uid(uri),
        name,
        protocol: "HY2".to_string(),
        security,
        transport: "QUIC".to_string(),
        server: host,
        port,
        raw_uri: uri.to_string(),
        outbound_json: Value::Object(out),
        subscription_id,
        favorite: false,
        ping_ms: None,
        ping_failed: false,
    })
}

fn parse_tuic(uri: &str, subscription_id: Option<String>) -> Result<ServerNode, String> {
    let u = Url::parse(uri).map_err(|e| format!("Неверный TUIC URI: {}", e))?;
    let host = clean_host(
        u.host_str()
            .ok_or_else(|| "Отсутствует хост в TUIC URI".to_string())?,
    );
    let port = u.port().unwrap_or(443);
    let uuid = percent_decode_raw(u.username());
    if uuid.is_empty() {
        return Err("Отсутствует UUID в TUIC URI".to_string());
    }
    let password = u.password().map(percent_decode_raw).unwrap_or_default();
    let params = query_map(&u);
    let name = decode_fragment(u.fragment(), &format!("{}:{}", host, port));

    let cc = params
        .get("congestion_control")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| "bbr".to_string());

    let mut out = Map::new();
    out.insert("type".into(), Value::String("tuic".into()));
    out.insert("tag".into(), Value::String("proxy".into()));
    out.insert("server".into(), Value::String(host.clone()));
    out.insert("server_port".into(), Value::Number(port.into()));
    out.insert("uuid".into(), Value::String(uuid));
    out.insert("password".into(), Value::String(password));
    out.insert("congestion_control".into(), Value::String(cc));

    let (tls_opt, security) = build_tls_object(&params, &host, true);
    if let Some(tls) = tls_opt {
        out.insert("tls".into(), tls);
    }

    Ok(ServerNode {
        id: new_uid(uri),
        name,
        protocol: "TUIC".to_string(),
        security,
        transport: "QUIC".to_string(),
        server: host,
        port,
        raw_uri: uri.to_string(),
        outbound_json: Value::Object(out),
        subscription_id,
        favorite: false,
        ping_ms: None,
        ping_failed: false,
    })
}

fn is_uri_line(line: &str) -> bool {
    let l = line.trim().to_lowercase();
    l.starts_with("vless://")
        || l.starts_with("vmess://")
        || l.starts_with("trojan://")
        || l.starts_with("ss://")
        || l.starts_with("hysteria2://")
        || l.starts_with("hy2://")
        || l.starts_with("tuic://")
}

fn is_dummy_node(node: &ServerNode) -> bool {
    let uuid_zero = node
        .outbound_json
        .get("uuid")
        .and_then(|v| v.as_str())
        .map(|s| s == "00000000-0000-0000-0000-000000000000")
        .unwrap_or(false);
    uuid_zero
        || (node.server == "127.0.0.1"
            && (node.name.contains("поддерж")
                || node.name.to_lowercase().contains("not supported")))
}

pub fn parse_subscription_body(
    body: &str,
    subscription_id: Option<String>,
) -> (Vec<ServerNode>, Option<String>) {
    let trim = body.trim_start_matches('\u{FEFF}').trim();
    if trim.is_empty() {
        return (Vec::new(), None);
    }

    // 1) Raw sing-box JSON config
    if trim.starts_with('{') {
        if let Ok(json_val) = serde_json::from_str::<Value>(trim) {
            if let Some(arr) = json_val.get("outbounds").and_then(|o| o.as_array()) {
                let mut nodes = Vec::new();
                for ob in arr {
                    let typ = ob.get("type").and_then(|t| t.as_str()).unwrap_or("");
                    if matches!(
                        typ,
                        "vless" | "vmess" | "trojan" | "shadowsocks" | "hysteria2" | "tuic"
                    ) {
                        let tag = ob
                            .get("tag")
                            .and_then(|t| t.as_str())
                            .unwrap_or("Server")
                            .to_string();
                        let server = clean_host(
                            ob.get("server")
                                .and_then(|s| s.as_str())
                                .unwrap_or("0.0.0.0"),
                        );
                        let port = ob
                            .get("server_port")
                            .and_then(|p| p.as_u64())
                            .unwrap_or(443) as u16;
                        let mut clone_ob = ob.clone();
                        if let Some(obj) = clone_ob.as_object_mut() {
                            obj.insert("tag".into(), Value::String("proxy".into()));
                            // Strip external config references that would fail validation in monovpn's runtime config
                            obj.remove("detour");
                            obj.remove("domain_resolver");
                        }
                        nodes.push(ServerNode {
                            id: new_uid(&tag),
                            name: tag,
                            protocol: typ.to_uppercase(),
                            security: if ob.get("tls").and_then(|t| t.get("reality")).is_some() {
                                "REALITY".to_string()
                            } else if ob.get("tls").is_some() {
                                "TLS".to_string()
                            } else {
                                String::new()
                            },
                            transport: ob
                                .get("transport")
                                .and_then(|t| t.get("type"))
                                .and_then(|t| t.as_str())
                                .unwrap_or("TCP")
                                .to_uppercase(),
                            server,
                            port,
                            raw_uri: String::new(),
                            outbound_json: clone_ob,
                            subscription_id: subscription_id.clone(),
                            favorite: false,
                            ping_ms: None,
                            ping_failed: false,
                        });
                    }
                }
                return (nodes, None);
            }
        }
    }

    // 2) Plain-text URIs or Base64-encoded URIs
    let decoded_text = if trim.lines().any(is_uri_line) {
        trim.to_string()
    } else if let Ok(bytes) = decode_base64_flexible(trim) {
        String::from_utf8_lossy(&bytes)
            .trim_start_matches('\u{FEFF}')
            .to_string()
    } else {
        trim.to_string()
    };

    let mut nodes = Vec::new();
    let mut dummy_lines = Vec::new();
    for line in decoded_text.lines() {
        let l = line.trim();
        if l.is_empty() || !is_uri_line(l) {
            continue;
        }
        if let Ok(node) = parse_uri(l, subscription_id.clone()) {
            if is_dummy_node(&node) {
                dummy_lines.push(node.name);
            } else {
                nodes.push(node);
            }
        }
    }

    let warning = if nodes.is_empty() && !dummy_lines.is_empty() {
        Some(dummy_lines.join(" · "))
    } else {
        None
    };

    (nodes, warning)
}

fn parse_profile_title(raw: &str) -> String {
    let t = raw.trim();
    if let Some(b64) = strip_scheme_ci(t, "base64:") {
        if let Ok(bytes) = decode_base64_flexible(b64) {
            return String::from_utf8_lossy(&bytes).trim().to_string();
        }
    }
    percent_decode_raw(t).trim().to_string()
}

fn parse_u64_flexible(val: &str) -> Option<u64> {
    let s = val.trim();
    if let Ok(v) = s.parse::<u64>() {
        return Some(v);
    }
    s.parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0 && *v <= u64::MAX as f64)
        .map(|v| v as u64)
}

fn parse_i64_flexible(val: &str) -> Option<i64> {
    let s = val.trim();
    if let Ok(v) = s.parse::<i64>() {
        return Some(v);
    }
    s.parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v >= 0.0 && *v <= i64::MAX as f64)
        .map(|v| v as i64)
}

fn parse_userinfo(raw: &str) -> (Option<u64>, Option<u64>, Option<u64>, Option<i64>) {
    let mut upload = None;
    let mut download = None;
    let mut total = None;
    let mut expire = None;
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            let key = k.trim().to_lowercase();
            let val = v.trim();
            match key.as_str() {
                "upload" => upload = parse_u64_flexible(val),
                "download" => download = parse_u64_flexible(val),
                "total" => total = parse_u64_flexible(val),
                "expire" => expire = parse_i64_flexible(val).filter(|&ts| ts > 0),
                _ => {}
            }
        }
    }
    (upload, download, total, expire)
}

pub fn build_http_agent_with_proxy(
    timeout_secs: u64,
    proxy_url: Option<&str>,
) -> Result<ureq::Agent, String> {
    let tls = std::sync::Arc::new(
        native_tls::TlsConnector::new().map_err(|e| format!("TLS init error: {}", e))?,
    );
    let mut builder = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(timeout_secs))
        .tls_connector(tls);
    if let Some(purl) = proxy_url {
        let proxy = ureq::Proxy::new(purl).map_err(|e| format!("Proxy config error: {}", e))?;
        builder = builder.proxy(proxy);
    }
    Ok(builder.build())
}

pub fn build_download_agent(connect_secs: u64, read_secs: u64) -> Result<ureq::Agent, String> {
    let tls = std::sync::Arc::new(
        native_tls::TlsConnector::new().map_err(|e| format!("TLS init error: {}", e))?,
    );
    Ok(ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(connect_secs))
        .timeout_read(Duration::from_secs(read_secs))
        .timeout_write(Duration::from_secs(15))
        .tls_connector(tls)
        .build())
}

pub fn fetch_subscription(
    url: &str,
    send_hwid: bool,
    device: &DeviceIdentity,
    subscription_id: Option<String>,
) -> Result<SubscriptionFetchResult, String> {
    fetch_subscription_via_proxy(url, send_hwid, device, subscription_id, None)
}

pub fn fetch_subscription_via_proxy(
    url: &str,
    send_hwid: bool,
    device: &DeviceIdentity,
    subscription_id: Option<String>,
    proxy_url: Option<&str>,
) -> Result<SubscriptionFetchResult, String> {
    let agent = build_http_agent_with_proxy(12, proxy_url)?;

    let mut req = agent
        .get(url.trim())
        .set("User-Agent", concat!("monovpn/", env!("CARGO_PKG_VERSION")));

    if send_hwid {
        req = req
            .set("x-hwid", &device.hwid)
            .set("x-device-os", &device.device_os)
            .set("x-ver-os", &device.os_version)
            .set("x-device-model", &device.device_model);
    }

    let resp = req
        .call()
        .map_err(|e| format!("Ошибка загрузки подписки: {}", e))?;

    let title = resp
        .header("profile-title")
        .or_else(|| resp.header("Profile-Title"))
        .map(parse_profile_title)
        .filter(|s| !s.is_empty());

    let (upload_bytes, download_bytes, total_bytes, expire_timestamp) = resp
        .header("subscription-userinfo")
        .or_else(|| resp.header("Subscription-Userinfo"))
        .map(parse_userinfo)
        .unwrap_or((None, None, None, None));

    let update_interval_hours = resp
        .header("profile-update-interval")
        .or_else(|| resp.header("Profile-Update-Interval"))
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|&h| h > 0);

    let hwid_not_supported = resp
        .header("x-hwid-not-supported")
        .or_else(|| resp.header("X-Hwid-Not-Supported"))
        .map(|v| v.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    // Cap subscription body to 4 MiB to protect against OOM on malicious/huge responses
    const MAX_SUB_BODY_BYTES: u64 = 4 * 1024 * 1024;
    let mut buf = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(resp.into_reader(), MAX_SUB_BODY_BYTES + 1), &mut buf)
        .map_err(|e| format!("Ошибка чтения ответа: {}", e))?;
    if buf.len() as u64 > MAX_SUB_BODY_BYTES {
        return Err("Ответ подписки слишком большой (> 4 МБ)".to_string());
    }
    let body = String::from_utf8_lossy(&buf).into_owned();

    let (nodes, mut hwid_warning) = parse_subscription_body(&body, subscription_id);
    if hwid_warning.is_none() && hwid_not_supported && nodes.is_empty() {
        hwid_warning = Some("Провайдер отклонил клиент (X-Hwid-Not-Supported)".to_string());
    }

    Ok(SubscriptionFetchResult {
        title,
        upload_bytes,
        download_bytes,
        total_bytes,
        expire_timestamp,
        update_interval_hours,
        hwid_warning,
        nodes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_vless_reality() {
        let uri = "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.google.com&fp=chrome&pbk=AbCdEf123456&sid=aa11&type=tcp#Germany%2001";
        let node = parse_uri(uri, None).unwrap();
        assert_eq!(node.protocol, "VLESS");
        assert_eq!(node.security, "REALITY");
        assert_eq!(node.name, "Germany 01");
        assert_eq!(node.port, 443);
        assert_eq!(node.outbound_json["type"], "vless");
        assert_eq!(node.outbound_json["flow"], "xtls-rprx-vision");
        assert_eq!(node.outbound_json["tls"]["reality"]["enabled"], true);
        assert_eq!(node.outbound_json["tls"]["reality"]["public_key"], "AbCdEf123456");
        assert_eq!(node.outbound_json["tls"]["reality"]["short_id"], "aa11");
    }

    #[test]
    fn test_parse_vless_ws_grpc() {
        let ws = "vless://11111111-2222-3333-4444-555555555555@example.com:8443?security=tls&type=ws&host=cdn.example.com&path=%2Fws#WS";
        let n1 = parse_uri(ws, None).unwrap();
        assert_eq!(n1.transport, "WS");
        assert_eq!(n1.outbound_json["transport"]["type"], "ws");
        assert_eq!(n1.outbound_json["transport"]["path"], "/ws");

        let grpc = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&type=grpc&serviceName=mygrpc#gRPC";
        let n2 = parse_uri(grpc, None).unwrap();
        assert_eq!(n2.transport, "gRPC");
        assert_eq!(n2.outbound_json["transport"]["type"], "grpc");
        assert_eq!(n2.outbound_json["transport"]["service_name"], "mygrpc");
    }

    #[test]
    fn test_parse_vmess() {
        let raw_json = r#"{"v":"2","ps":"NL Server","add":"5.6.7.8","port":"443","id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","aid":"0","scy":"auto","net":"ws","type":"none","host":"nl.test.com","path":"/v2","tls":"tls","sni":"nl.test.com"}"#;
        let uri = format!("vmess://{}", STANDARD.encode(raw_json));
        let node = parse_uri(&uri, None).unwrap();
        assert_eq!(node.protocol, "VMess");
        assert_eq!(node.name, "NL Server");
        assert_eq!(node.outbound_json["type"], "vmess");
        assert_eq!(node.outbound_json["transport"]["type"], "ws");
        assert_eq!(node.outbound_json["tls"]["enabled"], true);
    }

    #[test]
    fn test_parse_trojan_ss_hy2() {
        let tr = "trojan://secretpass@tr.example.com:443?sni=tr.example.com#TrojanNode";
        let n_tr = parse_uri(tr, None).unwrap();
        assert_eq!(n_tr.protocol, "Trojan");
        assert_eq!(n_tr.outbound_json["password"], "secretpass");

        let ss_cred = STANDARD_NO_PAD.encode("aes-256-gcm:mypass");
        let ss = format!("ss://{}@10.0.0.1:8388#SSNode", ss_cred);
        let n_ss = parse_uri(&ss, None).unwrap();
        assert_eq!(n_ss.protocol, "SS");
        assert_eq!(n_ss.outbound_json["method"], "aes-256-gcm");
        assert_eq!(n_ss.outbound_json["password"], "mypass");

        let hy2 = "hy2://hy2pass@hy.example.com:443?sni=hy.example.com&insecure=1#HY2Node";
        let n_hy = parse_uri(hy2, None).unwrap();
        assert_eq!(n_hy.protocol, "HY2");
        assert_eq!(n_hy.outbound_json["type"], "hysteria2");
        assert_eq!(n_hy.outbound_json["tls"]["insecure"], true);
    }

    #[test]
    fn test_parse_base64_subscription_and_headers() {
        let lines = "vless://11111111-2222-3333-4444-555555555555@1.1.1.1:443?security=tls#S1\ntrojan://pw@2.2.2.2:443#S2";
        let b64 = STANDARD_NO_PAD.encode(lines);
        let (nodes, warn) = parse_subscription_body(&b64, Some("sub1".into()));
        assert!(warn.is_none());
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].name, "S1");
        assert_eq!(nodes[1].name, "S2");

        let title = parse_profile_title("base64:8J+boSBTcG9meSBWUE4=");
        assert!(title.contains("Spofy VPN"));
        let (up, down, total, exp) =
            parse_userinfo("upload=0; download=7886982144; total=53687091200; expire=1801577169");
        assert_eq!(up, Some(0));
        assert_eq!(down, Some(7886982144));
        assert_eq!(total, Some(53687091200));
        assert_eq!(exp, Some(1801577169));

        let (_, _, _, exp_zero) = parse_userinfo("upload=0; download=0; total=100; expire=0");
        assert_eq!(exp_zero, None);
    }

    #[test]
    fn test_audit_edge_cases() {
        // IPv6 host brackets stripped
        let vless_v6 = "vless://11111111-2222-3333-4444-555555555555@[2001:db8::1]:443?security=tls#IPv6";
        let n_v6 = parse_uri(vless_v6, None).unwrap();
        assert_eq!(n_v6.server, "2001:db8::1");
        assert_eq!(n_v6.outbound_json["server"], "2001:db8::1");

        // Mixed-case scheme + BOM + password containing '@' in SS
        let ss_at = "\u{FEFF}Ss://aes-256-gcm:p@ss@10.0.0.1:8388#SSAt";
        let n_ss = parse_uri(ss_at, None).unwrap();
        assert_eq!(n_ss.outbound_json["password"], "p@ss");
        assert_eq!(n_ss.server, "10.0.0.1");

        // Mixed-case VMess
        let raw_json = r#"{"v":"2","ps":"Mixed","add":"[2001:db8::2]","port":"443","id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}"#;
        let vmess_ci = format!("Vmess://{}", STANDARD.encode(raw_json));
        let n_vm = parse_uri(&vmess_ci, None).unwrap();
        assert_eq!(n_vm.server, "2001:db8::2");

        // Empty TUIC uuid rejected
        assert!(parse_uri("tuic://@1.2.3.4:443#NoUuid", None).is_err());

        // UTF-8 BOM stripped in subscription body
        let bom_body = format!("\u{FEFF}{}", vless_v6);
        let (nodes, _) = parse_subscription_body(&bom_body, None);
        assert_eq!(nodes.len(), 1);

        // VLESS flow udp443 normalized to sing-box 1.14 compatible xtls-rprx-vision; empty fp ignored
        let vless_udp = "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=tls&flow=xtls-rprx-vision-udp443&fp=#%20";
        let n_udp = parse_uri(vless_udp, None).unwrap();
        assert_eq!(n_udp.outbound_json["flow"], "xtls-rprx-vision");
        assert!(n_udp.outbound_json["tls"].get("utls").is_none());
        assert_eq!(n_udp.name, "1.2.3.4:443");

        // HY2 & Trojan user:pass auth preserved
        let hy2_up = "hy2://alice:s3cr3t@hy.example.com:443?sni=hy.example.com#HY2UserPass";
        let n_hy_up = parse_uri(hy2_up, None).unwrap();
        assert_eq!(n_hy_up.outbound_json["password"], "alice:s3cr3t");

        let tr_up = "trojan://u:p%3Ax@tr.example.com:443#TrUserPass";
        let n_tr_up = parse_uri(tr_up, None).unwrap();
        assert_eq!(n_tr_up.outbound_json["password"], "u:p:x");

        // SS percent-encoded method:password & empty method rejected
        let ss_pct = "ss://aes-256-gcm%3Amy%20pass@10.0.0.1:8388#SSPct";
        let n_ss_pct = parse_uri(ss_pct, None).unwrap();
        assert_eq!(n_ss_pct.outbound_json["method"], "aes-256-gcm");
        assert_eq!(n_ss_pct.outbound_json["password"], "my pass");
        assert!(parse_uri("ss://:onlypass@10.0.0.1:8388", None).is_err());

        // VMess out-of-range port rejected & trailing fragment used as fallback
        let bad_vm = format!(
            "vmess://{}",
            STANDARD.encode(r#"{"add":"1.2.3.4","port":70000,"id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}"#)
        );
        assert!(parse_uri(&bad_vm, None).is_err());
        let frag_vm = format!(
            "vmess://{}#My%20VMess",
            STANDARD_NO_PAD.encode(r#"{"add":"1.2.3.4","port":"443","id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}"#)
        );
        let n_fvm = parse_uri(&frag_vm, None).unwrap();
        assert_eq!(n_fvm.name, "My VMess");

        // TUIC empty congestion_control defaults to bbr
        let tuic_empty_cc = "tuic://11111111-2222-3333-4444-555555555555:pw@1.2.3.4:443?congestion_control=#Tuic";
        let n_tuic = parse_uri(tuic_empty_cc, None).unwrap();
        assert_eq!(n_tuic.outbound_json["congestion_control"], "bbr");

        // Profile-Title preserves '+', '=', '&'
        assert_eq!(parse_profile_title("VPN+Pro%20A&B=1"), "VPN+Pro A&B=1");

        // Subscription-Userinfo supports float/scientific numbers & ignores negatives
        let (up, down, total, exp) = parse_userinfo("upload=-5; download=1.5e6; total=100.0; expire=1801577169.0");
        assert_eq!(up, None);
        assert_eq!(down, Some(1_500_000));
        assert_eq!(total, Some(100));
        assert_eq!(exp, Some(1801577169));

        // Legacy wireguard outbound ignored in raw sing-box 1.14 JSON import
        let wg_json = r#"{"outbounds":[{"type":"wireguard","tag":"wg","server":"1.2.3.4","server_port":51820}]}"#;
        let (wg_nodes, _) = parse_subscription_body(wg_json, None);
        assert!(wg_nodes.is_empty());

        // Raw sing-box JSON strips external detour & domain_resolver tags
        let raw_vless = r#"{"outbounds":[{"type":"vless","tag":"n1","server":"1.2.3.4","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555","detour":"warp","domain_resolver":"custom-dns"}]}"#;
        let (raw_nodes, _) = parse_subscription_body(raw_vless, None);
        assert_eq!(raw_nodes.len(), 1);
        assert!(raw_nodes[0].outbound_json.get("detour").is_none());
        assert!(raw_nodes[0].outbound_json.get("domain_resolver").is_none());
    }

    #[test]
    fn test_build_http_agent_has_tls() {
        let agent = build_http_agent_with_proxy(5, None).expect("TLS agent should build");
        let _dl = build_download_agent(5, 10).expect("Download TLS agent should build");
        // Verify HTTPS scheme is recognized (even if offline or blocked, must not fail with 'no TLS backend is configured')
        let err_or_ok = agent.get("https://127.0.0.1:1").call();
        if let Err(e) = err_or_ok {
            let msg = e.to_string();
            assert!(
                !msg.contains("no TLS backend"),
                "Unexpected missing TLS backend: {}",
                msg
            );
        }
    }
}
