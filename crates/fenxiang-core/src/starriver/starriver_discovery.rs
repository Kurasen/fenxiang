// Native HarmonyOS 5/6/7 & iPad StarRiver (UDP 5684) CoAP Discovery & Advertiser
// Protocol reference: SoulLinkIly/HiShare (PolyForm Noncommercial License 1.0.0)
// Required Notice: Copyright (c) 2026 LCH (https://github.com/SoulLinkIly/HiShare)

//! Port of `Fenxiang.Core/StarRiver/StarRiverDiscovery.cs`.

use crate::starriver::network_filter::{self, PhysicalSubnet};
use crate::starriver::starriver_crypto::StarRiverIdentity;
use rand::rngs::OsRng;
use rand::RngCore;
use sha1::{Digest, Sha1};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

pub const PORT: u16 = 5684;
const SHARE_CAPABILITY_BIT: u64 = 256;
const CAPABILITY_BITS: u64 = 455;
const DEVICE_TYPE_PC: i32 = 12;

#[derive(Debug, Clone)]
pub struct StarRiverPeer {
    pub id: String,
    pub host: String,
    pub port: i32,
    pub name: String,
    pub kind: String,
    pub accepts: bool,
    pub last_seen_utc: SystemTime,
}

impl Default for StarRiverPeer {
    fn default() -> Self {
        Self {
            id: String::new(),
            host: String::new(),
            port: 0,
            name: "Huawei".to_string(),
            kind: "phone".to_string(),
            accepts: true,
            last_seen_utc: SystemTime::now(),
        }
    }
}

impl StarRiverPeer {
    pub fn is_online(&self) -> bool {
        SystemTime::now()
            .duration_since(self.last_seen_utc)
            .map(|d| d.as_secs_f64() <= 18.0)
            .unwrap_or(true)
    }

    pub fn kind_label(&self) -> &'static str {
        match self.kind.as_str() {
            "phone" => "手机",
            "tablet" => "平板",
            "computer" => "电脑",
            _ => "设备",
        }
    }
}

type LogHandler = Arc<dyn Fn(String) + Send + Sync>;
type PeersChangedHandler = Arc<dyn Fn() + Send + Sync>;

struct DiscoveryInner {
    identity: StarRiverIdentity,
    display_name: String,
    tcp_port: i32,
    peers: Mutex<HashMap<String, StarRiverPeer>>,
    last_answer_utc: Mutex<HashMap<String, Instant>>,
    scan_requested: AtomicBool,
    running: AtomicBool,
    udp: Mutex<Option<Arc<tokio::net::UdpSocket>>>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    peers_changed: Mutex<Vec<PeersChangedHandler>>,
    log_message: Mutex<Vec<LogHandler>>,
}

impl DiscoveryInner {
    fn log(&self, message: impl Into<String>) {
        let msg = message.into();
        let handlers = self.log_message.lock().unwrap().clone();
        for h in handlers {
            h(msg.clone());
        }
    }
    fn notify_peers_changed(&self) {
        let handlers = self.peers_changed.lock().unwrap().clone();
        for h in handlers {
            h();
        }
    }
}

#[derive(Clone)]
pub struct StarRiverDiscovery {
    inner: Arc<DiscoveryInner>,
}

impl StarRiverDiscovery {
    pub fn new(identity: StarRiverIdentity, display_name: &str, tcp_port: i32) -> Self {
        let trimmed = display_name.trim();
        let name = if display_name.trim().is_empty() {
            std::env::var("COMPUTERNAME")
                .or_else(|_| std::env::var("HOSTNAME"))
                .unwrap_or_default()
        } else {
            trimmed.to_string()
        };
        Self {
            inner: Arc::new(DiscoveryInner {
                identity,
                display_name: name,
                tcp_port,
                peers: Mutex::new(HashMap::new()),
                last_answer_utc: Mutex::new(HashMap::new()),
                scan_requested: AtomicBool::new(false),
                running: AtomicBool::new(false),
                udp: Mutex::new(None),
                tasks: Mutex::new(Vec::new()),
                peers_changed: Mutex::new(Vec::new()),
                log_message: Mutex::new(Vec::new()),
            }),
        }
    }

    pub fn on_peers_changed<F: Fn() + Send + Sync + 'static>(&self, handler: F) {
        self.inner
            .peers_changed
            .lock()
            .unwrap()
            .push(Arc::new(handler));
    }

    pub fn on_log_message<F: Fn(String) + Send + Sync + 'static>(&self, handler: F) {
        self.inner
            .log_message
            .lock()
            .unwrap()
            .push(Arc::new(handler));
    }

    pub fn get_online_peers(&self) -> Vec<StarRiverPeer> {
        let now = SystemTime::now();
        let mut list: Vec<StarRiverPeer> = self
            .inner
            .peers
            .lock()
            .unwrap()
            .values()
            .filter(|p| {
                now.duration_since(p.last_seen_utc)
                    .map(|d| d.as_secs_f64() <= 18.0)
                    .unwrap_or(true)
            })
            .cloned()
            .collect();
        list.sort_by(|a, b| {
            b.accepts
                .cmp(&a.accepts)
                .then_with(|| b.last_seen_utc.cmp(&a.last_seen_utc))
        });
        list
    }

    pub fn get_peer_name_by_host(&self, host: &str) -> Option<String> {
        self.inner
            .peers
            .lock()
            .unwrap()
            .values()
            .find(|x| x.host.eq_ignore_ascii_case(host))
            .map(|p| p.name.clone())
    }

    pub fn trigger_scan(&self) {
        self.inner.scan_requested.store(true, Ordering::SeqCst);
    }

    pub fn refresh_network_bindings(&self) {
        let udp = self.inner.udp.lock().unwrap().clone();
        let Some(udp) = udp else { return };
        let _ = try_join_multicast_groups(&udp);
        self.inner.last_answer_utc.lock().unwrap().clear();
        self.trigger_scan();
    }

    pub fn start(&self) -> bool {
        if self.inner.udp.lock().unwrap().is_some() {
            return true;
        }
        let handle = match tokio::runtime::Handle::try_current() {
            Ok(h) => h,
            Err(_) => return false,
        };
        match bind_udp() {
            Ok(std_sock) => {
                let udp = match tokio::net::UdpSocket::from_std(std_sock) {
                    Ok(u) => Arc::new(u),
                    Err(e) => {
                        self.inner.log(format!(
                            "[5684发现] 绑定 UDP {} 失败: {}",
                            PORT,
                            e
                        ));
                        return false;
                    }
                };
                let _ = try_join_multicast_groups(&udp);
                *self.inner.udp.lock().unwrap() = Some(udp.clone());
                self.inner.running.store(true, Ordering::SeqCst);

                let inner_rx = self.inner.clone();
                let udp_rx = udp.clone();
                let rx_task = handle.spawn(async move {
                    recv_loop(inner_rx, udp_rx).await;
                });
                let inner_tx = self.inner.clone();
                let tx_task = handle.spawn(async move {
                    broadcast_loop(inner_tx).await;
                });
                {
                    let mut tasks = self.inner.tasks.lock().unwrap();
                    tasks.push(rx_task);
                    tasks.push(tx_task);
                }
                self.inner.log(format!(
                    "[5684发现] 已绑定 UDP 0.0.0.0:{}，TCP={}，名称={}",
                    PORT, self.inner.tcp_port, self.inner.display_name
                ));
                true
            }
            Err(e) => {
                self.inner
                    .log(format!("[5684发现] 绑定 UDP {} 失败: {}", PORT, e));
                false
            }
        }
    }

    pub fn stop(&self) {
        self.inner.running.store(false, Ordering::SeqCst);
        let tasks: Vec<_> = self.inner.tasks.lock().unwrap().drain(..).collect();
        for t in tasks {
            t.abort();
        }
        self.inner.udp.lock().unwrap().take();
    }
}

impl Drop for StarRiverDiscovery {
    fn drop(&mut self) {
        self.stop();
    }
}

fn bind_udp() -> std::io::Result<std::net::UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    socket.set_broadcast(true)?;
    let addr: SocketAddr = SocketAddr::from(([0u8, 0, 0, 0], PORT));
    socket.bind(&addr.into())?;
    socket.set_nonblocking(true)?;
    let std_sock: std::net::UdpSocket = socket.into();
    Ok(std_sock)
}

fn try_join_multicast_groups(udp: &tokio::net::UdpSocket) -> std::io::Result<()> {
    let group = Ipv4Addr::new(224, 0, 0, 1);
    let _ = udp.join_multicast_v4(group, Ipv4Addr::UNSPECIFIED);
    for nic in network_filter::get_active_physical_subnets(16) {
        if let IpAddr::V4(local) = nic.local_ip {
            let _ = udp.leave_multicast_v4(group, local);
            let _ = udp.join_multicast_v4(group, local);
        }
    }
    Ok(())
}

async fn send_udp_safe(udp: Option<Arc<tokio::net::UdpSocket>>, dst: IpAddr, data: &[u8]) {
    let Some(udp) = udp else { return };
    let _ = udp.send_to(data, SocketAddr::new(dst, PORT)).await;
}

async fn recv_loop(inner: Arc<DiscoveryInner>, udp: Arc<tokio::net::UdpSocket>) {
    let mut buf = vec![0u8; 65535];
    while inner.running.load(Ordering::SeqCst) {
        let (len, remote) = match udp.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(_) => {
                if !inner.running.load(Ordering::SeqCst) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let data = &buf[..len];
        let host = remote.ip().to_string();
        if !is_discovery_packet(data) {
            continue;
        }
        let subnets = network_filter::get_active_physical_subnets(16);
        let Some((mut peer, confirmable, msg_id)) =
            try_parse_discovery_beacon(data, &host, &subnets)
        else {
            continue;
        };
        if !peer.id.is_empty() && peer.id.eq_ignore_ascii_case(inner.identity.identity_v2()) {
            continue;
        }
        if confirmable {
            let ack = [0x60u8, 0x00, msg_id[0], msg_id[1]];
            send_udp_safe(Some(udp.clone()), remote.ip(), &ack).await;
        }
        let key = if !peer.id.is_empty() {
            peer.id.clone()
        } else {
            peer.host.clone()
        };
        let key_lower = key.to_lowercase();
        let mut changed = false;
        {
            let mut peers = inner.peers.lock().unwrap();
            if let Some(existing) = peers.get_mut(&key_lower) {
                if existing.host != peer.host
                    || existing.port != peer.port
                    || existing.name != peer.name
                    || existing.accepts != peer.accepts
                    || existing.kind != peer.kind
                {
                    changed = true;
                }
                existing.host = peer.host.clone();
                existing.port = peer.port;
                existing.name = peer.name.clone();
                existing.kind = peer.kind.clone();
                existing.accepts = peer.accepts;
                existing.last_seen_utc = SystemTime::now();
            } else {
                peer.last_seen_utc = SystemTime::now();
                peers.insert(key_lower.clone(), peer.clone());
                changed = true;
                inner.log(format!(
                    "[5684发现] 发现设备: {} ({}) @ {}:{} accepts={}",
                    peer.name, peer.kind, peer.host, peer.port, peer.accepts
                ));
            }
            let to_remove: Vec<String> = peers
                .iter()
                .filter(|(k, v)| *k != &key_lower && v.host.eq_ignore_ascii_case(&peer.host))
                .map(|(k, _)| k.clone())
                .collect();
            for k in to_remove {
                peers.remove(&k);
                changed = true;
            }
        }
        if changed {
            inner.notify_peers_changed();
        }

        // Unicast mode=10 answer back to peer (rate-limited once per 2s)
        let now = Instant::now();
        let should_answer = {
            let mut last_map = inner.last_answer_utc.lock().unwrap();
            match last_map.get(&host) {
                Some(last) if now.duration_since(*last).as_secs_f64() < 2.0 => false,
                _ => {
                    last_map.insert(host.clone(), now);
                    true
                }
            }
        };
        if should_answer {
            let nic = subnets.iter().find(|s| {
                network_filter::is_same_subnet(remote.ip(), s.local_ip, s.subnet_mask)
            });
            if let Some(nic) = nic {
                let answer = build_discovery_beacon(
                    &nic.local_ip.to_string(),
                    inner.tcp_port,
                    inner.identity.identity_v2(),
                    &inner.display_name,
                    false,
                );
                send_udp_safe(Some(udp.clone()), remote.ip(), &answer).await;
            }
        }
    }
}

async fn broadcast_loop(inner: Arc<DiscoveryInner>) {
    let mut last_broadcast: Option<Instant> = None;
    let mut last_query: Option<Instant> = None;
    let mut last_peer_count: i32 = -1;

    while inner.running.load(Ordering::SeqCst) {
        let force = inner.scan_requested.swap(false, Ordering::SeqCst);
        let now = Instant::now();
        if force
            || last_broadcast
                .map(|t| now.duration_since(t).as_millis() >= 900)
                .unwrap_or(true)
        {
            let subnets = network_filter::get_active_physical_subnets(16);
            for nic in &subnets {
                let ip = nic.local_ip.to_string();
                let beacon = build_discovery_beacon(
                    &ip,
                    inner.tcp_port,
                    inner.identity.identity_v2(),
                    &inner.display_name,
                    true,
                );
                let udp = inner.udp.lock().unwrap().clone();
                send_udp_safe(udp, nic.broadcast_ip, &beacon).await;
            }

            let is_empty = inner.peers.lock().unwrap().is_empty();
            let query_interval = if is_empty { 1.5 } else { 8.0 };
            if force
                || last_query
                    .map(|t| now.duration_since(t).as_secs_f64() >= query_interval)
                    .unwrap_or(true)
            {
                for nic in &subnets {
                    let ip = nic.local_ip.to_string();
                    let query = build_harmony_query(
                        &ip,
                        inner.tcp_port,
                        inner.identity.identity_v2(),
                        &inner.display_name,
                    );
                    let udp = inner.udp.lock().unwrap().clone();
                    send_udp_safe(udp, nic.broadcast_ip, &query).await;
                }
                last_query = Some(now);
            }
            last_broadcast = Some(now);

            // Prune stale peers and notify UI if count changed
            let mut online_now = 0i32;
            {
                let mut peers = inner.peers.lock().unwrap();
                let keys: Vec<String> = peers.keys().cloned().collect();
                for k in keys {
                    let stale = peers
                        .get(&k)
                        .map(|p| {
                            SystemTime::now()
                                .duration_since(p.last_seen_utc)
                                .map(|d| d.as_secs_f64() > 20.0)
                                .unwrap_or(false)
                        })
                        .unwrap_or(false);
                    if stale {
                        peers.remove(&k);
                    } else {
                        online_now += 1;
                    }
                }
            }
            if online_now != last_peer_count {
                last_peer_count = online_now;
                inner.notify_peers_changed();
            }
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
}

pub fn is_discovery_packet(data: &[u8]) -> bool {
    if data.len() < 32 {
        return false;
    }
    const MARKER: &[u8] = b"device_discover";
    data.windows(MARKER.len()).any(|w| w == MARKER)
}

fn clip_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        s.chars().take(max).collect()
    }
}

fn summary_hex(identity: &str) -> String {
    let hash = Sha1::digest(identity.as_bytes());
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(hash.len() * 2);
    for &b in hash.iter() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Matches `System.Text.Json.JsonSerializer.Serialize(string)` default encoder.
fn json_string(value: &str) -> String {
    let mut out = String::new();
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' | '>' | '&' | '\'' | '+' | '`' => {
                out.push_str(&format!("\\u{:04X}", c as u32));
            }
            c if (c as u32) < 0x20 || (c as u32) > 0x7E => {
                let code = c as u32;
                if code <= 0xFFFF {
                    out.push_str(&format!("\\u{:04X}", code));
                } else {
                    let v = code - 0x10000;
                    let hi = 0xD800 + (v >> 10);
                    let lo = 0xDC00 + (v & 0x3FF);
                    out.push_str(&format!("\\u{:04X}\\u{:04X}", hi, lo));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn push_coap_option(buf: &mut Vec<u8>, delta: u8, value: &[u8]) {
    let len = value.len();
    if len < 13 {
        buf.push((delta << 4) | (len as u8));
    } else {
        buf.push((delta << 4) | 13);
        buf.push((len - 13) as u8);
    }
    buf.extend_from_slice(value);
}

pub fn build_discovery_beacon(
    local_ip: &str,
    tcp_port: i32,
    identity: &str,
    name: &str,
    discovering: bool,
) -> Vec<u8> {
    let mut seq_bytes = [0u8; 4];
    OsRng.fill_bytes(&mut seq_bytes);
    let seq_no = (u32::from_le_bytes(seq_bytes) % 65536) as u32;
    let device_id = format!("{{\"UDID\":\"{}\"}}", identity);
    let mode = if discovering { 1 } else { 10 };
    let clipped = clip_chars(name, 60);

    let json = if discovering {
        format!(
            "{{\"deviceId\":{},\"devicename\":{},\"type\":{},\"hicomversion\":\"\",\"mode\":{},\"deviceHash\":\"\",\"serviceData\":\"port:{},\",\"extendServiceData\":\"summary:{},nbVer:9,OH:1,icon:1,abl:31,rssi:-58\",\"wlanIp\":\"{}\",\"capabilityBitmap\":[{}],\"bType\":5,\"seqNo\":{}}}",
            json_string(&device_id),
            json_string(&clipped),
            DEVICE_TYPE_PC,
            mode,
            tcp_port,
            summary_hex(identity),
            local_ip,
            CAPABILITY_BITS,
            seq_no
        )
    } else {
        format!(
            "{{\"deviceId\":{},\"devicename\":{},\"type\":{},\"hicomversion\":\"\",\"mode\":{},\"deviceHash\":\"\",\"serviceData\":\"port:{},\",\"extendServiceData\":\"osType:2,nbVer:9,rssi:-58,abl:8\",\"wlanIp\":\"{}\",\"capabilityBitmap\":[{}],\"bType\":5,\"seqNo\":{}}}",
            json_string(&device_id),
            json_string(&clipped),
            DEVICE_TYPE_PC,
            mode,
            tcp_port,
            local_ip,
            CAPABILITY_BITS,
            seq_no
        )
    };
    let json_bytes = json.into_bytes();
    let mut out = Vec::with_capacity(32 + json_bytes.len());
    if discovering {
        out.push(0x50);
        out.push(0x02);
        let mut mid = [0u8; 2];
        OsRng.fill_bytes(&mut mid);
        out.push(mid[0]);
        out.push(mid[1]);
        push_coap_option(&mut out, 3, local_ip.as_bytes());
        push_coap_option(&mut out, 8, b"device_discover");
        out.push(0xFF);
    } else {
        let mut tok = [0u8; 4];
        OsRng.fill_bytes(&mut tok);
        out.push(0x42);
        out.push(0x02);
        out.extend_from_slice(&tok);
        out.push(0xBD);
        out.push(0x02);
        out.extend_from_slice(b"device_discover");
        out.push(0x11);
        out.push(0x32);
        out.push(0xFF);
    }
    out.extend_from_slice(&json_bytes);
    out
}

pub fn build_harmony_query(
    local_ip: &str,
    tcp_port: i32,
    identity: &str,
    name: &str,
) -> Vec<u8> {
    let mut tok = [0u8; 4];
    OsRng.fill_bytes(&mut tok);
    let mut seq_bytes = [0u8; 4];
    OsRng.fill_bytes(&mut seq_bytes);
    let seq_no = (u32::from_le_bytes(seq_bytes) % 65536) as u32;
    let device_id = format!("{{\"UDID\":\"{}\"}}", identity);
    let clipped = clip_chars(name, 60);
    let json = format!(
        "{{\"deviceId\":{},\"devicename\":{},\"type\":{},\"hicomversion\":\"\",\"mode\":1,\"deviceHash\":\"\",\"serviceData\":\"port:{},\",\"extendServiceData\":\"osType:2,nbVer:9,rssi:-58,abl:8\",\"wlanIp\":\"{}\",\"capabilityBitmap\":[{}],\"bType\":5,\"seqNo\":{},\"coapUri\":\"coap://{}/device_discover\"}}",
        json_string(&device_id),
        json_string(&clipped),
        DEVICE_TYPE_PC,
        tcp_port,
        local_ip,
        CAPABILITY_BITS,
        seq_no,
        local_ip
    );
    let json_bytes = json.into_bytes();
    let mut out = Vec::with_capacity(32 + json_bytes.len());
    out.push(0x42);
    out.push(0x02);
    out.extend_from_slice(&tok);
    out.push(0xBD);
    out.push(0x02);
    out.extend_from_slice(b"device_discover");
    out.push(0x11);
    out.push(0x32);
    out.push(0xFF);
    out.extend_from_slice(&json_bytes);
    out
}

pub fn try_parse_discovery_beacon(
    data: &[u8],
    host: &str,
    subnets: &[PhysicalSubnet],
) -> Option<(StarRiverPeer, bool, [u8; 2])> {
    let src_ip: IpAddr = host.parse().ok()?;
    if subnets.iter().any(|s| s.local_ip == src_ip) {
        return None;
    }
    if !subnets
        .iter()
        .any(|s| network_filter::is_same_subnet(src_ip, s.local_ip, s.subnet_mask))
    {
        return None;
    }
    if data.len() < 4 || (data[0] >> 6) != 1 || (data[0] & 0x0F) > 8 {
        return None;
    }
    let msg_type = (data[0] >> 4) & 3;
    let tok_len = (data[0] & 0x0F) as usize;
    if msg_type > 1 || data[1] != 2 || 4 + tok_len > data.len() {
        return None;
    }
    let mut off = 4 + tok_len;
    let mut opt_num: u64 = 0;
    let mut found_uri = false;
    let mut opt_count = 0usize;

    fn read_ext(d: &[u8], nibble: u8, o: &mut usize) -> Option<u64> {
        if nibble < 13 {
            return Some(nibble as u64);
        }
        if nibble == 13 {
            if *o >= d.len() {
                return None;
            }
            let v = d[*o] as u64 + 13;
            *o += 1;
            return Some(v);
        }
        if nibble == 14 {
            if *o + 2 > d.len() {
                return None;
            }
            let v = u16::from_be_bytes([d[*o], d[*o + 1]]) as u64 + 269;
            *o += 2;
            return Some(v);
        }
        None
    }

    while off < data.len() && data[off] != 0xFF {
        let init = data[off];
        off += 1;
        let delta = read_ext(data, init >> 4, &mut off)?;
        let len = read_ext(data, init & 0x0F, &mut off)?;
        opt_num += delta;
        opt_count += 1;
        if off + len as usize > data.len() || opt_count > 16 {
            return None;
        }
        if opt_num == 11 && &data[off..off + len as usize] == b"device_discover" {
            found_uri = true;
        }
        off += len as usize;
    }
    if !found_uri || off >= data.len() || data[off] != 0xFF {
        return None;
    }
    let mut payload = &data[off + 1..];
    if !payload.is_empty() && payload[payload.len() - 1] == 0 {
        payload = &payload[..payload.len() - 1];
    }

    let root: serde_json::Value = serde_json::from_slice(payload).ok()?;
    let obj = root.as_object()?;
    if obj.get("wlanIp").and_then(|v| v.as_str()) != Some(host) {
        return None;
    }
    let b_type = obj.get("bType")?.as_i64()?;
    if b_type != 5 {
        return None;
    }
    let caps = obj.get("capabilityBitmap")?.as_array()?;
    if caps.is_empty() {
        return None;
    }
    let first_cap = caps[0].as_u64()?;
    let accepts = (first_cap & SHARE_CAPABILITY_BIT) != 0;

    let mut kind = "unknown".to_string();
    if let Some(type_el) = obj.get("type") {
        if type_el.is_number() {
            let t = type_el.as_i64()?;
            kind = match t {
                12 => "computer".to_string(),
                14 => "phone".to_string(),
                17 => "tablet".to_string(),
                _ => "unknown".to_string(),
            };
        }
    }

    let svc = match obj.get("serviceData") {
        None => String::new(),
        Some(v) => {
            if v.is_null() {
                String::new()
            } else {
                v.as_str()?.to_string()
            }
        }
    };
    let mut port = 0i32;
    for part in svc.split(',').filter(|p| !p.is_empty()) {
        let trimmed = part.trim();
        if trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case("port:") {
            if let Ok(parsed_port) = trimmed[5..].parse::<i32>() {
                if parsed_port > 0 && parsed_port <= 65535 {
                    port = parsed_port;
                    break;
                }
            }
        }
    }
    if port == 0 {
        return None;
    }

    let dev_name = match obj.get("devicename") {
        None => "Huawei".to_string(),
        Some(v) => {
            if v.is_null() {
                "Huawei".to_string()
            } else {
                v.as_str()?.to_string()
            }
        }
    };
    let mut udid = String::new();
    if let Some(did_el) = obj.get("deviceId") {
        if did_el.is_string() {
            let did_raw = did_el.as_str().unwrap_or("");
            let parsed = serde_json::from_str::<serde_json::Value>(did_raw).ok();
            if let Some(did_doc) = parsed {
                if let Some(u_el) = did_doc.get("UDID") {
                    if let Some(s) = u_el.as_str() {
                        udid = s.trim().to_string();
                    }
                }
            }
        }
    }

    let peer = StarRiverPeer {
        id: udid,
        host: host.to_string(),
        port,
        name: dev_name,
        kind,
        accepts,
        last_seen_utc: SystemTime::now(),
    };
    Some((peer, msg_type == 0, [data[2], data[3]]))
}
