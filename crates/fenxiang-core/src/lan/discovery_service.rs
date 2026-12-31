//! Port of Fenxiang.Core.Lan.LanCoapDiscoveryService.cs.
//!
//! SPDX-License-Identifier: MIT
//! Clean-room implementation, BCL only.

use crate::lan::coap_discovery_codec::{
    build_ack_packet, build_discover_packet, try_parse_discover_packet, DiscoverOptions,
    LanDiscoveredPeer, DEFAULT_PORT,
};
use crate::lan::subnet_enumerator::{get_physical_lan_interfaces, LanInterfaceInfo};
use crate::lan::LanError;
use rand::Rng;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinHandle;

const BROADCAST_INTERVAL_MILLISECONDS: u64 = 900;
const UNICAST_REPLY_INTERVAL_MILLISECONDS: u64 = 1500;
const PEER_LIFETIME_SECONDS: u64 = 8;

type PeersChangedHandler = Arc<dyn Fn() + Send + Sync>;

struct RunningState {
    cancel: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

struct ServiceInner {
    local_device_id: String,
    local_device_name: String,
    port: i32,
    running: Mutex<Option<RunningState>>,
    peers: Mutex<HashMap<String, LanDiscoveredPeer>>,
    last_unicast_replies: Mutex<HashMap<Ipv4Addr, Instant>>,
    local_addresses: RwLock<HashSet<Ipv4Addr>>,
    message_id: AtomicI32,
    disposed: AtomicBool,
    peers_changed: Mutex<Option<PeersChangedHandler>>,
}

/// Broadcasts CoAP discovery requests on every physical LAN interface and
/// collects the peers that answer.
pub struct LanCoapDiscoveryService {
    inner: Arc<ServiceInner>,
}

impl LanCoapDiscoveryService {
    /// Creates a discovery service that announces `local_device_id` and
    /// listens on `port`.
    pub fn new(
        local_device_id: impl Into<String>,
        local_device_name: impl Into<String>,
        port: i32,
    ) -> Result<Self, LanError> {
        let local_device_id = local_device_id.into();
        let local_device_name = local_device_name.into();
        if local_device_id.trim().is_empty() {
            return Err(LanError::argument(
                "Value cannot be null or whitespace.",
                "localDeviceId",
            ));
        }
        if local_device_name.trim().is_empty() {
            return Err(LanError::argument(
                "Value cannot be null or whitespace.",
                "localDeviceName",
            ));
        }
        if port < 1 || port > u16::MAX as i32 {
            return Err(LanError::argument_out_of_range(
                "The port must be between 1 and 65535.",
                "port",
                port,
            ));
        }

        let message_id = rand::thread_rng().gen_range(1..u16::MAX as i32);
        Ok(Self {
            inner: Arc::new(ServiceInner {
                local_device_id,
                local_device_name,
                port,
                running: Mutex::new(None),
                peers: Mutex::new(HashMap::new()),
                last_unicast_replies: Mutex::new(HashMap::new()),
                local_addresses: RwLock::new(HashSet::new()),
                message_id: AtomicI32::new(message_id),
                disposed: AtomicBool::new(false),
                peers_changed: Mutex::new(None),
            }),
        })
    }

    /// Registers a handler invoked when the set of known peers changes.
    pub fn set_peers_changed_handler<F>(&self, handler: F)
    where
        F: Fn() + Send + Sync + 'static,
    {
        *self.inner.peers_changed.lock().unwrap() = Some(Arc::new(handler));
    }

    /// Starts receiving and broadcasting. Calling this method more than once
    /// while already running has no effect.
    pub async fn start(&self) -> Result<(), LanError> {
        if self.inner.disposed.load(Ordering::SeqCst) {
            return Err(LanError::object_disposed(format!(
                "Cannot access a disposed object.\nObject name: '{}'.",
                "LanCoapDiscoveryService"
            )));
        }
        {
            let guard = self.inner.running.lock().unwrap();
            if guard.is_some() {
                return Ok(());
            }
        }

        let bind_addr = SocketAddr::from((Ipv4Addr::UNSPECIFIED, self.inner.port as u16));
        let socket = UdpSocket::bind(bind_addr)
            .await
            .map_err(|e| LanError::socket(e.to_string()))?;
        socket
            .set_broadcast(true)
            .map_err(|e| LanError::socket(e.to_string()))?;
        let socket = Arc::new(socket);

        let (cancel, _) = watch::channel(false);
        let cancel_rx_recv = cancel.subscribe();
        let cancel_rx_bcast = cancel.subscribe();

        {
            let addresses = collect_local_addresses();
            *self.inner.local_addresses.write().unwrap() = addresses;
        }

        let mut guard = self.inner.running.lock().unwrap();
        if self.inner.disposed.load(Ordering::SeqCst) {
            return Err(LanError::object_disposed(format!(
                "Cannot access a disposed object.\nObject name: '{}'.",
                "LanCoapDiscoveryService"
            )));
        }
        if guard.is_some() {
            return Ok(());
        }

        let receive_task = tokio::spawn(receive_loop(
            self.inner.clone(),
            socket.clone(),
            cancel_rx_recv,
        ));
        let broadcast_task = tokio::spawn(broadcast_loop(
            self.inner.clone(),
            socket,
            cancel_rx_bcast,
        ));
        *guard = Some(RunningState {
            cancel,
            tasks: vec![receive_task, broadcast_task],
        });
        Ok(())
    }

    /// Stops the background loops. Safe to call repeatedly.
    pub fn stop(&self) {
        let running = {
            let mut guard = self.inner.running.lock().unwrap();
            guard.take()
        };
        if let Some(running) = running {
            let _ = running.cancel.send(true);
            for task in running.tasks {
                task.abort();
            }
        }
    }

    /// Returns a point-in-time copy of the known peers, newest first.
    pub fn get_peers_snapshot(&self) -> Vec<LanDiscoveredPeer> {
        let guard = self.inner.peers.lock().unwrap();
        let mut peers: Vec<LanDiscoveredPeer> = guard.values().cloned().collect();
        peers.sort_by(|a, b| unix_nanos(b.last_seen_utc).cmp(&unix_nanos(a.last_seen_utc)));
        peers
    }
}

impl Drop for LanCoapDiscoveryService {
    fn drop(&mut self) {
        if !self.inner.disposed.swap(true, Ordering::SeqCst) {
            self.stop();
        }
    }
}

fn unix_nanos(time: SystemTime) -> u128 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

fn normalize_ipv4(ip: IpAddr) -> Option<Ipv4Addr> {
    match ip {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    }
}

async fn receive_loop(
    inner: Arc<ServiceInner>,
    socket: Arc<UdpSocket>,
    mut cancel: watch::Receiver<bool>,
) {
    let mut buf = vec![0u8; 65535];
    loop {
        if *cancel.borrow() {
            break;
        }
        let received = tokio::select! {
            _ = cancel.changed() => break,
            result = socket.recv_from(&mut buf) => result,
        };
        let (length, remote) = match received {
            Ok(value) => value,
            Err(_) => {
                if *cancel.borrow() {
                    break;
                }
                // A reset/ICMP error must not turn into a busy loop.
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };

        let Some(remote_address) = normalize_ipv4(remote.ip()) else {
            continue;
        };
        let Some(parsed) = try_parse_discover_packet(
            &buf[..length],
            Some(IpAddr::V4(remote_address)),
        ) else {
            continue;
        };

        if parsed.is_confirmable {
            let ack = build_ack_packet(parsed.message_id);
            let _ = socket.send_to(&ack, remote).await;
        }

        let peer = parsed.peer;
        if peer.device_id == inner.local_device_id {
            continue;
        }

        if is_local_address(&inner, IpAddr::V4(remote_address)) {
            // Our own broadcast reflected back by the local stack.
            continue;
        }

        update_peer(&inner, peer);

        if !try_reserve_unicast_reply(&inner, remote_address) {
            continue;
        }

        let Some(local_address) = find_local_address_on_same_subnet(remote_address) else {
            continue;
        };

        let options = DiscoverOptions {
            listen_port: inner.port,
            announce_mode: false,
            ..Default::default()
        };
        let response = match build_discover_packet(
            &inner.local_device_id,
            &inner.local_device_name,
            &local_address.to_string(),
            next_message_id(&inner),
            &options,
        ) {
            Ok(packet) => packet,
            Err(_) => continue,
        };

        let endpoint = SocketAddr::new(IpAddr::V4(remote_address), inner.port as u16);
        let _ = socket.send_to(&response, endpoint).await;
    }
}

async fn broadcast_loop(
    inner: Arc<ServiceInner>,
    socket: Arc<UdpSocket>,
    mut cancel: watch::Receiver<bool>,
) {
    loop {
        if *cancel.borrow() {
            break;
        }

        {
            let addresses = collect_local_addresses();
            *inner.local_addresses.write().unwrap() = addresses;
        }

        for network_interface in get_physical_lan_interfaces() {
            let packet = match build_discover_packet(
                &inner.local_device_id,
                &inner.local_device_name,
                &network_interface.local_address.to_string(),
                next_message_id(&inner),
                &DiscoverOptions::default(),
            ) {
                Ok(packet) => packet,
                Err(_) => continue,
            };

            let endpoint = SocketAddr::new(
                IpAddr::V4(network_interface.broadcast_address),
                inner.port as u16,
            );
            let _ = socket.send_to(&packet, endpoint).await;
        }

        remove_expired_peers(&inner);
        prune_unicast_replies(&inner);

        tokio::select! {
            _ = cancel.changed() => break,
            _ = tokio::time::sleep(Duration::from_millis(BROADCAST_INTERVAL_MILLISECONDS)) => {}
        }
    }
}

fn next_message_id(inner: &ServiceInner) -> u16 {
    let next = inner.message_id.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
    next as u16
}

fn is_local_address(inner: &ServiceInner, address: IpAddr) -> bool {
    let Some(address) = normalize_ipv4(address) else {
        return false;
    };
    inner.local_addresses.read().unwrap().contains(&address)
}

fn notify_peers_changed(inner: &ServiceInner) {
    let handler = inner.peers_changed.lock().unwrap().clone();
    if let Some(handler) = handler {
        handler();
    }
}

fn update_peer(inner: &ServiceInner, peer: LanDiscoveredPeer) {
    let changed;
    {
        let mut peers = inner.peers.lock().unwrap();
        changed = match peers.get(&peer.device_id) {
            Some(existing) => {
                existing.device_name != peer.device_name
                    || existing.wlan_ip != peer.wlan_ip
                    || existing.port != peer.port
                    || existing.device_type != peer.device_type
                    || existing.capability_bits != peer.capability_bits
            }
            None => true,
        };
        peers.insert(peer.device_id.clone(), peer);
    }

    if changed {
        notify_peers_changed(inner);
    }
}

fn remove_expired_peers(inner: &ServiceInner) {
    let now = SystemTime::now();
    let mut removed_any = false;
    {
        let mut peers = inner.peers.lock().unwrap();
        let expired: Vec<String> = peers
            .iter()
            .filter(|(_, peer)| {
                now.duration_since(peer.last_seen_utc)
                    .map(|d| d > Duration::from_secs(PEER_LIFETIME_SECONDS))
                    .unwrap_or(false)
            })
            .map(|(id, _)| id.clone())
            .collect();
        if !expired.is_empty() {
            removed_any = true;
            for device_id in expired {
                peers.remove(&device_id);
            }
        }
    }
    if removed_any {
        notify_peers_changed(inner);
    }
}

fn prune_unicast_replies(inner: &ServiceInner) {
    let now = Instant::now();
    let mut replies = inner.last_unicast_replies.lock().unwrap();
    replies.retain(|_, last| {
        now.duration_since(*last) < Duration::from_secs(60)
    });
}

fn try_reserve_unicast_reply(inner: &ServiceInner, address: Ipv4Addr) -> bool {
    let now = Instant::now();
    let mut replies = inner.last_unicast_replies.lock().unwrap();
    if let Some(last) = replies.get(&address) {
        if now.duration_since(*last)
            < Duration::from_millis(UNICAST_REPLY_INTERVAL_MILLISECONDS)
        {
            return false;
        }
    }
    replies.insert(address, now);
    true
}

fn find_local_address_on_same_subnet(remote_address: Ipv4Addr) -> Option<Ipv4Addr> {
    let remote_bytes = remote_address.octets();
    for network_interface in get_physical_lan_interfaces() {
        let local_bytes = network_interface.local_address.octets();
        let mask_bytes = network_interface.subnet_mask.octets();
        let mut same_subnet = true;
        for i in 0..4 {
            if (local_bytes[i] & mask_bytes[i]) != (remote_bytes[i] & mask_bytes[i]) {
                same_subnet = false;
                break;
            }
        }
        if same_subnet {
            return Some(network_interface.local_address);
        }
    }
    None
}

fn collect_local_addresses() -> HashSet<Ipv4Addr> {
    let mut addresses = HashSet::new();
    for network_interface in get_physical_lan_interfaces() {
        addresses.insert(network_interface.local_address);
    }
    addresses
}

// Keep the interface type referenced so doc/lint tooling sees it is part of the
// public surface even though the helper above only uses its fields.
#[allow(dead_code)]
fn _interface_type_anchor(_: &LanInterfaceInfo) {}

// Keep the default port constant linked to this module's constructor default.
#[allow(dead_code)]
const _DEFAULT_PORT: i32 = DEFAULT_PORT;
