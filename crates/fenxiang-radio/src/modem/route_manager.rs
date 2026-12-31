// SPDX-License-Identifier: MIT
// Mode B whole-machine default route, DNS, and MTU manager for communication sharing (zero drivers).
//
// Port of `Fenxiang.Radio/Modem/WindowsModemRouteManager.cs` (MIT, independent
// clean-room implementation). The manager is an RAII guard: dropping it rolls
// back any default route, DNS and interface metric it installed.

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::time::Duration;

use fenxiang_core::modem::dmodem_protocol::{DEFAULT_MTU, MAX_MTU, MIN_MTU};

use super::{escape_netsh_arg, try_run_tool, ToolOutput};

const DEFAULT_INTERFACE_METRIC: i32 = 5;
const DEFAULT_ROUTE_METRIC: i32 = 1;
const PROCESS_TIMEOUT: Duration = Duration::from_millis(5000);
const FALLBACK_DNS_SERVERS: [&str; 2] = ["223.5.5.5", "119.29.29.29"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteError {
    Argument {
        param: &'static str,
        message: String,
    },
    ArgumentOutOfRange {
        param: &'static str,
        message: String,
    },
    InvalidOperation(String),
}

impl std::fmt::Display for RouteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RouteError::Argument { message, .. }
            | RouteError::ArgumentOutOfRange { message, .. } => f.write_str(message),
            RouteError::InvalidOperation(code) => f.write_str(code),
        }
    }
}

impl std::error::Error for RouteError {}

struct RouteState {
    route_applied: bool,
    dns_applied: bool,
    metric_applied: bool,
    if_index: i32,
    if_name: String,
    gateway_ip: String,
}

/// Applies and cleanly rolls back the Windows default IPv4 route, DNS servers,
/// and MTU on the Wi-Fi Direct GO adapter for Mode B (direct machine internet).
pub struct WindowsModemRouteManager {
    sync: Mutex<RouteState>,
}

impl Default for WindowsModemRouteManager {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsModemRouteManager {
    pub fn new() -> Self {
        Self {
            sync: Mutex::new(RouteState {
                route_applied: false,
                dns_applied: false,
                metric_applied: false,
                if_index: 0,
                if_name: String::new(),
                gateway_ip: String::new(),
            }),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, RouteState> {
        self.sync.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// True when a Mode B default route is currently installed by this instance.
    pub fn is_applied(&self) -> bool {
        self.lock_state().route_applied
    }

    /// Installs the Mode B default route (`0.0.0.0/0 -> peerP2pGatewayIp`),
    /// sets cellular DNS servers, and clamps the P2P subinterface MTU. Rolls
    /// back automatically if any step fails.
    pub fn apply(
        &self,
        go_interface_index: i32,
        go_interface_name: &str,
        peer_p2p_gateway_ip: &str,
        dns_servers: Option<&[String]>,
        mtu: i32,
        is_gc_mode: bool,
    ) -> Result<(), RouteError> {
        if go_interface_name.trim().is_empty() {
            return Err(RouteError::Argument {
                param: "goInterfaceName",
                message: "Value cannot be null or whitespace. (Parameter 'goInterfaceName')"
                    .to_string(),
            });
        }
        if go_interface_index <= 0 {
            return Err(RouteError::ArgumentOutOfRange {
                param: "goInterfaceIndex",
                message: "Interface index must be positive.".to_string(),
            });
        }
        if !Self::is_valid_p2p_gateway(peer_p2p_gateway_ip, is_gc_mode) {
            return Err(RouteError::Argument {
                param: "peerP2pGatewayIp",
                message: "Gateway IP must be a valid private RFC1918 IPv4 address for the P2P link."
                    .to_string(),
            });
        }

        let clamped_mtu = clamp_mtu(mtu);
        let effective_dns = build_preferred_dns_list(dns_servers);

        let mut state = self.lock_state();
        if state.route_applied || state.dns_applied || state.metric_applied {
            rollback_locked(&mut state);
        }

        state.if_index = go_interface_index;
        state.if_name = go_interface_name.to_string();
        state.gateway_ip = peer_p2p_gateway_ip.to_string();

        let result = apply_locked(&mut state, &effective_dns, clamped_mtu);
        if let Err(err) = result {
            rollback_locked(&mut state);
            return Err(err);
        }
        Ok(())
    }

    /// Idempotently removes the default route and restores DHCP DNS on the GO
    /// interface.
    pub fn rollback(&self) {
        let mut state = self.lock_state();
        rollback_locked(&mut state);
    }

    /// Removes any leftover default route pointing to `192.168.137.2–254` or
    /// `192.168.49.1` from a previous crash or ungraceful shutdown. Safe to
    /// call during service startup without touching normal router gateways.
    pub fn cleanup_stale_routes() -> usize {
        let output = try_run_tool("route.exe", "print 0.0.0.0", PROCESS_TIMEOUT);
        if !output.success || output.stdout.trim().is_empty() {
            return 0;
        }

        let gateways = parse_stale_gateways(&output.stdout);
        let mut removed = 0usize;
        for gw in gateways {
            let args = cleanup_delete_args(&gw);
            if try_run_tool("route.exe", &args, PROCESS_TIMEOUT).success {
                removed += 1;
            }
        }
        removed
    }

    /// Validates that `ip_text` is a unicast RFC1918 private IPv4 gateway
    /// suitable for P2P sharing. When `allow_pc_go_address` is false,
    /// `192.168.137.1` (the PC's own GO address) is rejected.
    pub fn is_valid_p2p_gateway(ip_text: &str, allow_pc_go_address: bool) -> bool {
        let Ok(parsed) = ip_text.parse::<Ipv4Addr>() else {
            return false;
        };
        let b = parsed.octets();
        if b[3] == 0 || b[3] == 255 {
            return false;
        }
        if !allow_pc_go_address && b == [192, 168, 137, 1] {
            return false;
        }
        (b[0] == 192 && b[1] == 168) || b[0] == 10 || (b[0] == 172 && (16..=31).contains(&b[1]))
    }
}

impl Drop for WindowsModemRouteManager {
    fn drop(&mut self) {
        self.rollback();
    }
}

fn apply_locked(
    state: &mut RouteState,
    effective_dns: &[String],
    clamped_mtu: i32,
) -> Result<(), RouteError> {
    if try_run_tool("netsh.exe", &metric_args(state.if_index), PROCESS_TIMEOUT).success {
        state.metric_applied = true;
    }

    if !try_run_tool(
        "route.exe",
        &route_add_args(&state.gateway_ip, state.if_index),
        PROCESS_TIMEOUT,
    )
    .success
    {
        if !try_run_tool(
            "route.exe",
            &route_change_args(&state.gateway_ip, state.if_index),
            PROCESS_TIMEOUT,
        )
        .success
        {
            return Err(RouteError::InvalidOperation("route_add_failed".to_string()));
        }
    }
    state.route_applied = true;

    let primary_dns_args = primary_dns_args(&state.if_name, &effective_dns[0]);
    if !try_run_tool("netsh.exe", &primary_dns_args, PROCESS_TIMEOUT).success {
        return Err(RouteError::InvalidOperation("dns_set_failed".to_string()));
    }
    state.dns_applied = true;

    if effective_dns.len() > 1 {
        let secondary_dns_args = secondary_dns_args(&state.if_name, &effective_dns[1]);
        let _ = try_run_tool("netsh.exe", &secondary_dns_args, PROCESS_TIMEOUT);
    }

    let mtu_args = subinterface_mtu_args(state.if_index, clamped_mtu);
    let _ = try_run_tool("netsh.exe", &mtu_args, PROCESS_TIMEOUT);
    let _ = try_run_tool("ipconfig.exe", "/flushdns", PROCESS_TIMEOUT);

    Ok(())
}

fn rollback_locked(state: &mut RouteState) {
    if state.route_applied && !state.gateway_ip.trim().is_empty() {
        let delete_args = route_delete_args(&state.gateway_ip);
        let _ = try_run_tool("route.exe", &delete_args, PROCESS_TIMEOUT);
        state.route_applied = false;
    }

    if state.dns_applied && !state.if_name.trim().is_empty() {
        let reset_dns_args = rollback_dns_args(&state.if_name);
        let _ = try_run_tool("netsh.exe", &reset_dns_args, PROCESS_TIMEOUT);
        state.dns_applied = false;
    }

    if state.metric_applied && state.if_index > 0 {
        let reset_metric_args = rollback_metric_args(state.if_index);
        let _ = try_run_tool("netsh.exe", &reset_metric_args, PROCESS_TIMEOUT);
        state.metric_applied = false;
    }

    let _ = try_run_tool("ipconfig.exe", "/flushdns", PROCESS_TIMEOUT);
}

fn clamp_mtu(mtu: i32) -> i32 {
    if (MIN_MTU..=MAX_MTU).contains(&mtu) {
        mtu
    } else {
        DEFAULT_MTU
    }
}

fn metric_args(if_index: i32) -> String {
    format!(
        "interface ipv4 set interface {} metric={}",
        if_index, DEFAULT_INTERFACE_METRIC
    )
}

fn route_add_args(gateway_ip: &str, if_index: i32) -> String {
    format!(
        "add 0.0.0.0 mask 0.0.0.0 {} metric {} if {}",
        gateway_ip, DEFAULT_ROUTE_METRIC, if_index
    )
}

fn route_change_args(gateway_ip: &str, if_index: i32) -> String {
    format!(
        "change 0.0.0.0 mask 0.0.0.0 {} metric {} if {}",
        gateway_ip, DEFAULT_ROUTE_METRIC, if_index
    )
}

fn route_delete_args(gateway_ip: &str) -> String {
    format!("delete 0.0.0.0 mask 0.0.0.0 {}", gateway_ip)
}

fn cleanup_delete_args(gateway_ip: &str) -> String {
    format!("delete 0.0.0.0 mask 0.0.0.0 {}", gateway_ip)
}

fn primary_dns_args(if_name: &str, dns: &str) -> String {
    format!(
        "interface ipv4 set dnsservers name=\"{}\" static {} primary validate=no",
        escape_netsh_arg(if_name),
        dns
    )
}

fn secondary_dns_args(if_name: &str, dns: &str) -> String {
    format!(
        "interface ipv4 add dnsservers name=\"{}\" {} index=2 validate=no",
        escape_netsh_arg(if_name),
        dns
    )
}

fn rollback_dns_args(if_name: &str) -> String {
    format!(
        "interface ipv4 set dnsservers name=\"{}\" source=dhcp",
        escape_netsh_arg(if_name)
    )
}

fn rollback_metric_args(if_index: i32) -> String {
    format!(
        "interface ipv4 set interface {} metric=automatic",
        if_index
    )
}

fn subinterface_mtu_args(if_index: i32, mtu: i32) -> String {
    format!(
        "interface ipv4 set subinterface \"{}\" mtu={} store=active",
        if_index, mtu
    )
}

fn build_preferred_dns_list(carrier_dns_servers: Option<&[String]>) -> Vec<String> {
    let mut result: Vec<String> = FALLBACK_DNS_SERVERS
        .iter()
        .map(|s| s.to_string())
        .collect();
    let Some(carriers) = carrier_dns_servers else {
        return result;
    };
    for candidate in carriers {
        if let Ok(ip) = candidate.parse::<Ipv4Addr>() {
            let canonical = ip.to_string();
            if !result.iter().any(|existing| existing == &canonical) {
                result.push(canonical);
            }
        }
    }
    result
}

fn is_stale_p2p_gateway(ip_text: &str) -> bool {
    let Ok(parsed) = ip_text.parse::<Ipv4Addr>() else {
        return false;
    };
    let b = parsed.octets();
    (b[0] == 192 && b[1] == 168 && b[2] == 137 && (2..=254).contains(&b[3]))
        || (b[0] == 192 && b[1] == 168 && b[2] == 49 && b[3] == 1)
}

fn parse_stale_gateways(output: &str) -> Vec<String> {
    let mut gateways: HashSet<String> = HashSet::new();
    for raw_line in output.split(['\r', '\n']).filter(|s| !s.is_empty()) {
        let parts: Vec<&str> = raw_line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        if parts[0] != "0.0.0.0" || parts[1] != "0.0.0.0" {
            continue;
        }
        if is_stale_p2p_gateway(parts[2]) {
            gateways.insert(parts[2].to_string());
        }
    }
    gateways.into_iter().collect()
}

#[allow(dead_code)]
fn _tool_success(output: &ToolOutput) -> bool {
    output.success
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p2p_gateway_validation_rejects_invalid_and_pc_go_addresses() {
        assert!(WindowsModemRouteManager::is_valid_p2p_gateway(
            "192.168.49.1",
            false
        ));
        assert!(WindowsModemRouteManager::is_valid_p2p_gateway(
            "10.0.0.1",
            false
        ));
        assert!(WindowsModemRouteManager::is_valid_p2p_gateway(
            "172.16.0.1",
            false
        ));
        assert!(WindowsModemRouteManager::is_valid_p2p_gateway(
            "172.31.255.254",
            false
        ));
        assert!(WindowsModemRouteManager::is_valid_p2p_gateway(
            "192.168.137.2",
            false
        ));
        assert!(WindowsModemRouteManager::is_valid_p2p_gateway(
            "192.168.137.1",
            true
        ));
        assert!(!WindowsModemRouteManager::is_valid_p2p_gateway(
            "192.168.137.1",
            false
        ));
        assert!(!WindowsModemRouteManager::is_valid_p2p_gateway(
            "192.168.1.0",
            true
        ));
        assert!(!WindowsModemRouteManager::is_valid_p2p_gateway(
            "192.168.1.255",
            true
        ));
        assert!(!WindowsModemRouteManager::is_valid_p2p_gateway(
            "172.15.0.1",
            false
        ));
        assert!(!WindowsModemRouteManager::is_valid_p2p_gateway(
            "172.32.0.1",
            false
        ));
        assert!(!WindowsModemRouteManager::is_valid_p2p_gateway(
            "8.8.8.8",
            false
        ));
        assert!(!WindowsModemRouteManager::is_valid_p2p_gateway(
            "not-an-ip",
            false
        ));
    }

    #[test]
    fn stale_gateway_detection_matches_only_p2p_ranges() {
        assert!(is_stale_p2p_gateway("192.168.137.2"));
        assert!(is_stale_p2p_gateway("192.168.137.254"));
        assert!(is_stale_p2p_gateway("192.168.49.1"));
        assert!(!is_stale_p2p_gateway("192.168.137.1"));
        assert!(!is_stale_p2p_gateway("192.168.49.2"));
        assert!(!is_stale_p2p_gateway("192.168.1.1"));
        assert!(!is_stale_p2p_gateway("invalid"));
    }

    #[test]
    fn stale_route_parser_reads_route_print_lines() {
        let output = "\r\n          0.0.0.0          0.0.0.0     192.168.137.2    192.168.137.1      5\r\n\
         0.0.0.0          0.0.0.0       192.168.1.1       192.168.1.1       25\r\n\
         0.0.0.0          0.0.0.0      192.168.49.1       192.168.49.1       5\r\n\
         0.0.0.0          0.0.0.0     192.168.137.2    192.168.137.1      5\r\n";
        let mut gateways = parse_stale_gateways(output);
        gateways.sort();
        assert_eq!(gateways, vec!["192.168.137.2", "192.168.49.1"]);
    }

    #[test]
    fn preferred_dns_list_prepends_fallbacks_and_canonicalizes_carriers() {
        let fallback = build_preferred_dns_list(None);
        assert_eq!(fallback, vec!["223.5.5.5", "119.29.29.29"]);

        let carriers = vec![
            "223.5.5.5".to_string(),
            "192.168.49.1".to_string(),
            "invalid".to_string(),
            "192.168.49.1".to_string(),
        ];
        let dns = build_preferred_dns_list(Some(&carriers));
        assert_eq!(
            dns,
            vec!["223.5.5.5", "119.29.29.29", "192.168.49.1"]
        );
    }

    #[test]
    fn mtu_clamping_uses_core_bounds() {
        assert_eq!(clamp_mtu(MIN_MTU), MIN_MTU);
        assert_eq!(clamp_mtu(MAX_MTU), MAX_MTU);
        assert_eq!(clamp_mtu(1400), 1400);
        assert_eq!(clamp_mtu(MIN_MTU - 1), DEFAULT_MTU);
        assert_eq!(clamp_mtu(MAX_MTU + 1), DEFAULT_MTU);
    }

    #[test]
    fn route_dns_metric_argument_formatting_matches_reference() {
        assert_eq!(
            metric_args(7),
            "interface ipv4 set interface 7 metric=5"
        );
        assert_eq!(
            route_add_args("192.168.49.1", 7),
            "add 0.0.0.0 mask 0.0.0.0 192.168.49.1 metric 1 if 7"
        );
        assert_eq!(
            route_change_args("192.168.49.1", 7),
            "change 0.0.0.0 mask 0.0.0.0 192.168.49.1 metric 1 if 7"
        );
        assert_eq!(
            route_delete_args("192.168.49.1"),
            "delete 0.0.0.0 mask 0.0.0.0 192.168.49.1"
        );
        assert_eq!(
            cleanup_delete_args("192.168.49.1"),
            "delete 0.0.0.0 mask 0.0.0.0 192.168.49.1"
        );
        assert_eq!(
            primary_dns_args("Wi\"Fi", "223.5.5.5"),
            "interface ipv4 set dnsservers name=\"WiFi\" static 223.5.5.5 primary validate=no"
        );
        assert_eq!(
            secondary_dns_args("WLAN", "119.29.29.29"),
            "interface ipv4 add dnsservers name=\"WLAN\" 119.29.29.29 index=2 validate=no"
        );
        assert_eq!(
            rollback_dns_args("WLAN"),
            "interface ipv4 set dnsservers name=\"WLAN\" source=dhcp"
        );
        assert_eq!(
            rollback_metric_args(7),
            "interface ipv4 set interface 7 metric=automatic"
        );
        assert_eq!(
            subinterface_mtu_args(7, 1400),
            "interface ipv4 set subinterface \"7\" mtu=1400 store=active"
        );
    }

    #[test]
    fn default_manager_is_not_applied_and_drop_is_idempotent_guard() {
        let manager = WindowsModemRouteManager::new();
        assert!(!manager.is_applied());
        manager.rollback();
        assert!(!manager.is_applied());
    }
}
