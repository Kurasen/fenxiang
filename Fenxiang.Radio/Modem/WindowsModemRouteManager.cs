// SPDX-License-Identifier: MIT
// Mode B whole-machine default route, DNS, and MTU manager for communication sharing (zero drivers).

using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using Fenxiang.Core.Modem;

namespace Fenxiang.Radio.Modem;

/// <summary>
/// Applies and cleanly rolls back the Windows default IPv4 route, DNS servers,
/// and MTU on the Wi-Fi Direct GO adapter for Mode B (direct machine internet).
/// </summary>
public sealed class WindowsModemRouteManager
{
    private const int DefaultInterfaceMetric = 5;
    private const int DefaultRouteMetric = 1;
    private const int ProcessTimeoutMs = 5000;
    private static readonly string[] FallbackDnsServers = ["223.5.5.5", "119.29.29.29"];

    private readonly object _sync = new();
    private bool _routeApplied;
    private bool _dnsApplied;
    private bool _metricApplied;
    private int _ifIndex;
    private string _ifName = string.Empty;
    private string _gatewayIp = string.Empty;

    /// <summary>True when a Mode B default route is currently installed by this instance.</summary>
    public bool IsApplied
    {
        get
        {
            lock (_sync)
                return _routeApplied;
        }
    }

    /// <summary>
    /// Installs the Mode B default route (<c>0.0.0.0/0 -> peerP2pGatewayIp</c>),
    /// sets cellular DNS servers, and clamps the P2P subinterface MTU.
    /// Rolls back automatically if any step fails.
    /// </summary>
    public void Apply(
        int goInterfaceIndex,
        string goInterfaceName,
        string peerP2pGatewayIp,
        IReadOnlyList<string>? dnsServers,
        int mtu,
        bool isGcMode = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(goInterfaceName);
        if (goInterfaceIndex <= 0)
            throw new ArgumentOutOfRangeException(nameof(goInterfaceIndex), "Interface index must be positive.");
        if (!IsValidP2pGateway(peerP2pGatewayIp, allowPcGoAddress: isGcMode))
        {
            throw new ArgumentException(
                "Gateway IP must be a valid private RFC1918 IPv4 address for the P2P link.",
                nameof(peerP2pGatewayIp));
        }

        var clampedMtu = mtu is >= DModemProtocol.MinMtu and <= DModemProtocol.MaxMtu
            ? mtu
            : DModemProtocol.DefaultMtu;

        var effectiveDns = BuildPreferredDnsList(dnsServers);

        lock (_sync)
        {
            if (_routeApplied || _dnsApplied || _metricApplied)
                RollbackLocked();

            _ifIndex = goInterfaceIndex;
            _ifName = goInterfaceName;
            _gatewayIp = peerP2pGatewayIp;

            try
            {
                var metricArgs = string.Format(
                    CultureInfo.InvariantCulture,
                    "interface ipv4 set interface {0} metric={1}",
                    _ifIndex,
                    DefaultInterfaceMetric);
                if (TryRunTool("netsh.exe", metricArgs, out _))
                    _metricApplied = true;

                var routeArgs = string.Format(
                    CultureInfo.InvariantCulture,
                    "add 0.0.0.0 mask 0.0.0.0 {0} metric {1} if {2}",
                    _gatewayIp,
                    DefaultRouteMetric,
                    _ifIndex);
                if (!TryRunTool("route.exe", routeArgs, out _))
                {
                    var changeArgs = string.Format(
                        CultureInfo.InvariantCulture,
                        "change 0.0.0.0 mask 0.0.0.0 {0} metric {1} if {2}",
                        _gatewayIp,
                        DefaultRouteMetric,
                        _ifIndex);
                    RunToolChecked("route.exe", changeArgs, "route_add_failed");
                }
                _routeApplied = true;

                var primaryDnsArgs = string.Format(
                    CultureInfo.InvariantCulture,
                    "interface ipv4 set dnsservers name=\"{0}\" static {1} primary validate=no",
                    EscapeNetshArg(_ifName),
                    effectiveDns[0]);
                RunToolChecked("netsh.exe", primaryDnsArgs, "dns_set_failed");
                _dnsApplied = true;

                if (effectiveDns.Count > 1)
                {
                    var secondaryDnsArgs = string.Format(
                        CultureInfo.InvariantCulture,
                        "interface ipv4 add dnsservers name=\"{0}\" {1} index=2 validate=no",
                        EscapeNetshArg(_ifName),
                        effectiveDns[1]);
                    _ = TryRunTool("netsh.exe", secondaryDnsArgs, out _);
                }

                var mtuArgs = string.Format(
                    CultureInfo.InvariantCulture,
                    "interface ipv4 set subinterface \"{0}\" mtu={1} store=active",
                    _ifIndex,
                    clampedMtu);
                _ = TryRunTool("netsh.exe", mtuArgs, out _);

                _ = TryRunTool("ipconfig.exe", "/flushdns", out _);
            }
            catch
            {
                RollbackLocked();
                throw;
            }
        }
    }

    /// <summary>Idempotently removes the default route and restores DHCP DNS on the GO interface.</summary>
    public void Rollback()
    {
        lock (_sync)
            RollbackLocked();
    }

    /// <summary>
    /// Removes any leftover default route pointing to <c>192.168.137.2–254</c> or
    /// <c>192.168.49.1</c> from a previous crash or ungraceful shutdown.
    /// Safe to call during service startup without touching normal router gateways.
    /// </summary>
    public static int CleanupStaleRoutes()
    {
        if (!TryRunTool("route.exe", "print 0.0.0.0", out var output) || string.IsNullOrWhiteSpace(output))
            return 0;

        var gateways = new HashSet<string>(StringComparer.Ordinal);
        foreach (var rawLine in output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = rawLine.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 4)
                continue;
            if (!string.Equals(parts[0], "0.0.0.0", StringComparison.Ordinal) ||
                !string.Equals(parts[1], "0.0.0.0", StringComparison.Ordinal))
            {
                continue;
            }

            if (IsStaleP2pGateway(parts[2]))
                gateways.Add(parts[2]);
        }

        var removed = 0;
        foreach (var gw in gateways)
        {
            var args = string.Format(CultureInfo.InvariantCulture, "delete 0.0.0.0 mask 0.0.0.0 {0}", gw);
            if (TryRunTool("route.exe", args, out _))
                removed++;
        }

        return removed;
    }

    /// <summary>
    /// Validates that <paramref name="ipText"/> is a unicast RFC1918 private IPv4 gateway
    /// suitable for P2P sharing. When <paramref name="allowPcGoAddress"/> is <c>false</c>,
    /// <c>192.168.137.1</c> (the PC's own GO address) is rejected.
    /// </summary>
    public static bool IsValidP2pGateway(string ipText, bool allowPcGoAddress = false)
    {
        if (!IPAddress.TryParse(ipText, out var parsed) || parsed.AddressFamily != AddressFamily.InterNetwork)
            return false;

        var b = parsed.GetAddressBytes();
        if (b[3] is 0 or 255)
            return false;

        if (!allowPcGoAddress && b[0] == 192 && b[1] == 168 && b[2] == 137 && b[3] == 1)
            return false;

        return (b[0] == 192 && b[1] == 168) ||
               (b[0] == 10) ||
               (b[0] == 172 && b[1] is >= 16 and <= 31);
    }

    private static bool IsStaleP2pGateway(string ipText)
    {
        if (!IPAddress.TryParse(ipText, out var parsed) || parsed.AddressFamily != AddressFamily.InterNetwork)
            return false;

        var bytes = parsed.GetAddressBytes();
        return (bytes[0] == 192 && bytes[1] == 168 && bytes[2] == 137 && bytes[3] is >= 2 and <= 254) ||
               (bytes[0] == 192 && bytes[1] == 168 && bytes[2] == 49 && bytes[3] == 1);
    }

    private void RollbackLocked()
    {
        if (_routeApplied && !string.IsNullOrWhiteSpace(_gatewayIp))
        {
            var deleteArgs = string.Format(
                CultureInfo.InvariantCulture,
                "delete 0.0.0.0 mask 0.0.0.0 {0}",
                _gatewayIp);
            _ = TryRunTool("route.exe", deleteArgs, out _);
            _routeApplied = false;
        }

        if (_dnsApplied && !string.IsNullOrWhiteSpace(_ifName))
        {
            var resetDnsArgs = string.Format(
                CultureInfo.InvariantCulture,
                "interface ipv4 set dnsservers name=\"{0}\" source=dhcp",
                EscapeNetshArg(_ifName));
            _ = TryRunTool("netsh.exe", resetDnsArgs, out _);
            _dnsApplied = false;
        }

        if (_metricApplied && _ifIndex > 0)
        {
            var resetMetricArgs = string.Format(
                CultureInfo.InvariantCulture,
                "interface ipv4 set interface {0} metric=automatic",
                _ifIndex);
            _ = TryRunTool("netsh.exe", resetMetricArgs, out _);
            _metricApplied = false;
        }

        _ = TryRunTool("ipconfig.exe", "/flushdns", out _);
    }

    private static List<string> BuildPreferredDnsList(IReadOnlyList<string>? carrierDnsServers)
    {
        var result = new List<string>(FallbackDnsServers);
        if (carrierDnsServers is null)
            return result;

        foreach (var candidate in carrierDnsServers)
        {
            if (IPAddress.TryParse(candidate, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork)
            {
                var canonical = ip.ToString();
                if (!result.Contains(canonical, StringComparer.Ordinal))
                    result.Add(canonical);
            }
        }

        return result;
    }

    private static string EscapeNetshArg(string value)
        => value.Replace("\"", string.Empty, StringComparison.Ordinal).Trim();

    private static void RunToolChecked(string fileName, string arguments, string errorCode)
    {
        if (!TryRunTool(fileName, arguments, out _))
        {
            throw new InvalidOperationException(errorCode);
        }
    }

    private static bool TryRunTool(string fileName, string arguments, out string stdout)
    {
        stdout = string.Empty;
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };

            using var proc = Process.Start(psi);
            if (proc is null)
                return false;

            var output = proc.StandardOutput.ReadToEnd();
            if (!proc.WaitForExit(ProcessTimeoutMs))
            {
                try
                {
                    proc.Kill(entireProcessTree: true);
                }
                catch
                {
                    // Best effort timeout kill.
                }

                return false;
            }

            stdout = output;
            return proc.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }
}
