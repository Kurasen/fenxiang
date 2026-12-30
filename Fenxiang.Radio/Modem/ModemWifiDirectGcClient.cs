// SPDX-License-Identifier: MIT
// Native WLAN STA client (wlanapi.dll) to join a peer phone's Wi-Fi Direct GO SSID (Phone-GO / PC-GC).

using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security;
using System.Text;
using Fenxiang.Core.Modem;

namespace Fenxiang.Radio.Modem;

/// <summary>
/// Physical (non-Wi-Fi Direct) WLAN adapter metadata.
/// <see cref="ToString"/> deliberately redacts the MAC address.
/// </summary>
public sealed record ModemWlanAdapterInfo(
    Guid InterfaceGuid,
    int InterfaceIndex,
    string InterfaceName,
    string Description,
    string Mac,
    bool IsConnected)
{
    public override string ToString()
        => $"ModemWlanAdapterInfo {{ InterfaceName = {InterfaceName}, InterfaceIndex = {InterfaceIndex}, IsConnected = {IsConnected}, mac = redacted }}";
}

/// <summary>
/// Active GC connection metadata after joining a phone's Wi-Fi Direct GO SSID.
/// <see cref="ToString"/> deliberately redacts SSID and MAC.
/// </summary>
public sealed record ModemGcInfo(
    string LocalIpv4,
    string LocalMac,
    string GoIpv4,
    int InterfaceIndex,
    string InterfaceName,
    string Ssid,
    bool UsedStaticIp,
    bool UsedTemporaryProfile = true)
{
    public override string ToString()
        => $"ModemGcInfo {{ LocalIpv4 = {LocalIpv4}, GoIpv4 = {GoIpv4}, InterfaceIndex = {InterfaceIndex}, UsedStaticIp = {UsedStaticIp}, UsedTemporaryProfile = {UsedTemporaryProfile}, credentials = redacted }}";
}

/// <summary>
/// Connects the PC's physical WLAN adapter as a standard WPA2-PSK STA client to a
/// peer phone's autonomous Wi-Fi Direct GO SSID (<c>DIRECT-*</c>), preferring a
/// disk-less temporary WLAN profile so nothing is persisted to Windows' profile store,
/// and falling back to a non-hidden profile that is reliably deleted on disconnect.
/// </summary>
public sealed class ModemWifiDirectGcClient : IDisposable
{
    private const uint WlanClientVersionVista = 2;
    private const int WlanInterfaceStateConnected = 1;
    private const int WlanInterfaceStateDisconnected = 4;
    private const int WlanIntfOpcodeCurrentConnection = 7;
    private const int WlanConnectionModeProfile = 0;
    private const int WlanConnectionModeTemporaryProfile = 1;
    private const uint ErrorNotFound = 1168;
    private const int DeleteProfileMaxAttempts = 5;
    private const int DeleteProfileRetryDelayMs = 200;
    private const int Dot11BssTypeInfrastructure = 1;
    private const int PollIntervalMs = 200;
    private const int DisconnectWaitMs = 1500;
    private const int ProcessTimeoutMs = 5000;
    private const int PostDisconnectSettleMs = 400;
    private const int PreConnectScanWaitMs = 500;
    private const int ConnectRetryIntervalMs = 2500;
    private const int StaticIpDelayWhenNoDhcpMs = 1500;
    private const int StaticIpFallbackDelayWhenDhcpMs = 5500;

    private readonly object _sync = new();
    private Guid _interfaceGuid;
    private string _interfaceName = string.Empty;
    private string? _connectedSsid;
    private string? _createdProfileName;
    private bool _staticIpApplied;
    private bool _disposed;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WlanInterfaceInfo
    {
        public Guid InterfaceGuid;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string InterfaceDescription;

        public int State;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Dot11Ssid
    {
        public uint SsidLength;

        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
        public byte[] Ssid;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WlanProfileInfo
    {
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string ProfileName;

        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WlanInterfaceInfoListHeader
    {
        public uint NumberOfItems;
        public uint Index;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WlanConnectionParameters
    {
        public int WlanConnectionMode;

        [MarshalAs(UnmanagedType.LPWStr)]
        public string? Profile;

        public IntPtr Dot11Ssid;
        public IntPtr DesiredBssidList;
        public int Dot11BssType;
        public uint Flags;
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wlanapi.dll")]
    private static extern uint WlanOpenHandle(uint dwClientVersion, IntPtr pReserved, out uint pdwNegotiatedVersion, out IntPtr phClientHandle);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wlanapi.dll")]
    private static extern uint WlanCloseHandle(IntPtr hClientHandle, IntPtr pReserved);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wlanapi.dll")]
    private static extern uint WlanEnumInterfaces(IntPtr hClientHandle, IntPtr pReserved, out IntPtr ppInterfaceList);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wlanapi.dll")]
    private static extern uint WlanQueryInterface(
        IntPtr hClientHandle,
        ref Guid pInterfaceGuid,
        int opCode,
        IntPtr pReserved,
        out uint pdwDataSize,
        out IntPtr ppData,
        out int pWlanOpcodeValueType);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wlanapi.dll", CharSet = CharSet.Unicode)]
    private static extern uint WlanSetProfile(
        IntPtr hClientHandle,
        ref Guid pInterfaceGuid,
        uint dwFlags,
        string strProfileXml,
        string? strAllUserProfileSecurity,
        [MarshalAs(UnmanagedType.Bool)] bool bOverwrite,
        IntPtr pReserved,
        out uint pdwReasonCode);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wlanapi.dll", CharSet = CharSet.Unicode)]
    private static extern uint WlanConnect(
        IntPtr hClientHandle,
        ref Guid pInterfaceGuid,
        ref WlanConnectionParameters pConnectionParameters,
        IntPtr pReserved);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wlanapi.dll")]
    private static extern uint WlanDisconnect(
        IntPtr hClientHandle,
        ref Guid pInterfaceGuid,
        IntPtr pReserved);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wlanapi.dll")]
    private static extern uint WlanScan(
        IntPtr hClientHandle,
        ref Guid pInterfaceGuid,
        ref Dot11Ssid pDot11Ssid,
        IntPtr pIeData,
        IntPtr pReserved);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wlanapi.dll", CharSet = CharSet.Unicode)]
    private static extern uint WlanDeleteProfile(
        IntPtr hClientHandle,
        ref Guid pInterfaceGuid,
        string strProfileName,
        IntPtr pReserved);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wlanapi.dll")]
    private static extern uint WlanGetProfileList(
        IntPtr hClientHandle,
        ref Guid pInterfaceGuid,
        IntPtr pReserved,
        out IntPtr ppProfileList);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wlanapi.dll", CharSet = CharSet.Unicode)]
    private static extern uint WlanGetProfile(
        IntPtr hClientHandle,
        ref Guid pInterfaceGuid,
        string strProfileName,
        IntPtr pReserved,
        out IntPtr pstrProfileXml,
        ref uint pdwFlags,
        out uint pdwGrantedAccess);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wlanapi.dll")]
    private static extern void WlanFreeMemory(IntPtr pMemory);

    /// <summary>Finds the primary physical (non-Wi-Fi Direct) WLAN adapter and its MAC/index.</summary>
    public static bool TryGetPrimaryWlanAdapter(out ModemWlanAdapterInfo? adapter)
    {
        adapter = null;
        var handle = IntPtr.Zero;
        var listPtr = IntPtr.Zero;
        try
        {
            if (WlanOpenHandle(WlanClientVersionVista, IntPtr.Zero, out _, out handle) != 0 || handle == IntPtr.Zero)
                return false;
            if (WlanEnumInterfaces(handle, IntPtr.Zero, out listPtr) != 0 || listPtr == IntPtr.Zero)
                return false;

            var nics = NetworkInterface.GetAllNetworkInterfaces();
            var header = Marshal.PtrToStructure<WlanInterfaceInfoListHeader>(listPtr);
            var itemSize = Marshal.SizeOf<WlanInterfaceInfo>();
            var baseOffset = Marshal.SizeOf<WlanInterfaceInfoListHeader>();

            for (uint i = 0; i < header.NumberOfItems; i++)
            {
                var itemPtr = IntPtr.Add(listPtr, baseOffset + checked((int)(i * (uint)itemSize)));
                var info = Marshal.PtrToStructure<WlanInterfaceInfo>(itemPtr);
                if (!string.IsNullOrWhiteSpace(info.InterfaceDescription) &&
                    info.InterfaceDescription.Contains("Wi-Fi Direct", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var nic = nics.FirstOrDefault(n =>
                    Guid.TryParse(n.Id, out var nicGuid) && nicGuid == info.InterfaceGuid);
                if (nic is null)
                    continue;

                byte[] mac6;
                try
                {
                    mac6 = nic.GetPhysicalAddress().GetAddressBytes();
                }
                catch
                {
                    continue;
                }

                if (mac6.Length != 6 || (mac6[0] & 1) != 0 || mac6.All(b => b == 0))
                    continue;

                int ifIndex;
                try
                {
                    ifIndex = nic.GetIPProperties().GetIPv4Properties().Index;
                }
                catch
                {
                    continue;
                }

                var macText = string.Join(':', mac6.Select(b => b.ToString("x2", CultureInfo.InvariantCulture)));
                adapter = new ModemWlanAdapterInfo(
                    info.InterfaceGuid,
                    ifIndex,
                    nic.Name,
                    info.InterfaceDescription,
                    macText,
                    info.State == WlanInterfaceStateConnected);
                return true;
            }
        }
        catch
        {
            return false;
        }
        finally
        {
            if (listPtr != IntPtr.Zero)
                WlanFreeMemory(listPtr);
            if (handle != IntPtr.Zero)
                _ = WlanCloseHandle(handle, IntPtr.Zero);
        }

        return false;
    }

    /// <summary>
    /// Crash/upgrade cleanup helper: deletes any leftover manual WPA2-PSK/AES
    /// <c>DIRECT-*</c> WLAN profiles on physical WLAN adapters that are not
    /// currently connected. Never touches normal user Wi-Fi profiles.
    /// </summary>
    public static int CleanupStaleDirectProfiles()
    {
        var deleted = 0;
        var handle = IntPtr.Zero;
        var ifListPtr = IntPtr.Zero;
        try
        {
            if (WlanOpenHandle(WlanClientVersionVista, IntPtr.Zero, out _, out handle) != 0 || handle == IntPtr.Zero)
                return 0;
            if (WlanEnumInterfaces(handle, IntPtr.Zero, out ifListPtr) != 0 || ifListPtr == IntPtr.Zero)
                return 0;

            var ifHeader = Marshal.PtrToStructure<WlanInterfaceInfoListHeader>(ifListPtr);
            var ifItemSize = Marshal.SizeOf<WlanInterfaceInfo>();
            var ifBaseOffset = Marshal.SizeOf<WlanInterfaceInfoListHeader>();
            var profItemSize = Marshal.SizeOf<WlanProfileInfo>();
            var profBaseOffset = Marshal.SizeOf<WlanInterfaceInfoListHeader>();

            for (uint i = 0; i < ifHeader.NumberOfItems; i++)
            {
                var ifPtr = IntPtr.Add(ifListPtr, ifBaseOffset + checked((int)(i * (uint)ifItemSize)));
                var ifInfo = Marshal.PtrToStructure<WlanInterfaceInfo>(ifPtr);
                if (!string.IsNullOrWhiteSpace(ifInfo.InterfaceDescription) &&
                    ifInfo.InterfaceDescription.Contains("Wi-Fi Direct", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var guid = ifInfo.InterfaceGuid;
                var profListPtr = IntPtr.Zero;
                try
                {
                    if (WlanGetProfileList(handle, ref guid, IntPtr.Zero, out profListPtr) != 0 || profListPtr == IntPtr.Zero)
                        continue;

                    var profHeader = Marshal.PtrToStructure<WlanInterfaceInfoListHeader>(profListPtr);
                    for (uint j = 0; j < profHeader.NumberOfItems; j++)
                    {
                        var profPtr = IntPtr.Add(profListPtr, profBaseOffset + checked((int)(j * (uint)profItemSize)));
                        var profInfo = Marshal.PtrToStructure<WlanProfileInfo>(profPtr);
                        var profName = profInfo.ProfileName;
                        if (string.IsNullOrWhiteSpace(profName) ||
                            !profName.StartsWith("DIRECT-", StringComparison.Ordinal))
                        {
                            continue;
                        }

                        if (IsConnectedToSsid(guid, profName))
                            continue;

                        var xmlPtr = IntPtr.Zero;
                        try
                        {
                            uint flags = 0;
                            if (WlanGetProfile(handle, ref guid, profName, IntPtr.Zero, out xmlPtr, ref flags, out _) != 0 ||
                                xmlPtr == IntPtr.Zero)
                            {
                                continue;
                            }

                            var xml = Marshal.PtrToStringUni(xmlPtr);
                            if (DModemProtocol.IsStaleFenxiangDirectProfile(profName, xml) &&
                                WlanDeleteProfile(handle, ref guid, profName, IntPtr.Zero) == 0)
                            {
                                deleted++;
                            }
                        }
                        finally
                        {
                            if (xmlPtr != IntPtr.Zero)
                                WlanFreeMemory(xmlPtr);
                        }
                    }
                }
                finally
                {
                    if (profListPtr != IntPtr.Zero)
                        WlanFreeMemory(profListPtr);
                }
            }
        }
        catch
        {
            // Best-effort cleanup.
        }
        finally
        {
            if (ifListPtr != IntPtr.Zero)
                WlanFreeMemory(ifListPtr);
            if (handle != IntPtr.Zero)
                _ = WlanCloseHandle(handle, IntPtr.Zero);
        }

        return deleted;
    }

    /// <summary>
    /// Disconnects any active (non-disconnected) physical WLAN adapter so switching to
    /// the phone's Wi-Fi Direct GO does not compete with another Wi-Fi hotspot.
    /// Returns the number of physical WLAN adapters for which disconnect was issued.
    /// </summary>
    public static async Task<int> DisconnectActiveWlanAsync(TimeSpan timeout, CancellationToken ct = default)
    {
        if (timeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(timeout), "Timeout must be positive.");

        var handle = IntPtr.Zero;
        var disconnectedCount = 0;
        try
        {
            if (WlanOpenHandle(WlanClientVersionVista, IntPtr.Zero, out _, out handle) != 0 || handle == IntPtr.Zero)
                return 0;

            var activeGuids = EnumerateNonDisconnectedPhysicalWlanGuids(handle);
            if (activeGuids.Count == 0)
                return 0;

            var targetGuids = new HashSet<Guid>();
            foreach (var guid in activeGuids)
            {
                ct.ThrowIfCancellationRequested();
                var target = guid;
                if (WlanDisconnect(handle, ref target, IntPtr.Zero) == 0)
                {
                    targetGuids.Add(target);
                    disconnectedCount++;
                }
            }

            if (targetGuids.Count == 0)
                return disconnectedCount;

            var sw = Stopwatch.StartNew();
            while (sw.Elapsed < timeout)
            {
                ct.ThrowIfCancellationRequested();

                var remaining = EnumerateNonDisconnectedPhysicalWlanGuids(handle);
                if (!remaining.Any(targetGuids.Contains))
                    break;

                var left = timeout - sw.Elapsed;
                if (left <= TimeSpan.Zero)
                    break;

                var step = left < TimeSpan.FromMilliseconds(100) ? left : TimeSpan.FromMilliseconds(100);
                await Task.Delay(step, ct).ConfigureAwait(false);
            }

            await Task.Delay(PostDisconnectSettleMs, ct).ConfigureAwait(false);

            return disconnectedCount;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return disconnectedCount;
        }
        finally
        {
            if (handle != IntPtr.Zero)
                _ = WlanCloseHandle(handle, IntPtr.Zero);
        }
    }

    private static List<Guid> EnumerateNonDisconnectedPhysicalWlanGuids(IntPtr handle)
    {
        var result = new List<Guid>();
        var listPtr = IntPtr.Zero;
        try
        {
            if (WlanEnumInterfaces(handle, IntPtr.Zero, out listPtr) != 0 || listPtr == IntPtr.Zero)
                return result;

            var header = Marshal.PtrToStructure<WlanInterfaceInfoListHeader>(listPtr);
            var itemSize = Marshal.SizeOf<WlanInterfaceInfo>();
            var baseOffset = Marshal.SizeOf<WlanInterfaceInfoListHeader>();
            for (uint i = 0; i < header.NumberOfItems; i++)
            {
                var itemPtr = IntPtr.Add(listPtr, baseOffset + checked((int)(i * (uint)itemSize)));
                var info = Marshal.PtrToStructure<WlanInterfaceInfo>(itemPtr);
                if (!string.IsNullOrWhiteSpace(info.InterfaceDescription) &&
                    info.InterfaceDescription.Contains("Wi-Fi Direct", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (info.State != WlanInterfaceStateDisconnected)
                    result.Add(info.InterfaceGuid);
            }
        }
        catch
        {
            // Best-effort enumeration.
        }
        finally
        {
            if (listPtr != IntPtr.Zero)
                WlanFreeMemory(listPtr);
        }

        return result;
    }

    /// <summary>
    /// Connects the physical WLAN adapter to the phone's GO <paramref name="ssid"/> using a
    /// disk-less temporary WPA2-PSK profile (with a persisted non-hidden profile fallback),
    /// and waits for a matching subnet IPv4.
    /// </summary>
    public async Task<ModemGcInfo> ConnectAsync(
        string ssid,
        string passphrase,
        string expectedGoIpv4,
        string? suggestedGcIpv4,
        bool expectDhcp,
        TimeSpan timeout,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ssid);
        ArgumentException.ThrowIfNullOrWhiteSpace(passphrase);
        if (timeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(timeout), "Timeout must be positive.");
        if (!IPAddress.TryParse(expectedGoIpv4, out var goIp) || goIp.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException("Expected GO IPv4 address is invalid.", nameof(expectedGoIpv4));

        if (!TryGetPrimaryWlanAdapter(out var adapter) || adapter is null)
            throw new RadioException(RadioFailureReason.WifiDirectFailed, "no_physical_wlan_adapter");

        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_connectedSsid is not null || _createdProfileName is not null)
                throw new InvalidOperationException("The modem Wi-Fi Direct GC client is already connected.");
        }

        var goBytes = goIp.GetAddressBytes();
        var tempProfileXml = BuildWpa2ProfileXml(ssid, passphrase, nonBroadcast: true);
        var guid = adapter.InterfaceGuid;
        var usedTemporaryProfile = false;

        try
        {
            var sw = Stopwatch.StartNew();
            TryTriggerDirectedScan(guid, ssid);
            await Task.Delay(PreConnectScanWaitMs, ct).ConfigureAwait(false);

            IssueWlanConnect(guid, adapter.InterfaceName, ssid, passphrase, tempProfileXml, ref usedTemporaryProfile);
            var lastConnectAttemptMs = sw.ElapsedMilliseconds;
            var l2ConnectedAtMs = -1L;
            var staticIpAttempted = false;
            var staticIpApplied = false;
            var staticIpFailed = false;
            var requireExactStaticIp = !expectDhcp && IsValidSameSubnetHostIp(suggestedGcIpv4, goBytes);
            var exactTargetIp = requireExactStaticIp ? IPAddress.Parse(suggestedGcIpv4!.Trim()) : null;

            while (sw.Elapsed < timeout)
            {
                ct.ThrowIfCancellationRequested();

                if (IsConnectedToSsid(guid, ssid))
                {
                    if (l2ConnectedAtMs < 0)
                        l2ConnectedAtMs = sw.ElapsedMilliseconds;

                    if (requireExactStaticIp && exactTargetIp is not null && !staticIpFailed)
                    {
                        var exactIp = TryFindPreferredExactIpv4(adapter.InterfaceIndex, exactTargetIp);
                        if (!string.IsNullOrEmpty(exactIp))
                        {
                            return new ModemGcInfo(
                                exactIp,
                                adapter.Mac,
                                goIp.ToString(),
                                adapter.InterfaceIndex,
                                adapter.InterfaceName,
                                ssid,
                                staticIpApplied,
                                usedTemporaryProfile);
                        }

                        if (!staticIpAttempted)
                        {
                            staticIpAttempted = true;
                            var staticArgs = string.Format(
                                CultureInfo.InvariantCulture,
                                "interface ipv4 set address name=\"{0}\" static {1} 255.255.255.0",
                                EscapeNetshArg(adapter.InterfaceName),
                                exactTargetIp);
                            if (TryRunNetsh(staticArgs))
                            {
                                staticIpApplied = true;
                                lock (_sync)
                                    _staticIpApplied = true;
                            }
                            else
                            {
                                staticIpFailed = true;
                            }
                        }

                        await Task.Delay(PollIntervalMs, ct).ConfigureAwait(false);
                        continue;
                    }

                    var localIp = TryFindMatchingSubnetIpv4(adapter.InterfaceIndex, goBytes);
                    if (!string.IsNullOrEmpty(localIp))
                    {
                        return new ModemGcInfo(
                            localIp,
                            adapter.Mac,
                            goIp.ToString(),
                            adapter.InterfaceIndex,
                            adapter.InterfaceName,
                            ssid,
                            staticIpApplied,
                            usedTemporaryProfile);
                    }

                    var elapsedSinceL2 = sw.ElapsedMilliseconds - l2ConnectedAtMs;
                    var staticThresholdMs = expectDhcp ? StaticIpFallbackDelayWhenDhcpMs : StaticIpDelayWhenNoDhcpMs;
                    if (!staticIpAttempted &&
                        elapsedSinceL2 >= staticThresholdMs &&
                        IsValidSameSubnetHostIp(suggestedGcIpv4, goBytes))
                    {
                        staticIpAttempted = true;
                        var staticArgs = string.Format(
                            CultureInfo.InvariantCulture,
                            "interface ipv4 set address name=\"{0}\" static {1} 255.255.255.0",
                            EscapeNetshArg(adapter.InterfaceName),
                            suggestedGcIpv4!.Trim());
                        if (TryRunNetsh(staticArgs))
                        {
                            staticIpApplied = true;
                            lock (_sync)
                                _staticIpApplied = true;
                        }
                    }
                }
                else
                {
                    l2ConnectedAtMs = -1L;
                    if (sw.ElapsedMilliseconds - lastConnectAttemptMs >= ConnectRetryIntervalMs &&
                        TryGetInterfaceState(guid) == WlanInterfaceStateDisconnected)
                    {
                        TryTriggerDirectedScan(guid, ssid);
                        await Task.Delay(PreConnectScanWaitMs, ct).ConfigureAwait(false);
                        try
                        {
                            IssueWlanConnect(guid, adapter.InterfaceName, ssid, passphrase, tempProfileXml, ref usedTemporaryProfile);
                        }
                        catch
                        {
                            // Retry again on the next interval if the timeout budget remains.
                        }
                        lastConnectAttemptMs = sw.ElapsedMilliseconds;
                    }
                }

                await Task.Delay(PollIntervalMs, ct).ConfigureAwait(false);
            }

            throw new RadioException(RadioFailureReason.Timeout, "gc_connect_timeout");
        }
        catch
        {
            Disconnect();
            throw;
        }
    }

    private void IssueWlanConnect(
        Guid guid,
        string interfaceName,
        string ssid,
        string passphrase,
        string tempProfileXml,
        ref bool usedTemporaryProfile)
    {
        var handle = IntPtr.Zero;
        try
        {
            var openErr = WlanOpenHandle(WlanClientVersionVista, IntPtr.Zero, out _, out handle);
            if (openErr != 0 || handle == IntPtr.Zero)
                throw new RadioException(RadioFailureReason.WifiDirectFailed, $"wlan_open_failed:{openErr}", unchecked((int)openErr));

            var tempConnParams = new WlanConnectionParameters
            {
                WlanConnectionMode = WlanConnectionModeTemporaryProfile,
                Profile = tempProfileXml,
                Dot11Ssid = IntPtr.Zero,
                DesiredBssidList = IntPtr.Zero,
                Dot11BssType = Dot11BssTypeInfrastructure,
                Flags = 0,
            };

            var tempConnErr = WlanConnect(handle, ref guid, ref tempConnParams, IntPtr.Zero);
            usedTemporaryProfile = tempConnErr == 0;
            if (usedTemporaryProfile)
            {
                lock (_sync)
                {
                    _interfaceGuid = guid;
                    _interfaceName = interfaceName;
                    _connectedSsid = ssid;
                    _createdProfileName = null;
                    _staticIpApplied = false;
                }
            }
            else
            {
                // Fallback if temporary profile mode is rejected: use a non-hidden profile
                // so Windows never leaves a permanent grayed-out hidden entry in the Wi-Fi list.
                var fallbackProfileXml = BuildWpa2ProfileXml(ssid, passphrase, nonBroadcast: false);
                var setErr = WlanSetProfile(handle, ref guid, 0, fallbackProfileXml, null, bOverwrite: true, IntPtr.Zero, out var reasonCode);
                if (setErr != 0)
                    throw new RadioException(RadioFailureReason.WifiDirectFailed, $"wlan_set_profile_failed:{setErr}:{reasonCode}", unchecked((int)setErr));

                lock (_sync)
                {
                    _interfaceGuid = guid;
                    _interfaceName = interfaceName;
                    _connectedSsid = ssid;
                    _createdProfileName = ssid;
                    _staticIpApplied = false;
                }

                var connParams = new WlanConnectionParameters
                {
                    WlanConnectionMode = WlanConnectionModeProfile,
                    Profile = ssid,
                    Dot11Ssid = IntPtr.Zero,
                    DesiredBssidList = IntPtr.Zero,
                    Dot11BssType = Dot11BssTypeInfrastructure,
                    Flags = 0,
                };

                var connErr = WlanConnect(handle, ref guid, ref connParams, IntPtr.Zero);
                if (connErr != 0)
                    throw new RadioException(RadioFailureReason.WifiDirectFailed, $"wlan_connect_failed:{connErr}", unchecked((int)connErr));
            }
        }
        finally
        {
            if (handle != IntPtr.Zero)
                _ = WlanCloseHandle(handle, IntPtr.Zero);
        }
    }

    private static void TryTriggerDirectedScan(Guid targetGuid, string ssid)
    {
        var ssidBytes = Encoding.UTF8.GetBytes(ssid);
        if (ssidBytes.Length is 0 or > 32)
            return;

        var padded = new byte[32];
        Buffer.BlockCopy(ssidBytes, 0, padded, 0, ssidBytes.Length);
        var dot11Ssid = new Dot11Ssid
        {
            SsidLength = (uint)ssidBytes.Length,
            Ssid = padded,
        };

        var handle = IntPtr.Zero;
        try
        {
            if (WlanOpenHandle(WlanClientVersionVista, IntPtr.Zero, out _, out handle) != 0 || handle == IntPtr.Zero)
                return;
            var target = targetGuid;
            _ = WlanScan(handle, ref target, ref dot11Ssid, IntPtr.Zero, IntPtr.Zero);
        }
        catch
        {
            // Best-effort directed scan.
        }
        finally
        {
            if (handle != IntPtr.Zero)
                _ = WlanCloseHandle(handle, IntPtr.Zero);
        }
    }

    private static int TryGetInterfaceState(Guid targetGuid)
    {
        var handle = IntPtr.Zero;
        var listPtr = IntPtr.Zero;
        try
        {
            if (WlanOpenHandle(WlanClientVersionVista, IntPtr.Zero, out _, out handle) != 0 || handle == IntPtr.Zero)
                return -1;
            if (WlanEnumInterfaces(handle, IntPtr.Zero, out listPtr) != 0 || listPtr == IntPtr.Zero)
                return -1;

            var header = Marshal.PtrToStructure<WlanInterfaceInfoListHeader>(listPtr);
            var itemSize = Marshal.SizeOf<WlanInterfaceInfo>();
            var baseOffset = Marshal.SizeOf<WlanInterfaceInfoListHeader>();
            for (uint i = 0; i < header.NumberOfItems; i++)
            {
                var itemPtr = IntPtr.Add(listPtr, baseOffset + checked((int)(i * (uint)itemSize)));
                var info = Marshal.PtrToStructure<WlanInterfaceInfo>(itemPtr);
                if (info.InterfaceGuid == targetGuid)
                    return info.State;
            }
        }
        catch
        {
            return -1;
        }
        finally
        {
            if (listPtr != IntPtr.Zero)
                WlanFreeMemory(listPtr);
            if (handle != IntPtr.Zero)
                _ = WlanCloseHandle(handle, IntPtr.Zero);
        }

        return -1;
    }

    /// <summary>
    /// Restores DHCP (if static IP was set), disconnects only if still attached to the
    /// tracked GO SSID, and deletes any fallback persisted profile with retries.
    /// </summary>
    public void Disconnect()
    {
        Guid guid;
        string ifName;
        string? connectedSsid;
        string? profileName;
        bool restoreDhcp;

        lock (_sync)
        {
            guid = _interfaceGuid;
            ifName = _interfaceName;
            connectedSsid = _connectedSsid;
            profileName = _createdProfileName;
            restoreDhcp = _staticIpApplied;

            _connectedSsid = null;
            _createdProfileName = null;
            _staticIpApplied = false;
        }

        if (restoreDhcp && !string.IsNullOrWhiteSpace(ifName))
        {
            var dhcpArgs = string.Format(
                CultureInfo.InvariantCulture,
                "interface ipv4 set address name=\"{0}\" source=dhcp",
                EscapeNetshArg(ifName));
            _ = TryRunNetsh(dhcpArgs);
        }

        if (guid == Guid.Empty || (connectedSsid is null && profileName is null))
            return;

        var handle = IntPtr.Zero;
        try
        {
            if (WlanOpenHandle(WlanClientVersionVista, IntPtr.Zero, out _, out handle) != 0 || handle == IntPtr.Zero)
                return;

            if (connectedSsid is not null && IsConnectedToSsid(guid, connectedSsid))
            {
                _ = WlanDisconnect(handle, ref guid, IntPtr.Zero);
                var waitSw = Stopwatch.StartNew();
                while (waitSw.ElapsedMilliseconds < DisconnectWaitMs && IsConnectedToSsid(guid, connectedSsid))
                    Thread.Sleep(100);
            }

            if (profileName is not null)
            {
                for (var attempt = 0; attempt < DeleteProfileMaxAttempts; attempt++)
                {
                    var delErr = WlanDeleteProfile(handle, ref guid, profileName, IntPtr.Zero);
                    if (delErr == 0 || delErr == ErrorNotFound)
                        break;
                    if (attempt + 1 < DeleteProfileMaxAttempts)
                        Thread.Sleep(DeleteProfileRetryDelayMs);
                }
            }
        }
        catch
        {
            // Best-effort cleanup.
        }
        finally
        {
            if (handle != IntPtr.Zero)
                _ = WlanCloseHandle(handle, IntPtr.Zero);
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
                return;
            _disposed = true;
        }

        Disconnect();
    }

    private static string BuildWpa2ProfileXml(string ssid, string passphrase, bool nonBroadcast)
    {
        var escapedSsid = SecurityElement.Escape(ssid) ?? string.Empty;
        var escapedKey = SecurityElement.Escape(passphrase) ?? string.Empty;
        var ssidHex = Convert.ToHexString(Encoding.UTF8.GetBytes(ssid));
        var nonBroadcastText = nonBroadcast ? "true" : "false";
        return $"""
            <?xml version="1.0"?>
            <WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
              <name>{escapedSsid}</name>
              <SSIDConfig>
                <SSID>
                  <hex>{ssidHex}</hex>
                  <name>{escapedSsid}</name>
                </SSID>
                <nonBroadcast>{nonBroadcastText}</nonBroadcast>
              </SSIDConfig>
              <connectionType>ESS</connectionType>
              <connectionMode>manual</connectionMode>
              <MSM>
                <security>
                  <authEncryption>
                    <authentication>WPA2PSK</authentication>
                    <encryption>AES</encryption>
                    <useOneX>false</useOneX>
                  </authEncryption>
                  <sharedKey>
                    <keyType>passPhrase</keyType>
                    <protected>false</protected>
                    <keyMaterial>{escapedKey}</keyMaterial>
                  </sharedKey>
                </security>
              </MSM>
            </WLANProfile>
            """;
    }

    private static bool IsConnectedToSsid(Guid targetGuid, string expectedSsid)
    {
        var handle = IntPtr.Zero;
        var dataPtr = IntPtr.Zero;
        try
        {
            if (WlanOpenHandle(WlanClientVersionVista, IntPtr.Zero, out _, out handle) != 0 || handle == IntPtr.Zero)
                return false;
            if (WlanQueryInterface(
                    handle,
                    ref targetGuid,
                    WlanIntfOpcodeCurrentConnection,
                    IntPtr.Zero,
                    out var dataSize,
                    out dataPtr,
                    out _) != 0 ||
                dataPtr == IntPtr.Zero ||
                dataSize < 556)
            {
                return false;
            }

            var state = Marshal.ReadInt32(dataPtr, 0);
            if (state != WlanInterfaceStateConnected)
                return false;

            var profileName = Marshal.PtrToStringUni(IntPtr.Add(dataPtr, 8), 256);
            var nullIdx = profileName.IndexOf('\0');
            if (nullIdx >= 0)
                profileName = profileName[..nullIdx];

            if (string.Equals(profileName, expectedSsid, StringComparison.Ordinal))
                return true;

            var ssidLen = (uint)Marshal.ReadInt32(dataPtr, 520);
            if (ssidLen is > 0 and <= 32)
            {
                var ssidBytes = new byte[ssidLen];
                Marshal.Copy(IntPtr.Add(dataPtr, 524), ssidBytes, 0, (int)ssidLen);
                var connectedSsid = Encoding.UTF8.GetString(ssidBytes);
                if (string.Equals(connectedSsid, expectedSsid, StringComparison.Ordinal))
                    return true;
            }
        }
        catch
        {
            return false;
        }
        finally
        {
            if (dataPtr != IntPtr.Zero)
                WlanFreeMemory(dataPtr);
            if (handle != IntPtr.Zero)
                _ = WlanCloseHandle(handle, IntPtr.Zero);
        }

        return false;
    }

    /// <summary>
    /// Crash-recovery helper: restores DHCP on the primary physical WLAN adapter ONLY if
    /// DHCP is disabled and every non-APIPA IPv4 address on it lies inside <c>192.168.49.0/24</c>.
    /// </summary>
    public static bool RestoreDhcpIfStuckOnP2pStaticIp()
    {
        if (!TryGetPrimaryWlanAdapter(out var adapter) || adapter is null)
            return false;

        try
        {
            var nic = NetworkInterface.GetAllNetworkInterfaces()
                .FirstOrDefault(n => Guid.TryParse(n.Id, out var g) && g == adapter.InterfaceGuid);
            if (nic is null)
                return false;

            var props = nic.GetIPProperties();
            if (props.GetIPv4Properties().IsDhcpEnabled)
                return false;

            var nonApipa = new List<byte[]>();
            foreach (var ua in props.UnicastAddresses)
            {
                if (ua.Address.AddressFamily != AddressFamily.InterNetwork)
                    continue;
                var b = ua.Address.GetAddressBytes();
                if (b[0] == 169 && b[1] == 254)
                    continue;
                nonApipa.Add(b);
            }

            if (nonApipa.Count == 0 || !nonApipa.All(b => b[0] == 192 && b[1] == 168 && b[2] == 49))
                return false;

            var dhcpArgs = string.Format(
                CultureInfo.InvariantCulture,
                "interface ipv4 set address name=\"{0}\" source=dhcp",
                EscapeNetshArg(adapter.InterfaceName));
            return TryRunNetsh(dhcpArgs);
        }
        catch
        {
            return false;
        }
    }

    private static string? TryFindPreferredExactIpv4(int ifIndex, IPAddress exactIp)
    {
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                IPInterfaceProperties props;
                int curIndex;
                try
                {
                    props = nic.GetIPProperties();
                    curIndex = props.GetIPv4Properties().Index;
                }
                catch
                {
                    continue;
                }

                if (curIndex != ifIndex)
                    continue;

                foreach (var ua in props.UnicastAddresses)
                {
                    if (ua.Address.AddressFamily == AddressFamily.InterNetwork &&
                        ua.Address.Equals(exactIp) &&
                        ua.DuplicateAddressDetectionState == DuplicateAddressDetectionState.Preferred)
                    {
                        return ua.Address.ToString();
                    }
                }
            }
        }
        catch
        {
            // Adapter properties may race during static IP transition.
        }

        return null;
    }

    private static string? TryFindMatchingSubnetIpv4(int ifIndex, byte[] goBytes)
    {
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                IPInterfaceProperties props;
                int curIndex;
                try
                {
                    props = nic.GetIPProperties();
                    curIndex = props.GetIPv4Properties().Index;
                }
                catch
                {
                    continue;
                }

                if (curIndex != ifIndex)
                    continue;

                foreach (var ua in props.UnicastAddresses)
                {
                    if (ua.Address.AddressFamily != AddressFamily.InterNetwork)
                        continue;

                    var b = ua.Address.GetAddressBytes();
                    if (b[0] == 169 && b[1] == 254)
                        continue;

                    if (b[0] == goBytes[0] && b[1] == goBytes[1] && b[2] == goBytes[2] && b[3] != goBytes[3])
                        return ua.Address.ToString();
                }
            }
        }
        catch
        {
            // Adapter properties may race during connect.
        }

        return null;
    }

    private static bool IsValidSameSubnetHostIp(string? ipText, byte[] goBytes)
    {
        if (string.IsNullOrWhiteSpace(ipText) ||
            !IPAddress.TryParse(ipText.Trim(), out var ip) ||
            ip.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        var b = ip.GetAddressBytes();
        return b[0] == goBytes[0] &&
               b[1] == goBytes[1] &&
               b[2] == goBytes[2] &&
               b[3] is >= 1 and <= 254 &&
               b[3] != goBytes[3];
    }

    private static string EscapeNetshArg(string value)
        => value.Replace("\"", string.Empty, StringComparison.Ordinal).Trim();

    private static bool TryRunNetsh(string arguments)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "netsh.exe",
                Arguments = arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };

            using var proc = Process.Start(psi);
            if (proc is null)
                return false;

            if (!proc.WaitForExit(ProcessTimeoutMs))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return false;
            }

            return proc.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }
}
