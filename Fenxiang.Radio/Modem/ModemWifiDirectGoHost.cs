// SPDX-License-Identifier: MIT
// Dedicated WinRT autonomous Wi-Fi Direct GO host for communication sharing (never uses ICS/Mobile Hotspot).

using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Windows.Devices.WiFiDirect;

namespace Fenxiang.Radio.Modem;

/// <summary>
/// Active Wi-Fi Direct Group Owner metadata for communication sharing.
/// <see cref="ToString"/> deliberately redacts SSID, passphrase and MAC.
/// </summary>
public sealed record ModemGoInfo(
    string Ssid,
    string Passphrase,
    string GoMac,
    string GoIpv4,
    int FrequencyMhz,
    int InterfaceIndex,
    string InterfaceName)
{
    public override string ToString()
        => $"ModemGoInfo {{ GoIpv4 = {GoIpv4}, FrequencyMhz = {FrequencyMhz}, InterfaceIndex = {InterfaceIndex}, credentials = redacted }}";
}

/// <summary>
/// Starts a pure autonomous WinRT Wi-Fi Direct Group Owner (<c>192.168.137.1</c>)
/// without touching Windows Mobile Hotspot / ICS so Mode B routing stays clean.
/// </summary>
public sealed class ModemWifiDirectGoHost : IDisposable
{
    public const string DefaultGoIpv4 = "192.168.137.1";
    public const int DefaultFrequencyMhz = 5745; // Channel 149 (5 GHz)
    private const int PassphraseLength = 8;
    private const string PassphraseAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    private const int MaxStartAttempts = 3;
    private const int RetryDelayMilliseconds = 1200;
    private const int StopWaitMilliseconds = 2000;
    private const int TransientSettleTimeoutMilliseconds = 3500;
    private const int TransientSettlePollMilliseconds = 200;
    private const uint WlanClientVersionVista = 2;
    private const int WlanIntfOpcodeChannelNumber = 8;

    private static readonly IPAddress GoAddress = IPAddress.Parse(DefaultGoIpv4);

    private readonly object _sync = new();
    private WiFiDirectAdvertisementPublisher? _publisher;
    private string? _publisherError;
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
    private struct WlanInterfaceInfoListHeader
    {
        public uint NumberOfItems;
        public uint Index;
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
    [DllImport("wlanapi.dll")]
    private static extern void WlanFreeMemory(IntPtr pMemory);

    /// <summary>Starts the autonomous GO and waits until the <c>192.168.137.1</c> adapter is up.</summary>
    public async Task<ModemGoInfo> StartAsync(TimeSpan timeout, CancellationToken ct = default)
    {
        if (timeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(timeout), "Timeout must be positive.");

        var ssid = "DIRECT-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(3)) + "-FX";
        var passphrase = CreatePassphrase(PassphraseLength);
        var overallSw = Stopwatch.StartNew();

        await WaitForWlanTransientStateToSettleAsync(
            TimeSpan.FromMilliseconds(TransientSettleTimeoutMilliseconds),
            ct).ConfigureAwait(false);

        RadioException? lastError = null;
        for (var attempt = 1; attempt <= MaxStartAttempts; attempt++)
        {
            ct.ThrowIfCancellationRequested();

            var remaining = timeout - overallSw.Elapsed;
            if (remaining <= TimeSpan.Zero)
                break;

            var attemptBudget = attempt < MaxStartAttempts && remaining > TimeSpan.FromSeconds(6)
                ? TimeSpan.FromSeconds(6)
                : remaining;

            try
            {
                return await StartAttemptAsync(ssid, passphrase, attemptBudget, ct).ConfigureAwait(false);
            }
            catch (RadioException rex) when (rex.Reason == RadioFailureReason.WifiDirectFailed && attempt < MaxStartAttempts)
            {
                lastError = rex;
                Stop();

                var retryDelay = TimeSpan.FromMilliseconds(RetryDelayMilliseconds);
                if (timeout - overallSw.Elapsed <= retryDelay)
                    break;

                await Task.Delay(retryDelay, ct).ConfigureAwait(false);
                await WaitForWlanTransientStateToSettleAsync(
                    TimeSpan.FromMilliseconds(TransientSettleTimeoutMilliseconds),
                    ct).ConfigureAwait(false);
            }
        }

        throw lastError ?? new RadioException(RadioFailureReason.Timeout, $"Wi-Fi Direct GO did not publish {DefaultGoIpv4} within timeout.");
    }

    private async Task<ModemGoInfo> StartAttemptAsync(
        string ssid,
        string passphrase,
        TimeSpan attemptTimeout,
        CancellationToken ct)
    {
        WiFiDirectAdvertisementPublisher publisher;
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_publisher is not null)
                throw new InvalidOperationException("The modem Wi-Fi Direct GO host is already running.");

            publisher = new WiFiDirectAdvertisementPublisher();
            publisher.StatusChanged += OnStatusChanged;
            _publisherError = null;
            _publisher = publisher;
        }

        try
        {
            var adv = publisher.Advertisement;
            adv.IsAutonomousGroupOwnerEnabled = true;
            var legacy = adv.LegacySettings;
            legacy.IsEnabled = true;
            legacy.Ssid = ssid;
            if (legacy.Passphrase is null)
                throw new RadioException(RadioFailureReason.WifiDirectFailed, "Wi-Fi Direct legacy passphrase object was null.");
            legacy.Passphrase.Password = passphrase;

            publisher.Start();

            var sw = Stopwatch.StartNew();
            while (sw.Elapsed < attemptTimeout)
            {
                ct.ThrowIfCancellationRequested();

                if (publisher.Status == WiFiDirectAdvertisementPublisherStatus.Aborted)
                {
                    string err;
                    lock (_sync)
                        err = _publisherError ?? "unknown";
                    throw new RadioException(RadioFailureReason.WifiDirectFailed, $"Wi-Fi Direct GO aborted ({err}).");
                }

                if (publisher.Status == WiFiDirectAdvertisementPublisherStatus.Started)
                {
                    var adapter = TryFindGoAdapter();
                    if (adapter is not null)
                    {
                        var freqMhz = QueryOperatingFrequencyMhz(DefaultFrequencyMhz);
                        return new ModemGoInfo(
                            ssid,
                            passphrase,
                            adapter.Value.Mac,
                            DefaultGoIpv4,
                            freqMhz,
                            adapter.Value.IfIndex,
                            adapter.Value.IfName);
                    }
                }

                await Task.Delay(100, ct).ConfigureAwait(false);
            }

            throw new RadioException(RadioFailureReason.Timeout, $"Wi-Fi Direct GO did not publish {DefaultGoIpv4} within timeout.");
        }
        catch
        {
            Stop();
            throw;
        }
    }

    private static async Task WaitForWlanTransientStateToSettleAsync(TimeSpan maxWait, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        while (sw.Elapsed < maxWait)
        {
            ct.ThrowIfCancellationRequested();
            if (!HasTransientWlanInterface())
                return;

            var delay = maxWait - sw.Elapsed;
            var step = delay < TimeSpan.FromMilliseconds(TransientSettlePollMilliseconds)
                ? delay
                : TimeSpan.FromMilliseconds(TransientSettlePollMilliseconds);
            if (step > TimeSpan.Zero)
                await Task.Delay(step, ct).ConfigureAwait(false);
        }
    }

    private static bool HasTransientWlanInterface()
    {
        var handle = IntPtr.Zero;
        var listPtr = IntPtr.Zero;
        try
        {
            if (WlanOpenHandle(WlanClientVersionVista, IntPtr.Zero, out _, out handle) != 0 || handle == IntPtr.Zero)
                return false;
            if (WlanEnumInterfaces(handle, IntPtr.Zero, out listPtr) != 0 || listPtr == IntPtr.Zero)
                return false;

            var header = Marshal.PtrToStructure<WlanInterfaceInfoListHeader>(listPtr);
            var itemSize = Marshal.SizeOf<WlanInterfaceInfo>();
            var baseOffset = Marshal.SizeOf<WlanInterfaceInfoListHeader>();

            for (uint i = 0; i < header.NumberOfItems; i++)
            {
                var itemPtr = IntPtr.Add(listPtr, baseOffset + checked((int)(i * (uint)itemSize)));
                var info = Marshal.PtrToStructure<WlanInterfaceInfo>(itemPtr);
                // 3=disconnecting, 5=associating, 6=discovering, 7=authenticating
                if (info.State is 3 or 5 or 6 or 7)
                    return true;
            }
        }
        catch
        {
            // Best-effort WLAN state check.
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

    /// <summary>Queries the active Wi-Fi Direct GO or STA channel frequency in MHz; falls back to <paramref name="fallbackMhz"/>.</summary>
    public static int QueryOperatingFrequencyMhz(int fallbackMhz = DefaultFrequencyMhz)
    {
        var handle = IntPtr.Zero;
        var listPtr = IntPtr.Zero;
        try
        {
            if (WlanOpenHandle(WlanClientVersionVista, IntPtr.Zero, out _, out handle) != 0 || handle == IntPtr.Zero)
                return fallbackMhz;

            if (WlanEnumInterfaces(handle, IntPtr.Zero, out listPtr) != 0 || listPtr == IntPtr.Zero)
                return fallbackMhz;

            var header = Marshal.PtrToStructure<WlanInterfaceInfoListHeader>(listPtr);
            var itemSize = Marshal.SizeOf<WlanInterfaceInfo>();
            var baseOffset = Marshal.SizeOf<WlanInterfaceInfoListHeader>();
            var staFallbackFreq = 0;

            for (uint i = 0; i < header.NumberOfItems; i++)
            {
                var itemPtr = IntPtr.Add(listPtr, baseOffset + checked((int)(i * (uint)itemSize)));
                var info = Marshal.PtrToStructure<WlanInterfaceInfo>(itemPtr);
                if (info.State != 1) // wlan_interface_state_connected
                    continue;

                var guid = info.InterfaceGuid;
                if (WlanQueryInterface(handle, ref guid, WlanIntfOpcodeChannelNumber, IntPtr.Zero, out var dataSize, out var dataPtr, out _) != 0 ||
                    dataPtr == IntPtr.Zero)
                {
                    continue;
                }

                try
                {
                    if (dataSize >= 4)
                    {
                        var channel = Marshal.ReadInt32(dataPtr);
                        var freq = ChannelToFrequencyMhz(channel);
                        if (freq > 0)
                        {
                            if (!string.IsNullOrWhiteSpace(info.InterfaceDescription) &&
                                info.InterfaceDescription.Contains("Wi-Fi Direct", StringComparison.OrdinalIgnoreCase))
                            {
                                return freq;
                            }

                            if (staFallbackFreq == 0)
                                staFallbackFreq = freq;
                        }
                    }
                }
                finally
                {
                    WlanFreeMemory(dataPtr);
                }
            }

            if (staFallbackFreq > 0)
                return staFallbackFreq;
        }
        catch
        {
            // Best-effort SCC query; fall back safely when offline or blocked.
        }
        finally
        {
            if (listPtr != IntPtr.Zero)
                WlanFreeMemory(listPtr);
            if (handle != IntPtr.Zero)
                _ = WlanCloseHandle(handle, IntPtr.Zero);
        }

        return fallbackMhz;
    }

    /// <summary>Returns true if any physical (non-Wi-Fi Direct) WLAN adapter is currently connected to an AP.</summary>
    public static bool IsAnyStaConnected()
    {
        var handle = IntPtr.Zero;
        var listPtr = IntPtr.Zero;
        try
        {
            if (WlanOpenHandle(WlanClientVersionVista, IntPtr.Zero, out _, out handle) != 0 || handle == IntPtr.Zero)
                return false;
            if (WlanEnumInterfaces(handle, IntPtr.Zero, out listPtr) != 0 || listPtr == IntPtr.Zero)
                return false;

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

                if (info.State == 1) // wlan_interface_state_connected
                    return true;
            }
        }
        catch
        {
            // Best-effort WLAN STA check.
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

    /// <summary>Reads IPv4 RX/TX byte counters for the <c>192.168.137.1</c> virtual GO adapter.</summary>
    public static bool TryGetTrafficCounters(out long rxBytes, out long txBytes)
        => TryGetTrafficCounters(DefaultGoIpv4, out rxBytes, out txBytes);

    /// <summary>Reads IPv4 RX/TX byte counters for the active adapter holding <paramref name="localIpv4"/>.</summary>
    public static bool TryGetTrafficCounters(string localIpv4, out long rxBytes, out long txBytes)
    {
        rxBytes = 0;
        txBytes = 0;
        if (!IPAddress.TryParse(localIpv4, out var targetIp) || targetIp.AddressFamily != AddressFamily.InterNetwork)
            return false;

        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up)
                    continue;
                if (!HasIpv4Address(nic, targetIp))
                    continue;

                var stats = nic.GetIPv4Statistics();
                rxBytes = stats.BytesReceived;
                txBytes = stats.BytesSent;
                return true;
            }
        }
        catch
        {
            // Adapter may disappear during teardown.
        }

        return false;
    }

    /// <summary>
    /// Reads IPv4 RX/TX byte counters by interface index without requiring
    /// <see cref="OperationalStatus.Up"/> so final totals can still be read
    /// if the peer drops the P2P link before teardown finishes.
    /// </summary>
    public static bool TryGetTrafficCountersByInterfaceIndex(int interfaceIndex, out long rxBytes, out long txBytes)
    {
        rxBytes = 0;
        txBytes = 0;
        if (interfaceIndex <= 0)
            return false;

        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                int curIndex;
                try
                {
                    curIndex = nic.GetIPProperties().GetIPv4Properties().Index;
                }
                catch
                {
                    continue;
                }

                if (curIndex != interfaceIndex)
                    continue;

                var stats = nic.GetIPv4Statistics();
                rxBytes = stats.BytesReceived;
                txBytes = stats.BytesSent;
                return true;
            }
        }
        catch
        {
            // Adapter may disappear during teardown.
        }

        return false;
    }

    /// <summary>Stops the autonomous GO advertisement idempotently.</summary>
    public void Stop()
    {
        WiFiDirectAdvertisementPublisher? pub;
        lock (_sync)
        {
            pub = _publisher;
            _publisher = null;
        }

        if (pub is null)
            return;

        try
        {
            pub.Stop();
        }
        catch
        {
            // Best effort.
        }

        var wait = Stopwatch.StartNew();
        while (wait.ElapsedMilliseconds < StopWaitMilliseconds)
        {
            WiFiDirectAdvertisementPublisherStatus status;
            try
            {
                status = pub.Status;
            }
            catch
            {
                break;
            }

            if (status is WiFiDirectAdvertisementPublisherStatus.Stopped
                or WiFiDirectAdvertisementPublisherStatus.Aborted)
            {
                break;
            }

            Thread.Sleep(50);
        }

        try
        {
            pub.StatusChanged -= OnStatusChanged;
        }
        catch
        {
            // Best effort.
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

        Stop();
    }

    private void OnStatusChanged(WiFiDirectAdvertisementPublisher sender, WiFiDirectAdvertisementPublisherStatusChangedEventArgs args)
    {
        if (args.Status == WiFiDirectAdvertisementPublisherStatus.Aborted)
        {
            lock (_sync)
                _publisherError = args.Error.ToString();
        }
    }

    private static (string Mac, int IfIndex, string IfName)? TryFindGoAdapter()
    {
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up)
                    continue;
                if (!HasGoAddress(nic))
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

                if (mac6.Length != 6 || (mac6[0] & 1) != 0)
                    continue;
                if (mac6.All(b => b == 0))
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
                return (macText, ifIndex, nic.Name);
            }
        }
        catch
        {
            // Adapter enumeration can race with driver state transitions.
        }

        return null;
    }

    private static bool HasGoAddress(NetworkInterface nic) => HasIpv4Address(nic, GoAddress);

    private static bool HasIpv4Address(NetworkInterface nic, IPAddress targetIp)
    {
        try
        {
            foreach (var ua in nic.GetIPProperties().UnicastAddresses)
            {
                if (ua.Address.AddressFamily == AddressFamily.InterNetwork && ua.Address.Equals(targetIp))
                    return true;
            }
        }
        catch
        {
            return false;
        }

        return false;
    }

    private static int ChannelToFrequencyMhz(int channel)
    {
        if (channel is >= 1 and <= 13)
            return 2407 + channel * 5;
        if (channel == 14)
            return 2484;
        if (channel >= 36)
            return 5000 + channel * 5;
        return 0;
    }

    private static string CreatePassphrase(int length)
    {
        var chars = new char[length];
        for (var i = 0; i < length; i++)
            chars[i] = PassphraseAlphabet[RandomNumberGenerator.GetInt32(PassphraseAlphabet.Length)];
        return new string(chars);
    }
}
