// SPDX-License-Identifier: MIT
// Native Wi-Fi low-latency guard: enables media streaming mode and suppresses
// background off-channel scans while communication sharing is active.

using System.Runtime.InteropServices;

namespace Fenxiang.Radio.Modem;

/// <summary>
/// Holds an open <c>wlanapi.dll</c> client handle for the duration of an active
/// communication-sharing session so Windows keeps media streaming mode enabled
/// and periodic background off-channel Wi-Fi scans paused, preventing 200ms+
/// latency spikes on the P2P link. Disposing restores the prior settings.
/// </summary>
public sealed class WlanLowLatencyGuard : IDisposable
{
    private const uint WlanClientVersionVista = 2;
    private const int WlanInterfaceStateConnected = 1;
    private const int WlanIntfOpcodeBackgroundScanEnabled = 2;
    private const int WlanIntfOpcodeMediaStreamingMode = 3;

    private readonly object _sync = new();
    private IntPtr _clientHandle;
    private Guid _interfaceGuid;
    private bool _disposed;

    /// <summary>True when <c>wlan_intf_opcode_media_streaming_mode</c> was enabled by this guard.</summary>
    public bool MediaStreamingEnabled { get; }

    /// <summary>True when <c>wlan_intf_opcode_background_scan_enabled</c> was paused by this guard.</summary>
    public bool BackgroundScanDisabled { get; }

    private WlanLowLatencyGuard(
        IntPtr clientHandle,
        Guid interfaceGuid,
        bool mediaStreamingEnabled,
        bool backgroundScanDisabled)
    {
        _clientHandle = clientHandle;
        _interfaceGuid = interfaceGuid;
        MediaStreamingEnabled = mediaStreamingEnabled;
        BackgroundScanDisabled = backgroundScanDisabled;
    }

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
    private static extern uint WlanSetInterface(
        IntPtr hClientHandle,
        ref Guid pInterfaceGuid,
        int opCode,
        uint dwDataSize,
        ref int pData,
        IntPtr pReserved);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("wlanapi.dll")]
    private static extern void WlanFreeMemory(IntPtr pMemory);

    /// <summary>
    /// Attempts to enable media streaming mode and disable background scanning on the
    /// currently connected physical WLAN adapter. Returns <c>null</c> if unavailable.
    /// </summary>
    public static WlanLowLatencyGuard? TryAcquire(Action<string>? trace = null)
    {
        var handle = IntPtr.Zero;
        var listPtr = IntPtr.Zero;
        var transferOwnership = false;

        try
        {
            if (WlanOpenHandle(WlanClientVersionVista, IntPtr.Zero, out _, out handle) != 0 || handle == IntPtr.Zero)
                return null;
            if (WlanEnumInterfaces(handle, IntPtr.Zero, out listPtr) != 0 || listPtr == IntPtr.Zero)
                return null;

            var header = Marshal.PtrToStructure<WlanInterfaceInfoListHeader>(listPtr);
            var itemSize = Marshal.SizeOf<WlanInterfaceInfo>();
            var baseOffset = Marshal.SizeOf<WlanInterfaceInfoListHeader>();
            var targetGuid = Guid.Empty;

            for (uint i = 0; i < header.NumberOfItems; i++)
            {
                var itemPtr = IntPtr.Add(listPtr, baseOffset + checked((int)(i * (uint)itemSize)));
                var info = Marshal.PtrToStructure<WlanInterfaceInfo>(itemPtr);
                if (!string.IsNullOrWhiteSpace(info.InterfaceDescription) &&
                    info.InterfaceDescription.Contains("Wi-Fi Direct", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (info.State == WlanInterfaceStateConnected)
                {
                    targetGuid = info.InterfaceGuid;
                    break;
                }
            }

            if (targetGuid == Guid.Empty)
                return null;

            var streamOn = 1;
            var mediaStreamingEnabled = WlanSetInterface(
                handle,
                ref targetGuid,
                WlanIntfOpcodeMediaStreamingMode,
                sizeof(int),
                ref streamOn,
                IntPtr.Zero) == 0;

            var backgroundScanDisabled = false;
            var bgScanWasEnabled = QueryInt32Opcode(handle, ref targetGuid, WlanIntfOpcodeBackgroundScanEnabled);
            if (bgScanWasEnabled is > 0)
            {
                var bgOff = 0;
                backgroundScanDisabled = WlanSetInterface(
                    handle,
                    ref targetGuid,
                    WlanIntfOpcodeBackgroundScanEnabled,
                    sizeof(int),
                    ref bgOff,
                    IntPtr.Zero) == 0;
            }

            trace?.Invoke($"modem_wlan_low_latency:stream={(mediaStreamingEnabled ? 1 : 0)},bgscan_off={(backgroundScanDisabled ? 1 : 0)}");

            if (!mediaStreamingEnabled && !backgroundScanDisabled)
                return null;

            transferOwnership = true;
            return new WlanLowLatencyGuard(handle, targetGuid, mediaStreamingEnabled, backgroundScanDisabled);
        }
        catch
        {
            return null;
        }
        finally
        {
            if (listPtr != IntPtr.Zero)
                WlanFreeMemory(listPtr);
            if (!transferOwnership && handle != IntPtr.Zero)
                _ = WlanCloseHandle(handle, IntPtr.Zero);
        }
    }

    /// <summary>Restores the prior WLAN settings and releases the native client handle.</summary>
    public void Dispose()
    {
        IntPtr handle;
        Guid guid;

        lock (_sync)
        {
            if (_disposed)
                return;
            _disposed = true;
            handle = _clientHandle;
            guid = _interfaceGuid;
            _clientHandle = IntPtr.Zero;
            _interfaceGuid = Guid.Empty;
        }

        if (handle == IntPtr.Zero)
            return;

        try
        {
            if (guid != Guid.Empty)
            {
                if (MediaStreamingEnabled)
                {
                    var streamOff = 0;
                    _ = WlanSetInterface(
                        handle,
                        ref guid,
                        WlanIntfOpcodeMediaStreamingMode,
                        sizeof(int),
                        ref streamOff,
                        IntPtr.Zero);
                }

                if (BackgroundScanDisabled)
                {
                    var bgOn = 1;
                    _ = WlanSetInterface(
                        handle,
                        ref guid,
                        WlanIntfOpcodeBackgroundScanEnabled,
                        sizeof(int),
                        ref bgOn,
                        IntPtr.Zero);
                }
            }
        }
        catch
        {
            // Best-effort restore; closing the handle also releases per-client state.
        }
        finally
        {
            _ = WlanCloseHandle(handle, IntPtr.Zero);
        }
    }

    private static int? QueryInt32Opcode(IntPtr handle, ref Guid guid, int opcode)
    {
        var dataPtr = IntPtr.Zero;
        try
        {
            if (WlanQueryInterface(handle, ref guid, opcode, IntPtr.Zero, out var dataSize, out dataPtr, out _) != 0 ||
                dataPtr == IntPtr.Zero ||
                dataSize < sizeof(int))
            {
                return null;
            }

            return Marshal.ReadInt32(dataPtr);
        }
        finally
        {
            if (dataPtr != IntPtr.Zero)
                WlanFreeMemory(dataPtr);
        }
    }
}
