// SPDX-License-Identifier: MIT
// Clean-room Classic BT Insecure RFCOMM client (BrManagerInsecure) via Winsock AF_BTH.

using System.Globalization;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Windows.Devices.Bluetooth;

namespace Fenxiang.Radio.Modem;

/// <summary>
/// Opens an unauthenticated/unpaired Classic Bluetooth RFCOMM stream to HarmonyOS
/// <c>softbus_server</c>'s <c>BrManagerInsecure</c> listener.
/// </summary>
public sealed class BluetoothRfcommClient : IDisposable
{
    /// <summary>Standard OpenHarmony SoftBus BR SPP service UUID.</summary>
    public static readonly Guid SoftBusBrSppUuid = new("8ce255c0-200a-11e0-ac64-0800200c9a66");

    private const int AfBth = 32;
    private const int SockStream = 1;
    private const int BthProtoRfcomm = 3;
    private const int SolRfcomm = 3;
    private const int SoBthAuthenticate = unchecked((int)0x80000001);
    private const int SoBthEncrypt = 2;
    private static readonly IntPtr InvalidSocket = new(-1);

    private readonly object _disposeLock = new();
    private IntPtr _socket = InvalidSocket;
    private bool _disposed;

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    private struct SockAddrBth
    {
        public ushort AddressFamily;
        public ulong BtAddr;
        public Guid ServiceClassId;
        public uint Port;
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("ws2_32.dll", SetLastError = true)]
    private static extern IntPtr socket(int af, int type, int protocol);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("ws2_32.dll", SetLastError = true)]
    private static extern int setsockopt(IntPtr s, int level, int optname, ref int optval, int optlen);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("ws2_32.dll", SetLastError = true)]
    private static extern int connect(IntPtr s, ref SockAddrBth name, int namelen);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("ws2_32.dll", SetLastError = true)]
    private static extern int send(IntPtr s, byte[] buf, int len, int flags);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("ws2_32.dll", SetLastError = true)]
    private static extern int recv(IntPtr s, byte[] buf, int len, int flags);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("ws2_32.dll", SetLastError = true)]
    private static extern int closesocket(IntPtr s);

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("ws2_32.dll")]
    private static extern int WSAGetLastError();

    /// <summary>True when a connected RFCOMM socket is currently held.</summary>
    public bool IsConnected
    {
        get
        {
            lock (_disposeLock)
                return !_disposed && _socket != InvalidSocket;
        }
    }

    /// <summary>Connects to the peer Classic Bluetooth address without requesting OS pairing.</summary>
    public async Task ConnectAsync(ulong btMac48, TimeSpan timeout, CancellationToken ct = default)
    {
        if (btMac48 == 0 || btMac48 > 0x0000_FFFF_FFFF_FFFFUL)
            throw new ArgumentOutOfRangeException(nameof(btMac48), "Bluetooth address must be a nonzero 48-bit value.");
        if (timeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(timeout), "Timeout must be positive.");

        // Ensure Winsock is initialized before invoking raw ws2_32 functions.
        using (new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)) { }

        var sock = socket(AfBth, SockStream, BthProtoRfcomm);
        if (sock == InvalidSocket)
        {
            var err = WSAGetLastError();
            throw new RadioException(
                RadioFailureReason.BluetoothUnavailable,
                $"RFCOMM socket creation failed (WSA={err.ToString(CultureInfo.InvariantCulture)}).",
                err);
        }

        lock (_disposeLock)
        {
            if (_disposed)
            {
                _ = closesocket(sock);
                throw new ObjectDisposedException(nameof(BluetoothRfcommClient));
            }

            if (_socket != InvalidSocket)
            {
                _ = closesocket(sock);
                throw new InvalidOperationException("The RFCOMM client is already connected.");
            }

            _socket = sock;
        }

        var zero = 0;
        _ = setsockopt(sock, SolRfcomm, SoBthAuthenticate, ref zero, sizeof(int));
        _ = setsockopt(sock, SolRfcomm, SoBthEncrypt, ref zero, sizeof(int));

        var address = new SockAddrBth
        {
            AddressFamily = AfBth,
            BtAddr = btMac48,
            ServiceClassId = SoftBusBrSppUuid,
            Port = 0,
        };
        var addrSize = Marshal.SizeOf<SockAddrBth>();

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linkedCts.CancelAfter(timeout);

        try
        {
            using var reg = linkedCts.Token.Register(() => CloseSocketInternal());
            var wsaError = await Task.Run(() =>
            {
                var rc = connect(sock, ref address, addrSize);
                return rc == 0 ? 0 : WSAGetLastError();
            }, CancellationToken.None).ConfigureAwait(false);

            if (ct.IsCancellationRequested)
                throw new OperationCanceledException(ct);
            if (linkedCts.IsCancellationRequested)
            {
                throw new RadioException(
                    RadioFailureReason.Timeout,
                    "RFCOMM connect timed out.");
            }

            if (wsaError != 0)
            {
                CloseSocketInternal();
                throw new RadioException(
                    RadioFailureReason.BluetoothUnavailable,
                    $"RFCOMM connect failed (WSA={wsaError.ToString(CultureInfo.InvariantCulture)}).",
                    wsaError);
            }
        }
        catch
        {
            CloseSocketInternal();
            throw;
        }
    }

    /// <summary>Sends all bytes in <paramref name="data"/> over the connected RFCOMM socket.</summary>
    public void SendAll(ReadOnlySpan<byte> data)
    {
        var sock = GetActiveSocket();
        var total = 0;
        while (total < data.Length)
        {
            var chunk = data[total..].ToArray();
            var sent = send(sock, chunk, chunk.Length, 0);
            if (sent <= 0)
            {
                var err = WSAGetLastError();
                throw new IOException($"RFCOMM send failed (WSA={err.ToString(CultureInfo.InvariantCulture)}).");
            }

            total += sent;
        }
    }

    /// <summary>Reads exactly <paramref name="count"/> bytes from the RFCOMM stream.</summary>
    public byte[] ReadExact(int count)
    {
        if (count < 0)
            throw new ArgumentOutOfRangeException(nameof(count));
        if (count == 0)
            return Array.Empty<byte>();

        var sock = GetActiveSocket();
        var dst = new byte[count];
        var got = 0;
        var temp = new byte[Math.Min(count, 4096)];

        while (got < count)
        {
            var want = Math.Min(temp.Length, count - got);
            var n = recv(sock, temp, want, 0);
            if (n <= 0)
            {
                var err = WSAGetLastError();
                throw new EndOfStreamException($"RFCOMM closed (read={n.ToString(CultureInfo.InvariantCulture)}, WSA={err.ToString(CultureInfo.InvariantCulture)}).");
            }

            Buffer.BlockCopy(temp, 0, dst, got, n);
            got += n;
        }

        return dst;
    }

    private static readonly string UnknownMacAddress = string.Join(':', ["00", "00", "00", "00", "00", "00"]);

    /// <summary>Best-effort lookup of the local default Bluetooth adapter MAC address.</summary>
    public static async Task<string> TryGetLocalBluetoothMacAsync()
    {
        try
        {
            var adapter = await BluetoothAdapter.GetDefaultAsync().AsTask().ConfigureAwait(false);
            if (adapter is null || adapter.BluetoothAddress == 0)
                return UnknownMacAddress;

            var a = adapter.BluetoothAddress;
            return string.Format(
                CultureInfo.InvariantCulture,
                "{0:x2}:{1:x2}:{2:x2}:{3:x2}:{4:x2}:{5:x2}",
                (a >> 40) & 0xFF,
                (a >> 32) & 0xFF,
                (a >> 24) & 0xFF,
                (a >> 16) & 0xFF,
                (a >> 8) & 0xFF,
                a & 0xFF);
        }
        catch
        {
            return UnknownMacAddress;
        }
    }

    private IntPtr GetActiveSocket()
    {
        lock (_disposeLock)
        {
            if (_disposed || _socket == InvalidSocket)
                throw new ObjectDisposedException(nameof(BluetoothRfcommClient));
            return _socket;
        }
    }

    private void CloseSocketInternal()
    {
        IntPtr toClose;
        lock (_disposeLock)
        {
            toClose = _socket;
            _socket = InvalidSocket;
        }

        if (toClose != InvalidSocket)
        {
            try
            {
                _ = closesocket(toClose);
            }
            catch
            {
                // Best effort socket teardown.
            }
        }
    }

    public void Dispose()
    {
        lock (_disposeLock)
        {
            if (_disposed)
                return;
            _disposed = true;
        }

        CloseSocketInternal();
    }
}
