using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Fenxiang.Core.TextSync;

/// <summary>One text pushed from the phone into the PC clipboard.</summary>
public sealed record InboxText(string Text, string From);

/// <summary>One file pushed from the phone and saved into the receive directory.</summary>
public sealed record InboxFile(string SavedPath, string Name, long Bytes, string From);

/// <summary>
/// Phone -> PC side of the Fenxiang text channel.
///
/// TCP 5690 accepts framed requests from the phone app:
/// <list type="bullet">
/// <item><c>{"v":1,"type":"text","text":"...","from":"..."}</c> — acked with <c>{"ok":true}</c>;</item>
/// <item><c>{"v":1,"type":"file_begin","name":"a.jpg","size":1234,"from":"..."}</c> followed by
/// exactly <c>size</c> raw bytes — saved under the receive directory and acked.</item>
/// </list>
/// UDP 5690 answers the phone's broadcast probe with the PC display name so the
/// app can show the computer as online without a second discovery stack.
/// </summary>
public sealed class TextInboxServer : IDisposable
{
    /// <summary>UDP probe the phone broadcasts to locate the PC.</summary>
    public const string DiscoverProbe = "FENXIANG_DISCOVER_V1";

    private const int MaxJsonFrameBytes = 2 * 1024 * 1024;
    // No artificial per-file cap: the phone streams the bytes in 256 KB chunks
    // and the server writes them straight to disk, so the only real limits are
    // free disk space and the link staying up. (The wire size is a JSON number,
    // which is exact for integers up to 2^53 bytes.)
    private const long MaxFileBytes = long.MaxValue;

    private readonly int _port;
    private readonly Func<string> _getSaveDir;
    private readonly Func<string> _getDeviceName;
    private readonly Action<InboxText> _onText;
    private readonly Action<InboxFile> _onFile;
    private readonly Action<string> _log;

    private TcpListener? _listener;
    private UdpClient? _udp;
    private CancellationTokenSource? _cts;
    private Task? _acceptTask;
    private Task? _udpTask;

    public TextInboxServer(
        int port,
        Func<string> getSaveDir,
        Func<string> getDeviceName,
        Action<InboxText> onText,
        Action<InboxFile> onFile,
        Action<string> log)
    {
        _port = port;
        _getSaveDir = getSaveDir;
        _getDeviceName = getDeviceName;
        _onText = onText;
        _onFile = onFile;
        _log = log;
    }

    public bool IsRunning { get; private set; }

    public bool Start()
    {
        if (IsRunning)
            return true;
        try
        {
            var listener = new TcpListener(IPAddress.Any, _port);
            listener.Server.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            listener.Start(16);
            _listener = listener;
            _cts = new CancellationTokenSource();
            _acceptTask = Task.Run(() => AcceptLoopAsync(listener, _cts.Token));
            StartUdpResponder(_cts.Token);
            IsRunning = true;
            _log("text_inbox_started:" + _port);
            return true;
        }
        catch (SocketException ex)
        {
            _log("text_inbox_start_err:" + ex.SocketErrorCode);
            Stop();
            return false;
        }
    }

    public void Stop()
    {
        IsRunning = false;
        try { _cts?.Cancel(); } catch { }
        try { _listener?.Stop(); } catch { }
        try { _udp?.Close(); _udp?.Dispose(); } catch { }
        _listener = null;
        _udp = null;
        _cts = null;
    }

    public void Dispose() => Stop();

    private void StartUdpResponder(CancellationToken ct)
    {
        try
        {
            var udp = new UdpClient();
            udp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            udp.Client.Bind(new IPEndPoint(IPAddress.Any, _port));
            udp.EnableBroadcast = true;
            _udp = udp;
            _udpTask = Task.Run(() => UdpLoopAsync(udp, ct));
        }
        catch (SocketException ex)
        {
            // Discovery is a convenience; the TCP channel keeps working without it.
            _log("text_discover_start_err:" + ex.SocketErrorCode);
        }
    }

    private async Task UdpLoopAsync(UdpClient udp, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                UdpReceiveResult res = await udp.ReceiveAsync(ct).ConfigureAwait(false);
                string probe = Encoding.UTF8.GetString(res.Buffer).Trim();
                if (!string.Equals(probe, DiscoverProbe, StringComparison.Ordinal))
                    continue;
                byte[] reply = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new DiscoverReply
                {
                    V = 1,
                    Name = _getDeviceName(),
                    Port = _port,
                }));
                await udp.SendAsync(reply, reply.Length, res.RemoteEndPoint).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException)
            {
                await Task.Delay(100, ct).ConfigureAwait(false);
            }
        }
    }

    private async Task AcceptLoopAsync(TcpListener listener, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException)
            {
                break;
            }

            _ = Task.Run(() => HandleClientAsync(client, ct), CancellationToken.None);
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        using (client)
        {
            try
            {
                client.NoDelay = true;
                using NetworkStream stream = client.GetStream();
                while (!ct.IsCancellationRequested)
                {
                    byte[]? header = await TryReadExactAsync(stream, 4, ct).ConfigureAwait(false);
                    if (header is null)
                        break;
                    int len = BinaryPrimitives.ReadInt32BigEndian(header);
                    if (len <= 0 || len > MaxJsonFrameBytes)
                    {
                        await WriteAckAsync(stream, new AckFrame { Ok = false, Error = "bad_length" }, ct).ConfigureAwait(false);
                        break;
                    }

                    byte[]? payload = await TryReadExactAsync(stream, len, ct).ConfigureAwait(false);
                    if (payload is null)
                        break;

                    IncomingFrame? frame;
                    try
                    {
                        frame = JsonSerializer.Deserialize<IncomingFrame>(payload);
                    }
                    catch (JsonException)
                    {
                        await WriteAckAsync(stream, new AckFrame { Ok = false, Error = "bad_payload" }, ct).ConfigureAwait(false);
                        break;
                    }

                    if (frame is null)
                    {
                        await WriteAckAsync(stream, new AckFrame { Ok = false, Error = "bad_payload" }, ct).ConfigureAwait(false);
                        break;
                    }

                    if (string.Equals(frame.Type, "text", StringComparison.Ordinal))
                    {
                        string text = frame.Text ?? string.Empty;
                        if (text.Length == 0)
                        {
                            await WriteAckAsync(stream, new AckFrame { Ok = false, Error = "text_empty" }, ct).ConfigureAwait(false);
                            continue;
                        }
                        _onText(new InboxText(text, NormalizeFrom(frame.From)));
                        await WriteAckAsync(stream, new AckFrame { Ok = true }, ct).ConfigureAwait(false);
                        continue;
                    }

                    if (string.Equals(frame.Type, "file_begin", StringComparison.Ordinal))
                    {
                        long size = frame.Size ?? -1;
                        string rawName = frame.Name ?? string.Empty;
                        if (size < 0 || size > MaxFileBytes || string.IsNullOrWhiteSpace(rawName))
                        {
                            await WriteAckAsync(stream, new AckFrame { Ok = false, Error = "file_invalid" }, ct).ConfigureAwait(false);
                            break;
                        }

                        string? saved = await ReceiveFileAsync(stream, rawName, size, NormalizeFrom(frame.From), ct).ConfigureAwait(false);
                        if (saved is null)
                        {
                            await WriteAckAsync(stream, new AckFrame { Ok = false, Error = "file_io" }, ct).ConfigureAwait(false);
                            break;
                        }
                        await WriteAckAsync(stream, new AckFrame { Ok = true, Name = Path.GetFileName(saved) }, ct).ConfigureAwait(false);
                        continue;
                    }

                    await WriteAckAsync(stream, new AckFrame { Ok = false, Error = "unsupported" }, ct).ConfigureAwait(false);
                }
            }
            catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or ObjectDisposedException)
            {
                // Peer went away mid-transfer; the caller only sees a closed socket.
            }
        }
    }

    private async Task<string?> ReceiveFileAsync(
        NetworkStream stream, string rawName, long size, string from, CancellationToken ct)
    {
        string saveDir = _getSaveDir();
        string target;
        string part;
        try
        {
            Directory.CreateDirectory(saveDir);
            target = UniquePath(Path.Combine(saveDir, SanitizeFileName(rawName)));
            part = target + ".part";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }

        try
        {
            long remaining = size;
            byte[] buffer = new byte[256 * 1024];
            using (var fs = new FileStream(part, FileMode.Create, FileAccess.Write, FileShare.None, 256 * 1024, FileOptions.SequentialScan))
            {
                while (remaining > 0)
                {
                    int want = (int)Math.Min(buffer.Length, remaining);
                    int n = await stream.ReadAsync(buffer.AsMemory(0, want), ct).ConfigureAwait(false);
                    if (n <= 0)
                        throw new IOException("peer closed before file completed");
                    await fs.WriteAsync(buffer.AsMemory(0, n), ct).ConfigureAwait(false);
                    remaining -= n;
                }
            }
            File.Move(part, target, overwrite: false);
            _onFile(new InboxFile(target, Path.GetFileName(target), size, from));
            return target;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or OperationCanceledException or ObjectDisposedException)
        {
            try { if (File.Exists(part)) File.Delete(part); } catch { }
            return null;
        }
    }

    private static async Task<byte[]?> TryReadExactAsync(NetworkStream stream, int count, CancellationToken ct)
    {
        byte[] buffer = new byte[count];
        int read = 0;
        while (read < count)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(read, count - read), ct).ConfigureAwait(false);
            if (n <= 0)
                return null;
            read += n;
        }
        return buffer;
    }

    private static async Task WriteAckAsync(NetworkStream stream, AckFrame ack, CancellationToken ct)
    {
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(ack);
        byte[] frame = new byte[4 + body.Length];
        BinaryPrimitives.WriteInt32BigEndian(frame.AsSpan(0, 4), body.Length);
        body.CopyTo(frame.AsSpan(4));
        await stream.WriteAsync(frame, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    private static string NormalizeFrom(string? from)
    {
        if (string.IsNullOrWhiteSpace(from))
            return "手机";
        string cleaned = from.Trim();
        return cleaned.Length > 48 ? cleaned[..48] : cleaned;
    }

    private static string SanitizeFileName(string raw)
    {
        string baseName = raw.Replace('\\', '/').Split('/').LastOrDefault() ?? string.Empty;
        char[] invalid = Path.GetInvalidFileNameChars();
        var sb = new StringBuilder(baseName.Length);
        foreach (char ch in baseName)
        {
            if (Array.IndexOf(invalid, ch) >= 0 || ch == ':')
                sb.Append('_');
            else
                sb.Append(ch);
        }
        string name = sb.ToString().Trim().TrimEnd('.');
        if (name.Length == 0)
            name = "file.bin";
        if (name.Length > 160)
        {
            string ext = Path.GetExtension(name);
            if (ext.Length > 16) ext = string.Empty;
            name = name[..(160 - ext.Length)] + ext;
        }
        return name;
    }

    private static string UniquePath(string path)
    {
        if (!File.Exists(path))
            return path;
        string dir = Path.GetDirectoryName(path) ?? string.Empty;
        string stem = Path.GetFileNameWithoutExtension(path);
        string ext = Path.GetExtension(path);
        for (int i = 1; i < 10_000; i++)
        {
            string candidate = Path.Combine(dir, $"{stem} ({i}){ext}");
            if (!File.Exists(candidate))
                return candidate;
        }
        return Path.Combine(dir, $"{stem} ({Guid.NewGuid():N}){ext}");
    }

    private sealed class IncomingFrame
    {
        [JsonPropertyName("v")] public int V { get; set; }
        [JsonPropertyName("type")] public string? Type { get; set; }
        [JsonPropertyName("text")] public string? Text { get; set; }
        [JsonPropertyName("from")] public string? From { get; set; }
        [JsonPropertyName("name")] public string? Name { get; set; }
        [JsonPropertyName("size")] public long? Size { get; set; }
    }

    private sealed class AckFrame
    {
        [JsonPropertyName("ok")] public bool Ok { get; set; }
        [JsonPropertyName("error")] public string? Error { get; set; }
        [JsonPropertyName("name")] public string? Name { get; set; }
    }

    private sealed class DiscoverReply
    {
        [JsonPropertyName("v")] public int V { get; set; }
        [JsonPropertyName("name")] public string Name { get; set; } = string.Empty;
        [JsonPropertyName("port")] public int Port { get; set; }
    }
}
