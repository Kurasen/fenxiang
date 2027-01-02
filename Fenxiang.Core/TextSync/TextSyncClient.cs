using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Fenxiang.Core.TextSync;

/// <summary>
/// Result of one PC -> phone text push. Carries only the target host, the text
/// length and a secret-free error code; never the text itself.
/// </summary>
public sealed record TextSendResult(bool Ok, string? Error, string TargetHost, int Chars);

/// <summary>
/// Result of one PC -> phone clipboard image push. Carries only the target
/// host, the byte count and a secret-free error code; never the image data.
/// </summary>
public sealed record ImageSendResult(bool Ok, string? Error, string TargetHost, long Bytes);

/// <summary>
/// Wire format shared with the HarmonyOS receiver (FenxiangClip):
/// <c>[4-byte big-endian length][UTF-8 JSON {"v":1,"type":"text","text":"...","from":"..."}]</c>.
/// The receiver answers with the same length-prefixed framing and a JSON body
/// <c>{"ok":true}</c> or <c>{"ok":false,"error":"..."}</c>.
///
/// Clipboard images use the same framing: a
/// <c>{"v":1,"type":"image_begin","name":"clipboard.png","size":N,"from":"..."}</c>
/// JSON frame followed by exactly <c>N</c> raw image bytes (PNG), then the same
/// ack. The receiver stores the bytes, copies the image into the phone
/// clipboard and only then acknowledges.
/// </summary>
public static class TextSyncProtocol
{
    /// <summary>TCP port the phone-side FenxiangClip app listens on.</summary>
    public const int DefaultPort = 5690;

    /// <summary>Upper bound for a single text push (characters, not bytes).</summary>
    public const int MaxTextChars = 200_000;

    /// <summary>Upper bound for a single clipboard image push (bytes).</summary>
    public const long MaxImageBytes = 64L * 1024 * 1024;

    /// <summary>Upper bound for a receiver acknowledgement frame.</summary>
    public const int MaxAckBytes = 64 * 1024;

    /// <summary>Encodes one length-prefixed text frame.</summary>
    public static byte[] EncodeTextFrame(string text, string from)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(new TextFrame
        {
            V = 1,
            Type = "text",
            Text = text,
            From = from,
        });
        var frame = new byte[4 + payload.Length];
        BinaryPrimitives.WriteInt32BigEndian(frame.AsSpan(0, 4), payload.Length);
        payload.CopyTo(frame.AsSpan(4));
        return frame;
    }

    /// <summary>
    /// Encodes the JSON header of one image push. The raw image bytes must
    /// follow the returned frame immediately, in the same TCP stream.
    /// </summary>
    public static byte[] EncodeImageBeginFrame(string name, long size, string from)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(new ImageBeginFrame
        {
            V = 1,
            Type = "image_begin",
            Name = name,
            Size = size,
            From = from,
        });
        var frame = new byte[4 + payload.Length];
        BinaryPrimitives.WriteInt32BigEndian(frame.AsSpan(0, 4), payload.Length);
        payload.CopyTo(frame.AsSpan(4));
        return frame;
    }

    private sealed class TextFrame
    {
        [JsonPropertyName("v")] public int V { get; set; }
        [JsonPropertyName("type")] public string Type { get; set; } = "text";
        [JsonPropertyName("text")] public string Text { get; set; } = string.Empty;
        [JsonPropertyName("from")] public string From { get; set; } = string.Empty;
    }

    private sealed class ImageBeginFrame
    {
        [JsonPropertyName("v")] public int V { get; set; }
        [JsonPropertyName("type")] public string Type { get; set; } = "image_begin";
        [JsonPropertyName("name")] public string Name { get; set; } = "clipboard.png";
        [JsonPropertyName("size")] public long Size { get; set; }
        [JsonPropertyName("from")] public string From { get; set; } = string.Empty;
    }
}

/// <summary>
/// Minimal TCP client that pushes plain text to the HarmonyOS FenxiangClip
/// receiver. It is intentionally independent from the Huawei Share protocols:
/// the phone app is ours, so the contract is just the framed JSON above.
/// </summary>
public static class TextSyncClient
{
    /// <summary>
    /// Sends <paramref name="text"/> to <paramref name="host"/>:<paramref name="port"/>
    /// and waits for the receiver acknowledgement. Never throws for network
    /// failures; only caller cancellation propagates as
    /// <see cref="OperationCanceledException"/>.
    /// </summary>
    public static async Task<TextSendResult> SendTextAsync(
        string host,
        int port,
        string text,
        string fromName,
        CancellationToken ct)
    {
        if (string.IsNullOrEmpty(text))
            return new TextSendResult(false, "text_empty", host, 0);
        if (text.Length > TextSyncProtocol.MaxTextChars)
            return new TextSendResult(false, "text_too_large", host, text.Length);
        if (!IPAddress.TryParse(host, out var ip))
            return new TextSendResult(false, "bad_target", host, text.Length);

        try
        {
            using var client = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));

            await client.ConnectAsync(ip, port, timeout.Token).ConfigureAwait(false);
            using var stream = client.GetStream();

            byte[] frame = TextSyncProtocol.EncodeTextFrame(text, fromName);
            await stream.WriteAsync(frame, timeout.Token).ConfigureAwait(false);
            await stream.FlushAsync(timeout.Token).ConfigureAwait(false);

            byte[] header = new byte[4];
            await ReadExactAsync(stream, header, timeout.Token).ConfigureAwait(false);
            int ackLen = BinaryPrimitives.ReadInt32BigEndian(header);
            if (ackLen <= 0 || ackLen > TextSyncProtocol.MaxAckBytes)
                return new TextSendResult(false, "bad_ack", host, text.Length);

            byte[] ack = new byte[ackLen];
            await ReadExactAsync(stream, ack, timeout.Token).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(ack);
            bool ok = doc.RootElement.TryGetProperty("ok", out var okEl)
                      && okEl.ValueKind == JsonValueKind.True;
            return new TextSendResult(ok, ok ? null : "rejected", host, text.Length);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new TextSendResult(false, "timeout", host, text.Length);
        }
        catch (SocketException)
        {
            return new TextSendResult(false, "connect_failed", host, text.Length);
        }
        catch (IOException)
        {
            return new TextSendResult(false, "io_failed", host, text.Length);
        }
        catch (JsonException)
        {
            return new TextSendResult(false, "bad_ack", host, text.Length);
        }
    }

    /// <summary>
    /// Sends one image file (PNG) to <paramref name="host"/>:<paramref name="port"/>
    /// as an <c>image_begin</c> JSON frame followed by the raw file bytes, then
    /// waits for the receiver acknowledgement (which arrives only after the
    /// phone has copied the image into its clipboard). Never throws for network
    /// or file failures; only caller cancellation propagates as
    /// <see cref="OperationCanceledException"/>.
    /// </summary>
    public static async Task<ImageSendResult> SendImageAsync(
        string host,
        int port,
        string imagePath,
        string fromName,
        CancellationToken ct)
    {
        long size;
        try
        {
            var info = new FileInfo(imagePath);
            if (!info.Exists)
                return new ImageSendResult(false, "image_missing", host, 0);
            size = info.Length;
        }
        catch (Exception ex) when (ex is IOException
                                       or UnauthorizedAccessException
                                       or ArgumentException
                                       or NotSupportedException)
        {
            return new ImageSendResult(false, "image_missing", host, 0);
        }

        if (size <= 0)
            return new ImageSendResult(false, "image_empty", host, 0);
        if (size > TextSyncProtocol.MaxImageBytes)
            return new ImageSendResult(false, "image_too_large", host, size);
        if (!IPAddress.TryParse(host, out var ip))
            return new ImageSendResult(false, "bad_target", host, size);

        try
        {
            using var client = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            // Connect budget; reset below once the socket is up so a slow image
            // transfer is not cut off by the connect timer.
            timeout.CancelAfter(TimeSpan.FromSeconds(5));

            await client.ConnectAsync(ip, port, timeout.Token).ConfigureAwait(false);
            using var stream = client.GetStream();

            string name = Path.GetFileName(imagePath);
            if (string.IsNullOrWhiteSpace(name))
                name = "clipboard.png";
            byte[] frame = TextSyncProtocol.EncodeImageBeginFrame(name, size, fromName);
            await stream.WriteAsync(frame, timeout.Token).ConfigureAwait(false);

            // Whole-transfer budget: 5 s connect slack is already spent, then
            // 20 s base + 3 s per MB covers streaming, phone-side disk write,
            // PNG decode and the clipboard write.
            timeout.CancelAfter(TimeSpan.FromSeconds(20 + (size >> 20) * 3));

            await using (var file = new FileStream(
                imagePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                256 * 1024,
                FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                byte[] buffer = new byte[256 * 1024];
                long remaining = size;
                while (remaining > 0)
                {
                    int want = (int)Math.Min(buffer.Length, remaining);
                    int n = await file.ReadAsync(buffer.AsMemory(0, want), timeout.Token).ConfigureAwait(false);
                    if (n <= 0)
                        return new ImageSendResult(false, "image_changed", host, size);
                    await stream.WriteAsync(buffer.AsMemory(0, n), timeout.Token).ConfigureAwait(false);
                    remaining -= n;
                }
            }
            await stream.FlushAsync(timeout.Token).ConfigureAwait(false);

            byte[] header = new byte[4];
            await ReadExactAsync(stream, header, timeout.Token).ConfigureAwait(false);
            int ackLen = BinaryPrimitives.ReadInt32BigEndian(header);
            if (ackLen <= 0 || ackLen > TextSyncProtocol.MaxAckBytes)
                return new ImageSendResult(false, "bad_ack", host, size);

            byte[] ack = new byte[ackLen];
            await ReadExactAsync(stream, ack, timeout.Token).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(ack);
            bool ok = doc.RootElement.TryGetProperty("ok", out var okEl)
                      && okEl.ValueKind == JsonValueKind.True;
            if (ok)
                return new ImageSendResult(true, null, host, size);
            string? error = doc.RootElement.TryGetProperty("error", out var errEl)
                            && errEl.ValueKind == JsonValueKind.String
                            && !string.IsNullOrWhiteSpace(errEl.GetString())
                ? errEl.GetString()
                : "rejected";
            return new ImageSendResult(false, error, host, size);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new ImageSendResult(false, "timeout", host, size);
        }
        catch (SocketException)
        {
            return new ImageSendResult(false, "connect_failed", host, size);
        }
        catch (IOException)
        {
            return new ImageSendResult(false, "io_failed", host, size);
        }
        catch (UnauthorizedAccessException)
        {
            return new ImageSendResult(false, "image_missing", host, size);
        }
        catch (JsonException)
        {
            return new ImageSendResult(false, "bad_ack", host, size);
        }
    }

    private static async Task ReadExactAsync(NetworkStream stream, byte[] buffer, CancellationToken ct)
    {
        int read = 0;
        while (read < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(read, buffer.Length - read), ct).ConfigureAwait(false);
            if (n <= 0)
                throw new IOException("peer closed the connection");
            read += n;
        }
    }
}
