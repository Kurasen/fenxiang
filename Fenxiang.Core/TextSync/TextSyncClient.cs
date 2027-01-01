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
/// Wire format shared with the HarmonyOS receiver (FenxiangClip):
/// <c>[4-byte big-endian length][UTF-8 JSON {"v":1,"type":"text","text":"...","from":"..."}]</c>.
/// The receiver answers with the same length-prefixed framing and a JSON body
/// <c>{"ok":true}</c> or <c>{"ok":false,"error":"..."}</c>.
/// </summary>
public static class TextSyncProtocol
{
    /// <summary>TCP port the phone-side FenxiangClip app listens on.</summary>
    public const int DefaultPort = 5690;

    /// <summary>Upper bound for a single text push (characters, not bytes).</summary>
    public const int MaxTextChars = 200_000;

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

    private sealed class TextFrame
    {
        [JsonPropertyName("v")] public int V { get; set; }
        [JsonPropertyName("type")] public string Type { get; set; } = "text";
        [JsonPropertyName("text")] public string Text { get; set; } = string.Empty;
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
