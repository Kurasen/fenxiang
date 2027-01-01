using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Fenxiang.Core.TextSync;

namespace Fenxiang.Tests;

internal sealed class TextSyncTests
{
    [Test]
    public static void EncodeTextFrame_UsesBigEndianLengthPrefix_AndJsonPayload()
    {
        const string text = "你好，鸿蒙 clipboard";
        byte[] frame = TextSyncProtocol.EncodeTextFrame(text, "LEGION");

        Check.True(frame.Length > 4, "frame must include payload");
        int len = BinaryPrimitives.ReadInt32BigEndian(frame.AsSpan(0, 4));
        Check.Equal(frame.Length - 4, len, "length prefix must cover the JSON payload");

        using var doc = JsonDocument.Parse(frame.AsSpan(4).ToArray());
        Check.Equal(1, doc.RootElement.GetProperty("v").GetInt32(), "protocol version");
        Check.Equal("text", doc.RootElement.GetProperty("type").GetString()!, "frame type");
        Check.Equal(text, doc.RootElement.GetProperty("text").GetString()!, "text round-trip");
        Check.Equal("LEGION", doc.RootElement.GetProperty("from").GetString()!, "sender name");
    }

    [Test]
    public static void SendTextAsync_RoundTripsWithLoopbackReceiver()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        string? receivedText = null;

        var server = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync();
            using var stream = client.GetStream();
            byte[] header = new byte[4];
            await ReadExactAsync(stream, header);
            int len = BinaryPrimitives.ReadInt32BigEndian(header);
            byte[] payload = new byte[len];
            await ReadExactAsync(stream, payload);
            using var doc = JsonDocument.Parse(payload);
            receivedText = doc.RootElement.GetProperty("text").GetString();

            byte[] ack = Encoding.UTF8.GetBytes("{\"ok\":true}");
            byte[] ackFrame = new byte[4 + ack.Length];
            BinaryPrimitives.WriteInt32BigEndian(ackFrame.AsSpan(0, 4), ack.Length);
            ack.CopyTo(ackFrame.AsSpan(4));
            await stream.WriteAsync(ackFrame);
            await stream.FlushAsync();
        });

        try
        {
            const string text = "从 PC 到鸿蒙的测试文本 🚀";
            TextSendResult result = TextSyncClient
                .SendTextAsync("127.0.0.1", port, text, "LEGION", CancellationToken.None)
                .GetAwaiter().GetResult();

            Check.True(result.Ok, "loopback push must succeed");
            Check.Null(result.Error, "successful push has no error code");
            Check.Equal(text.Length, result.Chars, "char count");
            Check.True(server.Wait(3000), "receiver must finish");
            Check.Equal(text, receivedText ?? string.Empty, "receiver must see the exact text");
        }
        finally
        {
            listener.Stop();
        }
    }

    [Test]
    public static void SendTextAsync_RejectsOversizedOrEmptyInput_WithoutConnecting()
    {
        TextSendResult empty = TextSyncClient
            .SendTextAsync("127.0.0.1", 1, string.Empty, "PC", CancellationToken.None)
            .GetAwaiter().GetResult();
        Check.False(empty.Ok, "empty text must fail");
        Check.Equal("text_empty", empty.Error ?? string.Empty, "empty error code");

        string tooLong = new string('a', TextSyncProtocol.MaxTextChars + 1);
        TextSendResult large = TextSyncClient
            .SendTextAsync("127.0.0.1", 1, tooLong, "PC", CancellationToken.None)
            .GetAwaiter().GetResult();
        Check.False(large.Ok, "oversized text must fail");
        Check.Equal("text_too_large", large.Error ?? string.Empty, "oversized error code");
    }

    [Test]
    public static void SendTextAsync_UnreachablePort_ReturnsConnectFailed()
    {
        // Bind then immediately release a loopback port so nothing is listening on it.
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        int port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();

        TextSendResult result = TextSyncClient
            .SendTextAsync("127.0.0.1", port, "hello", "PC", CancellationToken.None)
            .GetAwaiter().GetResult();

        Check.False(result.Ok, "closed port must fail");
        Check.True(
            result.Error is "connect_failed" or "io_failed" or "timeout",
            $"unexpected error code: {result.Error}");
    }

    private static async Task ReadExactAsync(NetworkStream stream, byte[] buffer)
    {
        int read = 0;
        while (read < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(read, buffer.Length - read));
            if (n <= 0)
                throw new IOException("peer closed");
            read += n;
        }
    }
}
