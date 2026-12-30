// SPDX-License-Identifier: MIT
// Clean-room implementation of the HarmonyOS dmodem wire protocol verified on hardware.

using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Fenxiang.Core.Modem;

/// <summary>Parsed cellular interface metadata delivered by <c>unsolId=1</c> (1332 bytes).</summary>
public sealed record ModemCellularNetInfo(
    string Protocol,
    string InterfaceName,
    string Ipv4Address,
    IReadOnlyList<string> Ipv4DnsServers,
    int Mtu);

/// <summary>Encoders and decoders for verified <c>dmodem</c> control-plane messages.</summary>
public static class DModemProtocol
{
    public const int ReceiverDcms = 2;
    public const int ReceiverDcpRsp = 3;
    public const int ReceiverDcpReq = 4;
    public const int ReceiverRil = 7;

    public const ushort UnsolIdCellDataInfo = 1;
    public const ushort UnsolIdRilHandShake = 4;
    public const ushort UnsolIdRouteConfig = 5502;
    public const ushort UnsolIdModemStopped = 14004;
    public const ushort UnsolIdLogicalReady = 14016;
    public const ushort UnsolIdCellDataRsp = 14026;
    public const ushort UnsolIdCellDataReq = 14027;

    public const int DefaultMtu = 1400;
    public const int MinMtu = 1280;
    public const int MaxMtu = 1500;

    /// <summary>
    /// Returns true only when <paramref name="profileName"/> and <paramref name="profileXml"/>
    /// match a manual WPA2-PSK/AES <c>DIRECT-*</c> profile created by older versions of Fenxiang.
    /// </summary>
    public static bool IsStaleFenxiangDirectProfile(string? profileName, string? profileXml)
    {
        if (string.IsNullOrWhiteSpace(profileName) ||
            !profileName.StartsWith("DIRECT-", StringComparison.Ordinal))
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(profileXml))
            return false;

        return profileXml.Contains("<connectionMode>manual</connectionMode>", StringComparison.OrdinalIgnoreCase) &&
               profileXml.Contains("<authentication>WPA2PSK</authentication>", StringComparison.OrdinalIgnoreCase) &&
               profileXml.Contains("<encryption>AES</encryption>", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Formats a byte count into a human-readable traffic string using B/KB/MB/GB.</summary>
    public static string FormatTrafficBytes(long bytes)
    {
        if (bytes <= 0)
            return "0 B";
        if (bytes < 1024)
            return $"{bytes} B";
        if (bytes < 1024 * 1024)
            return string.Format(CultureInfo.InvariantCulture, "{0:F1} KB", bytes / 1024.0);
        if (bytes < 1024L * 1024 * 1024)
            return string.Format(CultureInfo.InvariantCulture, "{0:F2} MB", bytes / (1024.0 * 1024.0));
        return string.Format(CultureInfo.InvariantCulture, "{0:F2} GB", bytes / (1024.0 * 1024.0 * 1024.0));
    }

    private const int CellInfoProtocolOffset = 316;
    private const int CellInfoIfaceOffset = 396;
    private const int CellInfoAddressesOffset = 476;
    private const int CellInfoDnsOffset = 556;
    private const int CellInfoMtuOffset = 796;
    private const int CellInfoSlotLength = 80;

    /// <summary>True when <paramref name="frame"/> is the 84-byte capability negotiate request.</summary>
    public static bool IsCapabilityNegotiateRequest(ReadOnlySpan<byte> frame)
        => frame.Length == 84 && BinaryPrimitives.ReadInt32LittleEndian(frame.Slice(12, 4)) == 1;

    /// <summary>True when <paramref name="frame"/> is the 620-byte RIL handshake request (<c>unsolId=4</c>).</summary>
    public static bool IsRilHandshakeRequest(ReadOnlySpan<byte> frame)
        => frame.Length == 620 &&
           BinaryPrimitives.ReadInt32LittleEndian(frame.Slice(12, 4)) == ReceiverRil &&
           BinaryPrimitives.ReadUInt16LittleEndian(frame.Slice(22, 2)) == UnsolIdRilHandShake;

    /// <summary>True when <paramref name="frame"/> is the 288-byte <c>unsolId=14016</c> LogicalState ready event.</summary>
    public static bool IsLogicalReady(ReadOnlySpan<byte> frame)
        => frame.Length == 288 &&
           BinaryPrimitives.ReadInt32LittleEndian(frame.Slice(12, 4)) == ReceiverDcpRsp &&
           BinaryPrimitives.ReadUInt16LittleEndian(frame.Slice(22, 2)) == UnsolIdLogicalReady;

    /// <summary>Builds the exact 48-byte DCMS capability negotiate response (<c>payloadLen=28</c>).</summary>
    public static byte[] BuildCapabilityNegotiateResponse()
    {
        var resp = new byte[48];
        BinaryPrimitives.WriteInt32LittleEndian(resp.AsSpan(12, 4), ReceiverDcms);
        BinaryPrimitives.WriteInt32LittleEndian(resp.AsSpan(16, 4), 28);
        resp[20] = 0x01;
        resp[21] = 0x1A; // 26 = 28 - 2
        resp[22] = 129;  // 0x81 = CapNegResp
        resp[23] = 0x18; // 24 = 28 - 4
        BinaryPrimitives.WriteInt32LittleEndian(resp.AsSpan(24, 4), 1);  // result = 1
        BinaryPrimitives.WriteInt32LittleEndian(resp.AsSpan(28, 4), 17); // deviceType = 17 (tablet)
        BinaryPrimitives.WriteInt32LittleEndian(resp.AsSpan(32, 4), 1);  // peerModemId = 1
        BinaryPrimitives.WriteInt32LittleEndian(resp.AsSpan(36, 4), 1);  // result = 1
        BinaryPrimitives.WriteInt32LittleEndian(resp.AsSpan(40, 4), 1);  // cap flag
        BinaryPrimitives.WriteInt32LittleEndian(resp.AsSpan(44, 4), 1);  // cap flag
        return resp;
    }

    /// <summary>Builds the 620-byte RIL handshake reply (<c>R1</c>) by swapping modem and device IDs.</summary>
    public static byte[] BuildRilHandshakeReply(ReadOnlySpan<byte> rilReq620)
    {
        if (rilReq620.Length < 620)
            throw new ArgumentException($"Expected at least 620 bytes, got {rilReq620.Length}.", nameof(rilReq620));

        var totalLen = rilReq620.Length;
        var reply = rilReq620.ToArray();
        BinaryPrimitives.WriteInt32LittleEndian(reply.AsSpan(12, 4), ReceiverRil);
        BinaryPrimitives.WriteInt32LittleEndian(reply.AsSpan(16, 4), totalLen - 20);
        BinaryPrimitives.WriteUInt16LittleEndian(reply.AsSpan(20, 2), 0);
        BinaryPrimitives.WriteUInt16LittleEndian(reply.AsSpan(22, 2), UnsolIdRilHandShake);
        BinaryPrimitives.WriteInt32LittleEndian(reply.AsSpan(288, 4), totalLen - 292);

        // Swap [24..28] <-> [28..32]
        Span<byte> tmp4 = stackalloc byte[4];
        reply.AsSpan(24, 4).CopyTo(tmp4);
        reply.AsSpan(28, 4).CopyTo(reply.AsSpan(24, 4));
        tmp4.CopyTo(reply.AsSpan(28, 4));

        // Swap [32..160] <-> [160..288]
        var tmp128 = new byte[128];
        reply.AsSpan(32, 128).CopyTo(tmp128);
        reply.AsSpan(160, 128).CopyTo(reply.AsSpan(32, 128));
        tmp128.CopyTo(reply.AsSpan(160, 128));

        // Swap inner [292..420] <-> [420..548]
        reply.AsSpan(292, 128).CopyTo(tmp128);
        reply.AsSpan(420, 128).CopyTo(reply.AsSpan(292, 128));
        tmp128.CopyTo(reply.AsSpan(420, 128));

        return reply;
    }

    /// <summary>Builds the 296-byte <c>unsolId=14027</c> cellular data activation/deactivation request.</summary>
    public static byte[] BuildCellularDataRequest(bool isActive)
    {
        var msg = new byte[296];
        BinaryPrimitives.WriteInt32LittleEndian(msg.AsSpan(12, 4), ReceiverDcpReq);
        BinaryPrimitives.WriteInt32LittleEndian(msg.AsSpan(16, 4), 276);
        BinaryPrimitives.WriteUInt32LittleEndian(msg.AsSpan(20, 4), ((uint)UnsolIdCellDataReq) << 16);
        BinaryPrimitives.WriteInt32LittleEndian(msg.AsSpan(288, 4), 8);
        msg[292] = isActive ? (byte)1 : (byte)0;
        return msg;
    }

    /// <summary>Builds the 342-byte <c>unsolId=5502</c> route configuration request for the user channel.</summary>
    public static byte[] BuildRouteConfigRequest(ReadOnlySpan<byte> rilReq620, string clientP2pIp)
    {
        if (rilReq620.Length < 288)
            throw new ArgumentException($"Expected at least 288 bytes, got {rilReq620.Length}.", nameof(rilReq620));
        if (!IPAddress.TryParse(clientP2pIp, out var parsed) || parsed.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException("Client P2P IP must be a valid IPv4 address.", nameof(clientP2pIp));

        var msg = new byte[342];
        BinaryPrimitives.WriteInt32LittleEndian(msg.AsSpan(12, 4), ReceiverDcpReq);
        BinaryPrimitives.WriteInt32LittleEndian(msg.AsSpan(16, 4), 322);
        BinaryPrimitives.WriteUInt16LittleEndian(msg.AsSpan(20, 2), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(msg.AsSpan(22, 2), UnsolIdRouteConfig);
        BinaryPrimitives.WriteInt32LittleEndian(msg.AsSpan(24, 4), 1);
        BinaryPrimitives.WriteInt32LittleEndian(msg.AsSpan(28, 4), 0);

        rilReq620.Slice(160, 128).CopyTo(msg.AsSpan(32, 128));  // dstDeviceId = peer phone
        rilReq620.Slice(32, 128).CopyTo(msg.AsSpan(160, 128));  // srcDeviceId = local PC

        BinaryPrimitives.WriteInt32LittleEndian(msg.AsSpan(288, 4), 50);
        BinaryPrimitives.WriteInt32LittleEndian(msg.AsSpan(292, 4), 1);

        var ipBytes = Encoding.ASCII.GetBytes(parsed.ToString());
        var copyLen = Math.Min(ipBytes.Length, 16);
        ipBytes.AsSpan(0, copyLen).CopyTo(msg.AsSpan(296, 16));
        ipBytes.AsSpan(0, copyLen).CopyTo(msg.AsSpan(312, 16));
        return msg;
    }

    /// <summary>Parses a <c>unsolId=14026</c> cellular data response frame (at least 300 bytes).</summary>
    public static bool TryParseCellularDataResponse(ReadOnlySpan<byte> frame, out int op, out int rsp)
    {
        op = 0;
        rsp = 0;
        if (frame.Length < 300 || BinaryPrimitives.ReadUInt16LittleEndian(frame.Slice(22, 2)) != UnsolIdCellDataRsp)
            return false;

        op = BinaryPrimitives.ReadInt32LittleEndian(frame.Slice(292, 4));
        rsp = BinaryPrimitives.ReadInt32LittleEndian(frame.Slice(296, 4));
        return true;
    }

    /// <summary>Parses the 94-byte short route configuration acknowledgment frame.</summary>
    public static bool TryParseRouteAck(ReadOnlySpan<byte> frame, out int param, out int result)
    {
        param = 0;
        result = 0;
        if (frame.Length != 94 ||
            BinaryPrimitives.ReadInt32LittleEndian(frame.Slice(12, 4)) != ReceiverDcpRsp ||
            BinaryPrimitives.ReadUInt16LittleEndian(frame.Slice(20, 2)) != 1)
        {
            return false;
        }

        param = BinaryPrimitives.ReadInt32LittleEndian(frame.Slice(86, 4));
        result = BinaryPrimitives.ReadInt32LittleEndian(frame.Slice(90, 4));
        return true;
    }

    /// <summary>Parses the 1332-byte <c>unsolId=1</c> cellular network metadata frame.</summary>
    public static bool TryParseCellularNetInfo(ReadOnlySpan<byte> frame, out ModemCellularNetInfo info)
    {
        info = new ModemCellularNetInfo(string.Empty, string.Empty, string.Empty, Array.Empty<string>(), DefaultMtu);
        if (frame.Length < CellInfoMtuOffset + 4)
            return false;
        if (BinaryPrimitives.ReadInt32LittleEndian(frame.Slice(12, 4)) != ReceiverRil ||
            BinaryPrimitives.ReadUInt16LittleEndian(frame.Slice(22, 2)) != UnsolIdCellDataInfo)
        {
            return false;
        }

        var protocol = ReadAsciiSlot(frame, CellInfoProtocolOffset, CellInfoSlotLength);
        var ifaceName = ReadAsciiSlot(frame, CellInfoIfaceOffset, CellInfoSlotLength);
        var addresses = ReadAsciiSlot(frame, CellInfoAddressesOffset, CellInfoSlotLength);
        var dnsRaw = ReadAsciiSlot(frame, CellInfoDnsOffset, CellInfoSlotLength);

        var ipv4 = string.Empty;
        foreach (var token in addresses.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (IPAddress.TryParse(token, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork)
            {
                ipv4 = ip.ToString();
                break;
            }
        }

        var dnsList = new List<string>();
        foreach (var token in dnsRaw.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (IPAddress.TryParse(token, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork)
            {
                var canonical = ip.ToString();
                if (!dnsList.Contains(canonical, StringComparer.Ordinal))
                    dnsList.Add(canonical);
            }
        }

        var rawMtu = BinaryPrimitives.ReadInt32LittleEndian(frame.Slice(CellInfoMtuOffset, 4));
        var mtu = rawMtu is >= MinMtu and <= MaxMtu ? rawMtu : DefaultMtu;

        info = new ModemCellularNetInfo(protocol, ifaceName, ipv4, dnsList, mtu);
        return true;
    }

    private static string ReadAsciiSlot(ReadOnlySpan<byte> frame, int offset, int length)
    {
        var slice = frame.Slice(offset, length);
        var nul = slice.IndexOf((byte)0);
        if (nul >= 0)
            slice = slice[..nul];
        return Encoding.ASCII.GetString(slice).Trim();
    }
}
