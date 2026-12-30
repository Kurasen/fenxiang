// SPDX-License-Identifier: MIT
// Clean-room implementation of SoftBus ConnPktHead, AuthDataHead, and P2P JSON framing.

using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace Fenxiang.Core.Modem;

/// <summary>Parsed 24-byte SoftBus <c>ConnPktHead</c>.</summary>
public readonly record struct SoftBusConnHeader(uint Magic, int Module, long Seq, int Flag, uint Len);

/// <summary>Parsed 24-byte SoftBus <c>AuthDataHead</c>.</summary>
public readonly record struct SoftBusAuthHeader(uint DataType, int Module, long Seq, int Flag, uint Len);

/// <summary>
/// Parsed <c>KEY_CONTENT_TYPE = 1 (GO_INFO)</c> offer returned by a peer GO.
/// <see cref="ToString"/> deliberately redacts SSID, passphrase, and MACs.
/// </summary>
public sealed record P2pGoOffer(
    string Ssid,
    string GoBssid,
    string Passphrase,
    int FrequencyMhz,
    string Mode,
    string GoIp,
    string GoMac,
    int GoPort,
    string GcIp,
    bool ExpectDhcp)
{
    public override string ToString()
        => $"P2pGoOffer {{ GoIp = {GoIp}, GoPort = {GoPort}, GcIp = {GcIp}, FrequencyMhz = {FrequencyMhz}, Mode = {Mode}, ExpectDhcp = {ExpectDhcp}, credentials = redacted }}";
}

/// <summary>Framing and JSON builders for SoftBus BR/LAN/P2P control and TDC channels.</summary>
public static class SoftBusModemFraming
{
    public const uint Magic = 0xBABEFACEu;
    public const int ConnHeadSize = 24;
    public const int AuthHeadSize = 24;
    public const int TdcDataHeadSize = 16;
    public const int MaxPacketSize = 16 * 1024 * 1024;

    public const int ModuleTrustEngine = 1;
    public const int ModuleAuthConnection = 5;
    public const int ModuleSession = 6;
    public const int ModuleAuthChannel = 8;
    public const int ModuleAuthMsg = 9;
    public const int ModuleConnection = 11;
    public const int ModuleDeviceAuth = 14;
    public const int ModuleP2pLink = 15;
    public const int ModuleP2pListen = 16;

    public const int ConnHigh = 3;
    public const uint FlagRequest = 0;
    public const uint FlagReply = 1;
    public const uint FlagBr = 2;
    public const uint FlagBytes = 0;

    public const int RouteTypeWifiSta = 1;
    public const int RouteTypeWifiP2p = 2;
    public const int CodeOpenChannel = 1;
    public const int CodeVerifyP2p = 3;
    public const int LnnProtocolIp = 4; // (1L << 2)

    public const int P2pCmdDisconnectV1Req = 5;
    public const int P2pCmdConnV1Req = 8;
    public const int P2pCmdConnV1Resp = 9;
    public const int P2pCmdCtrlChlHandshake = 13;
    public const int P2pCmdForceDisconnectV1Req = 32;

    public const int P2pContentTypeGoInfo = 1;
    public const int P2pContentTypeGcInfo = 2;
    public const int P2pContentTypeResult = 3;

    public const int P2pRoleGo = 2;
    public const int P2pRoleGc = 3;
    public const int P2pRoleNone = 5;
    public const string DefaultGcChannelList5G = "36##40##44##48##149##153##157##161##165";

    public const uint DataTypeDeviceInfo = 0xFFFF0002u;
    public const uint DataTypeDeviceId = 0xFFFF0003u;
    public const uint DataTypeConnection = 0xFFFF0004u;
    public const uint DataTypeCloseAck = 0xFFFF0005u;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        WriteIndented = false,
    };

    /// <summary>Packs a 24-byte <c>ConnPktHead</c> followed by <paramref name="payload"/>.</summary>
    public static byte[] PackConnFrame(int module, long seq, int flag, ReadOnlySpan<byte> payload)
    {
        var buf = new byte[ConnHeadSize + payload.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0, 4), Magic);
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(4, 4), module);
        BinaryPrimitives.WriteInt64LittleEndian(buf.AsSpan(8, 8), seq);
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(16, 4), flag);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(20, 4), (uint)payload.Length);
        payload.CopyTo(buf.AsSpan(ConnHeadSize));
        return buf;
    }

    /// <summary>Unpacks and validates a 24-byte <c>ConnPktHead</c>.</summary>
    public static bool TryUnpackConnHeader(ReadOnlySpan<byte> header24, out SoftBusConnHeader header)
    {
        header = default;
        if (header24.Length < ConnHeadSize)
            return false;

        var magic = BinaryPrimitives.ReadUInt32LittleEndian(header24.Slice(0, 4));
        var module = BinaryPrimitives.ReadInt32LittleEndian(header24.Slice(4, 4));
        var seq = BinaryPrimitives.ReadInt64LittleEndian(header24.Slice(8, 8));
        var flag = BinaryPrimitives.ReadInt32LittleEndian(header24.Slice(16, 4));
        var len = BinaryPrimitives.ReadUInt32LittleEndian(header24.Slice(20, 4));
        if (magic != Magic || len > MaxPacketSize)
            return false;

        header = new SoftBusConnHeader(magic, module, seq, flag, len);
        return true;
    }

    /// <summary>Packs a Classic BT / BLE <c>MODULE_DEVICE_AUTH</c> frame wrapping an <c>AuthDataHead</c>.</summary>
    public static byte[] PackBrAuthFrame(
        long connSeq,
        uint dataType,
        int authModule,
        long authSeq,
        int authFlag,
        ReadOnlySpan<byte> body)
    {
        var buf = new byte[ConnHeadSize + AuthHeadSize + body.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0, 4), Magic);
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(4, 4), ModuleDeviceAuth);
        BinaryPrimitives.WriteInt64LittleEndian(buf.AsSpan(8, 8), connSeq);
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(16, 4), ConnHigh);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(20, 4), (uint)(AuthHeadSize + body.Length));

        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(ConnHeadSize, 4), dataType);
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(ConnHeadSize + 4, 4), authModule);
        BinaryPrimitives.WriteInt64LittleEndian(buf.AsSpan(ConnHeadSize + 8, 8), authSeq);
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(ConnHeadSize + 16, 4), authFlag);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(ConnHeadSize + 20, 4), (uint)body.Length);
        body.CopyTo(buf.AsSpan(ConnHeadSize + AuthHeadSize));
        return buf;
    }

    /// <summary>Unpacks an <c>AuthDataHead</c> and slices its body out of a connection frame payload.</summary>
    public static bool TryUnpackAuthData(
        ReadOnlySpan<byte> connPayload,
        out SoftBusAuthHeader header,
        out ReadOnlySpan<byte> body)
    {
        header = default;
        body = default;
        if (connPayload.Length < AuthHeadSize)
            return false;

        var dataType = BinaryPrimitives.ReadUInt32LittleEndian(connPayload.Slice(0, 4));
        var module = BinaryPrimitives.ReadInt32LittleEndian(connPayload.Slice(4, 4));
        var seq = BinaryPrimitives.ReadInt64LittleEndian(connPayload.Slice(8, 8));
        var flag = BinaryPrimitives.ReadInt32LittleEndian(connPayload.Slice(16, 4));
        var len = BinaryPrimitives.ReadUInt32LittleEndian(connPayload.Slice(20, 4));
        if (len > (uint)(connPayload.Length - AuthHeadSize))
            return false;

        header = new SoftBusAuthHeader(dataType, module, seq, flag, len);
        body = connPayload.Slice(AuthHeadSize, (int)len);
        return true;
    }

    /// <summary>
    /// Builds the <c>MODULE_P2P_LINK (15)</c> <c>CMD_CONN_V1_REQ</c> JSON (NO trailing NUL).
    /// </summary>
    public static string BuildP2pConnV1RequestJson(
        string goMac,
        string peerP2pMac,
        string goIp,
        int goAuthPort,
        string ssid,
        string passphrase,
        int freqMhz)
    {
        var groupConfig = $"{ssid}\n{goMac}\n{passphrase}\n{freqMhz}\n1";
        return JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["KEY_VERSION"] = 2,
            ["KEY_COMMAND_TYPE"] = P2pCmdConnV1Req,
            ["KEY_CONTENT_TYPE"] = P2pContentTypeGoInfo,
            ["KEY_ROLE"] = P2pRoleGo,
            ["KEY_EXPECTED_ROLE"] = P2pRoleGo,
            ["KEY_MAC"] = goMac,
            ["KEY_GO_MAC"] = goMac,
            ["KEY_GC_MAC"] = peerP2pMac,
            ["KEY_GO_IP"] = goIp,
            ["KEY_GC_IP"] = string.Empty,
            ["KEY_GO_PORT"] = goAuthPort,
            ["KEY_GROUP_CONFIG"] = groupConfig,
            ["KEY_BRIDGE_SUPPORTED"] = false,
            ["KEY_SELF_WIFI_CONFIG"] = string.Empty,
        }, JsonOptions);
    }

    /// <summary>
    /// Builds a <c>MODULE_P2P_LINK (15)</c> <c>CMD_CONN_V1_REQ (8)</c> with
    /// <c>KEY_CONTENT_TYPE = 2 (GC_INFO)</c> to request the peer to become GO (NO trailing NUL).
    /// </summary>
    public static string BuildP2pConnV1GcRequestJson(
        string localWlanMac,
        int stationFrequency = -1,
        string? gcChannelList = null)
        => JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["KEY_VERSION"] = 2,
            ["KEY_COMMAND_TYPE"] = P2pCmdConnV1Req,
            ["KEY_CONTENT_TYPE"] = P2pContentTypeGcInfo,
            ["KEY_ROLE"] = P2pRoleNone,
            ["KEY_EXPECTED_ROLE"] = P2pRoleGc,
            ["KEY_MAC"] = localWlanMac,
            ["KEY_GC_MAC"] = localWlanMac,
            ["KEY_GO_MAC"] = string.Empty,
            ["KEY_GC_CHANNEL_LIST"] = string.IsNullOrWhiteSpace(gcChannelList) ? DefaultGcChannelList5G : gcChannelList,
            ["KEY_STATION_FREQUENCY"] = stationFrequency,
            ["KEY_WIDE_BAND_SUPPORTED"] = true,
            ["KEY_BRIDGE_SUPPORTED"] = false,
            ["KEY_SELF_WIFI_CONFIG"] = string.Empty,
        }, JsonOptions);

    /// <summary>
    /// Builds a <c>MODULE_P2P_LINK (15)</c> <c>CMD_CONN_V1_RESP (9)</c> result notice (NO trailing NUL).
    /// </summary>
    public static string BuildP2pConnV1ResultJson(string localMac, string localIp, int result = 0)
        => JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["KEY_VERSION"] = 2,
            ["KEY_COMMAND_TYPE"] = P2pCmdConnV1Resp,
            ["KEY_CONTENT_TYPE"] = P2pContentTypeResult,
            ["KEY_RESULT"] = result,
            ["KEY_MAC"] = localMac,
            ["KEY_IP"] = localIp,
        }, JsonOptions);

    /// <summary>
    /// Builds a <c>MODULE_P2P_LINK (15)</c> <c>CMD_DISCONNECT_V1_REQ (5)</c> JSON (NO trailing NUL).
    /// </summary>
    public static string BuildP2pDisconnectV1RequestJson(string localMac)
        => JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["KEY_COMMAND_TYPE"] = P2pCmdDisconnectV1Req,
            ["KEY_MAC"] = localMac,
        }, JsonOptions);

    /// <summary>
    /// Builds a <c>MODULE_P2P_LINK (15)</c> <c>CMD_FORCE_DISCONNECT_V1_REQ (32)</c> JSON (NO trailing NUL).
    /// </summary>
    public static string BuildP2pForceDisconnectV1RequestJson(string localMac)
        => JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["KEY_COMMAND_TYPE"] = P2pCmdForceDisconnectV1Req,
            ["KEY_MAC"] = localMac,
        }, JsonOptions);

    /// <summary>
    /// Builds a <c>MODULE_P2P_LINK (15)</c> <c>CMD_CTRL_CHL_HANDSHAKE (13)</c> JSON (NO trailing NUL).
    /// </summary>
    public static string BuildP2pCtrlChlHandshakeJson(string localMac, string localIp)
        => JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["KEY_COMMAND_TYPE"] = P2pCmdCtrlChlHandshake,
            ["KEY_MAC"] = localMac,
            ["KEY_IP"] = localIp,
        }, JsonOptions);

    /// <summary>
    /// Parses a <c>CMD_CONN_V1_RESP (9)</c> / <c>GO_INFO (1)</c> JSON response from a peer GO.
    /// </summary>
    public static bool TryParseP2pGoOffer(string json, out P2pGoOffer? offer)
    {
        offer = null;
        if (string.IsNullOrWhiteSpace(json))
            return false;

        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return false;

            var cmd = GetOptionalInt32(root, "KEY_COMMAND_TYPE");
            var contentType = GetOptionalInt32(root, "KEY_CONTENT_TYPE");
            if (cmd != P2pCmdConnV1Resp || contentType != P2pContentTypeGoInfo)
                return false;

            var groupConfig = GetOptionalString(root, "KEY_GROUP_CONFIG");
            if (string.IsNullOrWhiteSpace(groupConfig))
                return false;

            var parts = groupConfig.Split('\n');
            if (parts.Length < 4)
                return false;

            var ssid = parts[0].Trim();
            var goBssid = parts[1].Trim();
            var passphrase = parts[2];
            var freqText = parts[3].Trim();
            var mode = parts.Length >= 5 ? parts[4].Trim() : string.Empty;
            if (string.IsNullOrEmpty(ssid) || string.IsNullOrEmpty(passphrase))
                return false;

            _ = int.TryParse(freqText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var freqMhz);

            var goIp = (GetOptionalString(root, "KEY_GO_IP") ?? GetOptionalString(root, "KEY_IP") ?? string.Empty).Trim();
            if (!IPAddress.TryParse(goIp, out var parsedGoIp) || parsedGoIp.AddressFamily != AddressFamily.InterNetwork)
                return false;

            var goMac = (GetOptionalString(root, "KEY_GO_MAC") ?? GetOptionalString(root, "KEY_MAC") ?? string.Empty).Trim();
            var goPort = GetOptionalInt32(root, "KEY_GO_PORT") ?? 0;
            var gcIp = (GetOptionalString(root, "KEY_GC_IP") ?? string.Empty).Trim();
            var expectDhcp = string.Equals(mode, "1", StringComparison.Ordinal) || string.IsNullOrWhiteSpace(gcIp);

            offer = new P2pGoOffer(
                ssid,
                goBssid,
                passphrase,
                freqMhz,
                mode,
                parsedGoIp.ToString(),
                goMac,
                goPort,
                gcIp,
                expectDhcp);
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static string? GetOptionalString(JsonElement root, string prop)
    {
        if (!root.TryGetProperty(prop, out var val))
            return null;
        return val.ValueKind switch
        {
            JsonValueKind.String => val.GetString(),
            JsonValueKind.Number => val.GetRawText(),
            _ => null,
        };
    }

    private static int? GetOptionalInt32(JsonElement root, string prop)
    {
        if (!root.TryGetProperty(prop, out var val))
            return null;
        if (val.ValueKind == JsonValueKind.Number && val.TryGetInt32(out var i))
            return i;
        if (val.ValueKind == JsonValueKind.String &&
            int.TryParse(val.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var s))
        {
            return s;
        }

        return null;
    }

    /// <summary>
    /// Builds the <c>MODULE_P2P_LISTEN (16)</c> <c>CODE_VERIFY_P2P (3)</c> JSON (NO trailing NUL).
    /// </summary>
    public static string BuildVerifyP2pRequestJson(string goIp, int localSessionPort, string peerP2pIp)
        => JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["CODE"] = CodeVerifyP2p,
            ["P2P_IP"] = goIp,
            ["P2P_PORT"] = localSessionPort,
            ["PEER_IP"] = peerP2pIp,
            ["PROTOCOL_TYPE"] = LnnProtocolIp,
        }, JsonOptions);

    /// <summary>Builds the TDC <c>CODE_OPEN_CHANNEL</c> request JSON.</summary>
    public static string BuildTdcOpenChannelJson(
        string sessionName,
        string localUuid,
        byte[] channelKey32,
        int routeType,
        string pkgName = "dmodem")
    {
        ArgumentNullException.ThrowIfNull(channelKey32);
        if (channelKey32.Length != 32)
            throw new ArgumentException("Channel key must be 32 bytes.", nameof(channelKey32));

        return JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["CODE"] = CodeOpenChannel,
            ["API_VERSION"] = 2,
            ["FIRST_DATA_SIZE"] = 0,
            ["BUS_NAME"] = sessionName,
            ["CLIENT_BUS_NAME"] = sessionName,
            ["GROUP_ID"] = string.Empty,
            ["UID"] = 0,
            ["PID"] = 1000,
            ["SESSION_KEY"] = Convert.ToBase64String(channelKey32),
            ["MTU_SIZE"] = 65536,
            ["TRANS_CAPABILITY"] = 0,
            ["PKG_NAME"] = pkgName,
            ["AUTH_STATE"] = string.Empty,
            ["ROUTE_TYPE"] = routeType,
            ["BUSINESS_TYPE"] = 2,
            ["AUTO_CLOSE_TIME"] = 0,
            ["TRANS_FLAGS"] = 0,
            ["MIGRATE_OPTION"] = 0,
            ["MY_HANDLE_ID"] = -1,
            ["PEER_HANDLE_ID"] = -1,
            ["USER_ID"] = 100,
            ["ACCOUNT_ID"] = "ohosAnonymousUid",
            ["DEVICE_ID"] = localUuid,
        }, JsonOptions);
    }
}
