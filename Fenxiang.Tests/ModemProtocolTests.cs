using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using Fenxiang.Core.Ipc;
using Fenxiang.Core.Modem;

namespace Fenxiang.Tests;

internal sealed class ModemProtocolTests
{
    private static readonly JsonSerializerOptions CompactJson = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        WriteIndented = false,
    };

    [Test]
    public static void EcSpeke_PinAuth_RoundTrip_DerivesMatchingSessionKey()
    {
        const string pin = "482917";
        var client = new HiChainPinClient();
        var startJson = client.BuildStartPacket(123456);

        using var startDoc = JsonDocument.Parse(startJson);
        var msgArr = startDoc.RootElement.GetProperty("msg");
        var clientHs = JsonNode.Parse(msgArr[0].GetProperty("data").GetRawText())!.ToJsonString(CompactJson);
        var clientProt = AppendNul(Encoding.UTF8.GetBytes(clientHs));
        var authIdC = Convert.FromHexString(msgArr[1].GetProperty("data").GetProperty("authData").GetProperty("authIdC").GetString()!);

        // Simulate server side using exact OpenHarmony EC-SPEKE formulas
        var salt16 = RandomNumberGenerator.GetBytes(16);
        var authIdS = Encoding.UTF8.GetBytes("22E94F42F7AD55EBAA37D7043F16C561257EE8E37C4B81E73A3FE2C972A8BF52");
        var secret = HKDF.DeriveKey(HashAlgorithmName.SHA256, Encoding.ASCII.GetBytes(pin), 32, salt16, "hichain_speke_base_info"u8.ToArray());
        var basePoint = EcSpekeCrypto.HashToPoint(secret);
        var eskS = RandomNumberGenerator.GetBytes(32);
        eskS[31] &= 0xF8;
        eskS[0] &= 0x7F;
        eskS[0] |= 0x40;
        var epkS = EcSpekeCrypto.X25519ScalarMult(eskS, basePoint, bigEndianInput: false, clampScalar: true);

        var serverHsJson = "{\"vr\":\"2.0.0\",\"type\":0,\"ability\":[{\"protocol\":1,\"tdCmds\":[]}],\"spCmds\":[]}";
        var serverProt = AppendNul(Encoding.UTF8.GetBytes(serverHsJson));
        var serverStart = $"{{\"requestId\":\"123456\",\"appId\":\"ohos.distributedhardware.devicemanager\",\"msg\":[{{\"type\":2,\"data\":{serverHsJson}}},{{\"type\":3,\"data\":{{\"protocol\":1,\"authData\":{{\"event\":2,\"salt\":\"{HiChainPinClient.ToLowerHex(salt16)}\",\"authIdS\":\"{HiChainPinClient.ToLowerHex(authIdS)}\",\"epkS\":\"{HiChainPinClient.ToLowerHex(epkS)}\"}}}}}}]}}";

        var finishReq = client.ProcessServerStartAndBuildFinish(serverStart, pin);
        using var finishDoc = JsonDocument.Parse(finishReq);
        var adC = finishDoc.RootElement.GetProperty("msg")[0].GetProperty("data").GetProperty("authData");
        var epkC = Convert.FromHexString(adC.GetProperty("epkC").GetString()!);
        var kcfC = Convert.FromHexString(adC.GetProperty("kcfDataC").GetString()!);

        var pPointS = EcSpekeCrypto.X25519ScalarMult(eskS, epkC, bigEndianInput: false, clampScalar: true);
        var sidC = SHA256.HashData(HiChainPinClient.Concat(authIdC, epkC));
        var sidS = SHA256.HashData(HiChainPinClient.Concat(authIdS, epkS));
        var cmp = CompareUnsigned(sidC, sidS);
        var sid = cmp >= 0 ? HiChainPinClient.Concat(sidC, sidS) : HiChainPinClient.Concat(sidS, sidC);
        var sharedS = SHA256.HashData(HiChainPinClient.Concat(sid, pPointS, "hichain_speke_shared_secret_info"u8.ToArray()));
        var expectedKcfC = SHA256.HashData(HiChainPinClient.Concat([0x04], epkC, epkS, sharedS, basePoint, clientProt, serverProt));
        Check.BytesEqual(expectedKcfC, kcfC, "kcfDataC proof must match simulated server");

        var kcfS = SHA256.HashData(HiChainPinClient.Concat([0x03], epkC, epkS, sharedS, basePoint, serverProt, clientProt));
        var serverFinish = $"{{\"requestId\":\"123456\",\"appId\":\"ohos.distributedhardware.devicemanager\",\"msg\":[{{\"type\":3,\"data\":{{\"protocol\":1,\"authData\":{{\"event\":4,\"kcfDataS\":\"{HiChainPinClient.ToLowerHex(kcfS)}\"}}}}}}]}}";

        var clientKey = client.VerifyServerFinish(serverFinish, requireExactKcfMatch: true);
        var serverKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, sharedS, 32, salt16, "hichain_speke_sessionkey_info"u8.ToArray());
        Check.BytesEqual(serverKey, clientKey, "derived EC-SPEKE session key must match");
    }

    [Test]
    public static void Ed25519Agreement_SymmetricSharedSecret()
    {
        var (privA, pubA) = EcSpekeCrypto.GenerateEd25519AgreementKeyPair();
        var (privB, pubB) = EcSpekeCrypto.GenerateEd25519AgreementKeyPair();

        var sharedAB = EcSpekeCrypto.Ed25519AgreeSharedSecret(privA, pubB);
        var sharedBA = EcSpekeCrypto.Ed25519AgreeSharedSecret(privB, pubA);

        Check.Equal(32, sharedAB.Length, "shared secret length");
        Check.False(sharedAB.All(b => b == 0), "shared secret must be nonzero");
        Check.BytesEqual(sharedAB, sharedBA, "Ed25519 agreement must be symmetric");
    }

    [Test]
    public static void SoftBusModemCrypto_KeyIndexAndRawAesGcm_RoundTrip()
    {
        var key = RandomNumberGenerator.GetBytes(32);
        var payload = Encoding.UTF8.GetBytes("{\"CODE\":3,\"P2P_IP\":\"192.168.137.1\"}");

        var encIndexed = SoftBusModemCrypto.EncryptWithKeyIndex(key, 608105234, payload);
        var decIndexed = SoftBusModemCrypto.DecryptWithKeyIndex(key, encIndexed, out var decodedIndex);
        Check.Equal(608105234, decodedIndex, "decoded keyIndex");
        Check.BytesEqual(payload, decIndexed, "key-indexed AES-GCM round-trip");

        var encRaw = SoftBusModemCrypto.EncryptRawAesGcm(key, "true"u8);
        var decRaw = SoftBusModemCrypto.DecryptRawAesGcm(key, encRaw);
        Check.BytesEqual("true"u8, decRaw, "raw AES-GCM round-trip");

        var dmEnc = DmCryptoMgr.EncryptMessage(key, "hello-dm");
        Check.Equal("hello-dm", DmCryptoMgr.DecryptMessage(key, dmEnc), "DM AES-GCM round-trip");

        var z = DmCryptoMgr.ZLibCompress(payload);
        Check.BytesEqual(payload, DmCryptoMgr.ZLibDecompress(z), "ZLib round-trip");
    }

    [Test]
    public static void DModemProtocol_CapNegResp_Exact48BytesLayout()
    {
        var resp = DModemProtocol.BuildCapabilityNegotiateResponse();
        Check.Equal(48, resp.Length, "CapNegResp total length");
        Check.Equal(2, BinaryPrimitives.ReadInt32LittleEndian(resp.AsSpan(12, 4)), "receiver=2");
        Check.Equal(28, BinaryPrimitives.ReadInt32LittleEndian(resp.AsSpan(16, 4)), "payloadLen=28");
        Check.BytesEqual(new byte[] { 0x01, 0x1A, 0x81, 0x18 }, resp.AsSpan(20, 4), "DCMS header");
        Check.Equal(1, BinaryPrimitives.ReadInt32LittleEndian(resp.AsSpan(24, 4)), "result=1");
        Check.Equal(17, BinaryPrimitives.ReadInt32LittleEndian(resp.AsSpan(28, 4)), "deviceType=17");
        Check.Equal(1, BinaryPrimitives.ReadInt32LittleEndian(resp.AsSpan(32, 4)), "peerModemId=1");
    }

    [Test]
    public static void DModemProtocol_RilHandshakeReply_SwapsModemAndDeviceIds()
    {
        var req = new byte[620];
        BinaryPrimitives.WriteInt32LittleEndian(req.AsSpan(12, 4), DModemProtocol.ReceiverRil);
        BinaryPrimitives.WriteUInt16LittleEndian(req.AsSpan(22, 2), DModemProtocol.UnsolIdRilHandShake);
        BinaryPrimitives.WriteInt32LittleEndian(req.AsSpan(24, 4), 11);
        BinaryPrimitives.WriteInt32LittleEndian(req.AsSpan(28, 4), 22);
        req[32] = 0xAA;
        req[160] = 0xBB;
        req[292] = 0xCC;
        req[420] = 0xDD;

        Check.True(DModemProtocol.IsRilHandshakeRequest(req), "should detect 620B RIL handshake");
        var reply = DModemProtocol.BuildRilHandshakeReply(req);
        Check.Equal(620, reply.Length, "reply length");
        Check.Equal(22, BinaryPrimitives.ReadInt32LittleEndian(reply.AsSpan(24, 4)), "swapped modemId 24");
        Check.Equal(11, BinaryPrimitives.ReadInt32LittleEndian(reply.AsSpan(28, 4)), "swapped modemId 28");
        Check.Equal((byte)0xBB, reply[32], "swapped outer dst");
        Check.Equal((byte)0xAA, reply[160], "swapped outer src");
        Check.Equal((byte)0xDD, reply[292], "swapped inner dst");
        Check.Equal((byte)0xCC, reply[420], "swapped inner src");
    }

    [Test]
    public static void DModemProtocol_CellularDataRequest_And_RouteConfigRequest_Layout()
    {
        var onReq = DModemProtocol.BuildCellularDataRequest(true);
        var offReq = DModemProtocol.BuildCellularDataRequest(false);
        Check.Equal(296, onReq.Length, "14027 length");
        Check.Equal(4, BinaryPrimitives.ReadInt32LittleEndian(onReq.AsSpan(12, 4)), "receiver=4");
        Check.Equal(276, BinaryPrimitives.ReadInt32LittleEndian(onReq.AsSpan(16, 4)), "payloadLen=276");
        Check.Equal(14027u << 16, BinaryPrimitives.ReadUInt32LittleEndian(onReq.AsSpan(20, 4)), "unsolId<<16");
        Check.Equal((byte)1, onReq[292], "isActive=1");
        Check.Equal((byte)0, offReq[292], "isActive=0");

        var ril = new byte[620];
        Encoding.ASCII.GetBytes("local-netid").CopyTo(ril.AsSpan(32));
        Encoding.ASCII.GetBytes("peer-netid").CopyTo(ril.AsSpan(160));
        var r5502 = DModemProtocol.BuildRouteConfigRequest(ril, "192.168.137.1");
        Check.Equal(342, r5502.Length, "5502 length");
        Check.Equal(322, BinaryPrimitives.ReadInt32LittleEndian(r5502.AsSpan(16, 4)), "5502 payloadLen");
        Check.Equal((ushort)5502, BinaryPrimitives.ReadUInt16LittleEndian(r5502.AsSpan(22, 2)), "unsolId=5502");
        Check.Equal("peer-netid", Encoding.ASCII.GetString(r5502.AsSpan(32, 10)), "dst netId");
        Check.Equal("local-netid", Encoding.ASCII.GetString(r5502.AsSpan(160, 11)), "src netId");
        Check.Equal("192.168.137.1", Encoding.ASCII.GetString(r5502.AsSpan(296, 13)), "clientP2pIp slot 1");
        Check.Equal("192.168.137.1", Encoding.ASCII.GetString(r5502.AsSpan(312, 13)), "clientRmnetAddr slot 2");
    }

    [Test]
    public static void DModemProtocol_ParseRouteAck_And_14026()
    {
        var ack = new byte[94];
        BinaryPrimitives.WriteInt32LittleEndian(ack.AsSpan(12, 4), DModemProtocol.ReceiverDcpRsp);
        BinaryPrimitives.WriteUInt16LittleEndian(ack.AsSpan(20, 2), 1);
        BinaryPrimitives.WriteInt32LittleEndian(ack.AsSpan(86, 4), 0);
        BinaryPrimitives.WriteInt32LittleEndian(ack.AsSpan(90, 4), 0);
        Check.True(DModemProtocol.TryParseRouteAck(ack, out var param, out var result), "should parse ROUTE_ACK94");
        Check.Equal(0, param, "route ack param");
        Check.Equal(0, result, "route ack result");

        var rsp14026 = new byte[300];
        BinaryPrimitives.WriteUInt16LittleEndian(rsp14026.AsSpan(22, 2), DModemProtocol.UnsolIdCellDataRsp);
        BinaryPrimitives.WriteInt32LittleEndian(rsp14026.AsSpan(292, 4), 1);
        BinaryPrimitives.WriteInt32LittleEndian(rsp14026.AsSpan(296, 4), 0);
        Check.True(DModemProtocol.TryParseCellularDataResponse(rsp14026, out var op, out var rsp), "should parse 14026");
        Check.Equal(1, op, "14026 op");
        Check.Equal(0, rsp, "14026 rsp");
    }

    [Test]
    public static void DModemProtocol_ParseCellularNetInfo_1332B_ExtractsDnsAndMtu()
    {
        var frame = new byte[1332];
        BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(12, 4), DModemProtocol.ReceiverRil);
        BinaryPrimitives.WriteUInt16LittleEndian(frame.AsSpan(22, 2), DModemProtocol.UnsolIdCellDataInfo);
        Encoding.ASCII.GetBytes("IPV4V6").CopyTo(frame.AsSpan(316));
        Encoding.ASCII.GetBytes("rmnet0").CopyTo(frame.AsSpan(396));
        Encoding.ASCII.GetBytes("10.92.254.109 240e:445:2350:926a:2dbb:f9f4:c12e:4975").CopyTo(frame.AsSpan(476));
        Encoding.ASCII.GetBytes("219.146.1.66 219.147.1.66 240e:4e::66 240e:4e:800::66").CopyTo(frame.AsSpan(556));
        BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(796, 4), 1400);

        Check.True(DModemProtocol.TryParseCellularNetInfo(frame, out var info), "should parse 1332B cellular net info");
        Check.Equal("IPV4V6", info.Protocol, "protocol");
        Check.Equal("rmnet0", info.InterfaceName, "interface name");
        Check.Equal("10.92.254.109", info.Ipv4Address, "IPv4 address");
        Check.Equal(2, info.Ipv4DnsServers.Count, "IPv4 DNS count");
        Check.Equal("219.146.1.66", info.Ipv4DnsServers[0], "DNS 1");
        Check.Equal("219.147.1.66", info.Ipv4DnsServers[1], "DNS 2");
        Check.Equal(1400, info.Mtu, "MTU");
    }

    [Test]
    public static void SoftBusModemFraming_BrAuthFrame_PackAndUnpack_And_JsonHasNoTrailingNul()
    {
        var body = Encoding.UTF8.GetBytes("{\"TECmd\":\"retAuthInfo\"}");
        var frame = SoftBusModemFraming.PackBrAuthFrame(
            connSeq: 2,
            dataType: SoftBusModemFraming.DataTypeDeviceId,
            authModule: SoftBusModemFraming.ModuleTrustEngine,
            authSeq: 608105234,
            authFlag: 0,
            body);

        Check.True(SoftBusModemFraming.TryUnpackConnHeader(frame, out var conn), "unpack conn head");
        Check.Equal(SoftBusModemFraming.ModuleDeviceAuth, conn.Module, "conn module");
        Check.Equal(2L, conn.Seq, "conn seq");
        Check.True(SoftBusModemFraming.TryUnpackAuthData(frame.AsSpan(SoftBusModemFraming.ConnHeadSize, (int)conn.Len), out var auth, out var unpackedBody), "unpack auth head");
        Check.Equal(SoftBusModemFraming.DataTypeDeviceId, auth.DataType, "auth dataType");
        Check.Equal(SoftBusModemFraming.ModuleTrustEngine, auth.Module, "auth module");
        Check.BytesEqual(body, unpackedBody, "unpacked body");

        var syntheticGoMac = string.Join(':', ["02", "aa", "bb", "cc", "dd", "01"]);
        var syntheticPeerMac = string.Join(':', ["02", "aa", "bb", "cc", "dd", "02"]);
        var p2pJson = SoftBusModemFraming.BuildP2pConnV1RequestJson(syntheticGoMac, syntheticPeerMac, "192.168.137.1", 40744, "DIRECT-ABC-FX", "Pass1234", 5745);
        var verifyJson = SoftBusModemFraming.BuildVerifyP2pRequestJson("192.168.137.1", 40742, "192.168.137.71");
        Check.False(p2pJson.EndsWith('\0'), "P2P JSON must not end with NUL");
        Check.False(verifyJson.EndsWith('\0'), "VerifyP2P JSON must not end with NUL");
        Check.True(p2pJson.Contains("\"KEY_COMMAND_TYPE\":8", StringComparison.Ordinal), "P2P command type");
        Check.True(verifyJson.Contains("\"CODE\":3", StringComparison.Ordinal), "VerifyP2P code");
    }

    [Test]
    public static void SoftBusModemFraming_P2pGcRequest_Disconnect_And_GoOfferParse()
    {
        var syntheticWlanMac = string.Join(':', ["02", "cc", "dd", "ee", "ff", "01"]);
        var syntheticGoBssid = string.Join(':', ["02", "cc", "dd", "ee", "ff", "02"]);

        var gcReq = SoftBusModemFraming.BuildP2pConnV1GcRequestJson(syntheticWlanMac, stationFrequency: -1);
        Check.False(gcReq.EndsWith('\0'), "GC request JSON must not end with NUL");
        Check.True(gcReq.Contains("\"KEY_COMMAND_TYPE\":8", StringComparison.Ordinal), "GC req cmd=8");
        Check.True(gcReq.Contains("\"KEY_CONTENT_TYPE\":2", StringComparison.Ordinal), "GC req contentType=2");
        Check.True(gcReq.Contains("\"KEY_ROLE\":5", StringComparison.Ordinal), "GC req role=5 (NONE)");
        Check.True(gcReq.Contains("\"KEY_EXPECTED_ROLE\":3", StringComparison.Ordinal), "GC req expectedRole=3 (GC)");

        var resultJson = SoftBusModemFraming.BuildP2pConnV1ResultJson(syntheticWlanMac, "192.168.49.20", result: 0);
        Check.False(resultJson.EndsWith('\0'), "Result JSON must not end with NUL");
        Check.True(resultJson.Contains("\"KEY_COMMAND_TYPE\":9", StringComparison.Ordinal), "Result cmd=9");
        Check.True(resultJson.Contains("\"KEY_CONTENT_TYPE\":3", StringComparison.Ordinal), "Result contentType=3");
        Check.True(resultJson.Contains("\"KEY_RESULT\":0", StringComparison.Ordinal), "Result=0");

        var discJson = SoftBusModemFraming.BuildP2pDisconnectV1RequestJson(syntheticWlanMac);
        Check.False(discJson.EndsWith('\0'), "Disconnect JSON must not end with NUL");
        Check.True(discJson.Contains("\"KEY_COMMAND_TYPE\":5", StringComparison.Ordinal), "Disconnect cmd=5");

        var forceDiscJson = SoftBusModemFraming.BuildP2pForceDisconnectV1RequestJson(syntheticWlanMac);
        Check.False(forceDiscJson.EndsWith('\0'), "ForceDisconnect JSON must not end with NUL");
        Check.True(forceDiscJson.Contains("\"KEY_COMMAND_TYPE\":32", StringComparison.Ordinal), "ForceDisconnect cmd=32");

        // 4-part GROUP_CONFIG (real Mate 80 format -> ExpectDhcp == false when KEY_GC_IP is provided)
        var staticOfferJson = JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["KEY_VERSION"] = 2,
            ["KEY_COMMAND_TYPE"] = 9,
            ["KEY_CONTENT_TYPE"] = 1,
            ["KEY_GO_IP"] = "192.168.49.1",
            ["KEY_GO_PORT"] = 39667,
            ["KEY_GO_MAC"] = syntheticGoBssid,
            ["KEY_GC_IP"] = "192.168.49.20",
            ["KEY_GROUP_CONFIG"] = $"DIRECT-TEST-GO\n{syntheticGoBssid}\nSecretPass1\n5180",
        }, CompactJson);

        Check.True(SoftBusModemFraming.TryParseP2pGoOffer(staticOfferJson, out var staticOffer), "parse 4-part GO offer");
        Check.NotNull(staticOffer, "staticOffer not null");
        Check.Equal("DIRECT-TEST-GO", staticOffer!.Ssid, "staticOffer SSID");
        Check.Equal("SecretPass1", staticOffer.Passphrase, "staticOffer passphrase");
        Check.Equal(5180, staticOffer.FrequencyMhz, "staticOffer freq");
        Check.Equal("192.168.49.1", staticOffer.GoIp, "staticOffer GoIp");
        Check.Equal(39667, staticOffer.GoPort, "staticOffer GoPort");
        Check.Equal("192.168.49.20", staticOffer.GcIp, "staticOffer GcIp");
        Check.False(staticOffer.ExpectDhcp, "4-part offer with GC IP should not expect DHCP");

        var redacted = staticOffer.ToString();
        Check.False(redacted.Contains("DIRECT-TEST-GO", StringComparison.Ordinal), "ToString must redact SSID");
        Check.False(redacted.Contains("SecretPass1", StringComparison.Ordinal), "ToString must redact passphrase");
        Check.False(redacted.Contains(syntheticGoBssid, StringComparison.OrdinalIgnoreCase), "ToString must redact BSSID");

        // 5-part GROUP_CONFIG with mode=1 -> ExpectDhcp == true
        var dhcpOfferJson = JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["KEY_VERSION"] = 2,
            ["KEY_COMMAND_TYPE"] = 9,
            ["KEY_CONTENT_TYPE"] = 1,
            ["KEY_GO_IP"] = "192.168.49.1",
            ["KEY_GO_PORT"] = 39667,
            ["KEY_GC_IP"] = "192.168.49.20",
            ["KEY_GROUP_CONFIG"] = $"DIRECT-DHCP-GO\n{syntheticGoBssid}\nSecretPass2\n5745\n1",
        }, CompactJson);
        Check.True(SoftBusModemFraming.TryParseP2pGoOffer(dhcpOfferJson, out var dhcpOffer), "parse 5-part DHCP GO offer");
        Check.True(dhcpOffer!.ExpectDhcp, "mode=1 offer should expect DHCP");
        Check.Equal("1", dhcpOffer.Mode, "mode=1 parsed");

        // Invalid offer (wrong content type) must fail cleanly
        var badJson = "{\"KEY_COMMAND_TYPE\":9,\"KEY_CONTENT_TYPE\":3,\"KEY_RESULT\":0}";
        Check.False(SoftBusModemFraming.TryParseP2pGoOffer(badJson, out _), "result packet must not parse as GO offer");
    }

    [Test]
    public static void ModemTrustStore_AtomicSaveLoadDelete_And_ToStringRedactsSecrets()
    {
        using var tmp = new TempDir();
        var store = new ModemTrustStore(tmp.Combine("modem_trust.json"));
        Check.False(store.Exists(), "store initially absent");
        Check.Null(store.Load(), "load missing returns null");

        var keyHex = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
        var syntheticBtMac = string.Join(':', ["02", "11", "22", "33", "44", "55"]);
        var state = new ModemTrustState
        {
            LocalUdid = ModemTrustStore.GenerateLocalUdid(),
            PeerDeviceName = "Mate 80",
            PeerBtMac = syntheticBtMac,
            PeerLnnCredId = "peer-cred-id",
            PeerAccessUserSkId = 1996915956,
            PinSessionKeyHex = keyHex,
        };
        Check.True(state.IsCompleteForBrConnect, "state should be ready for BR");

        var redacted = state.ToString();
        Check.False(redacted.Contains(keyHex, StringComparison.OrdinalIgnoreCase), "ToString must redact key");
        Check.False(redacted.Contains("02:11:22", StringComparison.OrdinalIgnoreCase), "ToString must redact BT MAC");
        Check.True(redacted.Contains("Mate 80", StringComparison.Ordinal), "ToString should include peer name");

        store.Save(state);
        Check.True(store.Exists(), "store exists after save");
        var loaded = store.Load();
        Check.NotNull(loaded, "loaded state");
        Check.Equal(state.LocalUdid, loaded!.LocalUdid, "local UDID persisted");
        Check.Equal(keyHex, loaded.PinSessionKeyHex, "key persisted");
        Check.True(ModemTrustState.TryParseMac48(loaded.PeerBtMac, out var mac48), "MAC parse");
        Check.Equal(0x021122334455UL, mac48, "MAC value");

        store.Delete();
        Check.False(store.Exists(), "store deleted");
    }

    [Test]
    public static void ServiceIpcProtocol_ModemStatusSnapshot_RoundTrip()
    {
        var ipcJsonOptions = new JsonSerializerOptions
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            PropertyNameCaseInsensitive = true,
        };
        var json = JsonSerializer.Serialize(new ServiceIpcResponse
        {
            Ok = true,
            ModemDisconnect = new ServiceModemDisconnectEvent
            {
                Sequence = 3,
                RxBytes = 8192,
                TxBytes = 1024,
                DurationSeconds = 125,
                PeerDeviceName = "Mate 80",
                Reason = "已断开通信共享",
            },
            Status = new ServiceStatusSnapshot
            {
                Running = true,
                ModemDisconnectSequence = 3,
                LastModemDisconnect = new ServiceModemDisconnectEvent
                {
                    Sequence = 3,
                    RxBytes = 8192,
                    TxBytes = 1024,
                    DurationSeconds = 125,
                    PeerDeviceName = "Mate 80",
                    Reason = "已断开通信共享",
                },
                Modem = new ModemStatusSnapshot
                {
                    State = "connected",
                    Bound = true,
                    ReadyForBluetooth = true,
                    PeerDeviceName = "Mate 80",
                    TransportMode = "BR+P2P",
                    PeerP2pIp = "192.168.137.71",
                    DnsSummary = "219.146.1.66, 219.147.1.66",
                    Mtu = 1400,
                    RxBytes = 4096,
                    TxBytes = 2048,
                    Message = "已通过蓝牙触发共享网络",
                },
            },
        }, ipcJsonOptions);

        var decoded = JsonSerializer.Deserialize<ServiceIpcResponse>(json, ipcJsonOptions);
        Check.NotNull(decoded, "decoded IPC response");
        Check.NotNull(decoded!.Status?.Modem, "decoded modem snapshot");
        var m = decoded.Status!.Modem!;
        Check.Equal("connected", m.State, "modem state");
        Check.True(m.Bound, "modem bound");
        Check.True(m.ReadyForBluetooth, "modem BR ready");
        Check.Equal("Mate 80", m.PeerDeviceName, "modem peer name");
        Check.Equal("BR+P2P", m.TransportMode, "modem transport");
        Check.Equal("192.168.137.71", m.PeerP2pIp, "modem gateway");
        Check.Equal(1400, m.Mtu, "modem MTU");
        Check.Equal(4096L, m.RxBytes, "modem rx");
        Check.Equal(2048L, m.TxBytes, "modem tx");
        Check.Equal(3L, decoded.Status.ModemDisconnectSequence, "modem disconnect seq");
        Check.NotNull(decoded.Status.LastModemDisconnect, "last modem disconnect");
        Check.Equal(8192L, decoded.Status.LastModemDisconnect!.RxBytes, "last modem disconnect rx");
        Check.Equal(1024L, decoded.Status.LastModemDisconnect.TxBytes, "last modem disconnect tx");
        Check.Equal(125L, decoded.Status.LastModemDisconnect.DurationSeconds, "last modem disconnect duration");
        Check.Equal("Mate 80", decoded.Status.LastModemDisconnect.PeerDeviceName, "last modem disconnect peer");
        Check.NotNull(decoded.ModemDisconnect, "response modem disconnect");
        Check.Equal(3L, decoded.ModemDisconnect!.Sequence, "response modem disconnect seq");
    }

    [Test]
    public static void DModemProtocol_FormatTrafficBytes_FormatsAllRanges()
    {
        Check.Equal("0 B", DModemProtocol.FormatTrafficBytes(-10), "negative bytes");
        Check.Equal("0 B", DModemProtocol.FormatTrafficBytes(0), "zero bytes");
        Check.Equal("512 B", DModemProtocol.FormatTrafficBytes(512), "bytes range");
        Check.Equal("1023 B", DModemProtocol.FormatTrafficBytes(1023), "bytes upper bound");
        Check.Equal("1.0 KB", DModemProtocol.FormatTrafficBytes(1024), "KB lower bound");
        Check.Equal("1.5 KB", DModemProtocol.FormatTrafficBytes(1536), "KB fraction");
        Check.Equal("1.00 MB", DModemProtocol.FormatTrafficBytes(1024L * 1024), "MB lower bound");
        Check.Equal("2.50 MB", DModemProtocol.FormatTrafficBytes((long)(2.5 * 1024 * 1024)), "MB fraction");
        Check.Equal("1.00 GB", DModemProtocol.FormatTrafficBytes(1024L * 1024 * 1024), "GB lower bound");
        Check.Equal("1.25 GB", DModemProtocol.FormatTrafficBytes((long)(1.25 * 1024 * 1024 * 1024)), "GB fraction");
    }

    [Test]
    public static void DModemProtocol_IsStaleFenxiangDirectProfile_MatchesOnlyManualDirectWpa2Profiles()
    {
        const string hiddenXml = """
            <WLANProfile>
              <SSIDConfig><nonBroadcast>true</nonBroadcast></SSIDConfig>
              <connectionMode>manual</connectionMode>
              <MSM><security><authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption></authEncryption></security></MSM>
            </WLANProfile>
            """;
        const string visibleXml = """
            <WLANProfile>
              <SSIDConfig><nonBroadcast>false</nonBroadcast></SSIDConfig>
              <connectionMode>manual</connectionMode>
              <MSM><security><authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption></authEncryption></security></MSM>
            </WLANProfile>
            """;
        const string autoXml = """
            <WLANProfile>
              <connectionMode>auto</connectionMode>
              <MSM><security><authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption></authEncryption></security></MSM>
            </WLANProfile>
            """;
        const string wpa3Xml = """
            <WLANProfile>
              <connectionMode>manual</connectionMode>
              <MSM><security><authEncryption><authentication>WPA3SAE</authentication><encryption>AES</encryption></authEncryption></security></MSM>
            </WLANProfile>
            """;

        Check.True(DModemProtocol.IsStaleFenxiangDirectProfile("DIRECT-ln-Mate 80", hiddenXml), "matches hidden manual WPA2PSK/AES DIRECT-*");
        Check.True(DModemProtocol.IsStaleFenxiangDirectProfile("DIRECT-qJ-Mate 80", visibleXml), "matches visible manual WPA2PSK/AES DIRECT-*");
        Check.False(DModemProtocol.IsStaleFenxiangDirectProfile("C", hiddenXml), "rejects non-DIRECT SSID");
        Check.False(DModemProtocol.IsStaleFenxiangDirectProfile("HUAWEI Mate 80", hiddenXml), "rejects normal hotspot SSID");
        Check.False(DModemProtocol.IsStaleFenxiangDirectProfile("DIRECT-ln-Mate 80", autoXml), "rejects auto-connect profile");
        Check.False(DModemProtocol.IsStaleFenxiangDirectProfile("DIRECT-ln-Mate 80", wpa3Xml), "rejects non-WPA2PSK profile");
        Check.False(DModemProtocol.IsStaleFenxiangDirectProfile(null, hiddenXml), "rejects null name");
        Check.False(DModemProtocol.IsStaleFenxiangDirectProfile("", hiddenXml), "rejects empty name");
        Check.False(DModemProtocol.IsStaleFenxiangDirectProfile("DIRECT-ln-Mate 80", null), "rejects null XML");
        Check.False(DModemProtocol.IsStaleFenxiangDirectProfile("DIRECT-ln-Mate 80", "  "), "rejects blank XML");
    }

    private static byte[] AppendNul(byte[] data)
    {
        var dst = new byte[data.Length + 1];
        Buffer.BlockCopy(data, 0, dst, 0, data.Length);
        return dst;
    }

    private static int CompareUnsigned(byte[] a, byte[] b)
    {
        var len = Math.Min(a.Length, b.Length);
        for (var i = 0; i < len; i++)
        {
            var diff = a[i].CompareTo(b[i]);
            if (diff != 0)
                return diff;
        }

        return a.Length.CompareTo(b.Length);
    }
}
