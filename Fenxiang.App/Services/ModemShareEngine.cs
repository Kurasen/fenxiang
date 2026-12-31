// SPDX-License-Identifier: MIT
// Clean-room communication-sharing engine (Mode B whole-machine direct internet, BR+P2P primary, LAN+P2P fallback).

using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Fenxiang.Core.Ipc;
using Fenxiang.Core.Lan;
using Fenxiang.Core.Modem;
using Fenxiang.Radio;
using Fenxiang.Radio.Modem;

namespace Fenxiang.App.Services;

/// <summary>Summary snapshot emitted once when an active communication-sharing session disconnects.</summary>
public sealed record ModemSessionSummary(
    string PeerDeviceName,
    long RxBytes,
    long TxBytes,
    TimeSpan Duration,
    string? Reason);

/// <summary>
/// Manages one-time DeviceManager PIN binding, trust persistence, router-less
/// Classic BT RFCOMM triggering, Wi-Fi Direct GO hosting, the verified
/// <c>dmodem</c> control plane, and Mode B default-route lifecycle.
/// </summary>
public sealed class ModemShareEngine : IDisposable
{
    public const int DefaultAuthPort = 39777;
    private const int LocalAuthPort = 39778;
    private const int LocalSessionPort = 40742;
    private const int LocalProxyPort = 40743;
    private const int LocalP2pAuthPort = 40744;
    private const int LocalAccessUserSkId = 2;
    private const string DmVersion = "5.1.4";
    private const string DefaultPkgName = "dmodem";
    private const string DefaultAccountId = "ohosAnonymousUid";
    private const long DefaultTokenId = 100001L;
    private const int DefaultUserId = 100;

    private static readonly string UnknownMacAddress = string.Join(':', ["00", "00", "00", "00", "00", "00"]);
    private static readonly IPAddress GoBindAddress = IPAddress.Parse(ModemWifiDirectGoHost.DefaultGoIpv4);
    private static readonly JsonSerializerOptions CompactJson = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        WriteIndented = false,
    };

    private readonly ModemTrustStore _trustStore;
    private readonly Action<string>? _trace;
    private readonly WindowsModemRouteManager _routeManager = new();
    private readonly SemaphoreSlim _opLock = new(1, 1);
    private readonly object _stateLock = new();

    private string _state = "idle";
    private string _transportMode = string.Empty;
    private string _localP2pIp = string.Empty;
    private string _peerP2pIp = string.Empty;
    private string _peerDeviceName = string.Empty;
    private string _dnsSummary = string.Empty;
    private int _mtu;
    private long _baseRxBytes;
    private long _baseTxBytes;
    private long _lastObservedRxDelta;
    private long _lastObservedTxDelta;
    private DateTimeOffset _connectedAtUtc;
    private bool _hasBaselineCounters;
    private string _message = "未连接";

    public event Action<ModemSessionSummary>? SessionDisconnected;

    private ActiveBindSession? _bindSession;
    private ActiveModemSession? _activeSession;
    private bool _disposed;

    public ModemShareEngine(string trustFilePath, Action<string>? trace = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(trustFilePath);
        _trustStore = new ModemTrustStore(trustFilePath);
        _trace = trace;
    }

    public string TrustFilePath => _trustStore.FilePath;

    /// <summary>Returns a redacted, non-blocking status snapshot.</summary>
    public ModemStatusSnapshot GetSnapshot()
    {
        var trust = _trustStore.Load();
        long rxDelta = 0;
        long txDelta = 0;

        string state;
        string transportMode;
        string localP2pIp;
        string peerP2pIp;
        string dnsSummary;
        int mtu;
        string message;
        bool hasBaseline;
        long baseRx;
        long baseTx;

        lock (_stateLock)
        {
            state = _state;
            transportMode = _transportMode;
            localP2pIp = _localP2pIp;
            peerP2pIp = _peerP2pIp;
            dnsSummary = _dnsSummary;
            mtu = _mtu;
            message = _message;
            hasBaseline = _hasBaselineCounters;
            baseRx = _baseRxBytes;
            baseTx = _baseTxBytes;
        }

        if (string.Equals(state, "connected", StringComparison.Ordinal) &&
            hasBaseline &&
            !string.IsNullOrWhiteSpace(localP2pIp) &&
            ModemWifiDirectGoHost.TryGetTrafficCounters(localP2pIp, out var curRx, out var curTx))
        {
            rxDelta = Math.Max(0, curRx - baseRx);
            txDelta = Math.Max(0, curTx - baseTx);
            lock (_stateLock)
            {
                if (string.Equals(_state, "connected", StringComparison.Ordinal))
                {
                    _lastObservedRxDelta = Math.Max(_lastObservedRxDelta, rxDelta);
                    _lastObservedTxDelta = Math.Max(_lastObservedTxDelta, txDelta);
                }
            }
        }

        return new ModemStatusSnapshot
        {
            State = state,
            Bound = trust is not null,
            ReadyForBluetooth = trust?.IsCompleteForBrConnect == true,
            PeerDeviceName = trust?.PeerDeviceName ?? string.Empty,
            TransportMode = transportMode,
            PeerP2pIp = peerP2pIp,
            DnsSummary = dnsSummary,
            Mtu = mtu,
            RxBytes = rxDelta,
            TxBytes = txDelta,
            Message = message,
        };
    }

    // ---- Two-phase PIN bind ----------------------------------------------

    /// <summary>
    /// Starts a one-time PIN binding handshake (steps 80/90 and 100/110) and
    /// leaves the TCP channel open awaiting <see cref="SubmitPinAsync"/>.
    /// </summary>
    public async Task<ModemStatusSnapshot> StartPinBindAsync(
        string? peerIp,
        int peerPort,
        string localDeviceName,
        CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            ThrowIfDisposed();
            await DisconnectInternalAsync(reason: null).ConfigureAwait(false);
            DisposeBindSession();

            SetState("binding", string.Empty, string.Empty, string.Empty, 0, "正在查找或连接手机…");
            var resolvedIp = peerIp?.Trim() ?? string.Empty;
            var resolvedPort = peerPort > 0 ? peerPort : DefaultAuthPort;

            if (string.IsNullOrWhiteSpace(resolvedIp))
            {
                var discovered = await TryDiscoverPeerLanIpAsync(localDeviceName, TimeSpan.FromSeconds(3), ct)
                    .ConfigureAwait(false);
                if (string.IsNullOrWhiteSpace(discovered))
                {
                    SetState("error", string.Empty, string.Empty, string.Empty, 0, "未发现手机，请填写手机局域网 IP 后重试。");
                    return GetSnapshot();
                }

                resolvedIp = discovered;
            }

            if (!IPAddress.TryParse(resolvedIp, out var parsedIp) || parsedIp.AddressFamily != AddressFamily.InterNetwork)
            {
                SetState("error", string.Empty, string.Empty, string.Empty, 0, "手机 IPv4 地址格式无效。");
                return GetSnapshot();
            }

            var safeDeviceName = string.IsNullOrWhiteSpace(localDeviceName)
                ? Environment.MachineName
                : localDeviceName.Trim();
            var localUdid = ModemTrustStore.GenerateLocalUdid();
            var deviceIdHash = DmHash.GetUdidHash(localUdid);
            var accountIdHash = DmHash.GetAccountIdHash16(DefaultAccountId);
            var tokenIdHash = DmHash.GetTokenIdHash(DefaultTokenId.ToString(CultureInfo.InvariantCulture));
            var logicalSessionId = Random.Shared.Next(100_000_000, 999_999_999);
            var reqId = Random.Shared.NextInt64(1_000_000_000L, 9_999_999_999L).ToString(CultureInfo.InvariantCulture);

            var tcp = new TcpClient();
            try
            {
                using (var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                {
                    connectCts.CancelAfter(TimeSpan.FromSeconds(5));
                    await tcp.ConnectAsync(parsedIp, resolvedPort, connectCts.Token).ConfigureAwait(false);
                }

                var stream = tcp.GetStream();
                Trace("modem_bind_tcp_ok");

                var openJson = JsonSerializer.Serialize(new Dictionary<string, object?>
                {
                    ["CODE"] = 4,
                    ["DEVICE_ID"] = localUdid,
                    ["PEER_NETWORK_ID"] = string.Empty,
                    ["PKG_NAME"] = "ohos.distributedhardware.devicemanager",
                    ["SRC_BUS_NAME"] = "ohos.distributedhardware.devicemanager.resident",
                    ["DST_BUS_NAME"] = "ohos.distributedhardware.devicemanager.resident",
                    ["REQ_ID"] = reqId,
                    ["MTU_SIZE"] = 4096,
                    ["API_VERSION"] = 2,
                    ["ROUTE_TYPE"] = 2,
                }, CompactJson);
                await SendConnFrameAsync(stream, SoftBusModemFraming.ModuleAuthChannel, 1, 0, Encoding.UTF8.GetBytes(openJson + "\0"), ct)
                    .ConfigureAwait(false);

                var openReply = await ReadConnFrameWithTimeoutAsync(stream, TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
                if (openReply is null)
                    throw new IOException("bind_open_timeout");

                var negoJson = JsonSerializer.Serialize(new Dictionary<string, object?>
                {
                    ["MSG_TYPE"] = 80,
                    ["logicalSessionId"] = logicalSessionId,
                    ["dmVersion"] = string.Empty,
                    ["edition"] = "5.0.5",
                    ["dmVersionV2"] = DmVersion,
                    ["pkgName"] = DefaultPkgName,
                    ["PEER_PKG_NAME"] = DefaultPkgName,
                    ["bundleNameV2"] = DefaultPkgName,
                    ["PEER_BUNDLE_NAME_V2"] = DefaultPkgName,
                    ["userId"] = DefaultUserId,
                    ["deviceName"] = safeDeviceName,
                    ["deviceIdHash"] = deviceIdHash,
                    ["accountIdHash"] = accountIdHash,
                    ["tokenIdHash"] = tokenIdHash,
                    ["extraInfo"] = "{}",
                    ["ultrasonicSide"] = 0,
                    ["peerDisplayId"] = 0,
                    ["hostPkgLabel"] = "Fenxiang",
                    ["business_id"] = string.Empty,
                }, CompactJson);
                await SendConnFrameAsync(stream, SoftBusModemFraming.ModuleAuthMsg, 2, 0, Encoding.UTF8.GetBytes(negoJson), ct)
                    .ConfigureAwait(false);

                var negoReply = await ReadNextDmMsgAsync(stream, TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
                if (negoReply is null || TryGetMsgType(negoReply.Payload) != 90)
                    throw new InvalidOperationException("bind_acl_negotiate_failed");

                var negoText = DecodeNullTrimmedUtf8(negoReply.Payload);
                var peerNetworkId = TryGetJsonString(negoText, "networkId") ?? string.Empty;
                var peerDeviceName = TryGetJsonString(negoText, "deviceName") ?? string.Empty;

                var confirmJson = JsonSerializer.Serialize(new Dictionary<string, object?>
                {
                    ["MSG_TYPE"] = 100,
                    ["logicalSessionId"] = logicalSessionId,
                    ["AUTHTYPE"] = 1,
                    ["aclTypeList"] = "null",
                    ["certTypeList"] = "null",
                    ["DEVICETYPE"] = 17,
                    ["deviceName"] = safeDeviceName,
                    ["extraInfo"] = "{}",
                    ["CUSTOMDESC"] = "Fenxiang 通信共享",
                }, CompactJson);
                await SendConnFrameAsync(stream, SoftBusModemFraming.ModuleAuthMsg, 3, 0, Encoding.UTF8.GetBytes(confirmJson), ct)
                    .ConfigureAwait(false);

                SetState("binding", string.Empty, string.Empty, string.Empty, 0, "请在手机上点击「始终信任」，等待显示 6 位连接码…");
                var confirmReply = await ReadNextDmMsgAsync(stream, TimeSpan.FromSeconds(90), ct).ConfigureAwait(false);
                if (confirmReply is null || TryGetMsgType(confirmReply.Payload) != 110)
                    throw new InvalidOperationException("bind_user_confirm_rejected");

                _bindSession = new ActiveBindSession(
                    tcp,
                    stream,
                    parsedIp.ToString(),
                    resolvedPort,
                    localUdid,
                    safeDeviceName,
                    logicalSessionId,
                    peerNetworkId,
                    peerDeviceName);
                SetState("awaiting_pin", string.Empty, string.Empty, string.Empty, 0, "手机已确认，请输入屏幕上显示的 6 位连接码。");
                Trace("modem_bind_ready_for_pin");
                return GetSnapshot();
            }
            catch (OperationCanceledException)
            {
                tcp.Dispose();
                SetState("idle", string.Empty, string.Empty, string.Empty, 0, "已取消绑定。");
                return GetSnapshot();
            }
            catch (Exception ex)
            {
                tcp.Dispose();
                Trace("modem_bind_start_failed:" + ex.GetType().Name);
                SetState("error", string.Empty, string.Empty, string.Empty, 0, "发起绑定失败，请确认手机已开启通信共享且处于同一局域网。");
                return GetSnapshot();
            }
        }
        finally
        {
            _opLock.Release();
        }
    }

    /// <summary>Completes the active PIN bind session and persists trust state.</summary>
    public async Task<ModemStatusSnapshot> SubmitPinAsync(string pinCode, CancellationToken ct = default)
    {
        var cleanedPin = pinCode?.Trim() ?? string.Empty;
        if (cleanedPin.Length < 6 || !cleanedPin.All(char.IsDigit))
        {
            SetState("awaiting_pin", string.Empty, string.Empty, string.Empty, 0, "请输入有效的 6 位数字连接码。");
            return GetSnapshot();
        }

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        ActiveBindSession? session = _bindSession;
        _bindSession = null;
        try
        {
            ThrowIfDisposed();
            if (session is null)
            {
                SetState("error", string.Empty, string.Empty, string.Empty, 0, "当前没有等待连接码的绑定会话。");
                return GetSnapshot();
            }

            SetState("binding", string.Empty, string.Empty, string.Empty, 0, "正在校验连接码并保存信任关系…");
            var stream = session.Stream;
            var logicalSessionId = session.LogicalSessionId;

            var hiChain = new HiChainPinClient();
            var startHiChain = hiChain.BuildStartPacket(logicalSessionId);
            await SendDmMsgAsync(stream, 4, new Dictionary<string, object?>
            {
                ["MSG_TYPE"] = 120,
                ["logicalSessionId"] = logicalSessionId,
                ["data"] = startHiChain,
            }, ct).ConfigureAwait(false);

            var reply130 = await ReadNextDmMsgAsync(stream, TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
            if (reply130 is null || TryGetMsgType(reply130.Payload) != 130)
                throw new InvalidOperationException("bind_pin_130_failed");

            var data130 = TryGetJsonString(DecodeNullTrimmedUtf8(reply130.Payload), "data")
                ?? throw new InvalidDataException("missing_130_data");
            var finishHiChain = hiChain.ProcessServerStartAndBuildFinish(data130, cleanedPin);
            await SendDmMsgAsync(stream, 5, new Dictionary<string, object?>
            {
                ["MSG_TYPE"] = 121,
                ["logicalSessionId"] = logicalSessionId,
                ["data"] = finishHiChain,
            }, ct).ConfigureAwait(false);

            var reply131 = await ReadNextDmMsgAsync(stream, TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
            if (reply131 is null || TryGetMsgType(reply131.Payload) != 131)
                throw new InvalidOperationException("bind_pin_131_failed");

            var data131 = TryGetJsonString(DecodeNullTrimmedUtf8(reply131.Payload), "data")
                ?? throw new InvalidDataException("missing_131_data");
            var pinSessionKey = hiChain.VerifyServerFinish(data131);

            var (lnnPriv, lnnPub) = EcSpekeCrypto.GenerateEd25519AgreementKeyPair();
            var (txPriv, txPub) = EcSpekeCrypto.GenerateEd25519AgreementKeyPair();
            var plain140 = JsonSerializer.Serialize(new Dictionary<string, object?>
            {
                ["lnnPublicKey"] = HiChainPinClient.ToLowerHex(lnnPub),
                ["transmitPublicKey"] = HiChainPinClient.ToLowerHex(txPub),
                ["DEVICEID"] = session.LocalUdid,
                ["peerUserSpaceId"] = DefaultUserId,
                ["tokenId"] = DefaultTokenId,
            }, CompactJson);
            await SendDmMsgAsync(stream, 6, new Dictionary<string, object?>
            {
                ["MSG_TYPE"] = 140,
                ["logicalSessionId"] = logicalSessionId,
                ["data"] = DmCryptoMgr.EncryptMessage(pinSessionKey, plain140),
            }, ct).ConfigureAwait(false);

            var reply150 = await ReadNextDmMsgAsync(stream, TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
            if (reply150 is null || TryGetMsgType(reply150.Payload) != 150)
                throw new InvalidOperationException("bind_cred_150_failed");

            var peerUdid = string.Empty;
            byte[]? lnnPsk = null;
            byte[]? txPsk = null;
            var enc150 = TryGetJsonString(DecodeNullTrimmedUtf8(reply150.Payload), "data");
            if (!string.IsNullOrEmpty(enc150))
            {
                var plain150 = DmCryptoMgr.DecryptMessage(pinSessionKey, enc150);
                peerUdid = TryGetJsonString(plain150, "DEVICEID") ?? string.Empty;
                var peerLnnPubHex = TryGetJsonString(plain150, "lnnPublicKey");
                var peerTxPubHex = TryGetJsonString(plain150, "transmitPublicKey");
                if (!string.IsNullOrWhiteSpace(peerLnnPubHex))
                    lnnPsk = EcSpekeCrypto.Ed25519AgreeSharedSecret(lnnPriv, Convert.FromHexString(peerLnnPubHex));
                if (!string.IsNullOrWhiteSpace(peerTxPubHex))
                    txPsk = EcSpekeCrypto.Ed25519AgreeSharedSecret(txPriv, Convert.FromHexString(peerTxPubHex));
            }

            const string localLnnCredId = "fenxiang_lnn_cred_001";
            const string localTxCredId = "fenxiang_tx_cred_001";
            var plain141 = JsonSerializer.Serialize(new Dictionary<string, object?>
            {
                ["transmitCredentialId"] = localTxCredId,
                ["lnnCredentialId"] = localLnnCredId,
            }, CompactJson);
            await SendDmMsgAsync(stream, 7, new Dictionary<string, object?>
            {
                ["MSG_TYPE"] = 141,
                ["logicalSessionId"] = logicalSessionId,
                ["data"] = DmCryptoMgr.EncryptMessage(pinSessionKey, plain141),
            }, ct).ConfigureAwait(false);

            var reply151 = await ReadNextDmMsgAsync(stream, TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
            if (reply151 is null || TryGetMsgType(reply151.Payload) != 151)
                throw new InvalidOperationException("bind_sk_151_failed");

            var peerLnnCredId = string.Empty;
            var peerTxCredId = string.Empty;
            var enc151 = TryGetJsonString(DecodeNullTrimmedUtf8(reply151.Payload), "data");
            if (!string.IsNullOrEmpty(enc151))
            {
                var plain151 = DmCryptoMgr.DecryptMessage(pinSessionKey, enc151);
                peerLnnCredId = TryGetJsonString(plain151, "lnnCredentialId") ?? string.Empty;
                peerTxCredId = TryGetJsonString(plain151, "transmitCredentialId") ?? string.Empty;
            }

            var nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            var dmAccessJson = JsonSerializer.Serialize(new Dictionary<string, object?>
            {
                ["deviceName"] = session.LocalDeviceName,
                ["deviceNameFull"] = session.LocalDeviceName,
                ["deviceId"] = session.LocalUdid,
                ["userId"] = DefaultUserId,
                ["accountId"] = DefaultAccountId,
                ["tokenId"] = DefaultTokenId,
                ["bundleName"] = DefaultPkgName,
                ["pkgName"] = DefaultPkgName,
                ["bindLevel"] = 2,
                ["sessionKeyId"] = 1,
                ["skTimeStamp"] = nowMs,
            }, CompactJson);
            var syncMsgStr = JsonSerializer.Serialize(new Dictionary<string, object?>
            {
                ["accessAppSKId"] = "1",
                ["accessAppSKTimeStamp"] = nowMs,
                ["transmitCredentialId"] = localTxCredId,
                ["accessUserSKId"] = LocalAccessUserSkId.ToString(CultureInfo.InvariantCulture),
                ["accessUserSKTimeStamp"] = nowMs,
                ["lnnCredentialId"] = localLnnCredId,
                ["dmVersion"] = DmVersion,
                ["dmAccess"] = dmAccessJson,
                ["proxy"] = string.Empty,
                ["aclCheckSum"] = "[{\"aclHashList\":\"[]\",\"aclVersion\":\"5.1.0\"}]",
                ["isCommonFlag"] = true,
                ["dmCertChain"] = "common",
            }, CompactJson);
            var syncBytes = Encoding.UTF8.GetBytes(syncMsgStr);
            var plain180 = JsonSerializer.Serialize(new Dictionary<string, object?>
            {
                ["compressOriLen"] = syncBytes.Length,
                ["compressMsg"] = Convert.ToBase64String(DmCryptoMgr.ZLibCompress(syncBytes)),
            }, CompactJson);
            await SendDmMsgAsync(stream, 8, new Dictionary<string, object?>
            {
                ["MSG_TYPE"] = 180,
                ["logicalSessionId"] = logicalSessionId,
                ["syncMessage"] = DmCryptoMgr.EncryptMessage(pinSessionKey, plain180),
            }, ct).ConfigureAwait(false);

            var reply190 = await ReadNextDmMsgAsync(stream, TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
            if (reply190 is null || TryGetMsgType(reply190.Payload) != 190)
                throw new InvalidOperationException("bind_sync_190_failed");

            var peerAccessUserSkId = 0;
            var peerAccessAppSkId = 0;
            var enc190 = TryGetJsonString(DecodeNullTrimmedUtf8(reply190.Payload), "syncMessage");
            if (!string.IsNullOrEmpty(enc190))
            {
                var plain190Wrap = DmCryptoMgr.DecryptMessage(pinSessionKey, enc190);
                var compressB64 = TryGetJsonString(plain190Wrap, "compressMsg");
                var plain190 = string.IsNullOrEmpty(compressB64)
                    ? plain190Wrap
                    : Encoding.UTF8.GetString(DmCryptoMgr.ZLibDecompress(Convert.FromBase64String(compressB64)));
                peerAccessUserSkId = TryGetJsonInt32(plain190, "accessUserSKId") ?? 0;
                peerAccessAppSkId = TryGetJsonInt32(plain190, "accessAppSKId") ?? 0;
                peerLnnCredId = TryGetJsonString(plain190, "lnnCredentialId") ?? peerLnnCredId;
                peerTxCredId = TryGetJsonString(plain190, "transmitCredentialId") ?? peerTxCredId;
            }

            await SendDmMsgAsync(stream, 9, new Dictionary<string, object?>
            {
                ["MSG_TYPE"] = 200,
                ["logicalSessionId"] = logicalSessionId,
                ["REPLY"] = 0,
                ["reason"] = 0,
                ["remainingFrozenTime"] = 0,
            }, ct).ConfigureAwait(false);

            _ = await ReadNextDmMsgAsync(stream, TimeSpan.FromSeconds(10), ct).ConfigureAwait(false);

            var trust = new ModemTrustState
            {
                LocalUdid = session.LocalUdid,
                LocalDeviceName = session.LocalDeviceName,
                LocalAccountId = DefaultAccountId,
                LocalTokenId = DefaultTokenId,
                LocalUserId = DefaultUserId,
                LocalLnnCredId = localLnnCredId,
                LocalTxCredId = localTxCredId,
                PeerDeviceName = session.PeerDeviceName,
                PeerUdid = peerUdid,
                PeerNetworkId = session.PeerNetworkId,
                PeerLastLanIp = session.PeerIp,
                PeerLastLanPort = session.PeerPort,
                PeerLnnCredId = peerLnnCredId,
                PeerTxCredId = peerTxCredId,
                PeerAccessUserSkId = peerAccessUserSkId,
                PeerAccessAppSkId = peerAccessAppSkId,
                PinSessionKeyHex = HiChainPinClient.ToLowerHex(pinSessionKey),
                LnnPskHex = lnnPsk is null ? string.Empty : HiChainPinClient.ToLowerHex(lnnPsk),
                TxPskHex = txPsk is null ? string.Empty : HiChainPinClient.ToLowerHex(txPsk),
            };

            session.Dispose();
            session = null;

            // Silent LAN LNN SKId auth immediately captures BT_MAC + P2P_MAC for router-less reconnect.
            await PopulatePeerMetadataOverLanAsync(trust, ct).ConfigureAwait(false);

            _trustStore.Save(trust);
            Trace(trust.IsCompleteForBrConnect ? "modem_bind_ok:br_ready" : "modem_bind_ok:lan_only");
            SetState(
                "idle",
                string.Empty,
                string.Empty,
                string.Empty,
                0,
                trust.IsCompleteForBrConnect
                    ? "绑定成功，已支持脱离路由器通过纯蓝牙触发通信共享。"
                    : "绑定成功。");
            return GetSnapshot();
        }
        catch (Exception ex)
        {
            Trace("modem_bind_pin_failed:" + ex.GetType().Name);
            SetState("error", string.Empty, string.Empty, string.Empty, 0, "连接码校验失败或绑定超时，请重新发起绑定。");
            return GetSnapshot();
        }
        finally
        {
            session?.Dispose();
            _opLock.Release();
        }
    }

    /// <summary>Cancels any in-progress PIN binding session.</summary>
    public async Task<ModemStatusSnapshot> CancelPinBindAsync()
    {
        await _opLock.WaitAsync().ConfigureAwait(false);
        try
        {
            DisposeBindSession();
            if (_activeSession is null)
                SetState("idle", string.Empty, string.Empty, string.Empty, 0, "已取消绑定。");
            return GetSnapshot();
        }
        finally
        {
            _opLock.Release();
        }
    }

    /// <summary>Disconnects any active modem session and removes the saved trust record.</summary>
    public async Task<ModemStatusSnapshot> UnbindAsync()
    {
        await _opLock.WaitAsync().ConfigureAwait(false);
        try
        {
            DisposeBindSession();
            await DisconnectInternalAsync(reason: null).ConfigureAwait(false);
            _trustStore.Delete();
            Trace("modem_unbound");
            SetState("idle", string.Empty, string.Empty, string.Empty, 0, "已解除通信共享绑定。");
            return GetSnapshot();
        }
        finally
        {
            _opLock.Release();
        }
    }

    // ---- Connect / Disconnect --------------------------------------------

    /// <summary>
    /// Connects communication sharing using Classic BT RFCOMM + Wi-Fi Direct
    /// P2P first, falling back to LAN TCP SKId + Wi-Fi Direct P2P if BT fails.
    /// </summary>
    public async Task<ModemStatusSnapshot> ConnectAsync(
        string localDeviceName,
        bool applySystemRoute = true,
        CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            ThrowIfDisposed();
            if (_activeSession is not null)
                return GetSnapshot();

            DisposeBindSession();
            var trust = _trustStore.Load();
            if (trust is null || (!trust.IsCompleteForBrConnect && !trust.IsCompleteForLanConnect))
            {
                SetState("error", string.Empty, string.Empty, string.Empty, 0, "尚未绑定手机，请先完成一次性连接码绑定。");
                return GetSnapshot();
            }

            var effectiveName = string.IsNullOrWhiteSpace(trust.LocalDeviceName)
                ? (string.IsNullOrWhiteSpace(localDeviceName) ? Environment.MachineName : localDeviceName.Trim())
                : trust.LocalDeviceName;
            var pinSessionKey = Convert.FromHexString(trust.PinSessionKeyHex);
            var derivedKey = DmHash.DeriveNormalizedLnnKey(pinSessionKey, trust.LocalLnnCredId, trust.PeerLnnCredId);
            var localUuid = ComputeSha256LowerHex("fenxiang-uuid-" + trust.LocalUdid);
            var localNetworkId = ComputeSha256LowerHex("fenxiang-netid-" + trust.LocalUdid);

            ActiveModemSession? session = null;

            if (trust.IsCompleteForBrConnect)
            {
                Trace("modem_connect_mode:br_gc_primary");
                SetState("connecting", "BR+P2P-GC", string.Empty, string.Empty, 0, "正在通过纯蓝牙请求手机建立直连热点…");
                session = await TryConnectAsGcViaBrAsync(
                    trust,
                    effectiveName,
                    derivedKey,
                    localUuid,
                    localNetworkId,
                    ct).ConfigureAwait(false);
            }
            else if (trust.IsCompleteForLanConnect && ModemWifiDirectGoHost.IsAnyStaConnected())
            {
                SetState("connecting", string.Empty, string.Empty, string.Empty, 0, "正在启动 Wi-Fi Direct 通道…");
                ModemWifiDirectGoHost? goHost = new();
                ModemGoInfo? goInfo = null;
                try
                {
                    goInfo = await goHost.StartAsync(TimeSpan.FromSeconds(18), ct).ConfigureAwait(false);
                    Trace($"modem_go_started:freq={goInfo.FrequencyMhz},if={goInfo.InterfaceIndex}");
                }
                catch (RadioException rex)
                {
                    goHost.Dispose();
                    goHost = null;
                    Trace("modem_go_failed:" + rex.Reason);
                }
                catch (Exception ex)
                {
                    goHost.Dispose();
                    goHost = null;
                    Trace("modem_go_failed:" + ex.GetType().Name);
                }

                if (goHost is not null && goInfo is not null)
                {
                    SetState("connecting", "LAN+P2P", string.Empty, string.Empty, 0, "正在尝试局域网回退连接…");
                    session = await TryConnectViaTransportAsync(
                        useBr: false,
                        goHost,
                        goInfo,
                        trust,
                        effectiveName,
                        derivedKey,
                        localUuid,
                        localNetworkId,
                        ct).ConfigureAwait(false);
                    if (session is null)
                        goHost.Dispose();
                }
                else
                {
                    SetState("error", string.Empty, string.Empty, string.Empty, 0, "启动 Wi-Fi Direct 失败，请检查无线网卡状态。");
                    return GetSnapshot();
                }
            }
            else
            {
                SetState("error", string.Empty, string.Empty, string.Empty, 0, "当前未保存蓝牙绑定信息且未连接局域网，请先在同一局域网重新绑定一次。");
                return GetSnapshot();
            }

            if (session is null)
            {
                SetState("error", string.Empty, string.Empty, string.Empty, 0, "连接通信共享失败，请确认手机已开启「通信共享」、关闭「个人热点」并保持蓝牙/Wi-Fi 开启。");
                return GetSnapshot();
            }

            var dnsList = session.CellInfo?.Ipv4DnsServers ?? Array.Empty<string>();
            var mtu = session.CellInfo?.Mtu ?? DModemProtocol.DefaultMtu;
            var dnsSummary = dnsList.Count > 0 ? string.Join(", ", dnsList) : "223.5.5.5, 119.29.29.29";

            if (applySystemRoute)
            {
                try
                {
                    _routeManager.Apply(
                        session.P2pInterfaceIndex,
                        session.P2pInterfaceName,
                        session.PeerP2pIp,
                        dnsList,
                        mtu,
                        isGcMode: session.GcClient is not null);
                    Trace($"modem_route_applied:mode={session.TransportMode},mtu={mtu},dnsCount={dnsList.Count}");
                }
                catch (Exception ex)
                {
                    Trace("modem_route_failed:" + ex.GetType().Name);
                    await TearDownSessionAsync(session, sendDeactivate: true).ConfigureAwait(false);
                    SetState("error", string.Empty, string.Empty, string.Empty, 0, "配置系统默认路由失败。");
                    return GetSnapshot();
                }
            }

            session.AttachLowLatencyGuard(WlanLowLatencyGuard.TryAcquire(Trace));

            long baseRx = 0;
            long baseTx = 0;
            var hasCounters = ModemWifiDirectGoHost.TryGetTrafficCounters(session.LocalP2pIp, out baseRx, out baseTx);

            _activeSession = session;
            lock (_stateLock)
            {
                _state = "connected";
                _transportMode = session.TransportMode;
                _localP2pIp = session.LocalP2pIp;
                _peerP2pIp = session.PeerP2pIp;
                _peerDeviceName = trust.PeerDeviceName ?? string.Empty;
                _dnsSummary = dnsSummary;
                _mtu = mtu;
                _baseRxBytes = baseRx;
                _baseTxBytes = baseTx;
                _lastObservedRxDelta = 0;
                _lastObservedTxDelta = 0;
                _connectedAtUtc = DateTimeOffset.UtcNow;
                _hasBaselineCounters = hasCounters;
                _message = "已连接";
            }

            session.OnRemoteStopped = () =>
            {
                _ = Task.Run(() => DisconnectAsync("P2P 链路已中断，已自动恢复网络"), CancellationToken.None);
            };

            Trace($"modem_connected:mode={session.TransportMode},mtu={mtu}");
            return GetSnapshot();
        }
        catch (OperationCanceledException)
        {
            SetState("idle", string.Empty, string.Empty, string.Empty, 0, "已取消连接。");
            return GetSnapshot();
        }
        finally
        {
            _opLock.Release();
        }
    }

    /// <summary>Idempotently rolls back routes, deactivates cellular sharing, and stops the GO host.</summary>
    public async Task<ModemStatusSnapshot> DisconnectAsync(string? reason = null)
    {
        await _opLock.WaitAsync().ConfigureAwait(false);
        try
        {
            await DisconnectInternalAsync(reason).ConfigureAwait(false);
            return GetSnapshot();
        }
        finally
        {
            _opLock.Release();
        }
    }

    private async Task DisconnectInternalAsync(string? reason)
    {
        var session = _activeSession;
        _activeSession = null;

        if (session is null)
        {
            _routeManager.Rollback();
            lock (_stateLock)
            {
                if (_state is "connected" or "connecting" or "disconnecting")
                {
                    _state = "idle";
                    _transportMode = string.Empty;
                    _localP2pIp = string.Empty;
                    _peerP2pIp = string.Empty;
                    _dnsSummary = string.Empty;
                    _mtu = 0;
                    _hasBaselineCounters = false;
                    _message = string.IsNullOrWhiteSpace(reason) ? "未连接" : reason;
                }
            }

            return;
        }

        string peerName;
        long baseRx;
        long baseTx;
        long lastRxDelta;
        long lastTxDelta;
        bool hasBaseline;
        DateTimeOffset connectedAtUtc;
        lock (_stateLock)
        {
            peerName = _peerDeviceName;
            baseRx = _baseRxBytes;
            baseTx = _baseTxBytes;
            lastRxDelta = _lastObservedRxDelta;
            lastTxDelta = _lastObservedTxDelta;
            hasBaseline = _hasBaselineCounters;
            connectedAtUtc = _connectedAtUtc;
        }

        var finalRx = lastRxDelta;
        var finalTx = lastTxDelta;
        if (hasBaseline)
        {
            var gotCounters = ModemWifiDirectGoHost.TryGetTrafficCounters(session.LocalP2pIp, out var curRx, out var curTx) ||
                              ModemWifiDirectGoHost.TryGetTrafficCountersByInterfaceIndex(session.P2pInterfaceIndex, out curRx, out curTx);
            if (gotCounters)
            {
                finalRx = Math.Max(finalRx, Math.Max(0, curRx - baseRx));
                finalTx = Math.Max(finalTx, Math.Max(0, curTx - baseTx));
            }
        }

        var duration = connectedAtUtc != default ? DateTimeOffset.UtcNow - connectedAtUtc : TimeSpan.Zero;
        if (duration < TimeSpan.Zero)
            duration = TimeSpan.Zero;

        SetState("disconnecting", session.TransportMode, session.PeerP2pIp, _dnsSummary, _mtu, "正在断开通信共享并恢复网络…");
        _routeManager.Rollback();

        try
        {
            SessionDisconnected?.Invoke(new ModemSessionSummary(peerName, finalRx, finalTx, duration, reason));
        }
        catch
        {
            // Notification subscribers must never disrupt disconnect cleanup.
        }

        await TearDownSessionAsync(session, sendDeactivate: true).ConfigureAwait(false);
        Trace("modem_disconnected");

        lock (_stateLock)
        {
            _state = "idle";
            _transportMode = string.Empty;
            _localP2pIp = string.Empty;
            _peerP2pIp = string.Empty;
            _peerDeviceName = string.Empty;
            _dnsSummary = string.Empty;
            _mtu = 0;
            _lastObservedRxDelta = 0;
            _lastObservedTxDelta = 0;
            _connectedAtUtc = default;
            _hasBaselineCounters = false;
            _message = string.IsNullOrWhiteSpace(reason) ? "已断开通信共享" : reason;
        }
    }

    // ---- Transport connect helpers ---------------------------------------

    private async Task<ActiveModemSession?> TryConnectViaTransportAsync(
        bool useBr,
        ModemWifiDirectGoHost goHost,
        ModemGoInfo goInfo,
        ModemTrustState trust,
        string localDeviceName,
        byte[] derivedKey,
        string localUuid,
        string localNetworkId,
        CancellationToken ct)
    {
        var transportLabel = useBr ? "BR+P2P" : "LAN+P2P";
        using var localCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var inbound = new InboundSoftBusServer(localUuid, Trace);
        var authListener = new TcpListener(IPAddress.Any, LocalP2pAuthPort);
        BluetoothRfcommClient? brClient = null;
        TcpClient? lanTcp = null;
        NetworkStream? lanStream = null;
        TdcChannel? chManual = null;
        TdcChannel? chSignal = null;
        TdcChannel? chUser = null;
        var bgCts = new CancellationTokenSource();
        var bgTasks = new List<Task>();
        var keepOwnership = false;

        try
        {
            inbound.Start();
            authListener.Start();

            var authSeq = Random.Shared.Next(1_000_000, 999_999_999) & ~1;
            var p2pLinkReadyTcs = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            var p2pAuthAcceptedTcs = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            var verifyP2pTcs = new TaskCompletionSource<VerifyP2pReply>(TaskCreationOptions.RunContinuationsAsynchronously);
            var peerP2pMac = string.IsNullOrWhiteSpace(trust.PeerP2pMac) ? UnknownMacAddress : trust.PeerP2pMac;
            var peerStaSessionPort = 0;
            var peerStaIp = string.Empty;
            var localLanIp = goInfo.GoIpv4;

            long connTxSeq = 0;

            void SendBrAuthFrame(uint dataType, int authModule, long seq, int flag, ReadOnlySpan<byte> body)
            {
                var cSeq = Interlocked.Add(ref connTxSeq, 2);
                var frame = SoftBusModemFraming.PackBrAuthFrame(cSeq, dataType, authModule, seq, flag, body);
                brClient!.SendAll(frame);
            }

            if (useBr)
            {
                if (!ModemTrustState.TryParseMac48(trust.PeerBtMac, out var peerBtMac48))
                    return null;

                var localBtMac = await BluetoothRfcommClient.TryGetLocalBluetoothMacAsync().ConfigureAwait(false);
                brClient = new BluetoothRfcommClient();
                await brClient.ConnectAsync(peerBtMac48, TimeSpan.FromSeconds(10), ct).ConfigureAwait(false);
                Trace("modem_br_connected");

                var devIdTcs = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
                var devInfoTcs = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
                var closeAckTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

                bgTasks.Add(Task.Run(() =>
                {
                    try
                    {
                        while (!bgCts.IsCancellationRequested)
                        {
                            var head = brClient.ReadExact(SoftBusModemFraming.ConnHeadSize);
                            if (!SoftBusModemFraming.TryUnpackConnHeader(head, out var conn))
                            {
                                if (!bgCts.IsCancellationRequested)
                                    Trace("modem_br_closed:bad_head");
                                break;
                            }
                            var cPayload = conn.Len == 0 ? Array.Empty<byte>() : brClient.ReadExact((int)conn.Len);
                            if (conn.Module != SoftBusModemFraming.ModuleDeviceAuth)
                                continue;
                            if (!SoftBusModemFraming.TryUnpackAuthData(cPayload, out var auth, out var bodySpan))
                                continue;
                            var body = bodySpan.ToArray();

                            if (auth.DataType == SoftBusModemFraming.DataTypeDeviceId && auth.Module == SoftBusModemFraming.ModuleTrustEngine)
                                devIdTcs.TrySetResult(body);
                            else if (auth.DataType == SoftBusModemFraming.DataTypeDeviceInfo && auth.Module == SoftBusModemFraming.ModuleAuthConnection)
                                devInfoTcs.TrySetResult(body);
                            else if (auth.DataType == SoftBusModemFraming.DataTypeCloseAck)
                                closeAckTcs.TrySetResult(true);
                            else if (auth.Module == SoftBusModemFraming.ModuleP2pLink && body.Length >= 32)
                                HandleP2pLinkReply(derivedKey, body, p2pLinkReadyTcs);
                            else if (auth.Module == SoftBusModemFraming.ModuleP2pListen && body.Length >= 32)
                                HandleVerifyP2pReply(derivedKey, body, verifyP2pTcs);
                        }
                    }
                    catch (Exception ex)
                    {
                        // Stream closed during teardown or remote drop.
                        if (!bgCts.IsCancellationRequested)
                            Trace("modem_br_closed:" + DescribeBrClose(ex));
                    }
                }, CancellationToken.None));

                var devIdJson = BuildDeviceIdJson(
                    teCmd: "retAuthInfo",
                    localUuid,
                    trust.LocalUdid,
                    goInfo.GoIpv4,
                    trust.LocalUserId,
                    trust.PeerAccessUserSkId,
                    derivedKey,
                    trust.LocalAccountId);
                SendBrAuthFrame(SoftBusModemFraming.DataTypeDeviceId, SoftBusModemFraming.ModuleTrustEngine, authSeq, 0, Encoding.UTF8.GetBytes(devIdJson + "\0"));

                var devIdReply = await WaitWithTimeoutAsync(devIdTcs.Task, TimeSpan.FromSeconds(8), ct).ConfigureAwait(false);
                if (devIdReply is null || !VerifyNormalizedDataTrue(derivedKey, DecodeNullTrimmedUtf8(devIdReply)))
                    return null;

                var devInfoJson = BuildDeviceInfoJson(
                    code: 5,
                    localDeviceName,
                    trust.LocalUdid,
                    localUuid,
                    localNetworkId,
                    goInfo.GoIpv4,
                    trust.LocalAccountId,
                    trust.LocalUserId,
                    localBtMac,
                    goInfo.GoMac);
                var encDevInfo = SoftBusModemCrypto.EncryptWithKeyIndex(derivedKey, authSeq, Encoding.UTF8.GetBytes(devInfoJson + "\0"));
                SendBrAuthFrame(SoftBusModemFraming.DataTypeDeviceInfo, SoftBusModemFraming.ModuleAuthConnection, authSeq, 0, encDevInfo);

                var devInfoReply = await WaitWithTimeoutAsync(devInfoTcs.Task, TimeSpan.FromSeconds(8), ct).ConfigureAwait(false);
                if (devInfoReply is null)
                    return null;

                var peerDevInfoJson = DecodeNullTrimmedUtf8(SoftBusModemCrypto.DecryptWithKeyIndex(derivedKey, devInfoReply, out _));
                peerP2pMac = TryGetJsonString(peerDevInfoJson, "P2P_MAC_ADDR") ?? peerP2pMac;
                SendBrAuthFrame(SoftBusModemFraming.DataTypeCloseAck, 0, authSeq, 0, [0x00]);
                await WaitWithTimeoutAsync(closeAckTcs.Task, TimeSpan.FromMilliseconds(1500), ct).ConfigureAwait(false);
            }
            else
            {
                lanTcp = new TcpClient();
                using (var cCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                {
                    cCts.CancelAfter(TimeSpan.FromSeconds(5));
                    await lanTcp.ConnectAsync(trust.PeerLastLanIp, trust.PeerLastLanPort, cCts.Token).ConfigureAwait(false);
                }

                var localAddr = ((IPEndPoint)lanTcp.Client.LocalEndPoint!).Address;
                if (localAddr.IsIPv4MappedToIPv6)
                    localAddr = localAddr.MapToIPv4();
                localLanIp = localAddr.ToString();
                peerStaIp = trust.PeerLastLanIp;
                lanStream = lanTcp.GetStream();

                var devIdJson = BuildDeviceIdJson(
                    teCmd: "getAuthInfo",
                    localUuid,
                    trust.LocalUdid,
                    localLanIp,
                    trust.LocalUserId,
                    trust.PeerAccessUserSkId,
                    derivedKey,
                    trust.LocalAccountId);
                await SendConnFrameAsync(lanStream, SoftBusModemFraming.ModuleTrustEngine, authSeq, 0, Encoding.UTF8.GetBytes(devIdJson + "\0"), ct)
                    .ConfigureAwait(false);

                var devIdFrame = await ReadConnFrameWithTimeoutAsync(lanStream, TimeSpan.FromSeconds(8), ct).ConfigureAwait(false);
                if (devIdFrame is null || devIdFrame.Module != SoftBusModemFraming.ModuleTrustEngine)
                    return null;
                if (!VerifyNormalizedDataTrue(derivedKey, DecodeNullTrimmedUtf8(devIdFrame.Payload)))
                    return null;

                var devInfoJson = BuildDeviceInfoJson(
                    code: 1,
                    localDeviceName,
                    trust.LocalUdid,
                    localUuid,
                    localNetworkId,
                    localLanIp,
                    trust.LocalAccountId,
                    trust.LocalUserId,
                    UnknownMacAddress,
                    UnknownMacAddress);
                var encDevInfo = SoftBusModemCrypto.EncryptWithKeyIndex(derivedKey, authSeq, Encoding.UTF8.GetBytes(devInfoJson + "\0"));
                await SendConnFrameAsync(lanStream, SoftBusModemFraming.ModuleAuthConnection, authSeq, 0, encDevInfo, ct)
                    .ConfigureAwait(false);

                ConnFrame? devInfoFrame = null;
                var devInfoDeadline = DateTime.UtcNow.AddSeconds(8);
                while (DateTime.UtcNow < devInfoDeadline)
                {
                    var frame = await ReadConnFrameWithTimeoutAsync(lanStream, devInfoDeadline - DateTime.UtcNow, ct).ConfigureAwait(false);
                    if (frame is null)
                        break;
                    if (frame.Module == SoftBusModemFraming.ModuleAuthConnection)
                    {
                        devInfoFrame = frame;
                        break;
                    }
                }

                if (devInfoFrame is null)
                    return null;

                var peerDevInfoJson = DecodeNullTrimmedUtf8(SoftBusModemCrypto.DecryptWithKeyIndex(derivedKey, devInfoFrame.Payload, out _));
                peerStaSessionPort = TryGetJsonInt32(peerDevInfoJson, "SESSION_PORT") ?? 40741;
                peerP2pMac = TryGetJsonString(peerDevInfoJson, "P2P_MAC_ADDR") ?? peerP2pMac;

                bgTasks.Add(Task.Run(async () =>
                {
                    try
                    {
                        while (!bgCts.IsCancellationRequested)
                        {
                            var frame = await ReadConnFrameAsync(lanStream, bgCts.Token).ConfigureAwait(false);
                            if (frame is null)
                                break;
                            if (frame.Payload.Length < 32)
                                continue;
                            if (frame.Module == SoftBusModemFraming.ModuleP2pLink)
                                HandleP2pLinkReply(derivedKey, frame.Payload, p2pLinkReadyTcs);
                            else if (frame.Module == SoftBusModemFraming.ModuleP2pListen)
                                HandleVerifyP2pReply(derivedKey, frame.Payload, verifyP2pTcs);
                        }
                    }
                    catch
                    {
                        // Stream closed during teardown.
                    }
                }, CancellationToken.None));
            }

            inbound.AttachAuth(authSeq, derivedKey);

            // Accept loop for 40744 P2P auth TCP socket from phone.
            bgTasks.Add(Task.Run(async () =>
            {
                while (!bgCts.IsCancellationRequested)
                {
                    TcpClient incoming;
                    try
                    {
                        incoming = await authListener.AcceptTcpClientAsync(bgCts.Token).ConfigureAwait(false);
                    }
                    catch
                    {
                        break;
                    }

                    if (incoming.Client.RemoteEndPoint is IPEndPoint ep)
                        p2pAuthAcceptedTcs.TrySetResult(ep.Address.ToString());

                    _ = Task.Run(async () =>
                    {
                        using (incoming)
                        using (var ns = incoming.GetStream())
                        {
                            var head = new byte[SoftBusModemFraming.ConnHeadSize];
                            while (!bgCts.IsCancellationRequested)
                            {
                                try
                                {
                                    await ns.ReadExactlyAsync(head, bgCts.Token).ConfigureAwait(false);
                                    if (!SoftBusModemFraming.TryUnpackConnHeader(head, out var h))
                                        return;
                                    if (h.Len > 0)
                                    {
                                        var drain = new byte[h.Len];
                                        await ns.ReadExactlyAsync(drain, bgCts.Token).ConfigureAwait(false);
                                    }
                                }
                                catch
                                {
                                    return;
                                }
                            }
                        }
                    }, CancellationToken.None);
                }
            }, CancellationToken.None));

            // Send MODULE_P2P_LINK (15) CMD_CONN_V1_REQ (NO trailing NUL).
            var p2pReqJson = SoftBusModemFraming.BuildP2pConnV1RequestJson(
                goInfo.GoMac,
                peerP2pMac,
                goInfo.GoIpv4,
                LocalP2pAuthPort,
                goInfo.Ssid,
                goInfo.Passphrase,
                goInfo.FrequencyMhz);
            var encP2pReq = SoftBusModemCrypto.EncryptWithKeyIndex(derivedKey, authSeq, Encoding.UTF8.GetBytes(p2pReqJson));
            if (useBr)
                SendBrAuthFrame(SoftBusModemFraming.DataTypeConnection, SoftBusModemFraming.ModuleP2pLink, 1L, 0, encP2pReq);
            else
                await SendConnFrameAsync(lanStream!, SoftBusModemFraming.ModuleP2pLink, 1L, 0, encP2pReq, ct).ConfigureAwait(false);

            var peerP2pIp = await WaitWithTimeoutAsync(p2pLinkReadyTcs.Task, TimeSpan.FromSeconds(10), ct).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(peerP2pIp))
            {
                Trace("modem_stage_fail:p2p_link_timeout");
                return null;
            }
            Trace("modem_p2p_link_ready");

            if (await WaitWithTimeoutAsync(p2pAuthAcceptedTcs.Task, TimeSpan.FromSeconds(4), ct).ConfigureAwait(false) is not null)
                await Task.Delay(300, ct).ConfigureAwait(false);

            // Send MODULE_P2P_LISTEN (16) CODE_VERIFY_P2P (3) (NO trailing NUL).
            var verifyJson = SoftBusModemFraming.BuildVerifyP2pRequestJson(goInfo.GoIpv4, LocalSessionPort, peerP2pIp);
            var encVerify = SoftBusModemCrypto.EncryptWithKeyIndex(derivedKey, authSeq, Encoding.UTF8.GetBytes(verifyJson));
            if (useBr)
                SendBrAuthFrame(SoftBusModemFraming.DataTypeConnection, SoftBusModemFraming.ModuleP2pListen, 2L, 0, encVerify);
            else
                await SendConnFrameAsync(lanStream!, SoftBusModemFraming.ModuleP2pListen, 2L, 0, encVerify, ct).ConfigureAwait(false);

            var verifyReply = await WaitWithTimeoutAsync(verifyP2pTcs.Task, TimeSpan.FromSeconds(6), ct).ConfigureAwait(false);
            if (useBr && (verifyReply is null || verifyReply.ErrCode != 0 || string.IsNullOrWhiteSpace(verifyReply.P2pIp) || verifyReply.P2pPort <= 0))
            {
                Trace(verifyReply is null
                    ? "modem_stage_fail:verify_p2p:timeout"
                    : $"modem_stage_fail:verify_p2p:err={verifyReply.ErrCode}");
                return null;
            }

            var tdcOpenFlags = useBr ? SoftBusModemFraming.FlagBr : SoftBusModemFraming.FlagRequest;
            var signalIp = useBr ? verifyReply!.P2pIp! : peerStaIp;
            var signalPort = useBr ? verifyReply!.P2pPort : peerStaSessionPort;
            var signalRouteType = useBr ? SoftBusModemFraming.RouteTypeWifiP2p : SoftBusModemFraming.RouteTypeWifiSta;
            var signalBind = useBr ? GoBindAddress : null;
            var userIp = verifyReply is { ErrCode: 0, P2pPort: > 0 } && !string.IsNullOrWhiteSpace(verifyReply.P2pIp)
                ? verifyReply.P2pIp!
                : (!useBr ? peerStaIp : null);
            var userPort = verifyReply is { ErrCode: 0, P2pPort: > 0 } && !string.IsNullOrWhiteSpace(verifyReply.P2pIp)
                ? verifyReply.P2pPort
                : peerStaSessionPort;
            var userRouteType = verifyReply is { ErrCode: 0, P2pPort: > 0 } && !string.IsNullOrWhiteSpace(verifyReply.P2pIp)
                ? SoftBusModemFraming.RouteTypeWifiP2p
                : SoftBusModemFraming.RouteTypeWifiSta;
            var userOpenFlags = verifyReply is { ErrCode: 0, P2pPort: > 0 } && !string.IsNullOrWhiteSpace(verifyReply.P2pIp)
                ? tdcOpenFlags
                : SoftBusModemFraming.FlagRequest;
            var userBind = verifyReply is { ErrCode: 0, P2pPort: > 0 } && !string.IsNullOrWhiteSpace(verifyReply.P2pIp)
                ? GoBindAddress
                : null;

            var dmodem = await RunDModemHandshakeAsync(
                derivedKey,
                authSeq,
                localUuid,
                localP2pIp: goInfo.GoIpv4,
                signalIp,
                signalPort,
                signalRouteType,
                tdcOpenFlags,
                signalBind,
                userIp,
                userPort,
                userRouteType,
                userOpenFlags,
                userBind,
                bgCts.Token,
                bgTasks,
                ct).ConfigureAwait(false);
            if (dmodem is null)
                return null;

            chManual = dmodem.ChManual;
            chSignal = dmodem.ChSignal;
            chUser = dmodem.ChUser;

            var active = new ActiveModemSession(
                transportLabel,
                goInfo.GoIpv4,
                goInfo.GoMac,
                goInfo.InterfaceIndex,
                goInfo.InterfaceName,
                peerP2pIp,
                dmodem.CellInfo,
                goHost,
                gcClient: null,
                derivedKey,
                authSeq,
                nextBrConnSeq: useBr ? () => Interlocked.Add(ref connTxSeq, 2) : null,
                inbound,
                authListener,
                brClient,
                lanTcp,
                lanStream,
                chManual,
                chSignal,
                chUser,
                bgCts,
                bgTasks,
                dmodem.SetRemoteStoppedCallback);
            keepOwnership = true;
            return active;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            Trace($"modem_connect_failed:{transportLabel}:{ex.GetType().Name}");
            return null;
        }
        finally
        {
            if (!keepOwnership)
            {
                bgCts.Cancel();
                try { chUser?.Dispose(); } catch { }
                try { chSignal?.Dispose(); } catch { }
                try { chManual?.Dispose(); } catch { }
                try { brClient?.Dispose(); } catch { }
                try { lanStream?.Dispose(); } catch { }
                try { lanTcp?.Dispose(); } catch { }
                try { inbound.Dispose(); } catch { }
                try { authListener.Stop(); } catch { }
                try { await Task.WhenAll(bgTasks).WaitAsync(TimeSpan.FromMilliseconds(500)).ConfigureAwait(false); } catch { }
                bgCts.Dispose();
            }
        }
    }

    private async Task<ActiveModemSession?> TryConnectAsGcViaBrAsync(
        ModemTrustState trust,
        string localDeviceName,
        byte[] derivedKey,
        string localUuid,
        string localNetworkId,
        CancellationToken ct)
    {
        if (!ModemTrustState.TryParseMac48(trust.PeerBtMac, out var peerBtMac48))
            return null;

        if (!ModemWifiDirectGcClient.TryGetPrimaryWlanAdapter(out var wlanAdapter) || wlanAdapter is null)
        {
            Trace("modem_stage_fail:no_wlan_adapter");
            return null;
        }

        const string transportLabel = "BR+P2P-GC";
        var inbound = new InboundSoftBusServer(localUuid, Trace);
        var authListener = new TcpListener(IPAddress.Any, LocalP2pAuthPort);
        var gcClient = new ModemWifiDirectGcClient();
        BluetoothRfcommClient? brClient = null;
        TcpClient? p2pAuthTcp = null;
        NetworkStream? p2pAuthStream = null;
        TdcChannel? chManual = null;
        TdcChannel? chSignal = null;
        TdcChannel? chUser = null;
        var bgCts = new CancellationTokenSource();
        var bgTasks = new List<Task>();
        var keepOwnership = false;

        try
        {
            inbound.Start();
            authListener.Start();

            var localBtMac = await BluetoothRfcommClient.TryGetLocalBluetoothMacAsync().ConfigureAwait(false);
            var authSeq = Random.Shared.Next(1_000_000, 999_999_999) & ~1;
            long connTxSeq = 0;

            void SendBrAuthFrame(uint dataType, int authModule, long seq, int flag, ReadOnlySpan<byte> body)
            {
                var cSeq = Interlocked.Add(ref connTxSeq, 2);
                var frame = SoftBusModemFraming.PackBrAuthFrame(cSeq, dataType, authModule, seq, flag, body);
                brClient!.SendAll(frame);
            }

            brClient = new BluetoothRfcommClient();
            await brClient.ConnectAsync(peerBtMac48, TimeSpan.FromSeconds(10), ct).ConfigureAwait(false);
            Trace("modem_br_connected:gc");

            var devIdTcs = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
            var devInfoTcs = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
            var closeAckTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var goOfferTcs = new TaskCompletionSource<P2pGoOffer>(TaskCreationOptions.RunContinuationsAsynchronously);
            var verifyP2pTcs = new TaskCompletionSource<VerifyP2pReply>(TaskCreationOptions.RunContinuationsAsynchronously);

            bgTasks.Add(Task.Run(() =>
            {
                var brRxLogged = 0;
                try
                {
                    while (!bgCts.IsCancellationRequested)
                    {
                        var head = brClient.ReadExact(SoftBusModemFraming.ConnHeadSize);
                        if (!SoftBusModemFraming.TryUnpackConnHeader(head, out var conn))
                        {
                            if (!bgCts.IsCancellationRequested)
                                Trace("modem_br_closed:bad_head");
                            break;
                        }
                        var cPayload = conn.Len == 0 ? Array.Empty<byte>() : brClient.ReadExact((int)conn.Len);
                        if (conn.Module != SoftBusModemFraming.ModuleDeviceAuth)
                        {
                            if (Interlocked.Increment(ref brRxLogged) <= 50)
                                Trace($"modem_br_rx:mod={conn.Module},flag={conn.Flag},len={conn.Len}");
                            continue;
                        }
                        if (!SoftBusModemFraming.TryUnpackAuthData(cPayload, out var auth, out var bodySpan))
                        {
                            if (Interlocked.Increment(ref brRxLogged) <= 50)
                                Trace($"modem_br_rx_bad_auth:len={conn.Len}");
                            continue;
                        }
                        var body = bodySpan.ToArray();

                        if (auth.DataType == SoftBusModemFraming.DataTypeDeviceId && auth.Module == SoftBusModemFraming.ModuleTrustEngine)
                            devIdTcs.TrySetResult(body);
                        else if (auth.DataType == SoftBusModemFraming.DataTypeDeviceInfo && auth.Module == SoftBusModemFraming.ModuleAuthConnection)
                            devInfoTcs.TrySetResult(body);
                        else if (auth.DataType == SoftBusModemFraming.DataTypeCloseAck)
                            closeAckTcs.TrySetResult(true);
                        else if (auth.Module == SoftBusModemFraming.ModuleP2pLink && body.Length >= 32)
                        {
                            var alreadyOffered = goOfferTcs.Task.IsCompleted;
                            HandleP2pGoOfferReply(derivedKey, body, goOfferTcs);
                            if (alreadyOffered && Interlocked.Increment(ref brRxLogged) <= 50)
                            {
                                int? cmd = null;
                                try
                                {
                                    cmd = TryGetJsonInt32(
                                        DecodeNullTrimmedUtf8(SoftBusModemCrypto.DecryptWithKeyIndex(derivedKey, body, out _)),
                                        "KEY_COMMAND_TYPE");
                                }
                                catch
                                {
                                    // Undecodable frame: log framing only.
                                }

                                Trace($"modem_br_p2p_link_rx:cmd={cmd?.ToString() ?? "na"},alen={auth.Len}");
                            }
                        }
                        else if (auth.Module == SoftBusModemFraming.ModuleP2pListen && body.Length >= 32)
                            HandleVerifyP2pReply(derivedKey, body, Volatile.Read(ref verifyP2pTcs));
                        else if (Interlocked.Increment(ref brRxLogged) <= 50)
                            Trace($"modem_br_auth_rx:dt=0x{auth.DataType:X8},amod={auth.Module},flag={auth.Flag},alen={auth.Len}");
                    }
                }
                catch (Exception ex)
                {
                    // Stream closed during teardown or remote drop.
                    if (!bgCts.IsCancellationRequested)
                        Trace("modem_br_closed:" + DescribeBrClose(ex));
                }
            }, CancellationToken.None));

            var devIdJson = BuildDeviceIdJson(
                teCmd: "retAuthInfo",
                localUuid,
                trust.LocalUdid,
                "0.0.0.0",
                trust.LocalUserId,
                trust.PeerAccessUserSkId,
                derivedKey,
                trust.LocalAccountId);
            SendBrAuthFrame(SoftBusModemFraming.DataTypeDeviceId, SoftBusModemFraming.ModuleTrustEngine, authSeq, 0, Encoding.UTF8.GetBytes(devIdJson + "\0"));

            var devIdReply = await WaitWithTimeoutAsync(devIdTcs.Task, TimeSpan.FromSeconds(8), ct).ConfigureAwait(false);
            if (devIdReply is null || !VerifyNormalizedDataTrue(derivedKey, DecodeNullTrimmedUtf8(devIdReply)))
            {
                Trace("modem_stage_fail:gc_dev_id_auth");
                return null;
            }

            var devInfoJson = BuildDeviceInfoJson(
                code: 5,
                localDeviceName,
                trust.LocalUdid,
                localUuid,
                localNetworkId,
                "0.0.0.0",
                trust.LocalAccountId,
                trust.LocalUserId,
                localBtMac,
                wlanAdapter.Mac);
            var encDevInfo = SoftBusModemCrypto.EncryptWithKeyIndex(derivedKey, authSeq, Encoding.UTF8.GetBytes(devInfoJson + "\0"));
            SendBrAuthFrame(SoftBusModemFraming.DataTypeDeviceInfo, SoftBusModemFraming.ModuleAuthConnection, authSeq, 0, encDevInfo);

            var devInfoReply = await WaitWithTimeoutAsync(devInfoTcs.Task, TimeSpan.FromSeconds(8), ct).ConfigureAwait(false);
            if (devInfoReply is null)
            {
                Trace("modem_stage_fail:gc_dev_info_timeout");
                return null;
            }

            SendBrAuthFrame(SoftBusModemFraming.DataTypeCloseAck, 0, authSeq, 0, [0x00]);
            await WaitWithTimeoutAsync(closeAckTcs.Task, TimeSpan.FromMilliseconds(1500), ct).ConfigureAwait(false);

            inbound.AttachAuth(authSeq, derivedKey);

            // Request Phone-GO via CMD_CONN_V1_REQ (GC_INFO, ROLE=5, EXPECTED_ROLE=3).
            var gcReqJson = SoftBusModemFraming.BuildP2pConnV1GcRequestJson(wlanAdapter.Mac, stationFrequency: -1);
            var encGcReq = SoftBusModemCrypto.EncryptWithKeyIndex(derivedKey, authSeq, Encoding.UTF8.GetBytes(gcReqJson));
            SendBrAuthFrame(SoftBusModemFraming.DataTypeConnection, SoftBusModemFraming.ModuleP2pLink, 1L, 0, encGcReq);
            Trace("modem_gc_offer_requested");

            var goOffer = await WaitWithTimeoutAsync(goOfferTcs.Task, TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
            if (goOffer is null)
            {
                Trace("modem_stage_fail:phone_go_offer_timeout");
                return null;
            }
            Trace($"modem_gc_offer_ok:freq={goOffer.FrequencyMhz},dhcp={goOffer.ExpectDhcp}");

            SetState("connecting", transportLabel, string.Empty, string.Empty, 0, "正在断开当前其他热点并连接手机…");
            var disconnectedWlanCount = await ModemWifiDirectGcClient.DisconnectActiveWlanAsync(
                TimeSpan.FromSeconds(3),
                ct).ConfigureAwait(false);
            if (disconnectedWlanCount > 0)
                Trace($"modem_wlan_disconnected_other:count={disconnectedWlanCount}");

            ModemGcInfo gcInfo;
            try
            {
                gcInfo = await gcClient.ConnectAsync(
                    goOffer.Ssid,
                    goOffer.Passphrase,
                    goOffer.GoIp,
                    goOffer.GcIp,
                    goOffer.ExpectDhcp,
                    TimeSpan.FromSeconds(20),
                    ct).ConfigureAwait(false);
                Trace($"modem_gc_wifi_connected:ip={gcInfo.LocalIpv4},static={gcInfo.UsedStaticIp},tempProfile={gcInfo.UsedTemporaryProfile}");
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                Trace("modem_stage_fail:gc_wifi_connect_failed:" + ex.GetType().Name);
                TrySendBrP2pDisconnect(brClient, derivedKey, authSeq, wlanAdapter.Mac, ref connTxSeq);
                return null;
            }

            if (goOffer.GoPort > 0)
            {
                var p2pAuth = await TryCompleteP2pAuthHandshakeAsync(
                    goOffer.GoIp,
                    goOffer.GoPort,
                    gcInfo.LocalIpv4,
                    wlanAdapter.Mac,
                    localBtMac,
                    trust,
                    localDeviceName,
                    derivedKey,
                    localUuid,
                    localNetworkId,
                    ct).ConfigureAwait(false);
                if (p2pAuth is not null)
                {
                    p2pAuthTcp = p2pAuth.Value.Tcp;
                    p2pAuthStream = p2pAuth.Value.Stream;
                    var drainStream = p2pAuthStream;
                    bgTasks.Add(Task.Run(async () =>
                    {
                        try
                        {
                            var p2pRxLogged = 0;
                            while (!bgCts.IsCancellationRequested)
                            {
                                var (frame, closeReason) = await ReadConnFrameDetailedAsync(drainStream, bgCts.Token).ConfigureAwait(false);
                                if (frame is null)
                                {
                                    if (!bgCts.IsCancellationRequested)
                                        Trace($"modem_p2p_auth_closed:{closeReason ?? "unknown"}");
                                    break;
                                }

                                if (Interlocked.Increment(ref p2pRxLogged) <= 50)
                                {
                                    if (frame.Module == SoftBusModemFraming.ModuleDeviceAuth &&
                                        SoftBusModemFraming.TryUnpackAuthData(frame.Payload, out var rxAuth, out _))
                                    {
                                        Trace($"modem_p2p_auth_rx:mod={frame.Module},flag={frame.Flag},len={frame.Payload.Length},dt=0x{rxAuth.DataType:X8},amod={rxAuth.Module},alen={rxAuth.Len}");
                                    }
                                    else
                                    {
                                        Trace($"modem_p2p_auth_rx:mod={frame.Module},flag={frame.Flag},len={frame.Payload.Length}");
                                    }
                                }
                            }
                        }
                        catch (Exception ex)
                        {
                            // Closed during teardown.
                            if (!bgCts.IsCancellationRequested)
                                Trace($"modem_p2p_auth_closed:err:{ex.GetType().Name}");
                        }
                    }, CancellationToken.None));
                    await Task.Delay(250, ct).ConfigureAwait(false);
                }
            }

            // Send MODULE_P2P_LISTEN (16) CODE_VERIFY_P2P (3).
            // OpenHarmony responder GO records goOffer.GcIp as innerLink.RemoteIpv4;
            // probe that first, then fall back to the actual DHCP IP if it differs.
            var verifyCandidates = new List<string>(2);
            if (!string.IsNullOrWhiteSpace(goOffer.GcIp))
                verifyCandidates.Add(goOffer.GcIp.Trim());
            if (!verifyCandidates.Contains(gcInfo.LocalIpv4, StringComparer.Ordinal))
                verifyCandidates.Add(gcInfo.LocalIpv4);

            VerifyP2pReply? verifyReply = null;
            var verifySeq = 2L;
            foreach (var candidateIp in verifyCandidates)
            {
                var attemptTcs = new TaskCompletionSource<VerifyP2pReply>(TaskCreationOptions.RunContinuationsAsynchronously);
                Volatile.Write(ref verifyP2pTcs, attemptTcs);

                var verifyJson = SoftBusModemFraming.BuildVerifyP2pRequestJson(candidateIp, LocalSessionPort, goOffer.GoIp);
                var encVerify = SoftBusModemCrypto.EncryptWithKeyIndex(derivedKey, authSeq, Encoding.UTF8.GetBytes(verifyJson));
                SendBrAuthFrame(SoftBusModemFraming.DataTypeConnection, SoftBusModemFraming.ModuleP2pListen, verifySeq++, 0, encVerify);

                verifyReply = await WaitWithTimeoutAsync(attemptTcs.Task, TimeSpan.FromSeconds(8), ct).ConfigureAwait(false);
                if (verifyReply is { ErrCode: 0, P2pPort: > 0 } && !string.IsNullOrWhiteSpace(verifyReply.P2pIp))
                    break;

                if (verifyReply is null)
                    break;
            }

            if (verifyReply is null || verifyReply.ErrCode != 0 || string.IsNullOrWhiteSpace(verifyReply.P2pIp) || verifyReply.P2pPort <= 0)
            {
                Trace(verifyReply is null
                    ? "modem_stage_fail:gc_verify_p2p:timeout"
                    : $"modem_stage_fail:gc_verify_p2p:err={verifyReply.ErrCode}");
                TrySendBrP2pDisconnect(brClient, derivedKey, authSeq, wlanAdapter.Mac, ref connTxSeq);
                return null;
            }
            Trace($"modem_gc_verify_p2p_ok:port={verifyReply.P2pPort}");

            var localBindIp = IPAddress.Parse(gcInfo.LocalIpv4);
            var dmodem = await RunDModemHandshakeAsync(
                derivedKey,
                authSeq,
                localUuid,
                localP2pIp: gcInfo.LocalIpv4,
                signalIp: verifyReply.P2pIp!,
                signalPort: verifyReply.P2pPort,
                signalRouteType: SoftBusModemFraming.RouteTypeWifiP2p,
                signalOpenFlags: SoftBusModemFraming.FlagBr,
                signalBind: localBindIp,
                userIp: verifyReply.P2pIp!,
                userPort: verifyReply.P2pPort,
                userRouteType: SoftBusModemFraming.RouteTypeWifiP2p,
                userOpenFlags: SoftBusModemFraming.FlagBr,
                userBind: localBindIp,
                bgCts.Token,
                bgTasks,
                ct).ConfigureAwait(false);
            if (dmodem is null)
            {
                TrySendBrP2pDisconnect(brClient, derivedKey, authSeq, wlanAdapter.Mac, ref connTxSeq);
                return null;
            }

            chManual = dmodem.ChManual;
            chSignal = dmodem.ChSignal;
            chUser = dmodem.ChUser;

            var active = new ActiveModemSession(
                transportLabel,
                gcInfo.LocalIpv4,
                gcInfo.LocalMac,
                gcInfo.InterfaceIndex,
                gcInfo.InterfaceName,
                goOffer.GoIp,
                dmodem.CellInfo,
                goHost: null,
                gcClient,
                derivedKey,
                authSeq,
                nextBrConnSeq: () => Interlocked.Add(ref connTxSeq, 2),
                inbound,
                authListener,
                brClient,
                p2pAuthTcp,
                p2pAuthStream,
                chManual,
                chSignal,
                chUser,
                bgCts,
                bgTasks,
                dmodem.SetRemoteStoppedCallback);
            keepOwnership = true;
            return active;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            Trace($"modem_connect_failed:{transportLabel}:{ex.GetType().Name}");
            return null;
        }
        finally
        {
            if (!keepOwnership)
            {
                bgCts.Cancel();
                try { chUser?.Dispose(); } catch { }
                try { chSignal?.Dispose(); } catch { }
                try { chManual?.Dispose(); } catch { }
                try { p2pAuthStream?.Dispose(); } catch { }
                try { p2pAuthTcp?.Dispose(); } catch { }
                try { brClient?.Dispose(); } catch { }
                try { inbound.Dispose(); } catch { }
                try { authListener.Stop(); } catch { }
                try { gcClient.Dispose(); } catch { }
                try { await Task.WhenAll(bgTasks).WaitAsync(TimeSpan.FromMilliseconds(500)).ConfigureAwait(false); } catch { }
                bgCts.Dispose();
            }
        }
    }

    private async Task<(TcpClient Tcp, NetworkStream Stream)?> TryCompleteP2pAuthHandshakeAsync(
        string goIp,
        int goPort,
        string localGcIp,
        string localWlanMac,
        string localBtMac,
        ModemTrustState trust,
        string localDeviceName,
        byte[] derivedKey,
        string localUuid,
        string localNetworkId,
        CancellationToken ct)
    {
        TcpClient? tcp = null;
        NetworkStream? stream = null;
        var stage = "connect";
        try
        {
            var localEp = new IPEndPoint(IPAddress.Parse(localGcIp), 0);
            tcp = new TcpClient(localEp);
            using (var cCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                cCts.CancelAfter(TimeSpan.FromSeconds(5));
                await tcp.ConnectAsync(goIp, goPort, cCts.Token).ConfigureAwait(false);
            }

            try
            {
                tcp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
                tcp.Client.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveTime, 20);
                tcp.Client.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveInterval, 5);
                tcp.Client.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveRetryCount, 4);
            }
            catch (SocketException)
            {
                // Best-effort keepalive configuration.
            }

            stream = tcp.GetStream();
            var p2pAuthSeq = Random.Shared.Next(1_000_000, 999_999_999) & ~1;
            var p2pConnSeq = 0L;

            async Task SendP2pAuthFrameAsync(uint dataType, int authModule, long seq, int flag, ReadOnlyMemory<byte> body)
            {
                p2pConnSeq += 2;
                var frame = SoftBusModemFraming.PackBrAuthFrame(p2pConnSeq, dataType, authModule, seq, flag, body.Span);
                await stream.WriteAsync(frame, ct).ConfigureAwait(false);
                await stream.FlushAsync(ct).ConfigureAwait(false);
            }

            // Step 1: DeviceId over PostCommData (ModuleDeviceAuth + AuthDataHead)
            stage = "dev_id";
            var devIdJson = BuildDeviceIdJson(
                teCmd: "retAuthInfo",
                localUuid,
                trust.LocalUdid,
                localGcIp,
                trust.LocalUserId,
                trust.PeerAccessUserSkId,
                derivedKey,
                trust.LocalAccountId);
            await SendP2pAuthFrameAsync(
                SoftBusModemFraming.DataTypeDeviceId,
                SoftBusModemFraming.ModuleTrustEngine,
                p2pAuthSeq,
                0,
                Encoding.UTF8.GetBytes(devIdJson + "\0")).ConfigureAwait(false);

            var devIdReply = await ReadNextAuthDataWithTimeoutAsync(
                stream,
                SoftBusModemFraming.DataTypeDeviceId,
                SoftBusModemFraming.ModuleTrustEngine,
                TimeSpan.FromSeconds(5),
                ct).ConfigureAwait(false);
            if (devIdReply is null || !VerifyNormalizedDataTrue(derivedKey, DecodeNullTrimmedUtf8(devIdReply)))
            {
                Trace("modem_gc_p2p_auth_hs_fail:dev_id_verify");
                stream.Dispose();
                tcp.Dispose();
                return null;
            }

            // Step 2: DeviceInfo (code=5) over PostCommData
            stage = "dev_info";
            var devInfoJson = BuildDeviceInfoJson(
                code: 5,
                localDeviceName,
                trust.LocalUdid,
                localUuid,
                localNetworkId,
                localGcIp,
                trust.LocalAccountId,
                trust.LocalUserId,
                localBtMac,
                localWlanMac);
            var encDevInfo = SoftBusModemCrypto.EncryptWithKeyIndex(derivedKey, p2pAuthSeq, Encoding.UTF8.GetBytes(devInfoJson + "\0"));
            await SendP2pAuthFrameAsync(
                SoftBusModemFraming.DataTypeDeviceInfo,
                SoftBusModemFraming.ModuleAuthConnection,
                p2pAuthSeq,
                0,
                encDevInfo).ConfigureAwait(false);

            var devInfoReply = await ReadNextAuthDataWithTimeoutAsync(
                stream,
                SoftBusModemFraming.DataTypeDeviceInfo,
                SoftBusModemFraming.ModuleAuthConnection,
                TimeSpan.FromSeconds(5),
                ct).ConfigureAwait(false);
            if (devInfoReply is null)
            {
                Trace("modem_gc_p2p_auth_hs_fail:dev_info_timeout");
                stream.Dispose();
                tcp.Dispose();
                return null;
            }

            // Step 3: CloseAck exchange
            stage = "close_ack";
            await SendP2pAuthFrameAsync(
                SoftBusModemFraming.DataTypeCloseAck,
                0,
                p2pAuthSeq,
                0,
                new byte[] { 0x00 }).ConfigureAwait(false);
            _ = await ReadNextAuthDataWithTimeoutAsync(
                stream,
                SoftBusModemFraming.DataTypeCloseAck,
                expectedModule: null,
                TimeSpan.FromMilliseconds(1500),
                ct).ConfigureAwait(false);

            // Step 4: CMD_CTRL_CHL_HANDSHAKE (13) on MODULE_P2P_LINK (15), NO trailing NUL
            stage = "ctrl_hs";
            var hsJson = SoftBusModemFraming.BuildP2pCtrlChlHandshakeJson(localWlanMac, localGcIp);
            var encHs = SoftBusModemCrypto.EncryptWithKeyIndex(derivedKey, p2pAuthSeq, Encoding.UTF8.GetBytes(hsJson));
            await SendP2pAuthFrameAsync(
                SoftBusModemFraming.DataTypeConnection,
                SoftBusModemFraming.ModuleP2pLink,
                1L,
                0,
                encHs).ConfigureAwait(false);

            Trace("modem_gc_p2p_auth_hs_ok");
            return (tcp, stream);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            stream?.Dispose();
            tcp?.Dispose();
            throw;
        }
        catch (Exception ex)
        {
            Trace($"modem_gc_p2p_auth_hs_fail:{stage}:{ex.GetType().Name}");
            stream?.Dispose();
            tcp?.Dispose();
            return null;
        }
    }

    private static async Task<byte[]?> ReadNextAuthDataWithTimeoutAsync(
        NetworkStream stream,
        uint expectedDataType,
        int? expectedModule,
        TimeSpan timeout,
        CancellationToken ct)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            var remaining = deadline - DateTime.UtcNow;
            if (remaining <= TimeSpan.Zero)
                break;

            var frame = await ReadConnFrameWithTimeoutAsync(stream, remaining, ct).ConfigureAwait(false);
            if (frame is null)
                return null;
            if (frame.Module != SoftBusModemFraming.ModuleDeviceAuth)
                continue;
            if (!TryExtractAuthData(frame.Payload, expectedDataType, expectedModule, out var body))
                continue;
            return body;
        }

        return null;
    }

    private static bool TryExtractAuthData(
        byte[] connPayload,
        uint expectedDataType,
        int? expectedModule,
        out byte[] body)
    {
        body = Array.Empty<byte>();
        if (!SoftBusModemFraming.TryUnpackAuthData(connPayload, out var auth, out var bodySpan))
            return false;
        if (auth.DataType != expectedDataType)
            return false;
        if (expectedModule.HasValue && auth.Module != expectedModule.Value)
            return false;
        body = bodySpan.ToArray();
        return true;
    }

    private async Task<DModemHandshakeResult?> RunDModemHandshakeAsync(
        byte[] derivedKey,
        int authSeq,
        string localUuid,
        string localP2pIp,
        string signalIp,
        int signalPort,
        int signalRouteType,
        uint signalOpenFlags,
        IPAddress? signalBind,
        string? userIp,
        int userPort,
        int userRouteType,
        uint userOpenFlags,
        IPAddress? userBind,
        CancellationToken bgCt,
        List<Task> bgTasks,
        CancellationToken ct)
    {
        var manualHsTcs = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        var capNegTcs = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        var rilHsTcs = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        var got14016Tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var got14026Tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var routeAckTcs = new TaskCompletionSource<RouteAckResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        var signalRxTraceCount = 0;
        ModemCellularNetInfo? capturedCellInfo = null;
        Action? remoteStoppedCallback = null;
        var handshakeCompleted = 0;

        void StartTdcReader(TdcChannel ch, string channelName, bool isSignal, bool isManual = false)
        {
            bgTasks.Add(Task.Run(async () =>
            {
                var postRxCount = 0;
                while (ch.IsOpen && !bgCt.IsCancellationRequested)
                {
                    var data = await ch.ReadBytesAsync(bgCt).ConfigureAwait(false);
                    if (data is null)
                    {
                        if (!bgCt.IsCancellationRequested)
                        {
                            var reason = ch.LastReadCloseReason ?? "unknown";
                            Trace($"modem_tdc_closed:{channelName}:{reason}");
                            if (isSignal)
                            {
                                Trace($"modem_remote_stop:signal_closed:{reason}");
                                remoteStoppedCallback?.Invoke();
                            }
                        }
                        break;
                    }

                    if (Volatile.Read(ref handshakeCompleted) != 0 && Interlocked.Increment(ref postRxCount) <= 50)
                    {
                        var rxReceiver = data.Length >= 16 ? BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(12, 4)) : -1;
                        var rxUnsol = data.Length >= 24 ? BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(22, 2)) : 0;
                        Trace($"modem_tdc_rx:{channelName}:len={data.Length},r={rxReceiver},u={rxUnsol}");
                    }

                    if (isManual && data.Length > 0)
                        manualHsTcs.TrySetResult(data);

                    if (isSignal && !capNegTcs.Task.IsCompleted && Interlocked.Increment(ref signalRxTraceCount) <= 5)
                    {
                        var receiver = data.Length >= 16 ? BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(12, 4)) : -1;
                        var unsolId = data.Length >= 24 ? BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(22, 2)) : 0;
                        Trace($"modem_sig_rx:len={data.Length},r={receiver},u={unsolId}");
                    }

                    if (isSignal && DModemProtocol.IsCapabilityNegotiateRequest(data))
                        capNegTcs.TrySetResult(data);
                    if (isSignal && DModemProtocol.IsRilHandshakeRequest(data))
                        rilHsTcs.TrySetResult(data);
                    if (DModemProtocol.IsLogicalReady(data))
                        got14016Tcs.TrySetResult(true);
                    if (DModemProtocol.TryParseCellularNetInfo(data, out var netInfo))
                        Volatile.Write(ref capturedCellInfo, netInfo);
                    if (DModemProtocol.TryParseCellularDataResponse(data, out var op, out var rsp) && op == 1 && rsp == 0)
                        got14026Tcs.TrySetResult(true);
                    if (DModemProtocol.TryParseRouteAck(data, out var param, out var result))
                        routeAckTcs.TrySetResult(new RouteAckResult(param, result));
                    if (data.Length >= 24 &&
                        BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(22, 2)) == DModemProtocol.UnsolIdModemStopped)
                    {
                        var receiver = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(12, 4));
                        Trace($"modem_remote_stop:unsol_14004:ch={channelName},r={receiver},len={data.Length}");
                        remoteStoppedCallback?.Invoke();
                    }
                }
            }, CancellationToken.None));
        }

        TdcChannel? chManual = null;
        TdcChannel? chSignal = null;
        TdcChannel? chUser = null;
        var succeeded = false;
        try
        {
            chManual = await TdcChannel.OpenAsync(
                derivedKey, authSeq, localUuid, "com.huawei.boosterd.manualhandshake", "manual",
                signalIp, signalPort, signalRouteType, signalOpenFlags, signalBind, Trace, ct).ConfigureAwait(false);
            if (chManual is null)
            {
                Trace("modem_stage_fail:tdc_manual");
                return null;
            }
            StartTdcReader(chManual, "manual", isSignal: false, isManual: true);

            var manualReply = await WaitWithTimeoutAsync(manualHsTcs.Task, TimeSpan.FromSeconds(4), ct).ConfigureAwait(false);
            if (manualReply is not null)
            {
                var hsRes = manualReply.Length >= 26
                    ? BinaryPrimitives.ReadInt16LittleEndian(manualReply.AsSpan(24, 2))
                    : (short)-1;
                Trace($"modem_manual_hs:len={manualReply.Length},res={hsRes}");
                await Task.Delay(120, ct).ConfigureAwait(false);
            }
            else
            {
                Trace("modem_manual_hs:timeout");
            }

            chSignal = await TdcChannel.OpenAsync(
                derivedKey, authSeq, localUuid, "com.huawei.boosterd.signal", "signal",
                signalIp, signalPort, signalRouteType, signalOpenFlags, signalBind, Trace, ct).ConfigureAwait(false);
            if (chSignal is null)
            {
                Trace("modem_stage_fail:tdc_signal");
                return null;
            }
            StartTdcReader(chSignal, "signal", isSignal: true);

            if (await WaitWithTimeoutAsync(capNegTcs.Task, TimeSpan.FromSeconds(6), ct).ConfigureAwait(false) is null)
            {
                Trace("modem_stage_fail:cap_neg_timeout");
                return null;
            }
            await chSignal.SendBytesAsync(DModemProtocol.BuildCapabilityNegotiateResponse(), ct).ConfigureAwait(false);

            var rilReq = await WaitWithTimeoutAsync(rilHsTcs.Task, TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
            if (rilReq is null)
            {
                Trace("modem_stage_fail:ril_hs_timeout");
                return null;
            }
            await chSignal.SendBytesAsync(DModemProtocol.BuildRilHandshakeReply(rilReq), ct).ConfigureAwait(false);

            if (!await WaitWithTimeoutAsync(got14016Tcs.Task, TimeSpan.FromSeconds(5), ct).ConfigureAwait(false))
            {
                Trace("modem_stage_fail:wait_14016_timeout");
                return null;
            }
            await Task.Delay(400, ct).ConfigureAwait(false);

            if (!string.IsNullOrWhiteSpace(userIp) && userPort > 0)
            {
                chUser = await TdcChannel.OpenAsync(
                    derivedKey, authSeq, localUuid, "com.huawei.boosterd.user", "user",
                    userIp, userPort, userRouteType, userOpenFlags, userBind, Trace, ct).ConfigureAwait(false);
            }

            if (chUser is null)
            {
                Trace("modem_stage_fail:tdc_user");
                return null;
            }
            StartTdcReader(chUser, "user", isSignal: false);
            await Task.Delay(700, ct).ConfigureAwait(false);

            await chSignal.SendBytesAsync(DModemProtocol.BuildCellularDataRequest(isActive: true), ct).ConfigureAwait(false);
            _ = await WaitWithTimeoutAsync(got14026Tcs.Task, TimeSpan.FromSeconds(4), ct).ConfigureAwait(false);

            var msg5502 = DModemProtocol.BuildRouteConfigRequest(rilReq, localP2pIp);
            await chUser.SendBytesAsync(msg5502, ct).ConfigureAwait(false);

            var routeAck = await WaitWithTimeoutAsync(routeAckTcs.Task, TimeSpan.FromSeconds(6), ct).ConfigureAwait(false);
            if (routeAck is null || routeAck.Result != 0)
            {
                Trace(routeAck is null
                    ? "modem_stage_fail:route_ack:timeout"
                    : $"modem_stage_fail:route_ack:res={routeAck.Result}");
                return null;
            }

            Volatile.Write(ref handshakeCompleted, 1);
            succeeded = true;
            return new DModemHandshakeResult(
                chManual,
                chSignal,
                chUser,
                Volatile.Read(ref capturedCellInfo),
                cb => remoteStoppedCallback = cb);
        }
        finally
        {
            if (!succeeded)
            {
                try { chUser?.Dispose(); } catch { }
                try { chSignal?.Dispose(); } catch { }
                try { chManual?.Dispose(); } catch { }
            }
        }
    }

    private static void TrySendBrP2pDisconnect(
        BluetoothRfcommClient brClient,
        byte[] derivedKey,
        int authSeq,
        string localMac,
        ref long connTxSeq)
    {
        try
        {
            var discJson = SoftBusModemFraming.BuildP2pDisconnectV1RequestJson(localMac);
            var encDisc = SoftBusModemCrypto.EncryptWithKeyIndex(derivedKey, authSeq, Encoding.UTF8.GetBytes(discJson));
            var cSeq = Interlocked.Add(ref connTxSeq, 2);
            brClient.SendAll(SoftBusModemFraming.PackBrAuthFrame(
                cSeq,
                SoftBusModemFraming.DataTypeConnection,
                SoftBusModemFraming.ModuleP2pLink,
                9L,
                0,
                encDisc));

            Thread.Sleep(150);

            var forceJson = SoftBusModemFraming.BuildP2pForceDisconnectV1RequestJson(localMac);
            var encForce = SoftBusModemCrypto.EncryptWithKeyIndex(derivedKey, authSeq, Encoding.UTF8.GetBytes(forceJson));
            cSeq = Interlocked.Add(ref connTxSeq, 2);
            brClient.SendAll(SoftBusModemFraming.PackBrAuthFrame(
                cSeq,
                SoftBusModemFraming.DataTypeConnection,
                SoftBusModemFraming.ModuleP2pLink,
                10L,
                0,
                encForce));

            Thread.Sleep(150);
        }
        catch
        {
            // Best-effort peer GO release.
        }
    }

    private async Task TearDownSessionAsync(ActiveModemSession session, bool sendDeactivate)
    {
        session.SetRemoteStoppedCallback(null);

        if (sendDeactivate && session.ChSignal is { IsOpen: true })
        {
            try
            {
                using var offCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(800));
                await session.ChSignal.SendBytesAsync(DModemProtocol.BuildCellularDataRequest(isActive: false), offCts.Token)
                    .ConfigureAwait(false);
                await Task.Delay(150).ConfigureAwait(false);
            }
            catch
            {
                // Best effort deactivation.
            }
        }

        if (session.GcClient is not null && session.BrClient is { IsConnected: true } && session.NextBrConnSeq is not null)
        {
            try
            {
                var discJson = SoftBusModemFraming.BuildP2pDisconnectV1RequestJson(session.LocalP2pMac);
                var encDisc = SoftBusModemCrypto.EncryptWithKeyIndex(session.DerivedKey, session.AuthSeq, Encoding.UTF8.GetBytes(discJson));
                session.BrClient.SendAll(SoftBusModemFraming.PackBrAuthFrame(
                    session.NextBrConnSeq(),
                    SoftBusModemFraming.DataTypeConnection,
                    SoftBusModemFraming.ModuleP2pLink,
                    9L,
                    0,
                    encDisc));
                await Task.Delay(100).ConfigureAwait(false);

                var forceJson = SoftBusModemFraming.BuildP2pForceDisconnectV1RequestJson(session.LocalP2pMac);
                var encForce = SoftBusModemCrypto.EncryptWithKeyIndex(session.DerivedKey, session.AuthSeq, Encoding.UTF8.GetBytes(forceJson));
                session.BrClient.SendAll(SoftBusModemFraming.PackBrAuthFrame(
                    session.NextBrConnSeq(),
                    SoftBusModemFraming.DataTypeConnection,
                    SoftBusModemFraming.ModuleP2pLink,
                    10L,
                    0,
                    encForce));
                await Task.Delay(100).ConfigureAwait(false);
            }
            catch
            {
                // Best effort phone GO release.
            }
        }

        session.ReleaseLowLatencyGuard();
        session.BgCts.Cancel();
        try { session.ChUser?.Dispose(); } catch { }
        try { session.ChSignal?.Dispose(); } catch { }
        try { session.ChManual?.Dispose(); } catch { }
        try { session.BrClient?.Dispose(); } catch { }
        try { session.LanStream?.Dispose(); } catch { }
        try { session.LanTcp?.Dispose(); } catch { }
        try { session.Inbound.Dispose(); } catch { }
        try { session.AuthListener.Stop(); } catch { }
        try { await Task.WhenAll(session.BgTasks).WaitAsync(TimeSpan.FromMilliseconds(800)).ConfigureAwait(false); } catch { }
        session.BgCts.Dispose();
        session.GoHost?.Dispose();
        session.GcClient?.Dispose();
    }

    // ---- Post-bind LAN LNN metadata capture ------------------------------

    private async Task PopulatePeerMetadataOverLanAsync(ModemTrustState trust, CancellationToken ct)
    {
        if (!trust.IsCompleteForLanConnect)
            return;

        try
        {
            var pinSessionKey = Convert.FromHexString(trust.PinSessionKeyHex);
            var derivedKey = DmHash.DeriveNormalizedLnnKey(pinSessionKey, trust.LocalLnnCredId, trust.PeerLnnCredId);
            var localUuid = ComputeSha256LowerHex("fenxiang-uuid-" + trust.LocalUdid);
            var localNetworkId = ComputeSha256LowerHex("fenxiang-netid-" + trust.LocalUdid);
            var authSeq = Random.Shared.Next(1_000_000, 999_999_999) & ~1;

            using var tcp = new TcpClient();
            using (var cCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                cCts.CancelAfter(TimeSpan.FromSeconds(5));
                await tcp.ConnectAsync(trust.PeerLastLanIp, trust.PeerLastLanPort, cCts.Token).ConfigureAwait(false);
            }

            var localAddr = ((IPEndPoint)tcp.Client.LocalEndPoint!).Address;
            if (localAddr.IsIPv4MappedToIPv6)
                localAddr = localAddr.MapToIPv4();
            using var stream = tcp.GetStream();

            var devIdJson = BuildDeviceIdJson(
                teCmd: "getAuthInfo",
                localUuid,
                trust.LocalUdid,
                localAddr.ToString(),
                trust.LocalUserId,
                trust.PeerAccessUserSkId,
                derivedKey,
                trust.LocalAccountId);
            await SendConnFrameAsync(stream, SoftBusModemFraming.ModuleTrustEngine, authSeq, 0, Encoding.UTF8.GetBytes(devIdJson + "\0"), ct)
                .ConfigureAwait(false);

            var devIdReply = await ReadConnFrameWithTimeoutAsync(stream, TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
            if (devIdReply is null || devIdReply.Module != SoftBusModemFraming.ModuleTrustEngine)
                return;
            if (!VerifyNormalizedDataTrue(derivedKey, DecodeNullTrimmedUtf8(devIdReply.Payload)))
                return;

            var devInfoJson = BuildDeviceInfoJson(
                code: 1,
                trust.LocalDeviceName,
                trust.LocalUdid,
                localUuid,
                localNetworkId,
                localAddr.ToString(),
                trust.LocalAccountId,
                trust.LocalUserId,
                UnknownMacAddress,
                UnknownMacAddress);
            var enc = SoftBusModemCrypto.EncryptWithKeyIndex(derivedKey, authSeq, Encoding.UTF8.GetBytes(devInfoJson + "\0"));
            await SendConnFrameAsync(stream, SoftBusModemFraming.ModuleAuthConnection, authSeq, 0, enc, ct).ConfigureAwait(false);

            var deadline = DateTime.UtcNow.AddSeconds(5);
            while (DateTime.UtcNow < deadline)
            {
                var frame = await ReadConnFrameWithTimeoutAsync(stream, deadline - DateTime.UtcNow, ct).ConfigureAwait(false);
                if (frame is null)
                    break;
                if (frame.Module != SoftBusModemFraming.ModuleAuthConnection)
                    continue;

                var peerJson = DecodeNullTrimmedUtf8(SoftBusModemCrypto.DecryptWithKeyIndex(derivedKey, frame.Payload, out _));
                var btMac = TryGetJsonString(peerJson, "BT_MAC") ?? TryGetJsonString(peerJson, "BR_MAC_ADDR");
                if (ModemTrustState.TryParseMac48(btMac, out _))
                    trust.PeerBtMac = btMac!;
                var p2pMac = TryGetJsonString(peerJson, "P2P_MAC_ADDR");
                if (ModemTrustState.TryParseMac48(p2pMac, out _))
                    trust.PeerP2pMac = p2pMac!;
                var devName = TryGetJsonString(peerJson, "DEVICE_NAME");
                if (!string.IsNullOrWhiteSpace(devName))
                    trust.PeerDeviceName = devName!;
                var netId = TryGetJsonString(peerJson, "NETWORK_ID");
                if (!string.IsNullOrWhiteSpace(netId))
                    trust.PeerNetworkId = netId!;
                break;
            }
        }
        catch (Exception ex)
        {
            Trace("modem_meta_capture_skipped:" + ex.GetType().Name);
        }
    }

    private static async Task<string?> TryDiscoverPeerLanIpAsync(string localDeviceName, TimeSpan timeout, CancellationToken ct)
    {
        var tcs = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var discovery = new LanCoapDiscoveryService(
            "modem-" + Guid.NewGuid().ToString("N")[..12],
            string.IsNullOrWhiteSpace(localDeviceName) ? Environment.MachineName : localDeviceName.Trim());
        discovery.PeersChanged += (_, _) =>
        {
            var peer = discovery.GetPeersSnapshot().FirstOrDefault(p => !string.IsNullOrWhiteSpace(p.WlanIp));
            if (peer is not null)
                tcs.TrySetResult(peer.WlanIp);
        };
        try
        {
            discovery.Start();
            return await WaitWithTimeoutAsync(tcs.Task, timeout, ct).ConfigureAwait(false);
        }
        catch
        {
            return null;
        }
        finally
        {
            discovery.Stop();
        }
    }

    // ---- JSON / Wire helpers ---------------------------------------------

    private static string BuildDeviceIdJson(
        string teCmd,
        string localUuid,
        string localUdid,
        string localIp,
        int localUserId,
        int peerAccessUserSkId,
        byte[] derivedKey,
        string localAccountId)
    {
        var devIpHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(localIp)));
        var normalizedDataHex = Convert.ToHexString(SoftBusModemCrypto.EncryptRawAesGcm(derivedKey, "true"u8));
        return JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["TECmd"] = teCmd,
            ["TEData"] = localUuid,
            ["TEDeviceId"] = localUdid,
            ["DataBufSize"] = 65536,
            ["softbusVersion"] = 2,
            ["authVersion"] = 3,
            ["exchangeIdType"] = 0,
            ["AuthModule"] = 0,
            ["AUTH_START_STATE"] = 5,
            ["DevIpHash"] = devIpHash,
            ["isNormalized"] = true,
            ["dmLocalDeviceKeyId"] = LocalAccessUserSkId,
            ["dmRemoteDeviceKeyId"] = peerAccessUserSkId,
            ["normalizedData"] = normalizedDataHex,
            ["supportInfoCompress"] = "false",
            ["USERID"] = localUserId,
            ["PEER_USERID"] = 100,
            ["UDID_SHORT_HASH"] = DmHash.GetUdidHash(localUdid),
            ["accountHash"] = ComputeSha256LowerHex(localAccountId),
        }, CompactJson);
    }

    private static string BuildDeviceInfoJson(
        int code,
        string localDeviceName,
        string localUdid,
        string localUuid,
        string localNetworkId,
        string localIp,
        string localAccountId,
        int localUserId,
        string btMac,
        string p2pMac)
        => JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["CODE"] = code,
            ["BUS_MAX_VERSION"] = 2,
            ["BUS_MIN_VERSION"] = 1,
            ["AUTH_PORT"] = LocalAuthPort,
            ["SESSION_PORT"] = LocalSessionPort,
            ["PROXY_PORT"] = LocalProxyPort,
            ["DEV_IP"] = localIp,
            ["OFFLINE_CODE"] = Convert.ToBase64String(new byte[4]),
            ["DEVICE_NAME"] = localDeviceName,
            ["UNIFIED_DEVICE_NAME"] = localDeviceName,
            ["DEVICE_TYPE"] = "PAD",
            ["DEVICE_UDID"] = localUdid,
            ["UUID"] = localUuid,
            ["DEVICE_UUID"] = localUuid,
            ["NETWORK_ID"] = localNetworkId,
            ["NODE_ADDR"] = "127.0.0.1",
            ["VERSION_TYPE"] = "LITE",
            ["SW_VERSION"] = "5.1.0",
            ["MASTER_UDID"] = localUdid,
            ["MASTER_WEIGHT"] = 50,
            ["CONN_CAP"] = 303,
            ["NEW_CONN_CAP"] = 303,
            ["STATIC_NET_CAP"] = 255,
            ["AUTH_CAP"] = 0,
            ["TRANSPORT_PROTOCOL"] = 1,
            ["OS_TYPE"] = 10,
            ["OS_VERSION"] = "5.1.0",
            ["DEVICE_SECURITY_LEVEL"] = 4,
            ["REMAIN_POWER"] = 100,
            ["IS_CHARGING"] = true,
            ["IS_SCREENON"] = true,
            ["P2P_ROLE"] = 0,
            ["ACCOUNT_ID"] = 0,
            ["ACCOUNT_UID"] = localAccountId,
            ["USERID"] = localUserId,
            ["BR_MAC_ADDR"] = btMac,
            ["BT_MAC"] = btMac,
            ["P2P_MAC_ADDR"] = p2pMac,
            ["HML_MAC"] = UnknownMacAddress,
            ["WIFI_VERSION"] = 0,
            ["BLE_VERSION"] = 0,
            ["NODE_DATA_CHANGE_FLAG"] = 1,
            ["WIFI_BUFF_SIZE"] = 65536,
        }, CompactJson);

    private static bool VerifyNormalizedDataTrue(byte[] derivedKey, string replyJson)
    {
        try
        {
            var ndHex = TryGetJsonString(replyJson, "normalizedData");
            if (string.IsNullOrWhiteSpace(ndHex))
                return false;
            var plain = SoftBusModemCrypto.DecryptRawAesGcm(derivedKey, Convert.FromHexString(ndHex));
            return string.Equals(Encoding.UTF8.GetString(plain), "true", StringComparison.Ordinal);
        }
        catch
        {
            return false;
        }
    }

    private static void HandleP2pLinkReply(byte[] derivedKey, byte[] body, TaskCompletionSource<string> tcs)
    {
        try
        {
            var text = DecodeNullTrimmedUtf8(SoftBusModemCrypto.DecryptWithKeyIndex(derivedKey, body, out _));
            var res = TryGetJsonInt32(text, "KEY_RESULT") ?? -1;
            var ip = TryGetJsonString(text, "KEY_IP");
            if (res == 0 && !string.IsNullOrWhiteSpace(ip))
                tcs.TrySetResult(ip.Trim());
        }
        catch
        {
            // Ignore malformed peer frames.
        }
    }

    private static void HandleP2pGoOfferReply(byte[] derivedKey, byte[] body, TaskCompletionSource<P2pGoOffer> tcs)
    {
        try
        {
            var text = DecodeNullTrimmedUtf8(SoftBusModemCrypto.DecryptWithKeyIndex(derivedKey, body, out _));
            if (SoftBusModemFraming.TryParseP2pGoOffer(text, out var offer) && offer is not null)
                tcs.TrySetResult(offer);
        }
        catch
        {
            // Ignore malformed peer frames.
        }
    }

    private static void HandleVerifyP2pReply(byte[] derivedKey, byte[] body, TaskCompletionSource<VerifyP2pReply> tcs)
    {
        try
        {
            var text = DecodeNullTrimmedUtf8(SoftBusModemCrypto.DecryptWithKeyIndex(derivedKey, body, out _));
            tcs.TrySetResult(new VerifyP2pReply(
                TryGetJsonString(text, "P2P_IP"),
                TryGetJsonInt32(text, "P2P_PORT") ?? 0,
                TryGetJsonInt32(text, "ERR_CODE") ?? 0));
        }
        catch
        {
            // Ignore malformed peer frames.
        }
    }

    private static Task SendDmMsgAsync(NetworkStream stream, long seq, Dictionary<string, object?> body, CancellationToken ct)
    {
        var json = JsonSerializer.Serialize(body, CompactJson);
        return SendConnFrameAsync(stream, SoftBusModemFraming.ModuleAuthMsg, seq, 0, Encoding.UTF8.GetBytes(json), ct);
    }

    private static async Task SendConnFrameAsync(
        NetworkStream stream,
        int module,
        long seq,
        int flag,
        byte[] payload,
        CancellationToken ct)
    {
        var frame = SoftBusModemFraming.PackConnFrame(module, seq, flag, payload);
        await stream.WriteAsync(frame, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    private static async Task<ConnFrame?> ReadNextDmMsgAsync(NetworkStream stream, TimeSpan timeout, CancellationToken ct)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linked.CancelAfter(timeout);
        while (!linked.IsCancellationRequested)
        {
            var frame = await ReadConnFrameAsync(stream, linked.Token).ConfigureAwait(false);
            if (frame is null)
                return null;
            if (IsHeartbeat(frame.Payload))
                continue;
            return frame;
        }

        return null;
    }

    private static string DescribeStreamClose(Exception ex)
        => ex switch
        {
            EndOfStreamException => "eof",
            OperationCanceledException => "canceled",
            IOException io when io.InnerException is SocketException se => $"sock:{se.SocketErrorCode}",
            IOException => "io_err",
            _ => $"err:{ex.GetType().Name}",
        };

    private static string DescribeBrClose(Exception ex)
    {
        var name = ex.GetType().Name;
        var m = System.Text.RegularExpressions.Regex.Match(ex.Message ?? string.Empty, @"WSA=(\d+)");
        return m.Success ? $"{name},wsa={m.Groups[1].Value}" : name;
    }

    private static async Task<(ConnFrame? Frame, string? CloseReason)> ReadConnFrameDetailedAsync(
        NetworkStream stream,
        CancellationToken ct)
    {
        var header = new byte[SoftBusModemFraming.ConnHeadSize];
        try
        {
            await stream.ReadExactlyAsync(header, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            return (null, DescribeStreamClose(ex));
        }

        if (!SoftBusModemFraming.TryUnpackConnHeader(header, out var h))
            return (null, "bad_head");

        var payload = h.Len == 0 ? Array.Empty<byte>() : new byte[h.Len];
        if (h.Len > 0)
        {
            try
            {
                await stream.ReadExactlyAsync(payload, ct).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                return (null, DescribeStreamClose(ex));
            }
        }

        return (new ConnFrame(h.Module, h.Seq, h.Flag, payload), null);
    }

    private static async Task<ConnFrame?> ReadConnFrameWithTimeoutAsync(NetworkStream stream, TimeSpan timeout, CancellationToken ct)
    {
        if (timeout <= TimeSpan.Zero)
            return null;
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linked.CancelAfter(timeout);
        return await ReadConnFrameAsync(stream, linked.Token).ConfigureAwait(false);
    }

    private static async Task<ConnFrame?> ReadConnFrameAsync(NetworkStream stream, CancellationToken ct)
    {
        var header = new byte[SoftBusModemFraming.ConnHeadSize];
        try
        {
            await stream.ReadExactlyAsync(header, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is OperationCanceledException or EndOfStreamException or IOException)
        {
            return null;
        }

        if (!SoftBusModemFraming.TryUnpackConnHeader(header, out var h))
            return null;

        var payload = h.Len == 0 ? Array.Empty<byte>() : new byte[h.Len];
        if (h.Len > 0)
        {
            try
            {
                await stream.ReadExactlyAsync(payload, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or EndOfStreamException or IOException)
            {
                return null;
            }
        }

        return new ConnFrame(h.Module, h.Seq, h.Flag, payload);
    }

    private static async Task<T?> WaitWithTimeoutAsync<T>(Task<T> task, TimeSpan timeout, CancellationToken ct)
    {
        using var delayCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var delay = Task.Delay(timeout, delayCts.Token);
        var completed = await Task.WhenAny(task, delay).ConfigureAwait(false);
        if (completed == task)
        {
            delayCts.Cancel();
            return await task.ConfigureAwait(false);
        }

        ct.ThrowIfCancellationRequested();
        return default;
    }

    private static bool IsHeartbeat(byte[] payload)
    {
        try
        {
            using var doc = JsonDocument.Parse(DecodeNullTrimmedUtf8(payload));
            return doc.RootElement.TryGetProperty("session_heartbeat", out _) &&
                   !doc.RootElement.TryGetProperty("MSG_TYPE", out _);
        }
        catch
        {
            return false;
        }
    }

    private static int? TryGetMsgType(byte[] payload) => TryGetJsonInt32(DecodeNullTrimmedUtf8(payload), "MSG_TYPE");

    private static string DecodeNullTrimmedUtf8(ReadOnlySpan<byte> bytes)
    {
        var len = bytes.Length;
        while (len > 0 && bytes[len - 1] == 0)
            len--;
        return Encoding.UTF8.GetString(bytes[..len]).Replace("\0", string.Empty, StringComparison.Ordinal);
    }

    private static string? TryGetJsonString(string json, string prop)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty(prop, out var val))
            {
                if (val.ValueKind == JsonValueKind.String)
                    return val.GetString();
                if (val.ValueKind == JsonValueKind.Number)
                    return val.GetRawText();
            }
        }
        catch
        {
            // Non-JSON payload.
        }

        return null;
    }

    private static int? TryGetJsonInt32(string json, string prop)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty(prop, out var val))
            {
                if (val.ValueKind == JsonValueKind.Number && val.TryGetInt32(out var i))
                    return i;
                if (val.ValueKind == JsonValueKind.String && int.TryParse(val.GetString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var s))
                    return s;
            }
        }
        catch
        {
            // Non-JSON payload.
        }

        return null;
    }

    private static string ComputeSha256LowerHex(string text)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text))).ToLowerInvariant();

    private void SetState(string state, string transportMode, string peerP2pIp, string dnsSummary, int mtu, string message)
    {
        lock (_stateLock)
        {
            _state = state;
            _transportMode = transportMode;
            _peerP2pIp = peerP2pIp;
            _dnsSummary = dnsSummary;
            _mtu = mtu;
            _message = message;
            if (!string.Equals(state, "connected", StringComparison.Ordinal))
                _hasBaselineCounters = false;
        }
    }

    private void DisposeBindSession()
    {
        var session = _bindSession;
        _bindSession = null;
        session?.Dispose();
    }

    private void Trace(string tag)
    {
        try
        {
            _trace?.Invoke(tag);
        }
        catch
        {
            // Diagnostics must never interrupt engine flow.
        }
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
    }

    public void Dispose()
    {
        if (_disposed)
            return;
        _disposed = true;

        DisposeBindSession();
        var session = _activeSession;
        _activeSession = null;
        _routeManager.Rollback();
        if (session is not null)
        {
            try
            {
                TearDownSessionAsync(session, sendDeactivate: true).GetAwaiter().GetResult();
            }
            catch
            {
                // Best effort dispose teardown.
            }
        }

        _opLock.Dispose();
    }

    // ---- Nested transport helpers ----------------------------------------

    private sealed record ConnFrame(int Module, long Seq, int Flag, byte[] Payload);
    private sealed record VerifyP2pReply(string? P2pIp, int P2pPort, int ErrCode);
    private sealed record RouteAckResult(int Param, int Result);
    private sealed record DModemHandshakeResult(
        TdcChannel ChManual,
        TdcChannel ChSignal,
        TdcChannel ChUser,
        ModemCellularNetInfo? CellInfo,
        Action<Action?> SetRemoteStoppedCallback);

    private sealed class ActiveBindSession : IDisposable
    {
        public ActiveBindSession(
            TcpClient tcp,
            NetworkStream stream,
            string peerIp,
            int peerPort,
            string localUdid,
            string localDeviceName,
            int logicalSessionId,
            string peerNetworkId,
            string peerDeviceName)
        {
            Tcp = tcp;
            Stream = stream;
            PeerIp = peerIp;
            PeerPort = peerPort;
            LocalUdid = localUdid;
            LocalDeviceName = localDeviceName;
            LogicalSessionId = logicalSessionId;
            PeerNetworkId = peerNetworkId;
            PeerDeviceName = peerDeviceName;
        }

        public TcpClient Tcp { get; }
        public NetworkStream Stream { get; }
        public string PeerIp { get; }
        public int PeerPort { get; }
        public string LocalUdid { get; }
        public string LocalDeviceName { get; }
        public int LogicalSessionId { get; }
        public string PeerNetworkId { get; }
        public string PeerDeviceName { get; }

        public void Dispose()
        {
            try { Stream.Dispose(); } catch { }
            try { Tcp.Dispose(); } catch { }
        }
    }

    private sealed class ActiveModemSession
    {
        private readonly Action<Action?> _setCallback;
        private WlanLowLatencyGuard? _lowLatencyGuard;

        public ActiveModemSession(
            string transportMode,
            string localP2pIp,
            string localP2pMac,
            int p2pInterfaceIndex,
            string p2pInterfaceName,
            string peerP2pIp,
            ModemCellularNetInfo? cellInfo,
            ModemWifiDirectGoHost? goHost,
            ModemWifiDirectGcClient? gcClient,
            byte[] derivedKey,
            int authSeq,
            Func<long>? nextBrConnSeq,
            InboundSoftBusServer inbound,
            TcpListener authListener,
            BluetoothRfcommClient? brClient,
            TcpClient? lanTcp,
            NetworkStream? lanStream,
            TdcChannel? chManual,
            TdcChannel? chSignal,
            TdcChannel? chUser,
            CancellationTokenSource bgCts,
            List<Task> bgTasks,
            Action<Action?> setCallback)
        {
            TransportMode = transportMode;
            LocalP2pIp = localP2pIp;
            LocalP2pMac = localP2pMac;
            P2pInterfaceIndex = p2pInterfaceIndex;
            P2pInterfaceName = p2pInterfaceName;
            PeerP2pIp = peerP2pIp;
            CellInfo = cellInfo;
            GoHost = goHost;
            GcClient = gcClient;
            DerivedKey = derivedKey;
            AuthSeq = authSeq;
            NextBrConnSeq = nextBrConnSeq;
            Inbound = inbound;
            AuthListener = authListener;
            BrClient = brClient;
            LanTcp = lanTcp;
            LanStream = lanStream;
            ChManual = chManual;
            ChSignal = chSignal;
            ChUser = chUser;
            BgCts = bgCts;
            BgTasks = bgTasks;
            _setCallback = setCallback;
        }

        public string TransportMode { get; }
        public string LocalP2pIp { get; }
        public string LocalP2pMac { get; }
        public int P2pInterfaceIndex { get; }
        public string P2pInterfaceName { get; }
        public string PeerP2pIp { get; }
        public ModemCellularNetInfo? CellInfo { get; }
        public ModemWifiDirectGoHost? GoHost { get; }
        public ModemWifiDirectGcClient? GcClient { get; }
        public byte[] DerivedKey { get; }
        public int AuthSeq { get; }
        public Func<long>? NextBrConnSeq { get; }
        public InboundSoftBusServer Inbound { get; }
        public TcpListener AuthListener { get; }
        public BluetoothRfcommClient? BrClient { get; }
        public TcpClient? LanTcp { get; }
        public NetworkStream? LanStream { get; }
        public TdcChannel? ChManual { get; }
        public TdcChannel? ChSignal { get; }
        public TdcChannel? ChUser { get; }
        public CancellationTokenSource BgCts { get; }
        public List<Task> BgTasks { get; }
        public Action? OnRemoteStopped { set => _setCallback(value); }
        public void SetRemoteStoppedCallback(Action? callback) => _setCallback(callback);

        public void AttachLowLatencyGuard(WlanLowLatencyGuard? guard)
        {
            var previous = Interlocked.Exchange(ref _lowLatencyGuard, guard);
            previous?.Dispose();
        }

        public void ReleaseLowLatencyGuard()
        {
            var guard = Interlocked.Exchange(ref _lowLatencyGuard, null);
            guard?.Dispose();
        }
    }

    private sealed class TdcChannel : IDisposable
    {
        private readonly TcpClient _tcp;
        private readonly NetworkStream _stream;
        private readonly byte[] _channelKey;
        private readonly string _channelName;
        private readonly Action<string>? _trace;
        private int _txSeq;

        public bool IsOpen { get; private set; }
        public string? LastReadCloseReason { get; private set; }

        private TdcChannel(TcpClient tcp, NetworkStream stream, byte[] channelKey, string channelName, Action<string>? trace)
        {
            _tcp = tcp;
            _stream = stream;
            _channelKey = channelKey;
            _channelName = channelName;
            _trace = trace;
            IsOpen = true;
        }

        public static async Task<TdcChannel?> OpenAsync(
            byte[] lnnSessionKey,
            int authSeq,
            string localUuid,
            string sessionName,
            string channelName,
            string targetIp,
            int targetPort,
            int routeType,
            uint openFlags,
            IPAddress? localBindIp,
            Action<string>? trace,
            CancellationToken ct)
        {
            TcpClient? tcp = null;
            var stage = "bind";
            try
            {
                tcp = localBindIp is null ? new TcpClient() : new TcpClient(new IPEndPoint(localBindIp, 0));
                stage = "connect";
                using (var cCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                {
                    cCts.CancelAfter(TimeSpan.FromSeconds(5));
                    await tcp.ConnectAsync(targetIp, targetPort, cCts.Token).ConfigureAwait(false);
                }

                try
                {
                    tcp.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
                    tcp.Client.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveTime, 20);
                    tcp.Client.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveInterval, 5);
                    tcp.Client.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveRetryCount, 4);
                }
                catch (SocketException)
                {
                    // Best-effort keepalive configuration.
                }

                stage = "write";
                var stream = tcp.GetStream();
                var channelKey = RandomNumberGenerator.GetBytes(32);
                var reqJson = SoftBusModemFraming.BuildTdcOpenChannelJson(sessionName, localUuid, channelKey, routeType);
                var encReq = SoftBusModemCrypto.EncryptWithKeyIndex(lnnSessionKey, authSeq, Encoding.UTF8.GetBytes(reqJson));
                var pkt = SoftBusModemFraming.PackConnFrame(SoftBusModemFraming.ModuleSession, 2L, unchecked((int)openFlags), encReq);
                await stream.WriteAsync(pkt, ct).ConfigureAwait(false);
                await stream.FlushAsync(ct).ConfigureAwait(false);

                stage = "read_head";
                using var rCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                rCts.CancelAfter(TimeSpan.FromSeconds(8));
                var head = new byte[SoftBusModemFraming.ConnHeadSize];
                await stream.ReadExactlyAsync(head, rCts.Token).ConfigureAwait(false);
                if (!SoftBusModemFraming.TryUnpackConnHeader(head, out var h))
                {
                    trace?.Invoke("modem_tdc_fail:bad_header");
                    tcp.Dispose();
                    return null;
                }

                stage = "read_body";
                var encRsp = new byte[h.Len];
                await stream.ReadExactlyAsync(encRsp, rCts.Token).ConfigureAwait(false);
                var plainRsp = SoftBusModemCrypto.DecryptWithKeyIndex(lnnSessionKey, encRsp, out _);
                var rspText = DecodeNullTrimmedUtf8(plainRsp);
                var errCode = TryGetJsonInt32(rspText, "ERR_CODE");
                if (errCode.HasValue && errCode.Value != 0)
                {
                    trace?.Invoke($"modem_tdc_fail:err={errCode.Value}");
                    tcp.Dispose();
                    return null;
                }

                return new TdcChannel(tcp, stream, channelKey, channelName, trace);
            }
            catch (Exception ex)
            {
                trace?.Invoke($"modem_tdc_fail:{stage}:{ex.GetType().Name}");
                tcp?.Dispose();
                return null;
            }
        }

        public async Task SendBytesAsync(byte[] plainPayload, CancellationToken ct)
        {
            var seq = Interlocked.Increment(ref _txSeq);
            var iv = new byte[SoftBusModemCrypto.IvLength];
            RandomNumberGenerator.Fill(iv);
            BinaryPrimitives.WriteInt32LittleEndian(iv.AsSpan(0, 4), seq);

            var enc = new byte[SoftBusModemCrypto.IvLength + plainPayload.Length + SoftBusModemCrypto.TagLength];
            iv.CopyTo(enc.AsSpan(0, SoftBusModemCrypto.IvLength));
            using (var gcm = new AesGcm(_channelKey, SoftBusModemCrypto.TagLength))
            {
                gcm.Encrypt(
                    iv,
                    plainPayload,
                    enc.AsSpan(SoftBusModemCrypto.IvLength, plainPayload.Length),
                    enc.AsSpan(SoftBusModemCrypto.IvLength + plainPayload.Length, SoftBusModemCrypto.TagLength));
            }

            var pkt = new byte[SoftBusModemFraming.TdcDataHeadSize + enc.Length];
            BinaryPrimitives.WriteUInt32LittleEndian(pkt.AsSpan(0, 4), SoftBusModemFraming.Magic);
            BinaryPrimitives.WriteInt32LittleEndian(pkt.AsSpan(4, 4), seq);
            BinaryPrimitives.WriteUInt32LittleEndian(pkt.AsSpan(8, 4), SoftBusModemFraming.FlagBytes);
            BinaryPrimitives.WriteUInt32LittleEndian(pkt.AsSpan(12, 4), (uint)enc.Length);
            enc.CopyTo(pkt.AsSpan(SoftBusModemFraming.TdcDataHeadSize));

            await _stream.WriteAsync(pkt, ct).ConfigureAwait(false);
            await _stream.FlushAsync(ct).ConfigureAwait(false);
        }

        public async Task<byte[]?> ReadBytesAsync(CancellationToken ct)
        {
            var head = new byte[SoftBusModemFraming.TdcDataHeadSize];
            try
            {
                while (true)
                {
                    await _stream.ReadExactlyAsync(head, ct).ConfigureAwait(false);
                    var magic = BinaryPrimitives.ReadUInt32LittleEndian(head.AsSpan(0, 4));
                    var flags = BinaryPrimitives.ReadUInt32LittleEndian(head.AsSpan(8, 4));
                    var dataLen = BinaryPrimitives.ReadUInt32LittleEndian(head.AsSpan(12, 4));
                    if (magic != SoftBusModemFraming.Magic || dataLen > SoftBusModemFraming.MaxPacketSize)
                    {
                        LastReadCloseReason = $"bad_head:magic=0x{magic:X8},flag={flags},len={dataLen}";
                        IsOpen = false;
                        return null;
                    }

                    byte[] enc = dataLen == 0 ? Array.Empty<byte>() : new byte[dataLen];
                    if (dataLen > 0)
                        await _stream.ReadExactlyAsync(enc, ct).ConfigureAwait(false);

                    var minCipherLen = SoftBusModemCrypto.IvLength + SoftBusModemCrypto.TagLength;
                    if (dataLen == 0 || dataLen < minCipherLen || (flags != SoftBusModemFraming.FlagBytes && flags != 2))
                    {
                        _trace?.Invoke($"modem_tdc_ctrl_skip:{_channelName}:flag={flags},len={dataLen}");
                        continue;
                    }

                    return SoftBusModemCrypto.DecryptRawAesGcm(_channelKey, enc);
                }
            }
            catch (EndOfStreamException)
            {
                LastReadCloseReason = "eof";
                IsOpen = false;
                return null;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                LastReadCloseReason = "canceled";
                IsOpen = false;
                return null;
            }
            catch (IOException ioEx)
            {
                LastReadCloseReason = ioEx.InnerException is SocketException se
                    ? $"sock:{se.SocketErrorCode}"
                    : "io_err";
                IsOpen = false;
                return null;
            }
            catch (Exception ex)
            {
                LastReadCloseReason = $"err:{ex.GetType().Name}";
                IsOpen = false;
                return null;
            }
        }

        public void Dispose()
        {
            IsOpen = false;
            try { _stream.Dispose(); } catch { }
            try { _tcp.Dispose(); } catch { }
        }
    }

    private sealed class InboundSoftBusServer : IDisposable
    {
        private static readonly int[] Ports = [LocalAuthPort, LocalSessionPort, LocalProxyPort];
        private readonly string _localUuid;
        private readonly Action<string> _trace;
        private readonly CancellationTokenSource _cts = new();
        private readonly List<TcpListener> _listeners = [];
        private readonly List<Task> _tasks = [];
        private int _authSeq;
        private byte[]? _lnnKey;
        private int _acceptLogged;
        private int _rxLogged;

        public InboundSoftBusServer(string localUuid, Action<string> trace)
        {
            _localUuid = localUuid;
            _trace = trace;
        }

        public void Start()
        {
            foreach (var port in Ports)
            {
                try
                {
                    var listener = new TcpListener(IPAddress.Any, port);
                    listener.Start();
                    _listeners.Add(listener);
                    _tasks.Add(AcceptLoopAsync(listener, port, _cts.Token));
                }
                catch (Exception ex)
                {
                    _trace($"modem_inbound_skip:{port}:{ex.GetType().Name}");
                }
            }
        }

        public void AttachAuth(int authSeq, byte[] lnnKey)
        {
            _authSeq = authSeq;
            Volatile.Write(ref _lnnKey, lnnKey);
        }

        private async Task AcceptLoopAsync(TcpListener listener, int port, CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                }
                catch
                {
                    break;
                }

                if (Interlocked.Increment(ref _acceptLogged) <= 30)
                    _trace($"modem_inbound_accept:port={port}");
                _tasks.Add(HandleClientAsync(client, port, ct));
            }
        }

        private async Task HandleClientAsync(TcpClient client, int port, CancellationToken ct)
        {
            using (client)
            using (var stream = client.GetStream())
            {
                var head = new byte[SoftBusModemFraming.ConnHeadSize];
                while (!ct.IsCancellationRequested)
                {
                    try
                    {
                        await stream.ReadExactlyAsync(head, ct).ConfigureAwait(false);
                    }
                    catch (Exception ex)
                    {
                        if (!ct.IsCancellationRequested)
                            _trace($"modem_inbound_closed:port={port}:{DescribeStreamClose(ex)}");
                        return;
                    }

                    if (!SoftBusModemFraming.TryUnpackConnHeader(head, out var h))
                    {
                        if (Interlocked.Increment(ref _rxLogged) <= 50)
                            _trace($"modem_inbound_bad_head:port={port}");
                        continue;
                    }

                    if (Interlocked.Increment(ref _rxLogged) <= 50)
                        _trace($"modem_inbound_rx:port={port},mod={h.Module},flag={h.Flag},len={h.Len}");

                    var payload = h.Len == 0 ? Array.Empty<byte>() : new byte[h.Len];
                    if (h.Len > 0)
                    {
                        try
                        {
                            await stream.ReadExactlyAsync(payload, ct).ConfigureAwait(false);
                        }
                        catch (Exception ex)
                        {
                            if (!ct.IsCancellationRequested)
                                _trace($"modem_inbound_closed:port={port}:{DescribeStreamClose(ex)}");
                            return;
                        }
                    }

                    var key = Volatile.Read(ref _lnnKey);
                    if (port != LocalSessionPort || h.Module != SoftBusModemFraming.ModuleSession || key is null || payload.Length < 32)
                        continue;

                    try
                    {
                        var plain = SoftBusModemCrypto.DecryptWithKeyIndex(key, payload, out _);
                        var text = DecodeNullTrimmedUtf8(plain);
                        if (TryGetJsonInt32(text, "CODE") != SoftBusModemFraming.CodeOpenChannel)
                            continue;

                        var rspJson = JsonSerializer.Serialize(new Dictionary<string, object?>
                        {
                            ["CODE"] = 1,
                            ["API_VERSION"] = 2,
                            ["DEVICE_ID"] = _localUuid,
                            ["UID"] = 0,
                            ["PID"] = 1000,
                            ["TRANS_CAPABILITY"] = 0,
                            ["MTU_SIZE"] = 65536,
                            ["FIRST_DATA_SIZE"] = 0,
                            ["PKG_NAME"] = string.Empty,
                            ["AUTH_STATE"] = string.Empty,
                            ["MY_HANDLE_ID"] = 0,
                            ["PEER_HANDLE_ID"] = -1,
                        }, CompactJson);
                        var encRsp = SoftBusModemCrypto.EncryptWithKeyIndex(key, _authSeq, Encoding.UTF8.GetBytes(rspJson));
                        var replyFlag = unchecked((int)(((uint)h.Flag) | SoftBusModemFraming.FlagReply));
                        var pkt = SoftBusModemFraming.PackConnFrame(SoftBusModemFraming.ModuleSession, h.Seq, replyFlag, encRsp);
                        await stream.WriteAsync(pkt, ct).ConfigureAwait(false);
                        await stream.FlushAsync(ct).ConfigureAwait(false);
                    }
                    catch
                    {
                        // Ignore malformed inbound open requests.
                    }
                }
            }
        }

        public void Dispose()
        {
            _cts.Cancel();
            foreach (var listener in _listeners)
            {
                try { listener.Stop(); } catch { }
            }

            try { Task.WhenAll(_tasks).Wait(500); } catch { }
            _cts.Dispose();
        }
    }
}
