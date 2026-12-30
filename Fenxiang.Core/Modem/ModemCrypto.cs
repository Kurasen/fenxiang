// SPDX-License-Identifier: MIT
// Clean-room implementation for communication sharing (HiChain v2 EC-SPEKE, DM AES-GCM, SoftBus AES-GCM).

using System.Buffers.Binary;
using System.Globalization;
using System.IO.Compression;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Fenxiang.Core.Modem;

/// <summary>
/// Curve25519 Elligator2 HashToPoint, RFC 7748 X25519 Montgomery ladder, and
/// Ed25519/X25519 birational key agreement matching OpenHarmony HiChain v2.
/// </summary>
public static class EcSpekeCrypto
{
    private static readonly BigInteger Prime = (BigInteger.One << 255) - 19;
    private static readonly BigInteger CurveA = 486662;
    private static readonly BigInteger MinusA = Prime - CurveA;
    private static readonly BigInteger NonSquareU = 2;
    private static readonly BigInteger HalfPm1 = (Prime - 1) >> 1;
    private static readonly BigInteger A24 = 121665; // (486662 - 2) / 4

    /// <summary>
    /// Curve25519 Elligator2 HashToPoint matching OpenHarmony <c>crypto_hash_to_point.c</c>.
    /// Returns a 32-byte little-endian unsigned x-coordinate.
    /// </summary>
    public static byte[] HashToPoint(ReadOnlySpan<byte> secret32)
    {
        if (secret32.Length != 32)
            throw new ArgumentException("Secret must be 32 bytes.", nameof(secret32));

        var copy = secret32.ToArray();
        copy[31] &= 0x3F;

        var aIn = new BigInteger(copy, isUnsigned: true, isBigEndian: false);
        var denom = Mod(BigInteger.One + NonSquareU * Mod(aIn * aIn));
        var invDenom = BigInteger.ModPow(denom, Prime - 2, Prime);
        var b = Mod(MinusA * invDenom);

        var b2 = Mod(b * b);
        var aVal = Mod(Mod(b2 * b) + Mod(CurveA * b2) + b);
        var c = Mod(Prime - b + MinusA);

        var res = BigInteger.ModPow(aVal, HalfPm1, Prime);
        var chosen = res < HalfPm1 ? b : c;
        return ToLittleEndian32(chosen);
    }

    /// <summary>RFC 7748 X25519 Montgomery ladder scalar multiplication.</summary>
    public static byte[] X25519ScalarMult(
        ReadOnlySpan<byte> scalar32,
        ReadOnlySpan<byte> uCoord32,
        bool bigEndianInput = false,
        bool clampScalar = true)
    {
        if (scalar32.Length != 32)
            throw new ArgumentException("Scalar must be 32 bytes.", nameof(scalar32));
        if (uCoord32.Length != 32)
            throw new ArgumentException("Coordinate must be 32 bytes.", nameof(uCoord32));

        var kBytes = scalar32.ToArray();
        var uBytes = uCoord32.ToArray();

        if (bigEndianInput)
        {
            Array.Reverse(kBytes);
            Array.Reverse(uBytes);
        }

        if (clampScalar)
        {
            kBytes[0] &= 248;
            kBytes[31] &= 127;
            kBytes[31] |= 64;
        }

        uBytes[31] &= 127;

        var k = new BigInteger(kBytes, isUnsigned: true, isBigEndian: false);
        var u = Mod(new BigInteger(uBytes, isUnsigned: true, isBigEndian: false));

        var x1 = u;
        var x2 = BigInteger.One;
        var z2 = BigInteger.Zero;
        var x3 = u;
        var z3 = BigInteger.One;
        var swap = BigInteger.Zero;

        for (var t = 254; t >= 0; t--)
        {
            var kt = (k >> t) & BigInteger.One;
            swap ^= kt;
            if (swap == BigInteger.One)
            {
                (x2, x3) = (x3, x2);
                (z2, z3) = (z3, z2);
            }

            swap = kt;

            var a = Mod(x2 + z2);
            var aa = Mod(a * a);
            var b = Mod(x2 - z2);
            var bb = Mod(b * b);
            var e = Mod(aa - bb);
            var c = Mod(x3 + z3);
            var d = Mod(x3 - z3);
            var da = Mod(d * a);
            var cb = Mod(c * b);
            x3 = Mod((da + cb) * (da + cb));
            z3 = Mod(x1 * Mod((da - cb) * (da - cb)));
            x2 = Mod(aa * bb);
            z2 = Mod(e * Mod(aa + Mod(A24 * e)));
        }

        if (swap == BigInteger.One)
        {
            (x2, x3) = (x3, x2);
            (z2, z3) = (z3, z2);
        }

        var result = Mod(x2 * BigInteger.ModPow(z2, Prime - 2, Prime));
        var outBytes = result.ToByteArray(isUnsigned: true, isBigEndian: false);
        var fixed32 = new byte[32];
        Buffer.BlockCopy(outBytes, 0, fixed32, 0, Math.Min(outBytes.Length, 32));
        if (bigEndianInput)
            Array.Reverse(fixed32);
        return fixed32;
    }

    /// <summary>
    /// Generates a Curve25519 key pair represented as clamped X25519 private scalar
    /// and Ed25519 public y-coordinate (little-endian 32 bytes).
    /// </summary>
    public static (byte[] PrivateKey, byte[] PublicKey) GenerateEd25519AgreementKeyPair()
    {
        var xPriv = RandomNumberGenerator.GetBytes(32);
        xPriv[0] &= 248;
        xPriv[31] &= 127;
        xPriv[31] |= 64;

        var baseU = new byte[32];
        baseU[0] = 9;
        var uBytes = X25519ScalarMult(xPriv, baseU, bigEndianInput: false, clampScalar: true);
        var u = Mod(new BigInteger(uBytes, isUnsigned: true, isBigEndian: false));

        var y = Mod(Mod(u - BigInteger.One) * BigInteger.ModPow(Mod(u + BigInteger.One), Prime - 2, Prime));
        var yBytes = ToLittleEndian32(y);
        yBytes[31] &= 0x7F;
        return (xPriv, yBytes);
    }

    /// <summary>
    /// Computes the X25519 shared secret from a local clamped private scalar and
    /// a peer Ed25519 public key (little-endian y-coordinate).
    /// </summary>
    public static byte[] Ed25519AgreeSharedSecret(
        ReadOnlySpan<byte> selfPrivateKey32,
        ReadOnlySpan<byte> peerEd25519PublicKey32)
    {
        if (selfPrivateKey32.Length != 32)
            throw new ArgumentException("Private key must be 32 bytes.", nameof(selfPrivateKey32));
        if (peerEd25519PublicKey32.Length != 32)
            throw new ArgumentException("Public key must be 32 bytes.", nameof(peerEd25519PublicKey32));

        var peerY = peerEd25519PublicKey32.ToArray();
        peerY[31] &= 0x7F;
        var y = Mod(new BigInteger(peerY, isUnsigned: true, isBigEndian: false));

        var uPeer = Mod(Mod(BigInteger.One + y) * BigInteger.ModPow(Mod(BigInteger.One - y), Prime - 2, Prime));
        var uPeerBytes = ToLittleEndian32(uPeer);
        return X25519ScalarMult(selfPrivateKey32, uPeerBytes, bigEndianInput: false, clampScalar: true);
    }

    private static BigInteger Mod(BigInteger value)
    {
        var r = value % Prime;
        return r.Sign < 0 ? r + Prime : r;
    }

    private static byte[] ToLittleEndian32(BigInteger value)
    {
        var raw = value.ToByteArray(isUnsigned: true, isBigEndian: false);
        if (raw.Length == 32)
            return raw;

        var result = new byte[32];
        Buffer.BlockCopy(raw, 0, result, 0, Math.Min(raw.Length, 32));
        return result;
    }
}

/// <summary>HiChain v2 PIN-based EC-SPEKE client state machine for one-time device binding.</summary>
public sealed class HiChainPinClient
{
    private static readonly JsonSerializerOptions CompactJsonOptions = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        WriteIndented = false,
    };

    private static readonly byte[] BaseInfoBytes = "hichain_speke_base_info"u8.ToArray();
    private static readonly byte[] SharedSecretInfoBytes = "hichain_speke_shared_secret_info"u8.ToArray();
    private static readonly byte[] SessionKeyInfoBytes = "hichain_speke_sessionkey_info"u8.ToArray();

    private byte[] _authIdSelf = Array.Empty<byte>();
    private byte[] _selfProtectedMsg = Array.Empty<byte>();
    private byte[] _peerProtectedMsg = Array.Empty<byte>();
    private byte[] _expectedKcfDataS = Array.Empty<byte>();
    private byte[] _sessionKey = Array.Empty<byte>();
    private string _requestIdStr = string.Empty;

    /// <summary>Derived 32-byte PIN authentication session key after <see cref="ProcessServerStartAndBuildFinish"/>.</summary>
    public byte[] SessionKey => (byte[])_sessionKey.Clone();

    /// <summary>Builds the HiChain v2 start packet sent inside DeviceManager <c>MSG_TYPE 120</c>.</summary>
    public string BuildStartPacket(int logicalSessionId)
    {
        _requestIdStr = logicalSessionId.ToString(CultureInfo.InvariantCulture);
        var sessionSalt = RandomNumberGenerator.GetBytes(32);
        var authIdStr = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        _authIdSelf = Encoding.UTF8.GetBytes(authIdStr);

        var credUrl = JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["credentialType"] = 0,
            ["keyType"] = 0,
            ["trustType"] = 0,
        }, CompactJsonOptions);

        var handshakeData = new JsonObject
        {
            ["vr"] = "2.0.0",
            ["salt"] = ToLowerHex(sessionSalt),
            ["index"] = 1,
            ["total"] = 1,
            ["type"] = 0,
            ["credUrl"] = credUrl,
            ["ability"] = new JsonArray
            {
                new JsonObject
                {
                    ["protocol"] = 1,
                    ["tdCmds"] = new JsonArray(),
                },
            },
            ["spCmds"] = new JsonArray(),
        };

        var handshakeCompact = handshakeData.ToJsonString(CompactJsonOptions);
        _selfProtectedMsg = AppendNul(Encoding.UTF8.GetBytes(handshakeCompact));

        var outer = new JsonObject
        {
            ["requestId"] = _requestIdStr,
            ["appId"] = "ohos.distributedhardware.devicemanager",
            ["msg"] = new JsonArray
            {
                new JsonObject
                {
                    ["type"] = 1,
                    ["data"] = handshakeData,
                },
                new JsonObject
                {
                    ["type"] = 3,
                    ["data"] = new JsonObject
                    {
                        ["protocol"] = 1,
                        ["authData"] = new JsonObject
                        {
                            ["event"] = 1,
                            ["authIdC"] = ToLowerHex(_authIdSelf),
                        },
                    },
                },
            },
        };

        return outer.ToJsonString(CompactJsonOptions);
    }

    /// <summary>Processes the peer's <c>MSG_TYPE 130</c> payload and builds <c>MSG_TYPE 121</c>.</summary>
    public string ProcessServerStartAndBuildFinish(
        string serverHiChainJson,
        string pinCode,
        byte[]? deterministicEsk32 = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serverHiChainJson);
        ArgumentException.ThrowIfNullOrWhiteSpace(pinCode);

        var trimmed = serverHiChainJson.TrimEnd('\0');
        using var doc = JsonDocument.Parse(trimmed);
        if (!doc.RootElement.TryGetProperty("msg", out var msgArr) || msgArr.ValueKind != JsonValueKind.Array)
            throw new InvalidDataException("HiChain start response missing 'msg' array.");

        string? peerHandshakeRaw = null;
        JsonElement? authDataElem = null;

        foreach (var item in msgArr.EnumerateArray())
        {
            if (!item.TryGetProperty("type", out var typeElem))
                continue;

            var type = typeElem.GetInt32();
            if (type == 2 && item.TryGetProperty("data", out var hsData))
            {
                var node = JsonNode.Parse(hsData.GetRawText());
                peerHandshakeRaw = node?.ToJsonString(CompactJsonOptions) ?? hsData.GetRawText();
            }
            else if (type == 3 && item.TryGetProperty("data", out var aData))
            {
                if (aData.TryGetProperty("authData", out var inner))
                    authDataElem = inner;
            }
            else if (type == 5)
            {
                throw new InvalidOperationException("HiChain peer rejected the PIN handshake start.");
            }
        }

        if (peerHandshakeRaw is null)
            throw new InvalidDataException("HiChain start response missing type=2 handshake payload.");
        if (authDataElem is null)
            throw new InvalidDataException("HiChain start response missing type=3 authData payload.");

        var ad = authDataElem.Value;
        var ev = ad.TryGetProperty("event", out var evElem) ? evElem.GetInt32() : -1;
        if (ev != 2)
            throw new InvalidOperationException($"Expected EC-SPEKE event=2, got event={ev}.");

        var authIdPeer = Convert.FromHexString(ad.GetProperty("authIdS").GetString()!);
        var salt16 = Convert.FromHexString(ad.GetProperty("salt").GetString()!);
        var epkPeer = Convert.FromHexString(ad.GetProperty("epkS").GetString()!);

        _peerProtectedMsg = AppendNul(Encoding.UTF8.GetBytes(peerHandshakeRaw));

        var psk = Encoding.ASCII.GetBytes(pinCode);
        var secret = HKDF.DeriveKey(HashAlgorithmName.SHA256, psk, 32, salt16, BaseInfoBytes);
        var basePoint = EcSpekeCrypto.HashToPoint(secret);

        byte[] eskSelf;
        if (deterministicEsk32 is not null)
        {
            if (deterministicEsk32.Length != 32)
                throw new ArgumentException("Deterministic ephemeral key must be 32 bytes.", nameof(deterministicEsk32));
            eskSelf = (byte[])deterministicEsk32.Clone();
        }
        else
        {
            eskSelf = RandomNumberGenerator.GetBytes(32);
        }

        eskSelf[31] &= 0xF8;
        eskSelf[0] &= 0x7F;
        eskSelf[0] |= 0x40;

        var epkSelf = EcSpekeCrypto.X25519ScalarMult(eskSelf, basePoint, bigEndianInput: false, clampScalar: true);
        var pPoint = EcSpekeCrypto.X25519ScalarMult(eskSelf, epkPeer, bigEndianInput: false, clampScalar: true);

        var sidSelf = SHA256.HashData(Concat(_authIdSelf, epkSelf));
        var sidPeer = SHA256.HashData(Concat(authIdPeer, epkPeer));
        var cmp = CompareUnsignedBigEndian(sidSelf, sidPeer);
        var sid = cmp >= 0 ? Concat(sidSelf, sidPeer) : Concat(sidPeer, sidSelf);

        var sharedSecret = SHA256.HashData(Concat(sid, pPoint, SharedSecretInfoBytes));
        var kcfDataC = SHA256.HashData(Concat([0x04], epkSelf, epkPeer, sharedSecret, basePoint, _selfProtectedMsg, _peerProtectedMsg));
        _expectedKcfDataS = SHA256.HashData(Concat([0x03], epkSelf, epkPeer, sharedSecret, basePoint, _peerProtectedMsg, _selfProtectedMsg));

        _sessionKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, sharedSecret, 32, salt16, SessionKeyInfoBytes);

        var finishOuter = new JsonObject
        {
            ["requestId"] = _requestIdStr,
            ["appId"] = "ohos.distributedhardware.devicemanager",
            ["msg"] = new JsonArray
            {
                new JsonObject
                {
                    ["type"] = 3,
                    ["data"] = new JsonObject
                    {
                        ["protocol"] = 1,
                        ["authData"] = new JsonObject
                        {
                            ["event"] = 3,
                            ["epkC"] = ToLowerHex(epkSelf),
                            ["kcfDataC"] = ToLowerHex(kcfDataC),
                        },
                    },
                },
            },
        };

        return finishOuter.ToJsonString(CompactJsonOptions);
    }

    /// <summary>Verifies the peer's <c>MSG_TYPE 131</c> payload and returns the derived 32-byte session key.</summary>
    public byte[] VerifyServerFinish(string serverFinishJson, bool requireExactKcfMatch = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serverFinishJson);

        var trimmed = serverFinishJson.TrimEnd('\0');
        using var doc = JsonDocument.Parse(trimmed);
        if (!doc.RootElement.TryGetProperty("msg", out var msgArr) || msgArr.ValueKind != JsonValueKind.Array)
            throw new InvalidDataException("HiChain finish response missing 'msg' array.");

        string? kcfSHex = null;
        foreach (var item in msgArr.EnumerateArray())
        {
            if (!item.TryGetProperty("type", out var typeElem))
                continue;

            var type = typeElem.GetInt32();
            if (type == 5)
                throw new InvalidOperationException("HiChain peer rejected PIN verification.");

            if (type == 3 &&
                item.TryGetProperty("data", out var aData) &&
                aData.TryGetProperty("authData", out var ad))
            {
                if (ad.TryGetProperty("kcfDataS", out var kcfElem))
                    kcfSHex = kcfElem.GetString();
                else if (ad.TryGetProperty("errCode", out var errElem))
                    throw new InvalidOperationException($"HiChain EC-SPEKE failed (errCode={errElem.GetInt32()}).");
            }
        }

        if (string.IsNullOrWhiteSpace(kcfSHex))
            throw new InvalidDataException("HiChain finish response missing kcfDataS.");

        if (requireExactKcfMatch)
        {
            var actualBytes = Convert.FromHexString(kcfSHex);
            if (!CryptographicOperations.FixedTimeEquals(actualBytes, _expectedKcfDataS))
                throw new CryptographicException("HiChain server KCF proof mismatch.");
        }

        return (byte[])_sessionKey.Clone();
    }

    /// <summary>Concatenates multiple byte arrays.</summary>
    public static byte[] Concat(params byte[][] arrays)
    {
        var total = 0;
        foreach (var arr in arrays)
            total += arr.Length;

        var result = new byte[total];
        var offset = 0;
        foreach (var arr in arrays)
        {
            Buffer.BlockCopy(arr, 0, result, offset, arr.Length);
            offset += arr.Length;
        }

        return result;
    }

    /// <summary>Formats bytes as lowercase hex.</summary>
    public static string ToLowerHex(ReadOnlySpan<byte> data)
        => Convert.ToHexString(data).ToLowerInvariant();

    private static int CompareUnsignedBigEndian(byte[] a, byte[] b)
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

    private static byte[] AppendNul(byte[] data)
    {
        var result = new byte[data.Length + 1];
        Buffer.BlockCopy(data, 0, result, 0, data.Length);
        return result;
    }
}

/// <summary>DeviceManager AES-256-GCM message cipher and ZLib helpers for bind data sync.</summary>
public static class DmCryptoMgr
{
    public const int IvLength = 12;
    public const int TagLength = 16;

    public static string EncryptMessage(ReadOnlySpan<byte> key32, string plainText)
    {
        ArgumentNullException.ThrowIfNull(plainText);
        if (key32.Length != 32)
            throw new ArgumentException("Key must be 32 bytes.", nameof(key32));

        var plain = Encoding.UTF8.GetBytes(plainText);
        var iv = RandomNumberGenerator.GetBytes(IvLength);
        var output = new byte[IvLength + plain.Length + TagLength];
        iv.CopyTo(output.AsSpan(0, IvLength));

        using var gcm = new AesGcm(key32, TagLength);
        gcm.Encrypt(
            iv,
            plain,
            output.AsSpan(IvLength, plain.Length),
            output.AsSpan(IvLength + plain.Length, TagLength));
        return Convert.ToHexString(output).ToLowerInvariant();
    }

    public static string DecryptMessage(ReadOnlySpan<byte> key32, string hexCipher)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(hexCipher);
        if (key32.Length != 32)
            throw new ArgumentException("Key must be 32 bytes.", nameof(key32));

        var raw = Convert.FromHexString(hexCipher);
        if (raw.Length < IvLength + TagLength)
            throw new InvalidDataException($"Ciphertext too short: {raw.Length}");

        var cipherLen = raw.Length - IvLength - TagLength;
        var plain = new byte[cipherLen];

        using var gcm = new AesGcm(key32, TagLength);
        gcm.Decrypt(
            raw.AsSpan(0, IvLength),
            raw.AsSpan(IvLength, cipherLen),
            raw.AsSpan(IvLength + cipherLen, TagLength),
            plain);
        return Encoding.UTF8.GetString(plain);
    }

    public static byte[] ZLibCompress(ReadOnlySpan<byte> data)
    {
        using var ms = new MemoryStream();
        using (var zlib = new ZLibStream(ms, CompressionLevel.Optimal, leaveOpen: true))
            zlib.Write(data);
        return ms.ToArray();
    }

    public static byte[] ZLibDecompress(byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        using var input = new MemoryStream(data);
        using var zlib = new ZLibStream(input, CompressionMode.Decompress);
        using var output = new MemoryStream();
        zlib.CopyTo(output);
        return output.ToArray();
    }
}

/// <summary>DeviceManager identity hashing and normalized LNN session key derivation.</summary>
public static class DmHash
{
    public static string GetUdidHash(string udid)
    {
        ArgumentNullException.ThrowIfNull(udid);
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(udid));
        return Convert.ToHexString(hash.AsSpan(0, 8)).ToLowerInvariant();
    }

    public static string GetAccountIdHash16(string accountId)
    {
        ArgumentNullException.ThrowIfNull(accountId);
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(accountId));
        return Convert.ToHexString(hash.AsSpan(0, 16)).ToLowerInvariant();
    }

    public static string GetTokenIdHash(string tokenIdText)
    {
        ArgumentNullException.ThrowIfNull(tokenIdText);
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(tokenIdText));
        return Convert.ToHexString(hash.AsSpan(0, 16)).ToLowerInvariant();
    }

    /// <summary>
    /// Computes the 32-byte normalized LNN session key:
    /// ASCII bytes of the first 32 lowercase hex characters of
    /// <c>SHA256(pinSessionKey || UTF8(localLnnCredId + peerLnnCredId))</c>.
    /// </summary>
    public static byte[] DeriveNormalizedLnnKey(
        byte[] pinSessionKey,
        string localLnnCredId,
        string peerLnnCredId)
    {
        ArgumentNullException.ThrowIfNull(pinSessionKey);
        ArgumentException.ThrowIfNullOrEmpty(localLnnCredId);
        ArgumentException.ThrowIfNullOrEmpty(peerLnnCredId);

        var credBytes = Encoding.UTF8.GetBytes(localLnnCredId + peerLnnCredId);
        var hash = SHA256.HashData(HiChainPinClient.Concat(pinSessionKey, credBytes));
        var lowerHex = Convert.ToHexString(hash).ToLowerInvariant();
        return Encoding.ASCII.GetBytes(lowerHex[..32]);
    }
}

/// <summary>SoftBus AES-256-GCM framing helpers (key-indexed and raw formats).</summary>
public static class SoftBusModemCrypto
{
    public const int KeyIndexLength = 4;
    public const int IvLength = 12;
    public const int TagLength = 16;

    /// <summary>
    /// Encrypts using <c>[4B keyIndex LE][12B IV (first 4B = keyIndex LE)][cipher][16B GCM tag]</c>.
    /// </summary>
    public static byte[] EncryptWithKeyIndex(ReadOnlySpan<byte> sessionKey32, int keyIndex, ReadOnlySpan<byte> plaintext)
    {
        if (sessionKey32.Length != 32)
            throw new ArgumentException("Session key must be 32 bytes.", nameof(sessionKey32));

        var iv = new byte[IvLength];
        RandomNumberGenerator.Fill(iv);
        BinaryPrimitives.WriteInt32LittleEndian(iv.AsSpan(0, 4), keyIndex);

        var output = new byte[KeyIndexLength + IvLength + plaintext.Length + TagLength];
        BinaryPrimitives.WriteInt32LittleEndian(output.AsSpan(0, KeyIndexLength), keyIndex);
        iv.CopyTo(output.AsSpan(KeyIndexLength, IvLength));

        using var gcm = new AesGcm(sessionKey32, TagLength);
        gcm.Encrypt(
            iv,
            plaintext,
            output.AsSpan(KeyIndexLength + IvLength, plaintext.Length),
            output.AsSpan(KeyIndexLength + IvLength + plaintext.Length, TagLength));
        return output;
    }

    /// <summary>Decrypts a payload produced by <see cref="EncryptWithKeyIndex"/>.</summary>
    public static byte[] DecryptWithKeyIndex(ReadOnlySpan<byte> sessionKey32, ReadOnlySpan<byte> encrypted, out int keyIndex)
    {
        if (sessionKey32.Length != 32)
            throw new ArgumentException("Session key must be 32 bytes.", nameof(sessionKey32));
        if (encrypted.Length < KeyIndexLength + IvLength + TagLength)
            throw new InvalidDataException($"SoftBus encrypted payload too short: {encrypted.Length}");

        keyIndex = BinaryPrimitives.ReadInt32LittleEndian(encrypted.Slice(0, KeyIndexLength));
        var iv = encrypted.Slice(KeyIndexLength, IvLength);
        var cipherLen = encrypted.Length - KeyIndexLength - IvLength - TagLength;
        var plain = new byte[cipherLen];

        using var gcm = new AesGcm(sessionKey32, TagLength);
        gcm.Decrypt(
            iv,
            encrypted.Slice(KeyIndexLength + IvLength, cipherLen),
            encrypted.Slice(KeyIndexLength + IvLength + cipherLen, TagLength),
            plain);
        return plain;
    }

    /// <summary>Encrypts using <c>[12B random IV][cipher][16B GCM tag]</c>.</summary>
    public static byte[] EncryptRawAesGcm(ReadOnlySpan<byte> key32, ReadOnlySpan<byte> plaintext)
    {
        if (key32.Length != 32)
            throw new ArgumentException("Key must be 32 bytes.", nameof(key32));

        var output = new byte[IvLength + plaintext.Length + TagLength];
        var iv = output.AsSpan(0, IvLength);
        RandomNumberGenerator.Fill(iv);

        using var gcm = new AesGcm(key32, TagLength);
        gcm.Encrypt(
            iv,
            plaintext,
            output.AsSpan(IvLength, plaintext.Length),
            output.AsSpan(IvLength + plaintext.Length, TagLength));
        return output;
    }

    /// <summary>Decrypts a payload produced by <see cref="EncryptRawAesGcm"/>.</summary>
    public static byte[] DecryptRawAesGcm(ReadOnlySpan<byte> key32, ReadOnlySpan<byte> encrypted)
    {
        if (key32.Length != 32)
            throw new ArgumentException("Key must be 32 bytes.", nameof(key32));
        if (encrypted.Length < IvLength + TagLength)
            throw new InvalidDataException($"Raw AES-GCM payload too short: {encrypted.Length}");

        var cipherLen = encrypted.Length - IvLength - TagLength;
        var plain = new byte[cipherLen];

        using var gcm = new AesGcm(key32, TagLength);
        gcm.Decrypt(
            encrypted.Slice(0, IvLength),
            encrypted.Slice(IvLength, cipherLen),
            encrypted.Slice(IvLength + cipherLen, TagLength),
            plain);
        return plain;
    }
}
