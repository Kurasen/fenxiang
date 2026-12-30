// SPDX-License-Identifier: MIT
// Clean-room implementation for communication sharing trust state persistence.

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace Fenxiang.Core.Modem;

/// <summary>
/// Persisted trust state created by a one-time PIN bind with a HarmonyOS phone.
/// <see cref="ToString"/> deliberately redacts every key, credential, UDID and MAC.
/// </summary>
public sealed class ModemTrustState
{
    public string UpdatedAtUtc { get; set; } = string.Empty;
    public string LocalUdid { get; set; } = string.Empty;
    public string LocalDeviceName { get; set; } = "FenxiangPC";
    public string LocalAccountId { get; set; } = "ohosAnonymousUid";
    public long LocalTokenId { get; set; } = 100001L;
    public int LocalUserId { get; set; } = 100;
    public string LocalLnnCredId { get; set; } = "fenxiang_lnn_cred_001";
    public string LocalTxCredId { get; set; } = "fenxiang_tx_cred_001";

    public string PeerDeviceName { get; set; } = string.Empty;
    public string PeerUdid { get; set; } = string.Empty;
    public string PeerNetworkId { get; set; } = string.Empty;
    public string PeerLastLanIp { get; set; } = string.Empty;
    public int PeerLastLanPort { get; set; }
    public string PeerBtMac { get; set; } = string.Empty;
    public string PeerP2pMac { get; set; } = string.Empty;
    public string PeerLnnCredId { get; set; } = string.Empty;
    public string PeerTxCredId { get; set; } = string.Empty;
    public int PeerAccessUserSkId { get; set; }
    public int PeerAccessAppSkId { get; set; }

    public string PinSessionKeyHex { get; set; } = string.Empty;
    public string LnnPskHex { get; set; } = string.Empty;
    public string TxPskHex { get; set; } = string.Empty;

    /// <summary>True when all fields required for router-less Classic BT RFCOMM reconnect are present.</summary>
    public bool IsCompleteForBrConnect
        => !string.IsNullOrWhiteSpace(LocalUdid) &&
           !string.IsNullOrWhiteSpace(LocalLnnCredId) &&
           !string.IsNullOrWhiteSpace(PeerLnnCredId) &&
           PeerAccessUserSkId > 0 &&
           IsValidHexKey32(PinSessionKeyHex) &&
           TryParseMac48(PeerBtMac, out _);

    /// <summary>True when all fields required for LAN TCP SKId reconnect are present.</summary>
    public bool IsCompleteForLanConnect
        => !string.IsNullOrWhiteSpace(LocalUdid) &&
           !string.IsNullOrWhiteSpace(LocalLnnCredId) &&
           !string.IsNullOrWhiteSpace(PeerLnnCredId) &&
           PeerAccessUserSkId > 0 &&
           IsValidHexKey32(PinSessionKeyHex) &&
           !string.IsNullOrWhiteSpace(PeerLastLanIp) &&
           PeerLastLanPort is > 0 and <= 65535;

    /// <summary>Parses a colon/dash/bare 48-bit Bluetooth MAC string into a <see cref="ulong"/>.</summary>
    public static bool TryParseMac48(string? macText, out ulong mac48)
    {
        mac48 = 0;
        if (string.IsNullOrWhiteSpace(macText))
            return false;

        var hex = macText.Replace(":", string.Empty, StringComparison.Ordinal)
            .Replace("-", string.Empty, StringComparison.Ordinal)
            .Trim();
        if (hex.Length != 12)
            return false;

        if (!ulong.TryParse(hex, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var value))
            return false;

        if (value == 0)
            return false;

        mac48 = value;
        return true;
    }

    public override string ToString()
        => $"ModemTrustState {{ Peer = {PeerDeviceName}, HasBt = {TryParseMac48(PeerBtMac, out _)}, HasLan = {!string.IsNullOrWhiteSpace(PeerLastLanIp)}, ReadyForBr = {IsCompleteForBrConnect}, secrets = redacted }}";

    private static bool IsValidHexKey32(string? hex)
    {
        if (string.IsNullOrWhiteSpace(hex) || hex.Length != 64)
            return false;

        try
        {
            return Convert.FromHexString(hex).Length == 32;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}

/// <summary>Atomic JSON store for <see cref="ModemTrustState"/>.</summary>
public sealed class ModemTrustStore
{
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        WriteIndented = true,
    };

    private readonly string _filePath;

    public ModemTrustStore(string filePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        _filePath = Path.GetFullPath(filePath);
    }

    public string FilePath => _filePath;

    public bool Exists() => File.Exists(_filePath);

    /// <summary>Loads the persisted trust state, or returns <c>null</c> when missing or invalid.</summary>
    public ModemTrustState? Load()
    {
        if (!File.Exists(_filePath))
            return null;

        try
        {
            var json = File.ReadAllText(_filePath, Utf8NoBom);
            if (string.IsNullOrWhiteSpace(json))
                return null;

            return JsonSerializer.Deserialize<ModemTrustState>(json, JsonOptions);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }

    /// <summary>Atomically saves <paramref name="state"/> using a temp file and overwrite move.</summary>
    public void Save(ModemTrustState state)
    {
        ArgumentNullException.ThrowIfNull(state);

        var dir = Path.GetDirectoryName(_filePath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        state.UpdatedAtUtc = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture);
        var json = JsonSerializer.Serialize(state, JsonOptions);
        var temp = _filePath + ".tmp-" + Guid.NewGuid().ToString("N");
        try
        {
            File.WriteAllText(temp, json, Utf8NoBom);
            File.Move(temp, _filePath, overwrite: true);
        }
        finally
        {
            try
            {
                if (File.Exists(temp))
                    File.Delete(temp);
            }
            catch (IOException)
            {
                // Best effort cleanup of temporary file.
            }
        }
    }

    /// <summary>Deletes the trust state file if present.</summary>
    public void Delete()
    {
        if (File.Exists(_filePath))
            File.Delete(_filePath);
    }

    /// <summary>Generates a unique 64-char uppercase hex UDID prefixed with <c>FE00</c>.</summary>
    public static string GenerateLocalUdid()
        => "FE00" + Convert.ToHexString(RandomNumberGenerator.GetBytes(30));
}
