namespace Fenxiang.App.UI;

/// <summary>
/// Immutable UI-facing view of the service and modem state shown by
/// <see cref="ControlCenterForm"/>. Built on the UI thread from the controller's
/// last polled snapshot.
/// </summary>
internal sealed record ControlCenterSnapshot(
    string Version,
    bool ServiceReachable,
    bool ShareRunning,
    bool Sending,
    bool HasKey,
    string DeviceName,
    string SaveDirectory,
    string Hint,
    long ReceivedSequence,
    int LastReceivedFiles,
    string ModemState,
    bool ModemBound,
    string ModemPeer,
    string ModemMessage,
    string ModemTransport,
    string ModemGateway,
    long ModemRxBytes,
    long ModemTxBytes,
    bool AutoStart,
    bool AutoCheckUpdate)
{
    public bool ModemConnected => string.Equals(ModemState, "connected", StringComparison.Ordinal);

    public bool ModemBusy => ModemState is "connecting" or "disconnecting" or "binding" or "awaiting_pin";

    public bool ModemDisconnecting => string.Equals(ModemState, "disconnecting", StringComparison.Ordinal);

    public string PeerDisplayName => string.IsNullOrWhiteSpace(ModemPeer) ? "手机" : ModemPeer;
}

/// <summary>
/// Outcome of one "send clipboard to phone" push, surfaced in the control
/// center footer so the panel can stay open and report what happened.
/// </summary>
internal readonly record struct ClipboardSendOutcome(bool Ok, string Message);
