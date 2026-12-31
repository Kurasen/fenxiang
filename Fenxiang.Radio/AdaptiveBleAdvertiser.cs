using Fenxiang.Core.Protocol;

namespace Fenxiang.Radio;

/// <summary>
/// Chooses the advertising backend at start time.
///
/// Order of attempts:
/// <list type="number">
/// <item><see cref="MultiAdvHciAdvertiser"/> (standard AOSP <c>0xFD53</c>/<c>0xFD54</c>,
/// for MediaTek / Realtek / Qualcomm and other non-Intel multi-adv radios);</item>
/// <item><see cref="IntelHciAdvertiser"/> (Intel BT 5.0 extended advertising with
/// high controller handles 8..10, 100..150 ms passive cadence and
/// <c>TxPower=0x7F</c>, so Intel AX210 can emit connectable <c>0x0E</c>/<c>0x0F</c>/<c>0x1E</c>
/// frames in hotspot / AP-isolated / no-LAN environments without colliding with
/// Windows' own low-numbered slots);</item>
/// <item><see cref="WinRtBleAdvertiser"/> (Windows WinRT API as the final fallback).</item>
/// </list>
/// </summary>
public sealed class AdaptiveBleAdvertiser : IBleAdvertiser
{
    private readonly object _sync = new();
    private IBleAdvertiser? _active;
    private bool _disposed;

    /// <summary>The backend currently in effect, or <c>"none"</c> when stopped.</summary>
    public string BackendName
    {
        get
        {
            lock (_sync)
                return _active?.BackendName ?? "none";
        }
    }

    /// <summary>
    /// Redacted fallback diagnostics collected during the most recent
    /// <see cref="Start"/> call (backend names and failure reasons only, no
    /// address or advertisement payload), or <c>null</c> when the first backend
    /// succeeded.
    /// </summary>
    public string? LastFallbackReason { get; private set; }

    public bool IsRunning
    {
        get
        {
            lock (_sync)
                return _active?.IsRunning ?? false;
        }
    }

    /// <summary>
    /// Starts the standard AOSP multi-advertising HCI backend, falling back to
    /// the Intel extended-advertising HCI backend and finally the WinRT BLE
    /// backend.
    /// </summary>
    /// <exception cref="ArgumentNullException">When <paramref name="config"/> is null.</exception>
    /// <exception cref="ObjectDisposedException">When this instance was disposed.</exception>
    /// <exception cref="InvalidOperationException">When advertising is already running.</exception>
    /// <exception cref="RadioException">
    /// The original failure when it is not eligible for fallback, or the
    /// failure of the last backend that could not start.
    /// </exception>
    public void Start(BleAdvertisementConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);

        lock (_sync)
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(AdaptiveBleAdvertiser));
            if (_active is not null)
                throw new InvalidOperationException("BLE advertising is already running.");

            LastFallbackReason = null;
            List<string>? fallbacks = null;

            var multiAdv = new MultiAdvHciAdvertiser();
            try
            {
                multiAdv.Start(config);
                _active = multiAdv;
                return;
            }
            catch (RadioException ex) when (
                ex.Reason is RadioFailureReason.IoctlFailed
                    or RadioFailureReason.BluetoothUnavailable
                    or RadioFailureReason.AccessDenied)
            {
                fallbacks ??= new List<string>();
                fallbacks.Add($"multi_adv_hci:{ex.Reason}");
                LastFallbackReason = string.Join(";", fallbacks);
                multiAdv.Dispose();
            }
            catch
            {
                multiAdv.Dispose();
                throw;
            }

            var intel = new IntelHciAdvertiser();
            try
            {
                intel.Start(config);
                _active = intel;
                return;
            }
            catch (RadioException ex) when (
                ex.Reason is RadioFailureReason.IntelDriverNotFound
                    or RadioFailureReason.IoctlFailed
                    or RadioFailureReason.AccessDenied)
            {
                fallbacks ??= new List<string>();
                fallbacks.Add($"intel_hci:{ex.Reason}");
                LastFallbackReason = string.Join(";", fallbacks);
                intel.Dispose();
            }
            catch
            {
                intel.Dispose();
                throw;
            }

            var winrt = new WinRtBleAdvertiser();
            try
            {
                winrt.Start(config);
            }
            catch
            {
                winrt.Dispose();
                throw;
            }

            _active = winrt;
        }
    }

    /// <summary>
    /// Delegates an in-place lightweight keepalive to the active backend.
    /// </summary>
    public bool TryKeepalive()
    {
        IBleAdvertiser? active;
        lock (_sync)
            active = _active;

        return active?.TryKeepalive() ?? false;
    }

    /// <summary>Stops the active backend; safe to call repeatedly.</summary>
    public void Stop()
    {
        IBleAdvertiser? active;
        lock (_sync)
        {
            active = _active;
            _active = null;
        }

        active?.Stop();
    }

    public void Dispose()
    {
        IBleAdvertiser? active;
        lock (_sync)
        {
            if (_disposed)
                return;
            _disposed = true;
            active = _active;
            _active = null;
        }

        if (active is null)
            return;

        try
        {
            active.Stop();
        }
        catch
        {
            // Best effort; disposal below still releases the radio handles.
        }

        try
        {
            active.Dispose();
        }
        catch
        {
            // Disposal is best effort during teardown.
        }
    }
}
