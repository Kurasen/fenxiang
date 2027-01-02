using System.Globalization;
using System.Net.NetworkInformation;
using Fenxiang.App.Services;
using Fenxiang.App.UI;
using Fenxiang.Core.Config;
using Fenxiang.Core.Ipc;
using Fenxiang.Core.Modem;
using Fenxiang.Core.StarRiver;
using Fenxiang.Core.TextSync;
using Fenxiang.Radio;
using Fenxiang.Radio.Modem;

namespace Fenxiang.App.Service;

/// <summary>
/// Body of the <c>FenxiangService</c> Windows service (D-021).
///
/// It owns the radio engine for the whole machine: it loads
/// <c>%PROGRAMDATA%\Fenxiang\config.json</c>, starts the automatic
/// receive engine when an external <c>Auth3 key file</c> is configured, publishes a
/// loopback IPC endpoint for the non-elevated tray and Explorer context menu,
/// and serializes every radio access (receive, discover, send) through one
/// async gate.
///
/// The runner never writes a file path, credential, key byte or address to
/// <c>service.log</c>; trace lines contain only a fixed event tag and a count,
/// stage or exception type name.
/// </summary>
public static class ServiceBackgroundRunner
{
    /// <summary>
    /// Runs until <paramref name="ct"/> is canceled (the Windows service host
    /// cancels it on stop/shutdown). All owned resources are released before the
    /// returned task completes.
    /// </summary>
    public static Task RunAsync(CancellationToken ct)
        => new Runner().RunAsync(ct);

    private sealed class Runner
    {
        private readonly string _dataDir;
        private readonly object _stateLock = new();
        private readonly object _queueLock = new();
        private readonly object _traceLock = new();
        private readonly SemaphoreSlim _radioGate = new(1, 1);
        private readonly CancellationTokenSource _lifetime = new();
        private readonly List<string> _pendingPaths = new();
        private readonly HashSet<string> _pendingSet = new(StringComparer.OrdinalIgnoreCase);

        private AppConfig _config = new();
        private ShareReceiveEngine? _rx;
        private ModemShareEngine? _modem;
        private StarRiverIdentity? _lanIdentity;
        private StarRiverEngine? _lanEngine;
        private StarRiverDiscovery? _lanDiscovery;
        private TextInboxServer? _inbox;
        private int _queueGeneration;
        private int _networkChangeGeneration;
        private bool _sending;
        private long _receivedSequence;
        private long _sendEventSequence;
        private long _modemDisconnectSequence;
        private long _clipboardSequence;
        private string? _lastClipboardText;
        private DateTimeOffset _lastTrayClientSeenUtc;
        private ServiceReceivedBatch? _lastReceivedBatch;
        private ServiceSendEvent? _lastSendEvent;
        private ServiceModemDisconnectEvent? _lastModemDisconnect;
        private string _statusText = "后台服务已启动";

        public Runner()
            => _dataDir = SharedDataPaths.EnsureCreated();

        public async Task RunAsync(CancellationToken ct)
        {
            StartupLog.UseLogPath(SharedDataPaths.ServiceLogPath(_dataDir));
            WriteTrace("service_start");
            NativeToastNotifier.EnsureMachineAumidRegistered(_dataDir);

            var processPath = Environment.ProcessPath;
            if (!string.IsNullOrWhiteSpace(processPath))
            {
                _ = Task.Run(() =>
                {
                    var synced = ServiceInstaller.EnsureFirewallRules(processPath);
                    WriteTrace(synced ? "firewall_sync_ok" : "firewall_sync_skipped");
                }, CancellationToken.None);
            }

            ServiceIpcServer? server = null;
            NetworkAddressChangedEventHandler? networkHandler = null;
            NetworkAvailabilityChangedEventHandler? availabilityHandler = null;
            try
            {
                var cleanedRoutes = WindowsModemRouteManager.CleanupStaleRoutes();
                if (cleanedRoutes > 0)
                    WriteTrace("modem_stale_routes_cleaned:" + cleanedRoutes.ToString(CultureInfo.InvariantCulture));
                if (ModemWifiDirectGcClient.RestoreDhcpIfStuckOnP2pStaticIp())
                    WriteTrace("modem_stale_gc_static_ip_restored");
                var cleanedProfiles = ModemWifiDirectGcClient.CleanupStaleDirectProfiles();
                if (cleanedProfiles > 0)
                    WriteTrace("modem_stale_direct_profiles_cleaned:" + cleanedProfiles.ToString(CultureInfo.InvariantCulture));

                _modem = new ModemShareEngine(SharedDataPaths.ModemTrustPath(_dataDir), WriteTrace);
                _modem.SessionDisconnected += OnModemSessionDisconnected;

                server = new ServiceIpcServer(
                    SharedDataPaths.IpcPath(_dataDir),
                    HandleRequestAsync,
                    ServiceIpcModes.Service);
                WriteTrace("ipc_listening");

                LoadConfig();
                NetworkFilter.ExcludedAdapterIdsProvider = WindowsNetworkProfileHelper.GetWwanAdapterIds;
                StartLanChannel();
                await StartReceiveAsync(ct).ConfigureAwait(false);

                // Physical-NIC topology changes can flip the single-broadcast
                // decision; reconcile the receive channel after a short debounce.
                // Wi-Fi flash reconnects that keep the same IP may only raise
                // NetworkAvailabilityChanged, so both events drive the same
                // debounced reconciliation.
                networkHandler = OnNetworkChanged;
                availabilityHandler = OnNetworkChanged;
                NetworkChange.NetworkAddressChanged += networkHandler;
                NetworkChange.NetworkAvailabilityChanged += availabilityHandler;

                await Task.Delay(Timeout.InfiniteTimeSpan, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                // Normal service stop.
            }
            catch (Exception ex)
            {
                // Secret-free only: exception type, never message or path.
                WriteTrace("service_failed:" + ex.GetType().Name);
                throw;
            }
            finally
            {
                if (networkHandler is not null)
                    NetworkChange.NetworkAddressChanged -= networkHandler;
                if (availabilityHandler is not null)
                    NetworkChange.NetworkAvailabilityChanged -= availabilityHandler;

                server?.Dispose();
                _lifetime.Cancel();
                StopLanChannel();
                NetworkFilter.ExcludedAdapterIdsProvider = null;
                try
                {
                    await StopReceiveAsync().ConfigureAwait(false);
                }
                catch
                {
                    // Best effort during service stop.
                }

                if (_modem is not null)
                    _modem.SessionDisconnected -= OnModemSessionDisconnected;
                try
                {
                    _modem?.Dispose();
                }
                catch
                {
                    // Best effort during service stop.
                }
                _modem = null;

                WriteTrace("service_stop");
            }
        }

        // ---- network-change reconciliation ----------------------------------

        private void OnNetworkChanged(object? sender, EventArgs e)
        {
            WindowsNetworkProfileHelper.InvalidateCache();
            NetworkFilter.InvalidateCache();
            int generation = Interlocked.Increment(ref _networkChangeGeneration);
            _ = DebouncedReconcileAsync(generation);
        }

        private async Task DebouncedReconcileAsync(int generation)
        {
            try
            {
                await Task.Delay(TimeSpan.FromMilliseconds(1000), _lifetime.Token)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            // A newer network event superseded this one.
            if (generation != Volatile.Read(ref _networkChangeGeneration))
                return;

            await ReconcileReceiveChannelAsync(_lifetime.Token).ConfigureAwait(false);
        }

        private async Task ReconcileReceiveChannelAsync(CancellationToken ct)
        {
            bool release = false;
            try
            {
                await _radioGate.WaitAsync(ct).ConfigureAwait(false);
                release = true;

                // An in-flight send owns the receive channel; its finally block
                // restores it, so do not fight it here.
                bool sending;
                lock (_stateLock)
                    sending = _sending;
                if (sending)
                    return;

                AppConfig config = ConfigSnapshot();
                bool shouldPause = config.SingleBroadcastPreferLan
                    && _lanEngine is not null
                    && _lanDiscovery is not null
                    && NetworkFilter.GetActivePhysicalSubnets().Count > 0;

                bool rxRunning;
                lock (_stateLock)
                    rxRunning = _rx is { IsRunning: true };

                if (shouldPause)
                {
                    if (rxRunning)
                    {
                        WriteTrace("rx_pause:network_change");
                        await StopReceiveAsync().ConfigureAwait(false);
                    }
                }
                else if (!rxRunning && HasUsableKey(config))
                {
                    WriteTrace("rx_resume:network_change");
                    await StartReceiveAsync(ct).ConfigureAwait(false);
                }

                // Re-arm the StarRiver multicast groups and force an immediate
                // scan after a Wi-Fi flash/reconnect, even in single-broadcast
                // mode where the BLE receive channel is paused. This is
                // independent of the shouldPause coordination above.
                if (_lanDiscovery is not null && NetworkFilter.GetActivePhysicalSubnets().Count > 0)
                {
                    _lanDiscovery.RefreshNetworkBindings();
                    WriteTrace("lan_discovery_refreshed");
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                // Service stopping.
            }
            catch (Exception ex)
            {
                WriteTrace("rx_reconcile_failed:" + ex.GetType().Name);
            }
            finally
            {
                if (release)
                    _radioGate.Release();
            }
        }

        // ---- command dispatch ------------------------------------------------

        private Task<ServiceIpcResponse> HandleRequestAsync(
            ServiceIpcRequest request, CancellationToken ct)
        {
            return request.Command switch
            {
                "status" => Task.FromResult(HandleStatus()),
                "reload" => HandleReloadAsync(ct),
                "discover" => HandleDiscoverAsync(request, ct),
                "send" => HandleSendAsync(request, ct),
                "send_text" => HandleSendTextAsync(request, ct),
                "send_image" => HandleSendImageAsync(request, ct),
                "enqueue_send" => Task.FromResult(HandleEnqueue(request)),
                "clear_log" => Task.FromResult(HandleClearLog()),
                "modem_connect" => HandleModemConnectAsync(ct),
                "modem_disconnect" => HandleModemDisconnectAsync(),
                "modem_bind_start" => HandleModemBindStartAsync(request, ct),
                "modem_bind_pin" => HandleModemBindPinAsync(request, ct),
                "modem_bind_cancel" => HandleModemBindCancelAsync(),
                "modem_unbind" => HandleModemUnbindAsync(),
                _ => Task.FromResult(ServiceIpcResponse.Failure("unknown_command")),
            };
        }

        private ServiceIpcResponse HandleClearLog()
        {
            var cleared = StartupLog.Clear(SharedDataPaths.ServiceLogPath(_dataDir));
            return cleared
                ? new ServiceIpcResponse { Ok = true }
                : ServiceIpcResponse.Failure("clear_log_failed");
        }

        private ServiceIpcResponse HandleStatus()
        {
            ServiceStatusSnapshot snapshot;
            var modemSnapshot = _modem?.GetSnapshot();
            lock (_stateLock)
            {
                _lastTrayClientSeenUtc = DateTimeOffset.UtcNow;
                snapshot = new ServiceStatusSnapshot
                {
                    Running = (_rx is { IsRunning: true })
                        || (_lanEngine is not null && _lanDiscovery is not null),
                    Sending = _sending,
                    HasKey = HasUsableKey(_config),
                    StatusText = _statusText,
                    SaveDirectory = _config.SaveDirectory,
                    DeviceName = _config.DeviceName,
                    ReceivedSequence = _receivedSequence,
                    LastReceivedBatch = _lastReceivedBatch,
                    SendEventSequence = _sendEventSequence,
                    LastSendEvent = _lastSendEvent,
                    Modem = modemSnapshot,
                    ModemDisconnectSequence = _modemDisconnectSequence,
                    LastModemDisconnect = _lastModemDisconnect,
                    ClipboardSequence = _clipboardSequence,
                    LastClipboardText = _lastClipboardText,
                };

                // Deliver the clipboard text once: a snapshot is polled every couple of
                // seconds, so re-sending the full text on every poll would keep the
                // string alive in both processes and re-serialize it endlessly.
                if (_lastClipboardText is not null)
                    _lastClipboardText = null;
            }

            return new ServiceIpcResponse { Ok = true, Status = snapshot };
        }

        private async Task<ServiceIpcResponse> HandleModemConnectAsync(CancellationToken ct)
        {
            var modem = _modem;
            if (modem is null)
                return ServiceIpcResponse.Failure("modem_unavailable");

            var cfg = ConfigSnapshot();
            var deviceName = string.IsNullOrWhiteSpace(cfg.DeviceName) ? Environment.MachineName : cfg.DeviceName;
            var snapshot = await modem.ConnectAsync(deviceName, applySystemRoute: true, ct).ConfigureAwait(false);
            var ok = string.Equals(snapshot.State, "connected", StringComparison.Ordinal);
            return new ServiceIpcResponse
            {
                Ok = ok,
                Error = ok ? null : "modem_connect_failed",
                Modem = snapshot,
            };
        }

        private async Task<ServiceIpcResponse> HandleModemDisconnectAsync()
        {
            var modem = _modem;
            if (modem is null)
                return ServiceIpcResponse.Failure("modem_unavailable");

            long beforeSeq;
            lock (_stateLock)
            {
                _lastTrayClientSeenUtc = DateTimeOffset.UtcNow;
                beforeSeq = _modemDisconnectSequence;
            }

            var snapshot = await modem.DisconnectAsync().ConfigureAwait(false);
            ServiceModemDisconnectEvent? disconnectEvent = null;
            lock (_stateLock)
            {
                if (_modemDisconnectSequence > beforeSeq)
                    disconnectEvent = _lastModemDisconnect;
            }

            return new ServiceIpcResponse { Ok = true, Modem = snapshot, ModemDisconnect = disconnectEvent };
        }

        private async Task<ServiceIpcResponse> HandleModemBindStartAsync(ServiceIpcRequest request, CancellationToken ct)
        {
            var modem = _modem;
            if (modem is null)
                return ServiceIpcResponse.Failure("modem_unavailable");

            var cfg = ConfigSnapshot();
            var deviceName = string.IsNullOrWhiteSpace(cfg.DeviceName) ? Environment.MachineName : cfg.DeviceName;
            var snapshot = await modem.StartPinBindAsync(
                request.ModemTargetIp,
                request.ModemTargetPort ?? ModemShareEngine.DefaultAuthPort,
                deviceName,
                ct).ConfigureAwait(false);
            var ok = string.Equals(snapshot.State, "awaiting_pin", StringComparison.Ordinal);
            return new ServiceIpcResponse
            {
                Ok = ok,
                Error = ok ? null : "modem_bind_start_failed",
                Modem = snapshot,
            };
        }

        private async Task<ServiceIpcResponse> HandleModemBindPinAsync(ServiceIpcRequest request, CancellationToken ct)
        {
            var modem = _modem;
            if (modem is null)
                return ServiceIpcResponse.Failure("modem_unavailable");

            var snapshot = await modem.SubmitPinAsync(request.ModemPin ?? string.Empty, ct).ConfigureAwait(false);
            var ok = snapshot.Bound && string.Equals(snapshot.State, "idle", StringComparison.Ordinal);
            return new ServiceIpcResponse
            {
                Ok = ok,
                Error = ok ? null : "modem_bind_pin_failed",
                Modem = snapshot,
            };
        }

        private async Task<ServiceIpcResponse> HandleModemBindCancelAsync()
        {
            var modem = _modem;
            if (modem is null)
                return ServiceIpcResponse.Failure("modem_unavailable");

            var snapshot = await modem.CancelPinBindAsync().ConfigureAwait(false);
            return new ServiceIpcResponse { Ok = true, Modem = snapshot };
        }

        private async Task<ServiceIpcResponse> HandleModemUnbindAsync()
        {
            var modem = _modem;
            if (modem is null)
                return ServiceIpcResponse.Failure("modem_unavailable");

            var snapshot = await modem.UnbindAsync().ConfigureAwait(false);
            return new ServiceIpcResponse { Ok = true, Modem = snapshot };
        }

        private async Task<ServiceIpcResponse> HandleReloadAsync(CancellationToken ct)
        {
            await _radioGate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                WriteTrace("reload");
                await StopReceiveAsync().ConfigureAwait(false);
                LoadConfig();
                StartLanChannel();
                await StartReceiveAsync(ct).ConfigureAwait(false);
                return new ServiceIpcResponse { Ok = true };
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                WriteTrace("reload_failed:" + ex.GetType().Name);
                return ServiceIpcResponse.Failure("reload_failed");
            }
            finally
            {
                _radioGate.Release();
            }
        }

        private async Task<ServiceIpcResponse> HandleDiscoverAsync(
            ServiceIpcRequest request, CancellationToken ct)
        {
            var scanTimeoutMs = Math.Clamp(request.ScanTimeoutMs ?? 8_000, 1_000, 30_000);

            await _radioGate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                await StopReceiveAsync().ConfigureAwait(false);
                try
                {
                    var engine = new ShareSendEngine(_dataDir);
                    IReadOnlyList<DiscoveredShareDevice> devices = await engine
                        .DiscoverAsync(
                            ConfigSnapshot(),
                            TimeSpan.FromMilliseconds(scanTimeoutMs),
                            ct)
                        .ConfigureAwait(false);

                    return new ServiceIpcResponse
                    {
                        Ok = true,
                        Devices = devices
                            .Select(static device => new ServiceDiscoveredDevice
                            {
                                SummaryHex = device.SummaryHex,
                                DeviceName = device.DeviceName ?? string.Empty,
                                HasFe35 = device.HasFe35,
                                BestRssiDbm = device.BestRssiDbm,
                                SeenCount = device.SeenCount,
                            })
                            .ToList(),
                    };
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    WriteTrace("discover_failed:" + ex.GetType().Name);
                    return ServiceIpcResponse.Failure("discover_failed");
                }
                finally
                {
                    await StartReceiveAsync(ct).ConfigureAwait(false);
                }
            }
            finally
            {
                _radioGate.Release();
            }
        }

        private async Task<ServiceIpcResponse> HandleSendAsync(
            ServiceIpcRequest request, CancellationToken ct)
        {
            if (request.Files is null || request.Files.Count == 0)
                return ServiceIpcResponse.Failure("file_invalid");

            await _radioGate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                await StopReceiveAsync().ConfigureAwait(false);
                try
                {
                    SendResult result = await ExecuteSendAsync(
                            request.Files,
                            request.AcceptTimeoutSeconds,
                            ct)
                        .ConfigureAwait(false);

                    return new ServiceIpcResponse
                    {
                        Ok = result.Ok,
                        Error = result.Ok ? null : result.ErrorCode,
                        SendResult = ToSummary(result),
                    };
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    WriteTrace("tx_failed:" + ex.GetType().Name);
                    return ServiceIpcResponse.Failure("internal_error");
                }
                finally
                {
                    await StartReceiveAsync(ct).ConfigureAwait(false);
                }
            }
            finally
            {
                _radioGate.Release();
            }
        }

        /// <summary>
        /// Resolves the phone-side FenxiangClip receiver: the configured
        /// <see cref="AppConfig.TextSyncHost"/> or the phone peer already
        /// discovered over StarRiver (5684), so no second discovery protocol
        /// is needed on the PC side.
        /// </summary>
        private async Task<(string Host, string TargetName, int Port)> ResolveTextTargetAsync(CancellationToken ct)
        {
            var cfg = ConfigSnapshot();
            string host = string.Empty;
            string targetName = string.Empty;
            if (!string.IsNullOrWhiteSpace(cfg.TextSyncHost))
            {
                host = cfg.TextSyncHost.Trim();
                targetName = host;
            }
            else
            {
                var discovery = _lanDiscovery;
                if (discovery is not null)
                {
                    var peers = discovery.GetOnlinePeers().Where(static p => p.Accepts).ToList();
                    if (peers.Count == 0)
                    {
                        discovery.TriggerScan();
                        var deadline = DateTime.UtcNow.AddMilliseconds(1_500);
                        while (DateTime.UtcNow < deadline && !ct.IsCancellationRequested)
                        {
                            await Task.Delay(150, ct).ConfigureAwait(false);
                            peers = discovery.GetOnlinePeers().Where(static p => p.Accepts).ToList();
                            if (peers.Count > 0)
                                break;
                        }
                    }

                    var target = peers.FirstOrDefault(
                            static p => string.Equals(p.Kind, "phone", StringComparison.OrdinalIgnoreCase))
                        ?? peers.FirstOrDefault();
                    if (target is not null)
                    {
                        host = target.Host;
                        targetName = target.Name;
                    }
                }
            }

            int port = cfg.TextSyncPort is > 0 and <= 65535 ? cfg.TextSyncPort : TextSyncProtocol.DefaultPort;
            return (host, targetName, port);
        }

        /// <summary>
        /// Pushes a plain-text payload to the HarmonyOS FenxiangClip receiver.
        /// </summary>
        private async Task<ServiceIpcResponse> HandleSendTextAsync(ServiceIpcRequest request, CancellationToken ct)
        {
            string text = request.Text ?? string.Empty;
            if (text.Length == 0)
                return ServiceIpcResponse.Failure("text_empty");
            if (text.Length > TextSyncProtocol.MaxTextChars)
                return ServiceIpcResponse.Failure("text_too_large");

            var (host, targetName, port) = await ResolveTextTargetAsync(ct).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(host))
            {
                WriteTrace("text_tx_no_target");
                return ServiceIpcResponse.Failure("no_target");
            }

            var cfg = ConfigSnapshot();
            string fromName = string.IsNullOrWhiteSpace(cfg.DeviceName) ? Environment.MachineName : cfg.DeviceName;
            TextSendResult result = await TextSyncClient
                .SendTextAsync(host, port, text, fromName, ct)
                .ConfigureAwait(false);
            WriteTrace(result.Ok
                ? $"text_tx_ok:chars={text.Length}"
                : "text_tx_err:" + (result.Error ?? "unknown"));
            return new ServiceIpcResponse
            {
                Ok = result.Ok,
                Error = result.Ok ? null : result.Error,
                TextResult = new ServiceTextSendResult
                {
                    Ok = result.Ok,
                    Error = result.Error,
                    TargetName = targetName,
                    TargetHost = host,
                    Chars = text.Length,
                    Kind = "text",
                },
            };
        }

        /// <summary>
        /// Pushes a clipboard image (PNG written by the tray to a temp file) to
        /// the HarmonyOS FenxiangClip receiver: an <c>image_begin</c> JSON frame
        /// followed by the raw bytes on the same 5690 connection the text push
        /// uses. The receiver copies the decoded image into the phone clipboard
        /// before acknowledging.
        /// </summary>
        private async Task<ServiceIpcResponse> HandleSendImageAsync(ServiceIpcRequest request, CancellationToken ct)
        {
            string path = request.ImagePath ?? string.Empty;
            if (path.Length == 0)
                return ServiceIpcResponse.Failure("image_missing");

            long size;
            try
            {
                var info = new FileInfo(path);
                if (!info.Exists)
                    return ServiceIpcResponse.Failure("image_missing");
                size = info.Length;
            }
            catch (Exception ex) when (ex is IOException
                                           or UnauthorizedAccessException
                                           or ArgumentException
                                           or NotSupportedException
                                           or System.Security.SecurityException)
            {
                return ServiceIpcResponse.Failure("image_missing");
            }

            if (size <= 0)
                return ServiceIpcResponse.Failure("image_empty");
            if (size > TextSyncProtocol.MaxImageBytes)
                return ServiceIpcResponse.Failure("image_too_large");

            var (host, targetName, port) = await ResolveTextTargetAsync(ct).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(host))
            {
                WriteTrace("image_tx_no_target");
                return ServiceIpcResponse.Failure("no_target");
            }

            var cfg = ConfigSnapshot();
            string fromName = string.IsNullOrWhiteSpace(cfg.DeviceName) ? Environment.MachineName : cfg.DeviceName;
            ImageSendResult result = await TextSyncClient
                .SendImageAsync(host, port, path, fromName, ct)
                .ConfigureAwait(false);
            WriteTrace(result.Ok
                ? $"image_tx_ok:bytes={size}"
                : "image_tx_err:" + (result.Error ?? "unknown"));
            return new ServiceIpcResponse
            {
                Ok = result.Ok,
                Error = result.Ok ? null : result.Error,
                TextResult = new ServiceTextSendResult
                {
                    Ok = result.Ok,
                    Error = result.Error,
                    TargetName = targetName,
                    TargetHost = host,
                    Kind = "image",
                    ImageBytes = size,
                },
            };
        }

        private ServiceIpcResponse HandleEnqueue(ServiceIpcRequest request)
        {
            List<string> valid = CollectValidFiles(request.Files);
            if (valid.Count == 0)
                return ServiceIpcResponse.Failure("file_invalid");

            int generation;
            lock (_queueLock)
            {
                foreach (var path in valid)
                {
                    if (_pendingSet.Add(path))
                        _pendingPaths.Add(path);
                }

                generation = ++_queueGeneration;
            }

            // Explorer multi-select invokes --shell-send once per file in quick
            // succession. Every call only bumps the generation; the single
            // delayed task that survives the 400 ms quiet window sends the
            // merged batch exactly once.
            _ = Task.Run(() => RunDebouncedSendAsync(generation), CancellationToken.None);
            return new ServiceIpcResponse { Ok = true };
        }

        private async Task RunDebouncedSendAsync(int generation)
        {
            try
            {
                await Task.Delay(TimeSpan.FromMilliseconds(400), _lifetime.Token)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            List<string> batch;
            lock (_queueLock)
            {
                if (generation != _queueGeneration || _pendingPaths.Count == 0)
                    return;

                batch = _pendingPaths.ToList();
                _pendingPaths.Clear();
                _pendingSet.Clear();
            }

            try
            {
                await _radioGate.WaitAsync(_lifetime.Token).ConfigureAwait(false);
                try
                {
                    await StopReceiveAsync().ConfigureAwait(false);
                    try
                    {
                        _ = await ExecuteSendAsync(batch, null, _lifetime.Token)
                            .ConfigureAwait(false);
                    }
                    finally
                    {
                        await StartReceiveAsync(_lifetime.Token).ConfigureAwait(false);
                    }
                }
                finally
                {
                    _radioGate.Release();
                }
            }
            catch (OperationCanceledException)
            {
                // Service stop cancels the queued batch.
            }
            catch (Exception ex)
            {
                WriteTrace("tx_failed:" + ex.GetType().Name);
            }
        }

        // ---- send / receive lifecycle ---------------------------------------

        private async Task<SendResult> ExecuteSendAsync(
            IReadOnlyList<string> files,
            int? acceptTimeoutSeconds,
            CancellationToken ct)
        {
            SetSending(true);
            WriteTrace("tx_start");

            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
            if (acceptTimeoutSeconds is > 0)
                linked.CancelAfter(TimeSpan.FromSeconds(acceptTimeoutSeconds.Value));

            try
            {
                if (_lanEngine is not null && _lanDiscovery is not null)
                {
                    var lanEngine = _lanEngine;
                    var lanDiscovery = _lanDiscovery;
                    try
                    {
                        var peers = lanDiscovery.GetOnlinePeers()
                            .Where(static p => p.Accepts)
                            .ToList();
                        if (peers.Count == 0)
                        {
                            lanDiscovery.TriggerScan();
                            var deadline = DateTime.UtcNow.AddMilliseconds(1_500);
                            while (DateTime.UtcNow < deadline)
                            {
                                await Task.Delay(150, linked.Token).ConfigureAwait(false);
                                peers = lanDiscovery.GetOnlinePeers()
                                    .Where(static p => p.Accepts)
                                    .ToList();
                                if (peers.Count > 0)
                                    break;
                            }
                        }

                        var target = peers.FirstOrDefault(
                                static p => string.Equals(
                                    p.Kind, "phone", StringComparison.OrdinalIgnoreCase))
                            ?? peers.FirstOrDefault();
                        if (target is not null)
                        {
                            WriteTrace("lan_tx_start");
                            SetStatusText("正在通过局域网高速发送...");
                            var lanRes = await lanEngine
                                .SendFilesAsync(
                                    target.Host,
                                    target.Port,
                                    target.Name,
                                    files,
                                    linked.Token)
                                .ConfigureAwait(false);

                            var lanResult = new SendResult(
                                Ok: true,
                                TargetSummaryHex: string.Empty,
                                FileCount: lanRes.SentFiles.Count,
                                TotalBytes: lanRes.TotalBytes,
                                DfilePercent100: true,
                                Stage: "lan",
                                ErrorCode: null);
                            RecordSendEvent(lanResult);
                            var txMs = Math.Max(1L, lanRes.ElapsedMs);
                            var txMb = lanRes.TotalBytes / 1048576.0;
                            var txMbps = txMb / (txMs / 1000.0);
                            WriteTrace(string.Format(
                                CultureInfo.InvariantCulture,
                                "lan_tx_done:files={0},mb={1:F2},ms={2},mbps={3:F1}",
                                lanRes.SentFiles.Count,
                                txMb,
                                txMs,
                                txMbps));
                            UserSessionNotifier.TryNotify(
                                "Fenxiang — 发送成功",
                                $"已发送 {lanRes.SentFiles.Count} 个文件");
                            SetStatusText("发送完成");
                            return lanResult;
                        }
                    }
                    catch (OperationCanceledException)
                    {
                        throw;
                    }
                    catch (Exception ex)
                    {
                        WriteTrace("lan_tx_fallback:" + ex.GetType().Name);
                    }
                }

                var engine = new ShareSendEngine(_dataDir);
                SendResult result = await engine
                    .SendFilesAsync(
                        ConfigSnapshot(),
                        files,
                        explicitTarget: null,
                        status => SetStatusText(status),
                        linked.Token)
                    .ConfigureAwait(false);

                RecordSendEvent(result);
                WriteTrace("tx_done:" + (result.Ok ? "ok" : result.ErrorCode ?? "failed"));
                UserSessionNotifier.TryNotify(
                    result.Ok ? "Fenxiang — 发送成功" : "Fenxiang — 发送失败",
                    result.Ok
                        ? $"已发送 {result.FileCount} 个文件"
                        : "阶段 " + result.Stage + "，代码 " + (result.ErrorCode ?? "unknown"));
                SetStatusText(result.Ok
                    ? "发送完成"
                    : "发送失败: " + (result.ErrorCode ?? "unknown"));
                return result;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                var result = new SendResult(
                    false, string.Empty, files.Count, 0, false, "internal", "internal_error");
                RecordSendEvent(result);
                WriteTrace("tx_failed:" + ex.GetType().Name);
                SetStatusText("发送失败: internal_error");
                return result;
            }
            finally
            {
                SetSending(false);
            }
        }

        private async Task StartReceiveAsync(CancellationToken ct)
        {
            AppConfig config = ConfigSnapshot();
            if (config.SingleBroadcastPreferLan
                && _lanEngine is not null
                && _lanDiscovery is not null
                && NetworkFilter.GetActivePhysicalSubnets().Count > 0)
            {
                WriteTrace("rx_paused:single_broadcast_lan");
                SetStatusText("局域网高速接收已就绪");
                return;
            }
            if (!HasUsableKey(config))
            {
                WriteTrace("rx_skipped:no_key");
                SetStatusText("未配置 Auth3 密钥文件，后台接收未启动");
                return;
            }

            var engine = new ShareReceiveEngine(_dataDir);
            engine.OnFilesReceived += OnFilesReceived;
            engine.OnStatusChanged += OnStatusChanged;

            try
            {
                await engine.StartAsync(config, ct).ConfigureAwait(false);
                lock (_stateLock)
                    _rx = engine;
                WriteTrace("rx_started");
                SetStatusText(engine.StatusText);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                engine.OnFilesReceived -= OnFilesReceived;
                engine.OnStatusChanged -= OnStatusChanged;
                await DisposeEngineAsync(engine).ConfigureAwait(false);
                throw;
            }
            catch (Exception ex)
            {
                engine.OnFilesReceived -= OnFilesReceived;
                engine.OnStatusChanged -= OnStatusChanged;
                WriteTrace("rx_failed:" + ex.GetType().Name);
                SetStatusText("后台接收启动失败: " + ex.GetType().Name);
                await DisposeEngineAsync(engine).ConfigureAwait(false);
            }
        }

        private async Task StopReceiveAsync()
        {
            ShareReceiveEngine? engine;
            lock (_stateLock)
            {
                engine = _rx;
                _rx = null;
            }

            if (engine is null)
                return;

            engine.OnFilesReceived -= OnFilesReceived;
            engine.OnStatusChanged -= OnStatusChanged;
            await DisposeEngineAsync(engine).ConfigureAwait(false);
            SetStatusText("后台接收已暂停");
        }

        private static async Task DisposeEngineAsync(ShareReceiveEngine engine)
        {
            try
            {
                await engine.StopAsync().ConfigureAwait(false);
            }
            catch
            {
                // Best effort during stop/reload.
            }

            try
            {
                await engine.DisposeAsync().ConfigureAwait(false);
            }
            catch
            {
                // Best effort during stop/reload.
            }
        }

        // ---- LAN (StarRiver 5684) channel ------------------------------------

        private void StartLanChannel()
        {
            try
            {
                StopLanChannel();
                var cfg = ConfigSnapshot();
                var displayName = AppConfig.SanitizeDeviceName(cfg.DeviceName);
                _lanIdentity = StarRiverIdentity.LoadOrCreate(
                    Path.Combine(_dataDir, "keys", "starriver_id.pem"));
                _lanEngine = new StarRiverEngine(
                    _lanIdentity,
                    displayName,
                    () => ResolveReceiveDirectory(ConfigSnapshot()),
                    ip => _lanDiscovery?.GetPeerNameByHost(ip),
                    text =>
                    {
                        lock (_stateLock)
                        {
                            _clipboardSequence++;
                            _lastClipboardText = text;
                        }

                        // Never log clipboard contents; only the length.
                        WriteTrace($"lan_clipboard_rx:len={text.Length}");
                    });
                _lanEngine.OnIncomingOfferAsync =
                    static (_, _) => Task.FromResult(true);
                _lanEngine.ReceiveCompleted += OnLanReceiveCompleted;
                _lanEngine.ReceiveFailed += OnLanReceiveFailed;

                var port = _lanEngine.StartServer(StarRiverDiscovery.Port);
                _lanDiscovery = new StarRiverDiscovery(_lanIdentity, displayName, port);
                _lanDiscovery.Start();
                WriteTrace("lan_started:" + port);

                // Phone -> PC text / file inbox and UDP discovery responder on the
                // same port the phone app listens on for PC -> phone pushes.
                int inboxPort = cfg.TextSyncPort is > 0 and <= 65535
                    ? cfg.TextSyncPort
                    : TextSyncProtocol.DefaultPort;
                var inbox = new TextInboxServer(
                    inboxPort,
                    () => ResolveReceiveDirectory(ConfigSnapshot()),
                    () => AppConfig.SanitizeDeviceName(ConfigSnapshot().DeviceName),
                    OnInboxText,
                    OnInboxFile,
                    WriteTrace);
                if (inbox.Start())
                    _inbox = inbox;
                else
                    inbox.Dispose();
            }
            catch (Exception ex)
            {
                WriteTrace("lan_start_err:" + ex.GetType().Name);
                StopLanChannel();
            }
        }

        private void StopLanChannel()
        {
            var inbox = _inbox;
            var discovery = _lanDiscovery;
            var engine = _lanEngine;
            var identity = _lanIdentity;
            _inbox = null;
            _lanDiscovery = null;
            _lanEngine = null;
            _lanIdentity = null;

            if (inbox is not null)
            {
                try
                {
                    inbox.Dispose();
                }
                catch
                {
                    // Best effort during stop/reload.
                }
            }

            if (engine is not null)
            {
                engine.ReceiveCompleted -= OnLanReceiveCompleted;
                engine.ReceiveFailed -= OnLanReceiveFailed;
                try
                {
                    engine.Dispose();
                }
                catch
                {
                    // Best effort during stop/reload.
                }
            }

            try
            {
                discovery?.Dispose();
            }
            catch
            {
                // Best effort during stop/reload.
            }

            try
            {
                identity?.Dispose();
            }
            catch
            {
                // Best effort during stop/reload.
            }
        }

        /// <summary>
        /// Text pushed by the phone app over the TCP 5690 inbox. It is surfaced
        /// through the same one-shot clipboard field the Huawei Share text path
        /// uses, so the tray writes it to the Windows clipboard and toasts.
        /// </summary>
        private void OnInboxText(InboxText message)
        {
            lock (_stateLock)
            {
                _clipboardSequence++;
                _lastClipboardText = message.Text;
            }
            // Never log clipboard contents; only the length.
            WriteTrace($"text_rx:chars={message.Text.Length}");
        }

        /// <summary>
        /// File pushed by the phone app over the TCP 5690 inbox. It is already
        /// saved into the receive directory; record it as a received batch so
        /// the tray/control center reflect it like a Huawei Share receive.
        /// </summary>
        private void OnInboxFile(InboxFile file)
        {
            var saveDir = ResolveReceiveDirectory(ConfigSnapshot());
            lock (_stateLock)
            {
                _receivedSequence++;
                _lastReceivedBatch = new ServiceReceivedBatch
                {
                    Sequence = _receivedSequence,
                    FileCount = 1,
                    TotalBytes = file.Bytes,
                    SaveDirectory = saveDir,
                    FirstFileName = file.Name,
                };
            }
            WriteTrace($"file_rx:bytes={file.Bytes}");
            UserSessionNotifier.TryNotify("Fenxiang — 已收到手机文件", file.Name, saveDir);
        }

        private void OnLanReceiveCompleted(
            string peerName,
            string peerIp,
            StarRiverReceiveResult res)
        {
            // A phone text share arrives as the "Huawei Share.txt" pseudo-file;
            // the engine has already decoded it and raised the clipboard
            // callback. Do not report it as an empty file batch.
            if (res.SavedFiles.Count == 0 && res.ClipboardText is not null)
                return;

            var rxMs = Math.Max(1L, res.ElapsedMs);
            var xferMs = res.TransferMs > 0 ? res.TransferMs : rxMs;
            var rxMb = res.TotalBytes / 1048576.0;
            var rxMbps = rxMb / (xferMs / 1000.0);
            WriteTrace(string.Format(
                CultureInfo.InvariantCulture,
                "lan_rx_done:files={0},mb={1:F2},ms={2},xfer_ms={3},mbps={4:F1},cipher={5}",
                res.SavedFiles.Count,
                rxMb,
                rxMs,
                xferMs,
                rxMbps,
                string.IsNullOrEmpty(res.Cipher) ? "unknown" : res.Cipher));
            var saveDir = ResolveReceiveDirectory(ConfigSnapshot());
            lock (_stateLock)
            {
                _receivedSequence++;
                _lastReceivedBatch = new ServiceReceivedBatch
                {
                    Sequence = _receivedSequence,
                    FileCount = res.SavedFiles.Count,
                    TotalBytes = res.TotalBytes,
                    SaveDirectory = saveDir,
                    FirstFileName = res.SavedFiles.Count > 0
                        ? Path.GetFileName(res.SavedFiles[0])
                        : string.Empty,
                };
            }

            var body = res.SavedFiles.Count == 1
                ? Path.GetFileName(res.SavedFiles[0])
                : $"已自动接收 {res.SavedFiles.Count} 个文件";
            UserSessionNotifier.TryNotify(
                "Fenxiang — 已自动接收",
                body,
                saveDir);
        }

        private void OnModemSessionDisconnected(ModemSessionSummary summary)
        {
            var rxBytes = Math.Max(0, summary.RxBytes);
            var txBytes = Math.Max(0, summary.TxBytes);
            var totalBytes = rxBytes + txBytes;

            long seq;
            bool trayAlive;
            lock (_stateLock)
            {
                seq = ++_modemDisconnectSequence;
                _lastModemDisconnect = new ServiceModemDisconnectEvent
                {
                    Sequence = seq,
                    RxBytes = rxBytes,
                    TxBytes = txBytes,
                    DurationSeconds = (long)Math.Max(0, summary.Duration.TotalSeconds),
                    PeerDeviceName = summary.PeerDeviceName ?? string.Empty,
                    Reason = summary.Reason,
                };
                trayAlive = _lastTrayClientSeenUtc != default &&
                            (DateTimeOffset.UtcNow - _lastTrayClientSeenUtc) <= TimeSpan.FromSeconds(10);
            }

            if (trayAlive)
            {
                WriteTrace($"modem_disconnect_notify_ipc:seq={seq},total_kb={totalBytes / 1024}");
                return;
            }

            var body = $"本次使用流量 {DModemProtocol.FormatTrafficBytes(totalBytes)}，下行 {DModemProtocol.FormatTrafficBytes(rxBytes)}，上行 {DModemProtocol.FormatTrafficBytes(txBytes)}";
            UserSessionNotifier.TryNotify("通信共享已断开", body, openDirectory: null, persistent: true);
            WriteTrace($"modem_disconnect_notify_fallback:total_kb={totalBytes / 1024}");
        }

        private void OnLanReceiveFailed(string stage, string errorType)
        {
            WriteTrace("lan_rx_err:" + stage + ":" + errorType);
            if (!string.Equals(stage, "handshake", StringComparison.Ordinal))
                SetStatusText("局域网接收失败: " + errorType);
        }

        private static string ResolveReceiveDirectory(AppConfig cfg)
            => string.IsNullOrWhiteSpace(cfg.SaveDirectory)
                ? AppConfig.DefaultSaveDirectory()
                : cfg.SaveDirectory;

        private void LoadConfig()
        {
            var config = new AppConfigStore(_dataDir).Load();
            lock (_stateLock)
                _config = config;
            SetStatusText("后台服务已启动");
        }

        private AppConfig ConfigSnapshot()
        {
            lock (_stateLock)
                return _config;
        }

        // ---- state bookkeeping ----------------------------------------------

        private void OnFilesReceived(ReceivedBatchResult batch)
        {
            string saveDir;
            lock (_stateLock)
            {
                saveDir = _config.SaveDirectory;
                _receivedSequence++;
                _lastReceivedBatch = new ServiceReceivedBatch
                {
                    Sequence = _receivedSequence,
                    FileCount = batch.FileCount,
                    TotalBytes = batch.TotalBytes,
                    SaveDirectory = saveDir,
                    FirstFileName = batch.FilePaths.Count > 0
                        ? Path.GetFileName(batch.FilePaths[0])
                        : string.Empty,
                };
            }

            WriteTrace("rx_batch_done:" + batch.FileCount.ToString(CultureInfo.InvariantCulture));
            var body = batch.FileCount == 1 && batch.FilePaths.Count > 0
                ? Path.GetFileName(batch.FilePaths[0])
                : $"已自动接收 {batch.FileCount} 个文件";
            UserSessionNotifier.TryNotify("Fenxiang — 已自动接收", body, saveDir);
        }

        private void OnStatusChanged(string text) => SetStatusText(text);

        private void SetStatusText(string text)
        {
            lock (_stateLock)
                _statusText = text;
        }

        private void SetSending(bool sending)
        {
            lock (_stateLock)
                _sending = sending;
        }

        private void RecordSendEvent(SendResult result)
        {
            lock (_stateLock)
            {
                _sendEventSequence++;
                _lastSendEvent = new ServiceSendEvent
                {
                    Sequence = _sendEventSequence,
                    Ok = result.Ok,
                    Stage = result.Stage,
                    ErrorCode = result.ErrorCode,
                    SentFiles = result.FileCount,
                    TotalBytes = result.TotalBytes,
                    Message = result.Ok
                        ? "已发送 " + result.FileCount.ToString(CultureInfo.InvariantCulture) + " 个文件"
                        : "发送失败: " + (result.ErrorCode ?? "unknown"),
                };
            }
        }

        private static ServiceSendSummary ToSummary(SendResult result)
            => new()
            {
                Ok = result.Ok,
                TargetSummaryHex = result.TargetSummaryHex,
                FileCount = result.FileCount,
                TotalBytes = result.TotalBytes,
                DfilePercent100 = result.DfilePercent100,
                Stage = result.Stage,
                ErrorCode = result.ErrorCode,
            };

        private static List<string> CollectValidFiles(List<string>? files)
        {
            var valid = new List<string>();
            if (files is null)
                return valid;

            foreach (var raw in files)
            {
                if (string.IsNullOrWhiteSpace(raw))
                    continue;

                string full;
                try
                {
                    full = Path.GetFullPath(raw);
                }
                catch (Exception ex) when (ex is ArgumentException
                                               or NotSupportedException
                                               or PathTooLongException)
                {
                    continue;
                }

                try
                {
                    if (File.Exists(full) &&
                        (File.GetAttributes(full) & FileAttributes.Directory) == 0)
                    {
                        valid.Add(full);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // An unreadable entry is dropped; the rest of the selection
                    // must still be delivered.
                }
            }

            return valid
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        private static bool HasUsableKey(AppConfig config)
            => !string.IsNullOrWhiteSpace(config.Auth3KeyPath)
               && File.Exists(config.Auth3KeyPath);

        private void WriteTrace(string eventTag)
        {
            try
            {
                var line = DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture)
                           + " " + eventTag + Environment.NewLine;
                lock (_traceLock)
                {
                    File.AppendAllText(SharedDataPaths.ServiceLogPath(_dataDir), line);
                }
            }
            catch
            {
                // Diagnostics must never take the service down.
            }
        }
    }
}
