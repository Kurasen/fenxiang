using System.Diagnostics;
using System.ComponentModel;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Fenxiang.App.Service;
using Fenxiang.App.Services;
using Fenxiang.Core.Auth;
using Fenxiang.Core.Config;
using Fenxiang.Core.Identity;
using Fenxiang.Core.Ipc;
using Fenxiang.Core.Modem;
using Fenxiang.Core.Startup;
using Fenxiang.Core.TextSync;
using Fenxiang.Core.Update;

namespace Fenxiang.App.UI;

internal sealed class StatusSettingsForm : Form
{
    private static readonly Color MutedColor = Color.FromArgb(96, 96, 96);
    private static readonly int[] TrayRetryDelaysMs = [300, 600, 1000, 1500, 2000, 3000];
    private static readonly int WmTaskbarCreated = unchecked((int)RegisterWindowMessage("TaskbarCreated"));

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", CharSet = CharSet.Unicode, EntryPoint = "RegisterWindowMessageW")]
    private static extern uint RegisterWindowMessage(string lpString);

    private readonly string _dataDir;
    private readonly AppConfigStore _store;
    private readonly AppConfig _config;
    private readonly System.Windows.Forms.Timer _pollTimer;

    private readonly Label _statusValue;
    private readonly Label _keyValue;
    private readonly Label _saveValue;
    private readonly Label _deviceNameValue;
    private readonly Label _fingerprintValue;
    private readonly Label _hint;
    private readonly TextBox _pathInput;
    private readonly Button _serviceButton;
    private readonly Button _checkUpdateButton;
    private readonly CheckBox _singleBroadcastBox;
    private readonly Label _modemStatusValue;
    private readonly Button _modemToggleButton;
    private readonly Button _modemBindButton;
    private readonly Button _modemUnbindButton;
    private readonly Container _trayComponents = new();
    private readonly Icon _trayIconImage;
    private readonly NotifyIcon _trayIcon;
    private readonly ContextMenuStrip _trayMenu;
    private readonly ToolStripMenuItem _trayModemItem;
    private readonly Font _trayMenuFont;

    private readonly CancellationTokenSource _formCts = new();
    private readonly bool _serviceMode;
    private readonly bool _hasStartupHint;
    private ModemShareEngine? _localModemEngine;
    private ModemStatusSnapshot _lastModemSnapshot = new();
    private bool _allowExit;
    private bool _updating;
    private bool _startupInitialized;
    private bool _serviceReachable;
    private ServiceStatusSnapshot? _lastStatus;
    private readonly IReadOnlyList<string>? _shellSendPaths;
    private Action? _openMainOverride;
    private Action? _toggleMainOverride;
    private Action? _exitOverride;
    private readonly System.Windows.Forms.Timer _trayClickTimer;

    private long? _lastReceivedSequence;
    private long? _lastSendEventSequence;
    private long? _lastModemDisconnectSequence;
    private long? _lastClipboardSequence;
    private string _trayText = "Fenxiang";
    private bool _autoStartEnabled;

    public StatusSettingsForm(IReadOnlyList<string>? shellSendPaths = null, bool serviceMode = false, string? startupHint = null)
    {
        _shellSendPaths = shellSendPaths;
        _serviceMode = serviceMode;
        _hasStartupHint = !string.IsNullOrWhiteSpace(startupHint);

        _dataDir = serviceMode ? SharedDataPaths.DefaultProgramDataDir() : AppConfigStore.DefaultAppDataDir();
        _store = new AppConfigStore(_dataDir);
        _config = _store.Load();
        _autoStartEnabled = ReadAutoStartSafe();
        if (_autoStartEnabled)
        {
            // The install folder may have moved since auto-start was enabled;
            // keep the Run entry pointing at this executable.
            TryRun(() => AutoStartManager.CreateWindows().Apply(true, ExecutablePath));
        }

        StartupLog.Write("ui.status-settings.open");

        Text = "Fenxiang " + GetDisplayVersion() + " — 后台服务设置";
        ClientSize = new Size(560, 518);
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        ShowInTaskbar = true;
        WindowState = FormWindowState.Normal;
        AllowDrop = true;
        Font = new Font("Microsoft YaHei UI", 9F);
        Icon = LoadAppIcon();

        _statusValue = CreateValueLabel(104, 16);
        _keyValue = CreateValueLabel(104, 42);
        _saveValue = CreateValueLabel(104, 68);
        _deviceNameValue = CreateValueLabel(104, 94);
        _fingerprintValue = CreateValueLabel(104, 120);
        _hint = new Label
        {
            Left = 16,
            Top = 396,
            Width = 528,
            Height = 108,
            ForeColor = MutedColor,
            Text = "就绪。",
        };
        if (_hasStartupHint)
            ShowHint(startupHint!);

        _pathInput = new TextBox
        {
            Left = 16,
            Top = 154,
            Width = 240,
            Height = 27,
            PlaceholderText = "拖入 .key、安装包(.exe/.zip/.7z) 或解压目录",
        };

        var browseButton = new Button { Text = "浏览…", Left = 262, Top = 154, Width = 68, Height = 27 };
        var importButton = new Button { Text = "导入", Left = 336, Top = 154, Width = 68, Height = 27 };
        var extractButton = new Button { Text = "从目录提取…", Left = 410, Top = 154, Width = 134, Height = 27 };
        var saveButton = new Button { Text = "更改保存位置…", Left = 16, Top = 192, Width = 126, Height = 30 };
        var nameButton = new Button { Text = "修改设备名…", Left = 150, Top = 192, Width = 126, Height = 30 };
        var openButton = new Button { Text = "打开接收文件夹", Left = 284, Top = 192, Width = 126, Height = 30 };
        var sendButton = new Button { Text = "发送文件…", Left = 418, Top = 192, Width = 124, Height = 30 };
        _serviceButton = new Button
        {
            Left = 16,
            Top = 232,
            Width = 272,
            Height = 34,
            Text = "安装并启动 Windows 后台服务",
        };
        _checkUpdateButton = new Button
        {
            Left = 296,
            Top = 232,
            Width = 116,
            Height = 34,
            Text = "检查更新",
            Visible = _config.AutoCheckUpdate,
        };
        var clearLogButton = new Button
        {
            Left = 420,
            Top = 232,
            Width = 124,
            Height = 34,
            Text = "清理日志",
        };
        _singleBroadcastBox = new CheckBox
        {
            Left = 16,
            Top = 272,
            Width = 528,
            Height = 22,
            Text = "同局域网仅显示单个广播",
            Checked = _config.SingleBroadcastPreferLan,
        };

        var modemGroup = new GroupBox
        {
            Left = 16,
            Top = 300,
            Width = 528,
            Height = 88,
            Text = "通信共享",
        };
        _modemStatusValue = new Label
        {
            Left = 12,
            Top = 22,
            Width = 504,
            Height = 20,
            AutoEllipsis = true,
            Text = "未绑定手机",
        };
        _modemToggleButton = new Button
        {
            Left = 12,
            Top = 48,
            Width = 176,
            Height = 30,
            Text = "开启通信共享",
            Enabled = false,
        };
        _modemBindButton = new Button
        {
            Left = 198,
            Top = 48,
            Width = 152,
            Height = 30,
            Text = "首次绑定手机…",
        };
        _modemUnbindButton = new Button
        {
            Left = 360,
            Top = 48,
            Width = 156,
            Height = 30,
            Text = "解除绑定",
            Enabled = false,
        };
        modemGroup.Controls.AddRange(new Control[]
        {
            _modemStatusValue,
            _modemToggleButton,
            _modemBindButton,
            _modemUnbindButton,
        });

        Controls.AddRange(new Control[]
        {
            CreateCaptionLabel("后台服务", 16, 16),
            _statusValue,
            CreateCaptionLabel("密钥状态", 16, 42),
            _keyValue,
            CreateCaptionLabel("保存位置", 16, 68),
            _saveValue,
            CreateCaptionLabel("设备名称", 16, 94),
            _deviceNameValue,
            CreateCaptionLabel("公钥指纹", 16, 120),
            _fingerprintValue,
            _pathInput,
            browseButton,
            importButton,
            extractButton,
            saveButton,
            nameButton,
            openButton,
            sendButton,
            _serviceButton,
            _checkUpdateButton,
            clearLogButton,
            _singleBroadcastBox,
            modemGroup,
            _hint,
        });

        _statusValue.Text = "查询中…";
        _keyValue.Text = string.IsNullOrWhiteSpace(_config.Auth3KeyPath) ? "未配置" : "已配置";
        _saveValue.Text = string.IsNullOrWhiteSpace(_config.SaveDirectory) ? "—" : _config.SaveDirectory;
        _deviceNameValue.Text = string.IsNullOrWhiteSpace(_config.DeviceName) ? "—" : _config.DeviceName;
        _fingerprintValue.Text = BuildFingerprint();

        browseButton.Click += (_, _) => BrowseForKey();
        importButton.Click += (_, _) => _ = ImportPathAutoAsync(_pathInput.Text.Trim());
        extractButton.Click += (_, _) => _ = ExtractFromDirectoryAsync();
        saveButton.Click += async (_, _) => await ChangeSaveDirectoryAsync();
        nameButton.Click += async (_, _) => await ChangeDeviceNameAsync();
        openButton.Click += (_, _) => OpenReceiveFolder();
        sendButton.Click += (_, _) => PickAndSendFiles();
        _serviceButton.Click += (_, _) => ToggleService();
        clearLogButton.Click += async (_, _) => await ClearLogAsync();
        _checkUpdateButton.Click += async (_, _) => await CheckForUpdatesAsync(interactive: true);
        _singleBroadcastBox.CheckedChanged += async (_, _) =>
        {
            _config.SingleBroadcastPreferLan = _singleBroadcastBox.Checked;
            _store.Save(_config);
            ShowHint("广播策略已保存，正在重载服务…");
            await ReloadAsync("广播策略已更新。");
        };
        _modemToggleButton.Click += async (_, _) => await ToggleModemAsync();
        _modemBindButton.Click += async (_, _) => await OpenModemBindDialogAsync();
        _modemUnbindButton.Click += async (_, _) => await UnbindModemAsync();
        _serviceButton.Text = IsServiceInstalled() ? "卸载 Windows 后台服务" : "安装并启动 Windows 后台服务";

        DragEnter += OnFileDragEnter;
        DragDrop += OnFileDragDrop;

        _pollTimer = new System.Windows.Forms.Timer { Interval = 2000 };
        _pollTimer.Tick += async (_, _) => await RefreshStatusAsync();
        _pollTimer.Start();

        Shown += async (_, _) => await RunStartupAsync();

        _trayMenuFont = new Font("Microsoft YaHei UI", 9.75F, FontStyle.Regular, GraphicsUnit.Point);
        _trayMenu = new ContextMenuStrip
        {
            Renderer = new TrayMenuRenderer(),
            BackColor = Color.White,
            ShowImageMargin = false,
            ShowCheckMargin = true,
            DropShadowEnabled = true,
            Font = _trayMenuFont,
        };
        ToolStripMenuItem MakeTrayItem(string text) => new(text)
        {
            AutoSize = true,
            Padding = new Padding(0, 8, 0, 8),
        };

        var trayOpenItem = MakeTrayItem("打开控制中心");
        trayOpenItem.Click += (_, _) => ShowMainWindow();
        _trayModemItem = MakeTrayItem("通信共享");
        _trayModemItem.CheckOnClick = false;
        _trayModemItem.Click += async (_, _) => await OnTrayModemClickAsync();
        var traySendClipboardItem = MakeTrayItem("发送剪贴板到手机");
        traySendClipboardItem.Click += async (_, _) => await SendClipboardTextAsync();
        var trayExitItem = MakeTrayItem("退出");
        trayExitItem.Click += (_, _) =>
        {
            StartupLog.Write("ui.tray_menu.exit");
            ExitApplication();
        };

        _trayMenu.Items.AddRange(new ToolStripItem[]
        {
            trayOpenItem,
            new ToolStripSeparator(),
            _trayModemItem,
            traySendClipboardItem,
            new ToolStripSeparator(),
            trayExitItem,
        });
        _trayMenu.Opening += (_, _) => _ = RefreshStatusAsync();

        _trayIconImage = LoadTrayIcon();
        _trayIcon = new NotifyIcon(_trayComponents)
        {
            Icon = _trayIconImage,
            Text = "Fenxiang",
            ContextMenuStrip = _trayMenu,
            Visible = false,
        };
        // Debounce left clicks so a double click toggles the tray panel only once
        // instead of opening and immediately closing it again.
        _trayClickTimer = new System.Windows.Forms.Timer(_trayComponents) { Interval = 180 };
        _trayClickTimer.Tick += (_, _) =>
        {
            _trayClickTimer.Stop();
            ToggleMainWindow();
        };
        _trayIcon.MouseClick += (_, e) =>
        {
            if (e.Button != MouseButtons.Left)
                return;
            _trayClickTimer.Stop();
            _trayClickTimer.Start();
        };

        FormClosing += OnMainFormClosing;
        FormClosed += (_, _) =>
        {
            // This form doubles as the long-lived tray controller. Only a real
            // exit may tear down the tray icon and polling; closing the settings
            // window (any close reason) while the control center keeps running
            // must leave the notification-area icon registered.
            if (!_allowExit)
                return;

            _pollTimer.Stop();
            _pollTimer.Dispose();
            _trayIcon.Visible = false;
            _trayIcon.Dispose();
            _trayMenu.Dispose();
            _trayMenuFont.Dispose();
            _trayComponents.Dispose();
            _trayIconImage.Dispose();
            _localModemEngine?.Dispose();
            _localModemEngine = null;
            _formCts.Cancel();
            _formCts.Dispose();
        };

        TryRun(() => ContextMenuManager.CreateWindows().Apply(true, ExecutablePath));
    }

    private static string ExecutablePath => Application.ExecutablePath;

    private static string GetDisplayVersion()
    {
        var info = typeof(StatusSettingsForm).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(info))
        {
            var plus = info.IndexOf('+');
            var clean = plus >= 0 ? info[..plus] : info;
            return "v" + clean.TrimStart('v', 'V');
        }

        var v = typeof(StatusSettingsForm).Assembly.GetName().Version;
        return v is null ? "v0.0.0" : $"v{v.Major}.{v.Minor}.{v.Build}";
    }

    private string ServiceIpcPath => SharedDataPaths.IpcPath(_dataDir);

    private static string BuildFingerprint()
    {
        try
        {
            var identity = LocalIdentityStore.LoadOrCreate(SharedDataPaths.KeysDirectory(SharedDataPaths.DefaultProgramDataDir()));
            var spki = identity.PublicSpki;
            if (spki is null || spki.Length == 0)
            {
                return "不可用";
            }

            var hex = Convert.ToHexString(SHA256.HashData(spki));
            var parts = new string[hex.Length / 2];
            for (var i = 0; i < parts.Length; i++)
            {
                parts[i] = hex.Substring(i * 2, 2);
            }

            return string.Join(":", parts);
        }
        catch
        {
            return "不可用";
        }
    }

    private static Icon LoadTrayIcon()
    {
        try
        {
            using var stream = typeof(StatusSettingsForm).Assembly.GetManifestResourceStream("Fenxiang.App.Assets.tray.ico");
            if (stream is not null)
            {
                return new Icon(stream, SystemInformation.SmallIconSize);
            }
        }
        catch
        {
            // ignore and fall back
        }

        return LoadAppIcon();
    }

    private static Icon LoadAppIcon()
    {
        try
        {
            using var stream = typeof(StatusSettingsForm).Assembly.GetManifestResourceStream("Fenxiang.App.Assets.app.ico");
            if (stream is not null)
            {
                return new Icon(stream);
            }
        }
        catch
        {
            // ignore and fall back
        }

        return (Icon)SystemIcons.Application.Clone();
    }

    private static Label CreateCaptionLabel(string text, int x, int y) => new()
    {
        Text = text,
        Left = x,
        Top = y,
        Width = 84,
        Height = 20,
        ForeColor = MutedColor,
        TextAlign = ContentAlignment.MiddleLeft,
    };

    private static Label CreateValueLabel(int x, int y) => new()
    {
        Left = x,
        Top = y,
        Width = 440,
        Height = 20,
        AutoEllipsis = true,
        TextAlign = ContentAlignment.MiddleLeft,
    };

    private void ShowHint(string message)
    {
        _hint.Text = message;
    }

    private void BrowseForKey()
    {
        using var dialog = new OpenFileDialog
        {
            Title = "选择密钥文件或安装包",
            Filter = "支持的文件 (*.key;*.exe;*.zip;*.7z)|*.key;*.exe;*.zip;*.7z|所有文件 (*.*)|*.*",
            AutoUpgradeEnabled = false,
        };

        if (dialog.ShowDialog(this) == DialogResult.OK)
        {
            _pathInput.Text = dialog.FileName;
            _ = ImportPathAutoAsync(dialog.FileName);
        }
    }

    private Task ImportPathAutoAsync(string path)
    {
        if (Directory.Exists(path))
            return ExtractFromDirectoryPathAsync(path);

        var ext = Path.GetExtension(path);
        if (string.Equals(ext, ".exe", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(ext, ".zip", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(ext, ".7z", StringComparison.OrdinalIgnoreCase))
        {
            return ExtractFromInstallerAsync(path);
        }

        return ImportKeyAsync(path);
    }

    private async Task ImportKeyAsync(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            ShowHint("请先选择 .key 密钥文件。");
            return;
        }

        if (!File.Exists(path) || !string.Equals(Path.GetExtension(path), ".key", StringComparison.OrdinalIgnoreCase))
        {
            ShowHint("请选择有效的 .key 密钥文件。");
            return;
        }

        try
        {
            var destination = AuthKeyLoader.ImportKeyFile(path, _dataDir);
            _config.Auth3KeyPath = destination;
            _store.Save(_config);
            _pathInput.Text = destination;
            ShowHint("密钥导入成功，正在重载服务…");
            await ReloadAsync("密钥导入成功。");
            await RefreshStatusAsync();
        }
        catch (Exception ex)
        {
            ShowHint($"导入密钥失败：{ex.Message}");
        }
    }

    private async Task ExtractFromDirectoryAsync()
    {
        using var dialog = new FolderBrowserDialog
        {
            Description = "选择包含 .key 文件与配套组件的本地目录",
            ShowNewFolderButton = false,
        };

        if (dialog.ShowDialog(this) != DialogResult.OK || string.IsNullOrWhiteSpace(dialog.SelectedPath))
        {
            return;
        }

        await ExtractFromDirectoryPathAsync(dialog.SelectedPath);
    }

    private async Task ExtractFromDirectoryPathAsync(string directoryPath)
    {
        try
        {
            ShowHint("正在从目录提取密钥配置…");
            var destination = await Task.Run(
                () => LocalKeyExtractor.ImportFromDirectory(directoryPath, _dataDir)).ConfigureAwait(true);
            _config.Auth3KeyPath = destination;
            _store.Save(_config);
            _pathInput.Text = destination;
            ShowHint("目录提取成功，正在重载服务…");
            await ReloadAsync("密钥提取并导入成功。");
            await RefreshStatusAsync();
        }
        catch (Exception ex)
        {
            ShowHint($"目录提取失败：{ex.Message}");
        }
    }

    private async Task ExtractFromInstallerAsync(string archivePath, bool allowWingetPrompt = true)
    {
        try
        {
            ShowHint("正在解包安装包并提取密钥配置，请稍候…");
            var destination = await Task.Run(
                () => LocalKeyExtractor.ImportFromArchiveOrInstaller(archivePath, _dataDir)).ConfigureAwait(true);
            _config.Auth3KeyPath = destination;
            _store.Save(_config);
            _pathInput.Text = destination;
            ShowHint("安装包提取成功，正在重载服务…");
            await ReloadAsync("已从安装包完成自动配置。");
            await RefreshStatusAsync();
        }
        catch (ArchiverNotFoundException) when (allowWingetPrompt)
        {
            var answer = MessageBox.Show(
                this,
                "未检测到 7-Zip 解压工具。\n\n是否使用 Windows 自带的 winget 自动安装 7-Zip 并继续配置？",
                "需要安装 7-Zip",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question);

            if (answer != DialogResult.Yes)
            {
                ShowHint("已取消自动安装；您可安装 7-Zip 后再拖入，或直接拖入解压文件夹。");
                return;
            }

            ShowHint("正在通过 winget 自动安装 7-Zip，请稍候…");
            var (installed, detail) = await Task.Run(() =>
            {
                var ok = LocalKeyExtractor.TryInstallSevenZipViaWinget(out var msg);
                return (ok, msg);
            }).ConfigureAwait(true);

            if (!installed)
            {
                ShowHint(detail);
                return;
            }

            await ExtractFromInstallerAsync(archivePath, allowWingetPrompt: false);
        }
        catch (Exception ex)
        {
            ShowHint($"安装包提取失败：{ex.Message}");
        }
    }

    private async Task ChangeSaveDirectoryAsync()
    {
        using var dialog = new FolderBrowserDialog
        {
            Description = "选择接收文件的保存目录",
            ShowNewFolderButton = true,
        };

        if (dialog.ShowDialog(this) != DialogResult.OK)
        {
            return;
        }

        _config.SaveDirectory = dialog.SelectedPath;
        _store.Save(_config);
        _saveValue.Text = dialog.SelectedPath;
        ShowHint("保存位置已更新，正在重载服务…");
        await ReloadAsync("保存位置已更新。");
        await RefreshStatusAsync();
    }

    private async Task ChangeDeviceNameAsync()
    {
        var current = string.IsNullOrWhiteSpace(_config.DeviceName) ? Environment.MachineName : _config.DeviceName;
        var input = PromptDeviceName(current);
        if (input is null)
        {
            return;
        }

        _config.DeviceName = AppConfig.SanitizeDeviceName(input);
        _store.Save(_config);
        _deviceNameValue.Text = _config.DeviceName;
        ShowHint("设备名已更新，正在重载服务…");
        await ReloadAsync("设备名已更新。");
        await RefreshStatusAsync();
    }

    private string? PromptDeviceName(string current)
    {
        using var dialog = new Form
        {
            Text = "修改设备名",
            ClientSize = new Size(340, 130),
            FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false,
            MinimizeBox = false,
            StartPosition = FormStartPosition.CenterParent,
            ShowInTaskbar = false,
            Font = Font,
        };

        var label = new Label { Text = "设备名称", Left = 16, Top = 18, Width = 300, Height = 20 };
        var textBox = new TextBox { Left = 16, Top = 42, Width = 308, Height = 27, Text = current };
        var okButton = new Button { Text = "确定", DialogResult = DialogResult.OK, Left = 168, Top = 84, Width = 74, Height = 30 };
        var cancelButton = new Button { Text = "取消", DialogResult = DialogResult.Cancel, Left = 250, Top = 84, Width = 74, Height = 30 };

        dialog.Controls.AddRange(new Control[] { label, textBox, okButton, cancelButton });
        dialog.AcceptButton = okButton;
        dialog.CancelButton = cancelButton;

        return dialog.ShowDialog(this) == DialogResult.OK ? textBox.Text.Trim() : null;
    }

    internal void OpenReceiveFolder()
    {
        var target = string.IsNullOrWhiteSpace(_config.SaveDirectory) ? _dataDir : _config.SaveDirectory;
        try
        {
            if (!Directory.Exists(target))
            {
                Directory.CreateDirectory(target);
            }

            Process.Start(new ProcessStartInfo("explorer.exe", $"\"{target}\"") { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            ShowHint($"打开文件夹失败：{ex.Message}");
        }
    }

    internal void PickAndSendFiles()
    {
        using var dialog = new OpenFileDialog
        {
            Title = "选择要发送的文件",
            Multiselect = true,
            AutoUpgradeEnabled = false,
        };

        var owner = Visible ? this : null;
        if (dialog.ShowDialog(owner) == DialogResult.OK)
        {
            _ = EnqueueSendAsync(dialog.FileNames);
        }
    }

    private void ToggleService()
    {
        var installed = _serviceButton.Text.StartsWith("卸载", StringComparison.Ordinal);
        RunElevated(installed ? "--uninstall-service" : "--install-service");
        ShowHint(installed ? "已请求卸载后台服务…" : "已请求安装后台服务…");
        _serviceButton.Text = installed ? "安装并启动 Windows 后台服务" : "卸载 Windows 后台服务";
    }

    private static void RunElevated(string argument)
    {
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = ExecutablePath,
                Arguments = argument,
                UseShellExecute = true,
                Verb = "runas",
            });
        }
        catch (Exception ex)
        {
            MessageBox.Show($"无法启动提权进程：{ex.Message}", "Fenxiang", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private bool IsServiceInstalled()
    {
        try
        {
            var state = ServiceInstaller.QueryState();
            return state == ServiceState.Running
                || state == ServiceState.StartPending
                || state == ServiceState.Stopped
                || state == ServiceState.StopPending;
        }
        catch
        {
            return false;
        }
    }

    private async Task ClearLogAsync()
    {
        var serviceCleared = false;
        try
        {
            var response = await ServiceIpcClient.TrySendAsync(
                ServiceIpcPath,
                new ServiceIpcRequest { Command = "clear_log" },
                2000,
                CancellationToken.None).ConfigureAwait(true);
            serviceCleared = response is { Ok: true };
        }
        catch
        {
            // Fall back to direct clear when service is not running.
        }

        if (!serviceCleared)
        {
            serviceCleared = StartupLog.Clear(SharedDataPaths.ServiceLogPath(_dataDir));
        }

        // Also clear per-user startup.log if present.
        StartupLog.Clear();

        ShowHint(serviceCleared ? "日志已清理。" : "已清理本机用户日志；后台服务日志需在服务运行时清理。");
    }

    private async Task ReloadAsync(string successMessage)
    {
        try
        {
            var response = await ServiceIpcClient.TrySendAsync(
                ServiceIpcPath,
                new ServiceIpcRequest { Command = "reload" },
                2000,
                CancellationToken.None).ConfigureAwait(true);

            ShowHint(response is { Ok: true } ? successMessage : "已保存；后台服务未能重载，稍后自动生效。");
        }
        catch
        {
            ShowHint("已保存；后台服务当前不可用。");
        }
    }

    internal async Task EnqueueSendAsync(IReadOnlyList<string> files)
    {
        if (files.Count == 0)
        {
            return;
        }

        try
        {
            var response = await ServiceIpcClient.TrySendAsync(
                ServiceIpcPath,
                new ServiceIpcRequest { Command = "enqueue_send", Files = files.ToList() },
                8000,
                CancellationToken.None).ConfigureAwait(true);

            ShowHint(response is { Ok: true }
                ? $"已提交 {files.Count} 个文件到发送队列。"
                : $"发送请求失败：{response?.Error ?? "后台服务未响应"}");
        }
        catch (Exception ex)
        {
            ShowHint($"发送请求失败：{ex.Message}");
        }
    }

    private async Task RefreshStatusAsync()
    {
        try
        {
            var response = await ServiceIpcClient.TrySendAsync(
                ServiceIpcPath,
                new ServiceIpcRequest { Command = "status" },
                800,
                CancellationToken.None).ConfigureAwait(true);

            if (response is { Ok: true, Status: { } status })
            {
                _lastStatus = status;
                _serviceReachable = true;
                _statusValue.Text = status.Running
                    ? (status.Sending ? "正在发送" : "运行中")
                    : "已停止";
                _keyValue.Text = status.HasKey ? "已配置" : "未配置";
                _saveValue.Text = string.IsNullOrWhiteSpace(status.SaveDirectory) ? "—" : status.SaveDirectory;
                _deviceNameValue.Text = string.IsNullOrWhiteSpace(status.DeviceName) ? "—" : status.DeviceName;

                if (_lastReceivedSequence is long previousReceived && status.ReceivedSequence > previousReceived)
                {
                    var batchText = status.LastReceivedBatch is { } batch
                        ? $"{batch.FileCount} 个文件"
                        : "新文件";
                    ShowHint($"已自动接收 {batchText}");
                }

                if (_lastSendEventSequence is long previousSend && status.SendEventSequence > previousSend)
                {
                    var ev = status.LastSendEvent;
                    ShowHint(ev is null
                        ? "发送状态已更新。"
                        : ev.Ok
                            ? $"发送成功：{ev.SentFiles} 个文件。"
                            : $"发送失败：{ev.Message}");
                }

                _lastReceivedSequence = status.ReceivedSequence;
                _lastSendEventSequence = status.SendEventSequence;
                if (_lastModemDisconnectSequence is null)
                {
                    _lastModemDisconnectSequence = status.ModemDisconnectSequence;
                }
                else if (status.ModemDisconnectSequence > _lastModemDisconnectSequence &&
                         status.LastModemDisconnect is { } modemDisc)
                {
                    TryShowModemDisconnectToast(modemDisc, allowInitial: false);
                }

                if (_lastClipboardSequence is not long previousClip || status.ClipboardSequence < previousClip)
                {
                    // First poll, or the service restarted and its counter reset.
                    _lastClipboardSequence = status.ClipboardSequence;
                }
                else if (status.ClipboardSequence > previousClip &&
                         !string.IsNullOrEmpty(status.LastClipboardText))
                {
                    _lastClipboardSequence = status.ClipboardSequence;
                    ApplyRemoteClipboard(status.LastClipboardText!);
                }

                if (status.Modem is not null)
                    ApplyModemSnapshot(status.Modem);
            }
            else
            {
                _lastStatus = null;
                _serviceReachable = false;
                _statusValue.Text = "后台服务未响应";
                _keyValue.Text = string.IsNullOrWhiteSpace(_config.Auth3KeyPath) ? "未配置" : "已配置";
                _saveValue.Text = string.IsNullOrWhiteSpace(_config.SaveDirectory) ? "—" : _config.SaveDirectory;
                _deviceNameValue.Text = string.IsNullOrWhiteSpace(_config.DeviceName) ? "—" : _config.DeviceName;
                if (!_serviceMode && _localModemEngine is not null)
                    ApplyModemSnapshot(_localModemEngine.GetSnapshot());
            }
        }
        catch
        {
            _statusValue.Text = "后台服务未响应";
        }

        _serviceButton.Text = IsServiceInstalled() ? "卸载 Windows 后台服务" : "安装并启动 Windows 后台服务";
        EnsureTrayIconAlive();
    }

    /// <summary>
    /// Self-healing tray registration: if the notification-area icon ever goes
    /// missing while the process is still alive (shell hiccup, icon removed by
    /// the taskbar), re-add it on the next poll.
    /// </summary>
    private void EnsureTrayIconAlive()
    {
        if (IsDisposed || !_startupInitialized)
            return;

        try
        {
            if (_trayIcon.Visible && IsTrayIconRegistered())
                return;

            _trayIcon.Visible = true;
            if (!IsTrayIconRegistered())
            {
                _trayIcon.Visible = false;
                _trayIcon.Visible = true;
            }

            if (IsTrayIconRegistered())
            {
                StartupLog.Write("ui.tray_icon.recovered");
                var text = _trayText;
                _trayText = string.Empty;
                SetTrayText(text);
            }
        }
        catch
        {
            // Best effort only; never let tray recovery break status polling.
        }
    }

    private void ApplyRemoteClipboard(string text)
    {
        var length = text.Length;
        var applied = false;
        try
        {
            // SetDataObject with retries: the clipboard is a shared OS resource
            // that another process may hold open for a few milliseconds.
            System.Windows.Forms.Clipboard.SetDataObject(text, true, 5, 80);
            applied = true;
        }
        catch (Exception ex) when (ex is ExternalException or ArgumentException)
        {
            StartupLog.Write("clipboard_set_failed:" + ex.GetType().Name);
        }

        var body = applied
            ? $"已同步剪贴板文本（{length} 字），可直接粘贴。"
            : $"收到剪贴板文本（{length} 字），但写入系统剪贴板失败，请重新分享。";
        ShowHint(body);
        _ = Task.Run(() => NativeToastNotifier.TryShow("Fenxiang — 剪贴板已同步", body, openDirectory: null));
    }

    /// <summary>
    /// Reads the Windows clipboard and pushes it to the phone-side FenxiangClip
    /// receiver through the background service. Text is preferred when the
    /// clipboard holds both; an image-only clipboard (for example a screenshot)
    /// is encoded as PNG and sent with the <c>send_image</c> command.
    /// </summary>
    internal async Task<ClipboardSendOutcome> SendClipboardTextAsync()
    {
        string text;
        try
        {
            text = System.Windows.Forms.Clipboard.ContainsText()
                ? System.Windows.Forms.Clipboard.GetText() ?? string.Empty
                : string.Empty;
        }
        catch (Exception ex) when (ex is ExternalException or ArgumentException)
        {
            var readFailed = "读取剪贴板失败：" + ex.GetType().Name;
            ShowHint(readFailed);
            return new ClipboardSendOutcome(false, readFailed);
        }

        if (text.Length == 0)
        {
            byte[]? png = TryReadClipboardImagePng();
            if (png is { Length: > 0 })
                return await SendClipboardImageAsync(png).ConfigureAwait(true);

            const string emptyMessage = "剪贴板为空，没有可发送的文本或图片。";
            ShowHint(emptyMessage);
            _ = Task.Run(() => NativeToastNotifier.TryShow("Fenxiang — 发送剪贴板", emptyMessage, openDirectory: null));
            return new ClipboardSendOutcome(false, emptyMessage);
        }

        if (text.Length > TextSyncProtocol.MaxTextChars)
        {
            var tooLong = $"剪贴板文本过长（{text.Length} 字，上限 {TextSyncProtocol.MaxTextChars} 字）。";
            ShowHint(tooLong);
            _ = Task.Run(() => NativeToastNotifier.TryShow("Fenxiang — 发送剪贴板", tooLong, openDirectory: null));
            return new ClipboardSendOutcome(false, tooLong);
        }

        ServiceIpcResponse? response;
        try
        {
            response = await ServiceIpcClient.TrySendAsync(
                ServiceIpcPath,
                new ServiceIpcRequest { Command = "send_text", Text = text },
                8000,
                CancellationToken.None).ConfigureAwait(true);
        }
        catch (Exception ex)
        {
            var sendFailed = "发送剪贴板失败：" + ex.GetType().Name;
            ShowHint(sendFailed);
            return new ClipboardSendOutcome(false, sendFailed);
        }

        if (response is { Ok: true })
        {
            var target = response.TextResult?.TargetName;
            var body = string.IsNullOrWhiteSpace(target)
                ? $"已发送剪贴板文本（{text.Length} 字）。"
                : $"已发送剪贴板文本（{text.Length} 字）到 {target}。";
            ShowHint(body);
            _ = Task.Run(() => NativeToastNotifier.TryShow("Fenxiang — 剪贴板已发送", body, openDirectory: null));
            return new ClipboardSendOutcome(true, body);
        }
        else
        {
            var body = "发送剪贴板失败：" + DescribeTextSendError(response?.Error);
            ShowHint(body);
            _ = Task.Run(() => NativeToastNotifier.TryShow("Fenxiang — 剪贴板发送失败", body, openDirectory: null));
            return new ClipboardSendOutcome(false, body);
        }
    }

    /// <summary>
    /// Reads an image from the Windows clipboard and encodes it as PNG.
    /// WPF's reader is tried first because it preserves the alpha channel of
    /// CF_DIBV5 screenshots and accepts the "PNG" clipboard format directly;
    /// the GDI+ reader is the fallback for formats WPF cannot decode. Returns
    /// null when the clipboard holds no readable image.
    /// </summary>
    private static byte[]? TryReadClipboardImagePng()
    {
        for (int attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                if (System.Windows.Clipboard.ContainsImage())
                {
                    var source = System.Windows.Clipboard.GetImage();
                    if (source is not null)
                    {
                        var encoder = new System.Windows.Media.Imaging.PngBitmapEncoder();
                        encoder.Frames.Add(System.Windows.Media.Imaging.BitmapFrame.Create(source));
                        using var png = new MemoryStream();
                        encoder.Save(png);
                        if (png.Length > 0)
                            return png.ToArray();
                    }
                }
                break;
            }
            catch (COMException) when (attempt < 2)
            {
                // Another process (clipboard manager, screenshot tool) briefly
                // holds the clipboard open; retry after a short pause.
                Thread.Sleep(40);
            }
            catch (Exception ex) when (ex is ExternalException or NotSupportedException or ArgumentException or IOException)
            {
                StartupLog.Write("clipboard_image_wpf_failed:" + ex.GetType().Name);
                break;
            }
        }

        for (int attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                if (!System.Windows.Forms.Clipboard.ContainsImage())
                    return null;
                using var image = System.Windows.Forms.Clipboard.GetImage();
                if (image is null)
                    return null;
                using var png = new MemoryStream();
                image.Save(png, System.Drawing.Imaging.ImageFormat.Png);
                return png.Length > 0 ? png.ToArray() : null;
            }
            catch (COMException) when (attempt < 2)
            {
                Thread.Sleep(40);
            }
            catch (Exception ex) when (ex is ExternalException or ArgumentException or IOException or InvalidOperationException)
            {
                StartupLog.Write("clipboard_image_gdi_failed:" + ex.GetType().Name);
                return null;
            }
        }
        return null;
    }

    /// <summary>
    /// Writes the PNG to a private temp file and asks the background service to
    /// push it to the phone. The service runs as LocalSystem and reads the file
    /// over the loopback IPC; the temp directory is always removed afterwards.
    /// </summary>
    private async Task<ClipboardSendOutcome> SendClipboardImageAsync(byte[] png)
    {
        if (png.LongLength > TextSyncProtocol.MaxImageBytes)
        {
            var tooLarge = $"剪贴板图片过大（{FormatBytes(png.LongLength)}，上限 {FormatBytes(TextSyncProtocol.MaxImageBytes)}）。";
            ShowHint(tooLarge);
            _ = Task.Run(() => NativeToastNotifier.TryShow("Fenxiang — 发送剪贴板", tooLarge, openDirectory: null));
            return new ClipboardSendOutcome(false, tooLarge);
        }

        string? tempDir = null;
        try
        {
            tempDir = Path.Combine(Path.GetTempPath(), "fenxiang-clip", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tempDir);
            var stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss");
            var path = Path.Combine(tempDir, $"clipboard-{stamp}.png");
            File.WriteAllBytes(path, png);

            ServiceIpcResponse? response;
            try
            {
                response = await ServiceIpcClient.TrySendAsync(
                    ServiceIpcPath,
                    new ServiceIpcRequest { Command = "send_image", ImagePath = path },
                    60000,
                    CancellationToken.None).ConfigureAwait(true);
            }
            catch (Exception ex)
            {
                var sendFailed = "发送剪贴板图片失败：" + ex.GetType().Name;
                ShowHint(sendFailed);
                return new ClipboardSendOutcome(false, sendFailed);
            }

            if (response is { Ok: true })
            {
                var target = response.TextResult?.TargetName;
                var body = string.IsNullOrWhiteSpace(target)
                    ? $"已发送剪贴板图片（{FormatBytes(png.LongLength)}）。"
                    : $"已发送剪贴板图片（{FormatBytes(png.LongLength)}）到 {target}。";
                ShowHint(body);
                _ = Task.Run(() => NativeToastNotifier.TryShow("Fenxiang — 剪贴板图片已发送", body, openDirectory: null));
                return new ClipboardSendOutcome(true, body);
            }

            var failed = "发送剪贴板图片失败：" + DescribeTextSendError(response?.Error);
            ShowHint(failed);
            _ = Task.Run(() => NativeToastNotifier.TryShow("Fenxiang — 剪贴板图片发送失败", failed, openDirectory: null));
            return new ClipboardSendOutcome(false, failed);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            var fileFailed = "准备剪贴板图片失败：" + ex.GetType().Name;
            ShowHint(fileFailed);
            return new ClipboardSendOutcome(false, fileFailed);
        }
        finally
        {
            if (tempDir is not null)
            {
                try
                {
                    Directory.Delete(tempDir, recursive: true);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // Best effort; the OS temp cleaner removes leftovers.
                }
            }
        }
    }

    private static string FormatBytes(long bytes) => bytes >= 1024 * 1024
        ? $"{bytes / 1024.0 / 1024.0:F1} MB"
        : $"{Math.Max(1, (bytes + 1023) / 1024)} KB";

    private static string DescribeTextSendError(string? error) => error switch
    {
        null or "" => "后台服务未响应",
        "no_target" => "未发现手机，请确认手机与电脑在同一 Wi-Fi 且已打开「Fenxiang 剪贴板」",
        "connect_failed" => "连接手机 5690 端口失败，请确认手机端「Fenxiang 剪贴板」正在运行",
        "timeout" => "连接手机超时，请确认手机端 App 正在运行",
        "rejected" => "手机端拒绝了这条消息",
        "text_empty" => "剪贴板为空",
        "text_too_large" => "文本过长",
        "image_missing" => "读取剪贴板图片失败",
        "image_empty" => "剪贴板图片为空",
        "image_too_large" => $"图片过大，超出手机端上限（{FormatBytes(TextSyncProtocol.MaxImageBytes)}）",
        "image_changed" => "图片在发送过程中被修改，请重试",
        "image_io" => "手机端保存图片失败",
        "image_decode_failed" => "手机端无法解码这张图片",
        "unsupported" => "手机端 App 版本过旧，暂不支持该消息类型，请更新手机端",
        "bad_payload" => "手机端无法解析这条消息",
        "bad_ack" => "手机端返回了无法识别的内容",
        _ => error,
    };

    private ModemShareEngine EnsureLocalModemEngine()
    {
        if (_localModemEngine is not null)
            return _localModemEngine;

        _localModemEngine = new ModemShareEngine(SharedDataPaths.ModemTrustPath(_dataDir));
        _localModemEngine.SessionDisconnected += summary =>
        {
            var rxBytes = Math.Max(0, summary.RxBytes);
            var txBytes = Math.Max(0, summary.TxBytes);
            var totalBytes = rxBytes + txBytes;
            var body = $"本次使用流量 {DModemProtocol.FormatTrafficBytes(totalBytes)}，下行 {DModemProtocol.FormatTrafficBytes(rxBytes)}，上行 {DModemProtocol.FormatTrafficBytes(txBytes)}";
            _ = Task.Run(() => NativeToastNotifier.TryShow("通信共享已断开", body, openDirectory: null, persistent: true));
        };
        return _localModemEngine;
    }

    private void TryShowModemDisconnectToast(ServiceModemDisconnectEvent? ev, bool allowInitial = false)
    {
        if (ev is null || ev.Sequence <= 0)
            return;

        if (!allowInitial && _lastModemDisconnectSequence is null)
        {
            _lastModemDisconnectSequence = ev.Sequence;
            return;
        }

        if (_lastModemDisconnectSequence is long prev && ev.Sequence <= prev)
            return;

        _lastModemDisconnectSequence = ev.Sequence;
        var rxBytes = Math.Max(0, ev.RxBytes);
        var txBytes = Math.Max(0, ev.TxBytes);
        var totalBytes = rxBytes + txBytes;
        var body = $"本次使用流量 {DModemProtocol.FormatTrafficBytes(totalBytes)}，下行 {DModemProtocol.FormatTrafficBytes(rxBytes)}，上行 {DModemProtocol.FormatTrafficBytes(txBytes)}";
        _ = Task.Run(() => NativeToastNotifier.TryShow("通信共享已断开", body, openDirectory: null, persistent: true));
    }

    private string LocalDeviceName => string.IsNullOrWhiteSpace(_config.DeviceName)
        ? Environment.MachineName
        : _config.DeviceName;

    private void ApplyModemSnapshot(ModemStatusSnapshot snap)
    {
        _lastModemSnapshot = snap;
        var peer = string.IsNullOrWhiteSpace(snap.PeerDeviceName) ? "手机" : snap.PeerDeviceName;
        var isConnected = string.Equals(snap.State, "connected", StringComparison.Ordinal);
        var isBusy = snap.State is "connecting" or "disconnecting" or "binding" or "awaiting_pin";

        if (isConnected)
        {
            var rxMb = snap.RxBytes / 1048576.0;
            var txMb = snap.TxBytes / 1048576.0;
            _modemStatusValue.Text = $"已连接 {peer} · 网关 {snap.PeerP2pIp} · ↓{rxMb:F2} / ↑{txMb:F2} MB";
            _modemToggleButton.Text = "断开通信共享";
            _modemToggleButton.Enabled = true;
            _modemBindButton.Enabled = false;
            _modemUnbindButton.Enabled = false;
        }
        else if (isBusy)
        {
            _modemStatusValue.Text = string.IsNullOrWhiteSpace(snap.Message) ? "正在处理…" : snap.Message;
            _modemToggleButton.Enabled = false;
            _modemBindButton.Enabled = false;
            _modemUnbindButton.Enabled = false;
        }
        else if (snap.Bound)
        {
            _modemStatusValue.Text = $"已绑定 {peer} · {snap.Message}";
            _modemToggleButton.Text = "开启通信共享";
            _modemToggleButton.Enabled = true;
            _modemBindButton.Enabled = true;
            _modemUnbindButton.Enabled = true;
        }
        else
        {
            _modemStatusValue.Text = string.IsNullOrWhiteSpace(snap.Message) || snap.Message == "未连接"
                ? "未绑定手机"
                : snap.Message;
            _modemToggleButton.Text = "开启通信共享";
            _modemToggleButton.Enabled = false;
            _modemBindButton.Enabled = true;
            _modemUnbindButton.Enabled = false;
        }

        if (isConnected)
        {
            _trayModemItem.Checked = true;
            _trayModemItem.Enabled = true;
            _trayModemItem.Text = "通信共享";
            SetTrayText("Fenxiang — 通信共享已连接");
        }
        else if (isBusy)
        {
            _trayModemItem.Checked = string.Equals(snap.State, "disconnecting", StringComparison.Ordinal);
            _trayModemItem.Enabled = false;
            _trayModemItem.Text = string.Equals(snap.State, "disconnecting", StringComparison.Ordinal)
                ? "断开通信共享…"
                : "连接通信共享…";
            SetTrayText("Fenxiang — 通信共享处理中…");
        }
        else if (snap.Bound)
        {
            _trayModemItem.Checked = false;
            _trayModemItem.Enabled = true;
            _trayModemItem.Text = "通信共享";
            SetTrayText("Fenxiang");
        }
        else
        {
            _trayModemItem.Checked = false;
            _trayModemItem.Enabled = true;
            _trayModemItem.Text = "通信共享";
            SetTrayText("Fenxiang");
        }
    }

    private void SetTrayText(string text)
    {
        if (string.Equals(_trayText, text, StringComparison.Ordinal))
            return;
        _trayText = text;
        TryRun(() => _trayIcon.Text = text);
    }

    private void ShowMainWindow()
    {
        if (_openMainOverride is not null)
        {
            _openMainOverride();
            return;
        }

        ShowSettingsWindow();
    }

    private void ToggleMainWindow()
    {
        if (_toggleMainOverride is not null)
        {
            _toggleMainOverride();
            return;
        }

        ShowMainWindow();
    }

    internal void ShowSettingsWindow()
    {
        ShowInTaskbar = true;
        Show();
        if (WindowState == FormWindowState.Minimized)
            WindowState = FormWindowState.Normal;
        Activate();
    }

    /// <summary>
    /// Wires the control-center shell as the visible main window. The tray icon and
    /// all background polling stay in this form, which is only shown when the user
    /// opens the full settings window from the control center.
    /// </summary>
    internal void AttachControlCenter(Action openMain, Action toggleMain, Action exitApp)
    {
        _openMainOverride = openMain;
        _toggleMainOverride = toggleMain;
        _exitOverride = exitApp;
    }

    /// <summary>Starts tray registration, status polling and startup tasks while hidden.</summary>
    internal void BeginHeadless()
    {
        // Force a window handle for this hidden controller so it receives the
        // TaskbarCreated broadcast and can restore the tray icon after an
        // Explorer restart.
        _ = Handle;
        _ = RunStartupAsync();
    }

    private async Task RunStartupAsync()
    {
        if (_startupInitialized)
            return;
        _startupInitialized = true;

        _ = EnsureTrayIconVisibleAsync();
        await RefreshStatusAsync();
        if (_shellSendPaths is { Count: > 0 })
        {
            await EnqueueSendAsync(_shellSendPaths);
        }
        if (_serviceMode && !_hasStartupHint)
        {
            CheckServicePathMismatch();
            if (IsDisposed)
                return;
        }

        if (_config.AutoCheckUpdate)
            _ = CheckForUpdatesAsync(interactive: false);
    }

    internal ControlCenterSnapshot GetControlCenterSnapshot()
    {
        var status = _lastStatus;
        var modem = _lastModemSnapshot;
        var saveDirectory = status is { SaveDirectory.Length: > 0 }
            ? status.SaveDirectory
            : (_config.SaveDirectory ?? string.Empty);
        var deviceName = status is { DeviceName.Length: > 0 }
            ? status.DeviceName
            : LocalDeviceName;

        return new ControlCenterSnapshot(
            Version: GetDisplayVersion(),
            ServiceReachable: _serviceReachable,
            ShareRunning: _serviceReachable && (status?.Running ?? false),
            Sending: status?.Sending ?? false,
            HasKey: status?.HasKey ?? !string.IsNullOrWhiteSpace(_config.Auth3KeyPath),
            DeviceName: deviceName,
            SaveDirectory: saveDirectory,
            Hint: _hint.Text ?? string.Empty,
            ReceivedSequence: status?.ReceivedSequence ?? 0,
            LastReceivedFiles: status?.LastReceivedBatch?.FileCount ?? 0,
            ModemState: modem.State,
            ModemBound: modem.Bound,
            ModemPeer: modem.PeerDeviceName ?? string.Empty,
            ModemMessage: modem.Message ?? string.Empty,
            ModemTransport: modem.TransportMode ?? string.Empty,
            ModemGateway: modem.PeerP2pIp ?? string.Empty,
            ModemRxBytes: modem.RxBytes,
            ModemTxBytes: modem.TxBytes,
            AutoStart: _autoStartEnabled,
            AutoCheckUpdate: _config.AutoCheckUpdate);
    }

    internal void RequestStatusRefresh()
    {
        _ = RefreshStatusAsync();
    }

    private static bool ReadAutoStartSafe()
    {
        try
        {
            return AutoStartManager.CreateWindows().IsEnabled();
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Enables or disables starting with Windows by writing the per-user Run key.
    /// Returns the persisted state so the UI reflects what actually happened.
    /// </summary>
    internal bool SetAutoStart(bool enabled)
    {
        try
        {
            AutoStartManager.CreateWindows().Apply(enabled, ExecutablePath);
            _autoStartEnabled = ReadAutoStartSafe();
            StartupLog.Write(_autoStartEnabled ? "ui.autostart.enabled" : "ui.autostart.disabled");
        }
        catch (Exception ex)
        {
            StartupLog.Write("ui.autostart.failed:" + ex.GetType().Name);
            _autoStartEnabled = ReadAutoStartSafe();
        }

        return _autoStartEnabled;
    }

    /// <summary>
    /// Enables or disables the startup GitHub release check and the manual
    /// "检查更新" button. Persisted to config.json; returns the stored value.
    /// </summary>
    internal bool SetAutoCheckUpdate(bool enabled)
    {
        _config.AutoCheckUpdate = enabled;
        try
        {
            _store.Save(_config);
        }
        catch (Exception ex)
        {
            StartupLog.Write("ui.updatecheck.save_failed:" + ex.GetType().Name);
        }

        if (!IsDisposed)
            _checkUpdateButton.Visible = _config.AutoCheckUpdate;
        StartupLog.Write(_config.AutoCheckUpdate ? "ui.updatecheck.enabled" : "ui.updatecheck.disabled");
        return _config.AutoCheckUpdate;
    }

    private void ExitApplication()
    {
        StartupLog.Write("ui.exit_application");
        _allowExit = true;
        Close();
        _exitOverride?.Invoke();
    }

    protected override void WndProc(ref Message m)
    {
        if (WmTaskbarCreated != 0 && m.Msg == WmTaskbarCreated && !IsDisposed)
        {
            StartupLog.Write("ui.tray_icon.taskbar_created");
            TryRun(() =>
            {
                _trayIcon.Visible = false;
                _trayIcon.Visible = true;
                _trayText = string.Empty;
                SetTrayText("Fenxiang");
            });
        }

        base.WndProc(ref m);
    }

    private bool IsTrayIconRegistered()
    {
        try
        {
            var field = typeof(NotifyIcon).GetField("_added", BindingFlags.Instance | BindingFlags.NonPublic)
                ?? typeof(NotifyIcon).GetField("added", BindingFlags.Instance | BindingFlags.NonPublic);
            return field?.GetValue(_trayIcon) is bool added && added;
        }
        catch
        {
            return _trayIcon.Visible;
        }
    }

    private async Task EnsureTrayIconVisibleAsync()
    {
        if (IsDisposed)
            return;

        TryRun(() => _trayIcon.Visible = true);
        if (IsTrayIconRegistered())
        {
            StartupLog.Write("ui.tray_icon.ready");
            return;
        }

        foreach (var delayMs in TrayRetryDelaysMs)
        {
            try
            {
                await Task.Delay(delayMs, _formCts.Token).ConfigureAwait(true);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            if (IsDisposed)
                return;

            TryRun(() =>
            {
                _trayIcon.Visible = false;
                _trayIcon.Visible = true;
            });
            if (IsTrayIconRegistered())
            {
                StartupLog.Write("ui.tray_icon.ready");
                return;
            }
        }

        StartupLog.Write("ui.tray_icon.retry_failed");
    }

    private void OnMainFormClosing(object? sender, FormClosingEventArgs e)
    {
        if (_allowExit || e.CloseReason == CloseReason.WindowsShutDown)
            return;

        // The settings window is the visible face of the tray controller: hide it
        // instead of closing, whatever triggered the close (X button, Alt+F4,
        // WM_CLOSE, task manager "End task"). Letting it close would run the
        // FormClosed teardown and silently strip the tray icon and polling while
        // the process (and its control center window) stays alive.
        e.Cancel = true;
        if (e.CloseReason is CloseReason.UserClosing or CloseReason.None)
        {
            TryRun(() => _trayIcon.Visible = true);
            if (!IsTrayIconRegistered())
            {
                ShowHint("系统托盘图标暂未就绪，已保留主窗口。");
                return;
            }
        }

        // Any other close request (WM_CLOSE, task-manager style endings) simply
        // hides the settings window; the tray controller keeps running.
        Hide();
        ShowInTaskbar = false;
    }

    /// <summary>
    /// Forces the notification-area icon back into the shell. Used after an
    /// Explorer restart and when a second launch asks the running instance to
    /// surface, so a lost icon can always be recovered without restarting.
    /// </summary>
    internal void ReattachTrayIcon()
    {
        if (IsDisposed)
            return;

        TryRun(() =>
        {
            _trayIcon.Visible = false;
            _trayIcon.Visible = true;
            _trayText = string.Empty;
            SetTrayText("Fenxiang");
        });
        StartupLog.Write("ui.tray_icon.reattached");
    }

    private async Task OnTrayModemClickAsync()
    {
        if (_lastModemSnapshot.Bound)
        {
            await ToggleModemAsync().ConfigureAwait(true);
            return;
        }

        await OpenModemBindDialogAsync().ConfigureAwait(true);
    }

    internal async Task ToggleModemAsync()
    {
        var disconnect = string.Equals(_lastModemSnapshot.State, "connected", StringComparison.Ordinal);
        _modemToggleButton.Enabled = false;
        _trayModemItem.Enabled = false;
        _trayModemItem.Text = disconnect ? "断开通信共享…" : "连接通信共享…";
        ShowHint(disconnect ? "正在断开通信共享并恢复默认路由…" : "正在触发手机通信共享…");

        try
        {
            ModemStatusSnapshot snap;
            if (_serviceMode)
            {
                var resp = await ServiceIpcClient.TrySendAsync(
                    ServiceIpcPath,
                    new ServiceIpcRequest { Command = disconnect ? "modem_disconnect" : "modem_connect" },
                    45_000,
                    _formCts.Token).ConfigureAwait(true);
                if (resp?.Modem is null)
                {
                    ShowHint("后台服务未响应通信共享请求。");
                    await RefreshStatusAsync().ConfigureAwait(true);
                    return;
                }

                snap = resp.Modem;
                if (disconnect && resp.ModemDisconnect is not null)
                    TryShowModemDisconnectToast(resp.ModemDisconnect, allowInitial: true);
            }
            else
            {
                var engine = EnsureLocalModemEngine();
                snap = disconnect
                    ? await engine.DisconnectAsync().ConfigureAwait(true)
                    : await engine.ConnectAsync(LocalDeviceName, applySystemRoute: true, _formCts.Token).ConfigureAwait(true);
            }

            ApplyModemSnapshot(snap);
            if (!string.IsNullOrWhiteSpace(snap.Message))
                ShowHint(snap.Message);
        }
        catch (Exception ex)
        {
            ShowHint("通信共享操作失败：" + ex.Message);
        }
    }

    internal async Task OpenModemBindDialogAsync()
    {
        using var dialog = new ModemBindDialog(
            Font,
            async (ip, port) =>
            {
                if (_serviceMode)
                {
                    var resp = await ServiceIpcClient.TrySendAsync(
                        ServiceIpcPath,
                        new ServiceIpcRequest
                        {
                            Command = "modem_bind_start",
                            ModemTargetIp = ip,
                            ModemTargetPort = port,
                        },
                        110_000,
                        _formCts.Token).ConfigureAwait(true);
                    return resp?.Modem ?? new ModemStatusSnapshot { State = "error", Message = "后台服务未响应。" };
                }

                return await EnsureLocalModemEngine()
                    .StartPinBindAsync(ip, port, LocalDeviceName, _formCts.Token)
                    .ConfigureAwait(true);
            },
            async pin =>
            {
                if (_serviceMode)
                {
                    var resp = await ServiceIpcClient.TrySendAsync(
                        ServiceIpcPath,
                        new ServiceIpcRequest
                        {
                            Command = "modem_bind_pin",
                            ModemPin = pin,
                        },
                        60_000,
                        _formCts.Token).ConfigureAwait(true);
                    return resp?.Modem ?? new ModemStatusSnapshot { State = "error", Message = "后台服务未响应。" };
                }

                return await EnsureLocalModemEngine()
                    .SubmitPinAsync(pin, _formCts.Token)
                    .ConfigureAwait(true);
            },
            async () =>
            {
                if (_serviceMode)
                {
                    _ = await ServiceIpcClient.TrySendAsync(
                        ServiceIpcPath,
                        new ServiceIpcRequest { Command = "modem_bind_cancel" },
                        5_000,
                        CancellationToken.None).ConfigureAwait(true);
                }
                else if (_localModemEngine is not null)
                {
                    _ = await _localModemEngine.CancelPinBindAsync().ConfigureAwait(true);
                }
            });

        if (Visible)
            dialog.ShowDialog(this);
        else
            dialog.ShowDialog();
        await RefreshStatusAsync().ConfigureAwait(true);
        if (dialog.BindSucceeded)
            ShowHint("绑定成功，可点击「开启通信共享」测试纯蓝牙触发。");
    }

    internal async Task UnbindModemAsync()
    {
        var confirm = MessageBox.Show(
            this,
            "确定要解除通信共享绑定吗？解除后下次使用需重新输入连接码。",
            "解除绑定",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Question);
        if (confirm != DialogResult.Yes)
            return;

        ModemStatusSnapshot snap;
        if (_serviceMode)
        {
            var resp = await ServiceIpcClient.TrySendAsync(
                ServiceIpcPath,
                new ServiceIpcRequest { Command = "modem_unbind" },
                15_000,
                _formCts.Token).ConfigureAwait(true);
            snap = resp?.Modem ?? new ModemStatusSnapshot { State = "idle", Message = "未绑定手机" };
        }
        else
        {
            snap = await EnsureLocalModemEngine().UnbindAsync().ConfigureAwait(true);
        }

        ApplyModemSnapshot(snap);
        ShowHint(snap.Message);
    }

    private void OnFileDragEnter(object? sender, DragEventArgs e)
    {
        if (e.Data?.GetDataPresent(DataFormats.FileDrop) == true)
        {
            e.Effect = DragDropEffects.Copy;
        }
    }

    private void OnFileDragDrop(object? sender, DragEventArgs e)
    {
        if (e.Data?.GetData(DataFormats.FileDrop) is string[] paths && paths.Length > 0)
        {
            var first = paths[0];
            if (Directory.Exists(first))
            {
                _pathInput.Text = first;
                _ = ExtractFromDirectoryPathAsync(first);
                return;
            }

            var ext = Path.GetExtension(first);
            if (string.Equals(ext, ".key", StringComparison.OrdinalIgnoreCase))
            {
                _pathInput.Text = first;
                _ = ImportKeyAsync(first);
            }
            else if (string.Equals(ext, ".exe", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(ext, ".zip", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(ext, ".7z", StringComparison.OrdinalIgnoreCase))
            {
                _pathInput.Text = first;
                _ = ExtractFromInstallerAsync(first);
            }
            else
            {
                ShowHint("请拖入 .key 文件、官方安装包 (.exe/.zip/.7z) 或解压目录。");
            }
        }
    }

    private static void TryRun(Action action)
    {
        try
        {
            action();
        }
        catch
        {
            // best-effort side effects only
        }
    }

    private enum UpdateDialogChoice
    {
        Install,
        Skip,
        Later,
    }

    private static PublishVariant GetPublishVariant()
    {
        foreach (var attribute in typeof(StatusSettingsForm).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>())
        {
            if (string.Equals(attribute.Key, "PublishVariant", StringComparison.Ordinal))
            {
                return string.Equals(attribute.Value, "standalone", StringComparison.OrdinalIgnoreCase)
                    ? PublishVariant.Standalone
                    : PublishVariant.Fdd;
            }
        }

        return PublishVariant.Fdd;
    }

    private static Version GetCurrentVersion()
    {
        return ReleaseUpdateClient.TryParseSemVer(GetDisplayVersion(), out var version)
            ? version
            : new Version(0, 0, 0);
    }

    private void CheckServicePathMismatch()
    {
        string? servicePath = ServiceInstaller.QueryBinaryPath();
        if (servicePath is null)
            return;

        if (string.Equals(Path.GetFullPath(servicePath), Path.GetFullPath(ExecutablePath), StringComparison.OrdinalIgnoreCase))
            return;

        var result = MessageBox.Show(
            this,
            "检测到后台服务当前运行路径与本程序不同：\n当前服务：" + servicePath + "\n本程序：" + ExecutablePath + "\n\n是否将后台服务切换到本程序并重启服务？",
            "Fenxiang 后台服务路径不一致",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Question);

        if (result != DialogResult.Yes)
            return;

        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = ExecutablePath,
                Arguments = "--migrate-service --reopen-ui",
                UseShellExecute = true,
                Verb = "runas",
            });
            ExitApplication();
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            // The user cancelled the UAC prompt.
        }
        catch (Exception ex)
        {
            ShowHint("服务迁移请求失败：" + ex.Message);
        }
    }

    private async Task CheckForUpdatesAsync(bool interactive)
    {
        if (!_config.AutoCheckUpdate)
        {
            if (interactive)
                ShowHint("自动检查更新已关闭，可在控制中心右上角设置中开启。");
            return;
        }

        if (_updating || IsDisposed)
            return;

        _updating = true;
        if (interactive)
        {
            _checkUpdateButton.Enabled = false;
            ShowHint("正在检查更新…");
        }

        try
        {
            var result = await ReleaseUpdateClient.CheckLatestAsync(
                GetCurrentVersion(), GetPublishVariant(), ct: _formCts.Token).ConfigureAwait(true);

            if (IsDisposed)
                return;

            if (!string.IsNullOrWhiteSpace(result.ErrorMessage))
            {
                if (interactive)
                    ShowHint(result.ErrorMessage);
                return;
            }

            if (!result.HasUpdate || result.Latest is null)
            {
                if (interactive)
                    ShowHint("当前已是最新版本。");
                return;
            }

            var latest = result.Latest;
            _checkUpdateButton.Text = $"更新 v{latest.Version}";

            if (!interactive &&
                string.Equals(_config.SkippedUpdateVersion, latest.Version.ToString(), StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            var choice = PromptUpdateChoice(latest);
            switch (choice)
            {
                case UpdateDialogChoice.Skip:
                    _config.SkippedUpdateVersion = latest.Version.ToString();
                    _store.Save(_config);
                    ShowHint($"已跳过 v{latest.Version}。");
                    break;

                case UpdateDialogChoice.Install:
                    await DownloadAndInstallUpdateAsync(latest).ConfigureAwait(true);
                    break;
            }
        }
        catch (OperationCanceledException)
        {
            // Quietly ignore.
        }
        catch (Exception ex)
        {
            if (interactive)
                ShowHint("检查更新失败：" + ex.Message);
        }
        finally
        {
            _updating = false;
            if (!IsDisposed)
                _checkUpdateButton.Enabled = true;
        }
    }

    private UpdateDialogChoice PromptUpdateChoice(ReleaseUpdateInfo latest)
    {
        using var dialog = new Form
        {
            Text = "发现新版本",
            ClientSize = new Size(480, 320),
            FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false,
            MinimizeBox = false,
            StartPosition = FormStartPosition.CenterParent,
            ShowInTaskbar = false,
            Font = Font,
        };

        var titleLabel = new Label
        {
            Text = $"发现新版本：v{latest.Version}",
            Left = 16,
            Top = 16,
            Width = 448,
            Height = 20,
        };
        var subtitleLabel = new Label
        {
            Text = "安装包：" + (GetPublishVariant() == PublishVariant.Standalone ? "自包含版" : "轻量 FDD 版")
                + "  ·  " + latest.AssetName
                + (latest.AssetSizeBytes > 0 ? "  ·  " + (latest.AssetSizeBytes / (1024.0 * 1024.0)).ToString("F2") + " MB" : string.Empty),
            Left = 16,
            Top = 40,
            Width = 448,
            Height = 20,
        };
        var notesBox = new TextBox
        {
            Left = 16,
            Top = 66,
            Width = 448,
            Height = 150,
            ReadOnly = true,
            Multiline = true,
            ScrollBars = ScrollBars.Vertical,
            Text = string.IsNullOrWhiteSpace(latest.ReleaseNotes)
                ? "无更新说明"
                : latest.ReleaseNotes.Replace("\r\n", "\n").Replace("\n", "\r\n"),
        };
        var installButton = new Button
        {
            Text = "立即下载并安装",
            DialogResult = DialogResult.OK,
            Left = 16,
            Top = 228,
            Width = 130,
            Height = 34,
        };
        var skipButton = new Button
        {
            Text = "跳过此版本",
            DialogResult = DialogResult.Ignore,
            Left = 156,
            Top = 228,
            Width = 110,
            Height = 34,
        };
        var laterButton = new Button
        {
            Text = "稍后",
            DialogResult = DialogResult.Cancel,
            Left = 276,
            Top = 228,
            Width = 100,
            Height = 34,
        };

        dialog.Controls.AddRange(new Control[] { titleLabel, subtitleLabel, notesBox, installButton, skipButton, laterButton });
        dialog.AcceptButton = installButton;
        dialog.CancelButton = laterButton;

        var dialogResult = dialog.ShowDialog(this);
        return dialogResult switch
        {
            DialogResult.OK => UpdateDialogChoice.Install,
            DialogResult.Ignore => UpdateDialogChoice.Skip,
            _ => UpdateDialogChoice.Later,
        };
    }

    private async Task DownloadAndInstallUpdateAsync(ReleaseUpdateInfo latest)
    {
        if (!IsDisposed)
            _checkUpdateButton.Enabled = false;

        var progress = new Progress<UpdateDownloadProgress>(p =>
        {
            if (IsDisposed)
                return;

            if (p.TotalBytes > 0)
            {
                var percent = (int)(p.BytesReceived * 100 / p.TotalBytes);
                ShowHint($"正在下载更新… {percent}%");
            }
            else
            {
                var receivedMb = (p.BytesReceived / (1024.0 * 1024.0)).ToString("F2");
                ShowHint($"正在下载更新… {receivedMb} MB");
            }
        });

        try
        {
            var tempDir = Path.Combine(Path.GetTempPath(), "FenxiangUpdate");
            string downloadedPath = await ReleaseUpdateClient.DownloadAndVerifyAsync(
                latest, tempDir, progress, ct: _formCts.Token).ConfigureAwait(true);

            string? servicePath = ServiceInstaller.QueryBinaryPath();
            string targetPath = !string.IsNullOrWhiteSpace(servicePath)
                && !string.IsNullOrWhiteSpace(Path.GetDirectoryName(servicePath))
                ? servicePath
                : ExecutablePath;

            ShowHint("校验通过，正在请求管理员权限并安装更新…");

            Process.Start(new ProcessStartInfo
            {
                FileName = downloadedPath,
                Arguments = $"--apply-update --target \"{targetPath}\" --wait-pid {Environment.ProcessId} --reopen-ui",
                UseShellExecute = true,
                Verb = "runas",
            });
            ExitApplication();
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            ShowHint("已取消更新授权。");
        }
        catch (OperationCanceledException)
        {
            // Quietly ignore.
        }
        catch (Exception ex)
        {
            ShowHint("下载或安装更新失败：" + ex.Message);
        }
    }
}
