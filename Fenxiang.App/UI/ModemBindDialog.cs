// SPDX-License-Identifier: MIT
// Two-step PIN binding dialog for HarmonyOS communication sharing.

using System.Drawing;
using System.Globalization;
using System.Windows.Forms;
using Fenxiang.App.Services;
using Fenxiang.Core.Ipc;

namespace Fenxiang.App.UI;

internal sealed class ModemBindDialog : Form
{
    private readonly Func<string?, int, Task<ModemStatusSnapshot>> _startBindAsync;
    private readonly Func<string, Task<ModemStatusSnapshot>> _submitPinAsync;
    private readonly Func<Task> _cancelBindAsync;

    private readonly TextBox _ipBox;
    private readonly TextBox _portBox;
    private readonly Button _startButton;
    private readonly TextBox _pinBox;
    private readonly Button _confirmPinButton;
    private readonly Button _cancelButton;
    private readonly Label _statusLabel;

    private bool _awaitingPin;
    private bool _busy;
    private bool _bindSucceeded;

    public ModemBindDialog(
        Font font,
        Func<string?, int, Task<ModemStatusSnapshot>> startBindAsync,
        Func<string, Task<ModemStatusSnapshot>> submitPinAsync,
        Func<Task> cancelBindAsync)
    {
        _startBindAsync = startBindAsync;
        _submitPinAsync = submitPinAsync;
        _cancelBindAsync = cancelBindAsync;

        Text = "首次绑定手机 — 通信共享";
        ClientSize = new Size(420, 260);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterParent;
        ShowInTaskbar = false;
        Font = font;

        var tipLabel = new Label
        {
            Left = 16,
            Top = 14,
            Width = 388,
            Height = 36,
            Text = "首次绑定需与手机处于同一 Wi-Fi 并开启手机「通信共享」。绑定完成后即可脱离路由器，通过纯蓝牙触发共享网络。",
        };

        var ipLabel = new Label { Text = "手机 IP", Left = 16, Top = 60, Width = 170, Height = 20 };
        _ipBox = new TextBox { Left = 16, Top = 82, Width = 210, Height = 27, PlaceholderText = "例如 192.168.0.180" };

        var portLabel = new Label { Text = "端口", Left = 236, Top = 60, Width = 60, Height = 20 };
        _portBox = new TextBox
        {
            Left = 236,
            Top = 82,
            Width = 68,
            Height = 27,
            Text = ModemShareEngine.DefaultAuthPort.ToString(CultureInfo.InvariantCulture),
        };

        _startButton = new Button { Text = "发起绑定", Left = 314, Top = 81, Width = 90, Height = 28 };

        var pinLabel = new Label { Text = "6 位连接码", Left = 16, Top = 122, Width = 388, Height = 20 };
        _pinBox = new TextBox { Left = 16, Top = 144, Width = 210, Height = 27, MaxLength = 8, Enabled = false, PlaceholderText = "请输入 6 位数字" };
        _confirmPinButton = new Button { Text = "提交连接码", Left = 236, Top = 143, Width = 104, Height = 28, Enabled = false };
        _cancelButton = new Button { Text = "关闭", Left = 348, Top = 143, Width = 56, Height = 28 };

        _statusLabel = new Label
        {
            Left = 16,
            Top = 186,
            Width = 388,
            Height = 58,
            ForeColor = Color.FromArgb(64, 64, 64),
            Text = "准备就绪：点击「发起绑定」开始。",
        };

        Controls.AddRange(new Control[]
        {
            tipLabel,
            ipLabel,
            _ipBox,
            portLabel,
            _portBox,
            _startButton,
            pinLabel,
            _pinBox,
            _confirmPinButton,
            _cancelButton,
            _statusLabel,
        });

        _startButton.Click += async (_, _) => await OnStartBindClickAsync();
        _confirmPinButton.Click += async (_, _) => await OnConfirmPinClickAsync();
        _cancelButton.Click += (_, _) => Close();
        FormClosing += OnDialogClosing;
    }

    public bool BindSucceeded => _bindSucceeded;

    private async Task OnStartBindClickAsync()
    {
        if (_busy)
            return;

        if (!int.TryParse(_portBox.Text.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var port) ||
            port is < 1 or > 65535)
        {
            _statusLabel.Text = "端口无效，请输入 1–65535 之间的数字。";
            return;
        }

        _busy = true;
        _startButton.Enabled = false;
        _ipBox.Enabled = false;
        _portBox.Enabled = false;
        _statusLabel.Text = "正在连接手机…请在手机弹出提示时点击「始终信任」。";

        try
        {
            var ip = string.IsNullOrWhiteSpace(_ipBox.Text) ? null : _ipBox.Text.Trim();
            var snap = await _startBindAsync(ip, port).ConfigureAwait(true);
            _statusLabel.Text = string.IsNullOrWhiteSpace(snap.Message) ? snap.State : snap.Message;

            if (string.Equals(snap.State, "awaiting_pin", StringComparison.Ordinal))
            {
                _awaitingPin = true;
                _pinBox.Enabled = true;
                _confirmPinButton.Enabled = true;
                _pinBox.Focus();
            }
            else
            {
                _startButton.Enabled = true;
                _ipBox.Enabled = true;
                _portBox.Enabled = true;
            }
        }
        catch (Exception ex)
        {
            _statusLabel.Text = "发起绑定失败：" + ex.Message;
            _startButton.Enabled = true;
            _ipBox.Enabled = true;
            _portBox.Enabled = true;
        }
        finally
        {
            _busy = false;
        }
    }

    private async Task OnConfirmPinClickAsync()
    {
        if (_busy || !_awaitingPin)
            return;

        var pin = _pinBox.Text.Trim();
        if (pin.Length < 6 || !pin.All(char.IsDigit))
        {
            _statusLabel.Text = "请输入手机屏幕显示的 6 位数字连接码。";
            return;
        }

        _busy = true;
        _confirmPinButton.Enabled = false;
        _pinBox.Enabled = false;
        _statusLabel.Text = "正在校验连接码并同步蓝牙信任信息…";

        try
        {
            var snap = await _submitPinAsync(pin).ConfigureAwait(true);
            _statusLabel.Text = string.IsNullOrWhiteSpace(snap.Message) ? snap.State : snap.Message;

            if (snap.Bound && string.Equals(snap.State, "idle", StringComparison.Ordinal))
            {
                _awaitingPin = false;
                _bindSucceeded = true;
                DialogResult = DialogResult.OK;
                Close();
            }
            else
            {
                _awaitingPin = false;
                _startButton.Enabled = true;
                _ipBox.Enabled = true;
                _portBox.Enabled = true;
            }
        }
        catch (Exception ex)
        {
            _awaitingPin = false;
            _statusLabel.Text = "校验失败：" + ex.Message;
            _startButton.Enabled = true;
            _ipBox.Enabled = true;
            _portBox.Enabled = true;
        }
        finally
        {
            _busy = false;
        }
    }

    private void OnDialogClosing(object? sender, FormClosingEventArgs e)
    {
        if (_awaitingPin && !_bindSucceeded)
        {
            _awaitingPin = false;
            _ = _cancelBindAsync();
        }
    }
}
