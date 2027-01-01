using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using Fenxiang.Core.Modem;

namespace Fenxiang.App.UI;

/// <summary>
/// HarmonyOS-style control center shell: 华为分享, 超级终端 / 多屏协同 entry and
/// 通信共享. All background work (tray icon, polling, clipboard sync, modem engine)
/// stays in <see cref="StatusSettingsForm"/>, which this window drives through a
/// small internal surface and opens as the full settings window.
/// </summary>
internal sealed class ControlCenterForm : Form
{
    private const int W = 420;
    private const int H = 744;
    private const int EdgeMargin = 8;
    private const int AnimMs = 170;
    private const int TrayToggleDebounceMs = 450;

    private static readonly Color BgColor = Color.FromArgb(239, 242, 247);
    private static readonly Color CardColor = Color.White;
    private static readonly Color Accent = Color.FromArgb(10, 89, 247);
    private static readonly Color AccentHover = Color.FromArgb(6, 74, 212);
    private static readonly Color AccentSoft = Color.FromArgb(232, 240, 255);
    private static readonly Color TextPrimary = Color.FromArgb(24, 28, 36);
    private static readonly Color TextSecondary = Color.FromArgb(108, 116, 131);
    private static readonly Color TextMuted = Color.FromArgb(158, 165, 178);
    private static readonly Color CardBorder = Color.FromArgb(228, 232, 241);
    private static readonly Color TileIdle = Color.FromArgb(232, 235, 243);
    private static readonly Color PillIdle = Color.FromArgb(238, 241, 247);
    private static readonly Color Success = Color.FromArgb(18, 156, 104);
    private static readonly Color Danger = Color.FromArgb(196, 66, 66);
    private static readonly Color IconGray = Color.FromArgb(95, 103, 119);

    private static readonly Rectangle SettingsRect = new(330, 22, 34, 34);
    private static readonly Rectangle CloseRect = new(370, 22, 34, 34);
    private static readonly Rectangle TileCardRect = new(16, 86, W - 32, 118);
    private static readonly Rectangle TileShareRect = new(44, 92, 74, 88);
    private static readonly Rectangle TileMirrorRect = new(173, 92, 74, 88);
    private static readonly Rectangle TileModemRect = new(302, 92, 74, 88);
    private static readonly Rectangle SuperCardRect = new(16, 214, W - 32, 184);
    private static readonly Rectangle MirrorButtonRect = new(130, 350, 160, 32);
    private static readonly Rectangle ModemCardRect = new(16, 408, W - 32, 166);
    private static readonly Rectangle ModemPrimaryRect = new(34, 512, 176, 34);
    private static readonly Rectangle ModemRebindRect = new(220, 512, 78, 34);
    private static readonly Rectangle ModemUnbindRect = new(304, 512, 84, 34);
    private static readonly Rectangle ShareCardRect = new(16, 584, W - 32, 126);
    private static readonly Rectangle ShareSendRect = new(34, 656, 128, 32);
    private static readonly Rectangle ShareFolderRect = new(176, 656, 156, 32);

    private enum PanelState
    {
        Hidden,
        Showing,
        Visible,
        Hiding,
    }

    private readonly StatusSettingsForm _controller;
    private readonly System.Windows.Forms.Timer _uiTimer;
    private readonly System.Windows.Forms.Timer _animTimer;
    private readonly Font _titleFont = new("Microsoft YaHei UI", 15.5F, FontStyle.Bold);
    private readonly Font _cardTitleFont = new("Microsoft YaHei UI", 11F, FontStyle.Bold);
    private readonly Font _bodyBoldFont = new("Microsoft YaHei UI", 10.2F, FontStyle.Bold);
    private readonly Font _bodyFont = new("Microsoft YaHei UI", 9F, FontStyle.Regular);
    private readonly Font _smallFont = new("Microsoft YaHei UI", 8.25F, FontStyle.Regular);
    private readonly Font _tileFont = new("Microsoft YaHei UI", 9F, FontStyle.Regular);
    private readonly Font _buttonFont = new("Microsoft YaHei UI", 9F, FontStyle.Bold);

    private ControlCenterSnapshot _snap;
    private string? _hover;
    private bool _allowExit;
    private bool _allowVisible;
    private bool _headlessStarted;
    private bool _dragOver;
    private bool _seenForeground;

    private PanelState _state = PanelState.Hidden;
    private int _finalX;
    private int _finalY;
    private int _hiddenY;
    private int _animFromY;
    private int _animToY;
    private long _animStartTick;
    private bool _animHideAfter;
    private long _lastAutoHideAt;
    private int _modalDepth;

    public ControlCenterForm(StatusSettingsForm controller)
    {
        _controller = controller;
        _controller.AttachControlCenter(ShowPanel, ToggleFromTray, ExitFromTray);
        _snap = _controller.GetControlCenterSnapshot();

        Text = "Fenxiang 控制中心";
        FormBorderStyle = FormBorderStyle.None;
        StartPosition = FormStartPosition.Manual;
        ClientSize = new Size(W, H);
        AutoScaleMode = AutoScaleMode.None;
        DoubleBuffered = true;
        BackColor = BgColor;
        ShowInTaskbar = false;
        TopMost = true;
        AllowDrop = true;
        Icon = controller.Icon;
        SetStyle(
            ControlStyles.AllPaintingInWmPaint
            | ControlStyles.OptimizedDoubleBuffer
            | ControlStyles.UserPaint
            | ControlStyles.ResizeRedraw,
            true);

        UpdateRoundedRegion();

        _uiTimer = new System.Windows.Forms.Timer { Interval = 700 };
        _uiTimer.Tick += (_, _) => OnUiTick();
        _uiTimer.Start();

        _animTimer = new System.Windows.Forms.Timer { Interval = 15 };
        _animTimer.Tick += (_, _) => OnAnimTick();

        MouseMove += OnMouseMove;
        MouseLeave += (_, _) =>
        {
            if (_hover is not null)
            {
                _hover = null;
                Cursor = Cursors.Default;
                Invalidate();
            }
        };
        MouseClick += (_, e) =>
        {
            if (e.Button != MouseButtons.Left)
                return;
            var action = HitTest(e.Location);
            if (action is not null)
                _ = HandleActionAsync(action);
        };
        DragEnter += (_, e) =>
        {
            if (e.Data?.GetDataPresent(DataFormats.FileDrop) == true)
            {
                _dragOver = true;
                e.Effect = DragDropEffects.Copy;
            }
        };
        DragLeave += (_, _) => _dragOver = false;
        DragDrop += async (_, e) =>
        {
            _dragOver = false;
            if (e.Data?.GetData(DataFormats.FileDrop) is string[] paths)
            {
                var files = paths.Where(File.Exists).ToArray();
                if (files.Length > 0)
                    await _controller.EnqueueSendAsync(files);
            }
        };

        FormClosing += OnFormClosing;
    }

    protected override CreateParams CreateParams
    {
        get
        {
            var cp = base.CreateParams;
            cp.ClassStyle |= 0x20000;  // CS_DROPSHADOW
            cp.ExStyle |= 0x00000080;  // WS_EX_TOOLWINDOW: no taskbar button, no Alt+Tab entry
            return cp;
        }
    }

    /// <summary>
    /// The panel is a tray flyout, not a regular window: it must stay hidden when the
    /// app starts and only appear through <see cref="ShowPanel"/>. Anything else that
    /// tries to make the form visible is ignored.
    /// </summary>
    protected override void SetVisibleCore(bool value)
    {
        if (value && !_allowVisible)
        {
            EnsureHiddenStarted();
            value = false;
        }

        base.SetVisibleCore(value);
    }

    protected override void OnActivated(EventArgs e)
    {
        base.OnActivated(e);
        _seenForeground = true;
    }

    protected override void OnDeactivate(EventArgs e)
    {
        base.OnDeactivate(e);
        if (_state == PanelState.Visible && _modalDepth == 0)
            HidePanel(autoHide: true);
    }

    /// <summary>Creates the handle and starts the tray/controller work without showing the panel.</summary>
    internal void StartHidden()
    {
        EnsureHiddenStarted();
    }

    private void EnsureHiddenStarted()
    {
        if (!IsHandleCreated)
            CreateHandle();
        if (_headlessStarted)
            return;
        _headlessStarted = true;
        // Defer until the message loop is running so awaits resume on the UI thread.
        BeginInvoke(new Action(() =>
        {
            if (IsDisposed)
                return;
            _controller.BeginHeadless();
            _snap = _controller.GetControlCenterSnapshot();
            Invalidate();
            // A cold start (double click / "send to") should show feedback right
            // away; after that the panel only opens from the tray icon.
            ShowPanel();
        }));
    }

    /// <summary>Slides the panel up from the bottom-right corner, above the taskbar.</summary>
    internal void ShowPanel()
    {
        if (IsDisposed)
            return;

        if (_state == PanelState.Visible)
        {
            ActivatePanel();
            return;
        }

        if (_state == PanelState.Showing)
            return;

        ComputePlacement();
        _snap = _controller.GetControlCenterSnapshot();
        Invalidate();

        if (_state == PanelState.Hiding)
        {
            // Re-open while it is still sliding out: slide back from where it is.
            _state = PanelState.Showing;
            ActivatePanel();
            StartAnimation(_finalY, hideAfter: false);
            return;
        }

        _allowVisible = true;
        _state = PanelState.Showing;
        _seenForeground = false;
        Location = new Point(_finalX, _hiddenY);
        Show();
        ActivatePanel();
        StartAnimation(_finalY, hideAfter: false);
    }

    /// <summary>Tray icon left click: open when hidden, slide away when already open.</summary>
    internal void ToggleFromTray()
    {
        if (IsDisposed)
            return;

        if (_state is PanelState.Showing or PanelState.Visible)
        {
            HidePanel(autoHide: false);
            return;
        }

        if (_state == PanelState.Hiding)
            return;

        // Clicking the tray icon first deactivates the open panel, which already makes
        // it slide away. Treat that same click as "close" instead of re-opening it.
        if (Environment.TickCount64 - _lastAutoHideAt < TrayToggleDebounceMs)
            return;

        ShowPanel();
    }

    internal void ExitFromTray()
    {
        _allowExit = true;
        _animTimer.Stop();
        Close();
    }

    private void OnFormClosing(object? sender, FormClosingEventArgs e)
    {
        if (!_allowExit && e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true;
            HidePanel(autoHide: false);
        }
    }

    private void ComputePlacement()
    {
        var screen = Screen.PrimaryScreen ?? Screen.AllScreens[0];
        var work = screen.WorkingArea;
        var bounds = screen.Bounds;

        var x = work.Right - W - EdgeMargin;
        var y = work.Bottom - H - EdgeMargin;
        if (y < work.Top + EdgeMargin)
            y = work.Top + EdgeMargin;
        if (x < work.Left + EdgeMargin)
            x = work.Left + EdgeMargin;

        _finalX = x;
        _finalY = y;
        // Off-screen resting spot for the slide animations (fully below the screen edge).
        _hiddenY = Math.Max(_finalY + H + 16, bounds.Bottom);
    }

    private void StartAnimation(int toY, bool hideAfter)
    {
        _animFromY = Top;
        _animToY = toY;
        _animHideAfter = hideAfter;
        _animStartTick = Environment.TickCount64;
        _animTimer.Stop();
        _animTimer.Start();
    }

    private void OnAnimTick()
    {
        var elapsed = Environment.TickCount64 - _animStartTick;
        var t = Math.Clamp(elapsed / (double)AnimMs, 0.0, 1.0);
        var eased = 1.0 - Math.Pow(1.0 - t, 3.0); // easeOutCubic
        var y = (int)Math.Round(_animFromY + (_animToY - _animFromY) * eased);
        if (Top != y)
            Location = new Point(_finalX, y);

        if (t < 1.0)
            return;

        _animTimer.Stop();
        if (_animHideAfter)
        {
            _state = PanelState.Hidden;
            _allowVisible = false;
            _hover = null;
            Hide();
        }
        else if (_state == PanelState.Showing)
        {
            _state = PanelState.Visible;
        }
    }

    private void HidePanel(bool autoHide)
    {
        if (IsDisposed)
            return;
        if (_state is PanelState.Hidden or PanelState.Hiding)
            return;

        if (autoHide)
            _lastAutoHideAt = Environment.TickCount64;

        if (!Visible)
        {
            _state = PanelState.Hidden;
            return;
        }

        ComputePlacement();
        _state = PanelState.Hiding;
        _hover = null;
        Invalidate();
        StartAnimation(_hiddenY, hideAfter: true);
    }

    private void HideInstantly()
    {
        _animTimer.Stop();
        _state = PanelState.Hidden;
        _allowVisible = false;
        _hover = null;
        if (Visible)
            Hide();
    }

    private void OnUiTick()
    {
        var fresh = _controller.GetControlCenterSnapshot();
        if (!Equals(fresh, _snap))
        {
            _snap = fresh;
            Invalidate();
        }

        // Safety net: if the panel lost the foreground without a Deactivate
        // notification (or never got activated), close it like a system flyout.
        if (_state == PanelState.Visible && _modalDepth == 0 && !_dragOver
            && _seenForeground && GetForegroundWindow() != Handle)
            HidePanel(autoHide: true);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _uiTimer.Stop();
            _uiTimer.Dispose();
            _animTimer.Stop();
            _animTimer.Dispose();
            _titleFont.Dispose();
            _cardTitleFont.Dispose();
            _bodyBoldFont.Dispose();
            _bodyFont.Dispose();
            _smallFont.Dispose();
            _tileFont.Dispose();
            _buttonFont.Dispose();
        }

        base.Dispose(disposing);
    }

    private void UpdateRoundedRegion()
    {
        if (ClientSize.Width <= 0 || ClientSize.Height <= 0)
            return;

        using var path = RoundedPath(new RectangleF(0, 0, ClientSize.Width, ClientSize.Height), 24F);
        var old = Region;
        Region = new Region(path);
        old?.Dispose();
    }

    private void ActivatePanel()
    {
        Activate();
        if (!IsHandleCreated || GetForegroundWindow() == Handle)
            return;

        // The panel is opened from a tray click, which normally grants foreground
        // rights; attaching to the current foreground thread makes it reliable even
        // when the click and the Show() are slightly apart in time.
        var foreground = GetForegroundWindow();
        var foregroundThread = foreground != IntPtr.Zero ? GetWindowThreadProcessId(foreground, out _) : 0;
        var currentThread = GetCurrentThreadId();
        var attached = foregroundThread != 0 && foregroundThread != currentThread
            && AttachThreadInput(currentThread, foregroundThread, true);
        try
        {
            BringWindowToTop(Handle);
            SetForegroundWindow(Handle);
        }
        finally
        {
            if (attached)
                AttachThreadInput(currentThread, foregroundThread, false);
        }
    }

    private string? HitTest(Point p)
    {
        if (SettingsRect.Contains(p))
            return "settings";
        if (CloseRect.Contains(p))
            return "close";
        if (TileShareRect.Contains(p))
            return "folder";
        if (TileMirrorRect.Contains(p))
            return "mirror";
        if (TileModemRect.Contains(p))
            return _snap.ModemBusy ? null : _snap.ModemBound ? "modem_toggle" : "modem_bind";
        if (MirrorButtonRect.Contains(p))
            return "mirror";

        if (ModemPrimaryRect.Contains(p) && !_snap.ModemBusy)
            return _snap.ModemBound ? "modem_toggle" : "modem_bind";

        var canRebind = _snap.ModemBound && !_snap.ModemBusy && !_snap.ModemConnected;
        if (canRebind && ModemRebindRect.Contains(p))
            return "modem_bind";
        if (canRebind && ModemUnbindRect.Contains(p))
            return "modem_unbind";

        if (ShareSendRect.Contains(p))
            return "send";
        if (ShareFolderRect.Contains(p))
            return "folder";
        return null;
    }

    private async Task HandleActionAsync(string action)
    {
        try
        {
            switch (action)
            {
                case "settings":
                    HideInstantly();
                    _controller.ShowSettingsWindow();
                    break;
                case "close":
                    HidePanel(autoHide: false);
                    break;
                case "folder":
                    HideInstantly();
                    _controller.OpenReceiveFolder();
                    break;
                case "send":
                    HideInstantly();
                    _controller.PickAndSendFiles();
                    break;
                case "mirror":
                    ShowOwnedModal(ShowMultiScreenInfo);
                    break;
                case "modem_toggle":
                    await _controller.ToggleModemAsync();
                    _controller.RequestStatusRefresh();
                    break;
                case "modem_bind":
                    HideInstantly();
                    await _controller.OpenModemBindDialogAsync();
                    _controller.RequestStatusRefresh();
                    break;
                case "modem_unbind":
                    HideInstantly();
                    await _controller.UnbindModemAsync();
                    _controller.RequestStatusRefresh();
                    break;
            }
        }
        finally
        {
            _snap = _controller.GetControlCenterSnapshot();
            if (!IsDisposed)
                Invalidate();
        }
    }

    /// <summary>
    /// Shows a modal dialog on top of the panel. The panel itself is deactivated while the
    /// dialog is up, so suppress the flyout auto-close and re-activate afterwards.
    /// </summary>
    private void ShowOwnedModal(Action show)
    {
        _modalDepth++;
        try
        {
            show();
        }
        finally
        {
            _modalDepth--;
            if (_state == PanelState.Visible && IsHandleCreated && !IsDisposed)
                ActivatePanel();
        }
    }

    private void ShowMultiScreenInfo()
    {
        MessageBox.Show(
            this,
            "多屏协同功能尚未接入。\n\n" +
            "当前版本先提供控制中心界面与「多屏协同」入口；华为分享和通信共享已经可用。\n\n" +
            "后续可选的投屏路线：\n" +
            "· HDC 投屏控制：需手机开启开发者模式和 USB 调试\n" +
            "· 华为电脑管家兼容方案：需自行下载官方电脑管家",
            "多屏协同",
            MessageBoxButtons.OK,
            MessageBoxIcon.Information);
    }

    private void OnMouseMove(object? sender, MouseEventArgs e)
    {
        var hit = HitTest(e.Location);
        if (!string.Equals(hit, _hover, StringComparison.Ordinal))
        {
            _hover = hit;
            Cursor = hit is not null ? Cursors.Hand : Cursors.Default;
            Invalidate();
        }
    }

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    private static extern bool BringWindowToTop(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);

    [DllImport("user32.dll")]
    private static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool attach);

    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.PixelOffsetMode = PixelOffsetMode.HighQuality;
        g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
        g.Clear(BgColor);

        using (var border = new Pen(Color.FromArgb(212, 217, 229), 1F))
        using (var region = RoundedPath(new RectangleF(0.5F, 0.5F, W - 1F, H - 1F), 24F))
            g.DrawPath(border, region);

        DrawHeader(g);
        DrawTiles(g);
        DrawSuperCard(g);
        DrawModemCard(g);
        DrawShareCard(g);
        DrawFooter(g);
    }

    private void DrawHeader(Graphics g)
    {
        TextRenderer.DrawText(
            g,
            "控制中心",
            _titleFont,
            new Rectangle(24, 20, 260, 34),
            TextPrimary,
            TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
        TextRenderer.DrawText(
            g,
            "Fenxiang " + _snap.Version,
            _smallFont,
            new Rectangle(24, 52, 220, 18),
            TextSecondary,
            TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);

        DrawIconButtonBackground(g, SettingsRect, _hover == "settings");
        DrawPencilIcon(g, CenterOf(SettingsRect), TextPrimary);
        DrawIconButtonBackground(g, CloseRect, _hover == "close");
        DrawCloseIcon(g, CenterOf(CloseRect), TextPrimary);
    }

    private void DrawIconButtonBackground(Graphics g, Rectangle rect, bool hovered)
    {
        if (!hovered)
            return;

        using var path = RoundedPath(new RectangleF(rect.X, rect.Y, rect.Width, rect.Height), rect.Height / 2F);
        using var brush = new SolidBrush(Color.FromArgb(226, 231, 241));
        g.FillPath(brush, path);
    }

    private void DrawTiles(Graphics g)
    {
        DrawCard(g, TileCardRect);
        DrawTile(g, TileShareRect, "华为分享", "share", active: _snap.ShareRunning, hovered: _hover == "folder");
        DrawTile(g, TileMirrorRect, "多屏协同", "mirror", active: false, hovered: _hover == "mirror");
        DrawTile(g, TileModemRect, "通信共享", "modem", active: _snap.ModemConnected, hovered: _hover is "modem_toggle" or "modem_bind");
    }

    private void DrawTile(Graphics g, Rectangle rect, string label, string kind, bool active, bool hovered)
    {
        var cx = rect.X + rect.Width / 2F;
        const float cy = 124F;
        const float r = 26F;
        var circle = new RectangleF(cx - r, cy - r, r * 2, r * 2);

        Color fill;
        if (active)
            fill = hovered ? AccentHover : Accent;
        else
            fill = hovered ? Color.FromArgb(220, 224, 234) : TileIdle;

        using (var brush = new SolidBrush(fill))
            g.FillEllipse(brush, circle);

        var fg = active ? Color.White : IconGray;
        switch (kind)
        {
            case "share":
                DrawShareGlyph(g, new PointF(cx, cy), fg);
                break;
            case "mirror":
                DrawMirrorGlyph(g, new PointF(cx, cy), fg, fill);
                break;
            default:
                DrawSignalGlyph(g, new PointF(cx, cy), fg);
                break;
        }

        TextRenderer.DrawText(
            g,
            label,
            _tileFont,
            new Rectangle(rect.X - 14, 154, rect.Width + 28, 20),
            TextPrimary,
            TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
    }

    private void DrawSuperCard(Graphics g)
    {
        DrawCard(g, SuperCardRect);
        TextRenderer.DrawText(
            g,
            "超级终端",
            _cardTitleFont,
            new Rectangle(34, 226, 180, 24),
            TextPrimary,
            TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
        DrawConcentricBadge(g, new PointF(368, 238));

        var bound = _snap.ModemBound;
        var cx = SuperCardRect.X + SuperCardRect.Width / 2F;
        const float cy = 286F;
        const float r = 28F;
        using (var brush = new SolidBrush(bound ? AccentSoft : Color.FromArgb(240, 242, 247)))
            g.FillEllipse(brush, cx - r, cy - r, r * 2, r * 2);
        DrawPhoneGlyph(g, new PointF(cx, cy), bound ? Accent : Color.FromArgb(146, 153, 168));

        TextRenderer.DrawText(
            g,
            bound ? _snap.PeerDisplayName : "未绑定手机",
            _bodyBoldFont,
            new Rectangle(34, 320, SuperCardRect.Width - 68, 22),
            bound ? TextPrimary : TextSecondary,
            TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis);

        DrawPill(
            g,
            MirrorButtonRect,
            "多屏协同",
            primary: true,
            enabled: true,
            hovered: _hover == "mirror");
    }

    private void DrawModemCard(Graphics g)
    {
        DrawCard(g, ModemCardRect);
        TextRenderer.DrawText(
            g,
            "通信共享",
            _cardTitleFont,
            new Rectangle(34, 418, 140, 24),
            TextPrimary,
            TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);

        var stateText = _snap.ModemConnected
            ? "已连接"
            : _snap.ModemBusy
                ? "处理中"
                : _snap.ModemBound ? "已绑定" : "未绑定";
        var stateColor = _snap.ModemConnected ? Success : _snap.ModemBusy ? Accent : _snap.ModemBound ? TextSecondary : TextMuted;
        DrawStatusDot(g, new PointF(ModemCardRect.Right - 102, 430), stateColor);
        TextRenderer.DrawText(
            g,
            stateText,
            _smallFont,
            new Rectangle(ModemCardRect.Right - 92, 420, 76, 20),
            stateColor,
            TextFormatFlags.Right | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);

        string title;
        string detail;
        if (_snap.ModemConnected)
        {
            title = _snap.PeerDisplayName + " · 已连接";
            detail = string.IsNullOrWhiteSpace(_snap.ModemGateway)
                ? "正在通过手机蜂窝网络上网"
                : $"网关 {_snap.ModemGateway} · ↓{DModemProtocol.FormatTrafficBytes(_snap.ModemRxBytes)}  ↑{DModemProtocol.FormatTrafficBytes(_snap.ModemTxBytes)}";
        }
        else if (_snap.ModemBusy)
        {
            title = string.IsNullOrWhiteSpace(_snap.ModemMessage) ? "正在处理…" : _snap.ModemMessage;
            detail = _snap.ModemDisconnecting ? "正在恢复默认路由和 Wi-Fi 设置" : "请保持手机亮屏并停留在通信共享页面";
        }
        else if (_snap.ModemBound)
        {
            title = _snap.PeerDisplayName;
            detail = string.IsNullOrWhiteSpace(_snap.ModemMessage) || _snap.ModemMessage == "未连接"
                ? "已保存信任，点下方按钮开启共享"
                : _snap.ModemMessage;
        }
        else
        {
            title = "未绑定手机";
            detail = "首次绑定需输入手机显示的 6 位连接码";
        }

        TextRenderer.DrawText(
            g,
            title,
            _bodyBoldFont,
            new Rectangle(34, 448, ModemCardRect.Width - 68, 22),
            _snap.ModemBound ? TextPrimary : TextSecondary,
            TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis);
        TextRenderer.DrawText(
            g,
            detail,
            _smallFont,
            new Rectangle(34, 472, ModemCardRect.Width - 68, 20),
            TextSecondary,
            TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis);

        var primaryText = _snap.ModemConnected
            ? "断开通信共享"
            : _snap.ModemDisconnecting
                ? "正在断开…"
                : _snap.ModemBusy
                    ? "处理中…"
                    : _snap.ModemBound ? "开启通信共享" : "首次绑定手机…";
        var primaryEnabled = !_snap.ModemBusy;
        var primaryHover = _hover == (_snap.ModemBound ? "modem_toggle" : "modem_bind");
        DrawPill(g, ModemPrimaryRect, primaryText, primary: true, primaryEnabled, primaryHover);

        if (_snap.ModemBound)
        {
            var canRebind = !_snap.ModemBusy && !_snap.ModemConnected;
            DrawTextButton(g, ModemRebindRect, "重新绑定", Accent, canRebind, _hover == "modem_bind");
            DrawTextButton(g, ModemUnbindRect, "解除绑定", Danger, canRebind, _hover == "modem_unbind");
        }
    }

    private void DrawShareCard(Graphics g)
    {
        DrawCard(g, ShareCardRect);
        TextRenderer.DrawText(
            g,
            "华为分享",
            _cardTitleFont,
            new Rectangle(34, 594, 160, 24),
            TextPrimary,
            TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);

        string status;
        if (!_snap.ServiceReachable)
            status = "后台服务未响应";
        else if (_snap.Sending)
            status = "正在发送文件…";
        else if (_snap.ShareRunning)
            status = "已开启 · 同一 Wi-Fi 下的手机可发现本机";
        else
            status = "已停止";

        var statusColor = _snap.ServiceReachable && _snap.ShareRunning && !_snap.Sending ? Success : TextSecondary;
        if (_snap.ServiceReachable && _snap.ShareRunning)
            DrawStatusDot(g, new PointF(39, 629), _snap.Sending ? Accent : Success);

        TextRenderer.DrawText(
            g,
            status,
            _smallFont,
            new Rectangle(48, 620, ShareCardRect.Width - 82, 18),
            statusColor,
            TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis);

        var saveDir = string.IsNullOrWhiteSpace(_snap.SaveDirectory) ? "—" : _snap.SaveDirectory;
        TextRenderer.DrawText(
            g,
            "接收文件夹：" + saveDir,
            _smallFont,
            new Rectangle(34, 638, ShareCardRect.Width - 68, 16),
            TextMuted,
            TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.PathEllipsis);

        DrawPill(g, ShareSendRect, "发送文件…", primary: true, enabled: true, hovered: _hover == "send");
        DrawPill(g, ShareFolderRect, "打开接收文件夹", primary: false, enabled: true, hovered: _hover == "folder");
    }

    private void DrawFooter(Graphics g)
    {
        var hint = _snap.Hint;
        if (string.IsNullOrWhiteSpace(hint) || hint == "就绪。" || hint == "查询中…")
            hint = "拖文件到窗口可直接发送 · 右上角设置";

        TextRenderer.DrawText(
            g,
            hint,
            _smallFont,
            new Rectangle(20, 716, W - 40, 18),
            TextSecondary,
            TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis);
    }

    private static void DrawCard(Graphics g, Rectangle rect)
    {
        using (var shadow = new SolidBrush(Color.FromArgb(14, 28, 44, 70)))
        using (var shadowPath = RoundedPath(new RectangleF(rect.X, rect.Y + 2F, rect.Width, rect.Height), 22F))
            g.FillPath(shadow, shadowPath);

        using var path = RoundedPath(new RectangleF(rect.X + 0.5F, rect.Y + 0.5F, rect.Width - 1F, rect.Height - 1F), 22F);
        using var fill = new SolidBrush(CardColor);
        using var border = new Pen(CardBorder, 1F);
        g.FillPath(fill, path);
        g.DrawPath(border, path);
    }

    private void DrawPill(Graphics g, Rectangle rect, string text, bool primary, bool enabled, bool hovered)
    {
        Color fill;
        if (!enabled)
            fill = Color.FromArgb(240, 242, 247);
        else if (primary)
            fill = hovered ? AccentHover : Accent;
        else
            fill = hovered ? Color.FromArgb(226, 231, 241) : PillIdle;

        using (var path = RoundedPath(new RectangleF(rect.X, rect.Y, rect.Width, rect.Height), rect.Height / 2F))
        using (var brush = new SolidBrush(fill))
            g.FillPath(brush, path);

        var fg = !enabled ? TextMuted : primary ? Color.White : TextPrimary;
        TextRenderer.DrawText(
            g,
            text,
            _buttonFont,
            rect,
            fg,
            TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis);
    }

    private void DrawTextButton(Graphics g, Rectangle rect, string text, Color color, bool enabled, bool hovered)
    {
        if (hovered && enabled)
        {
            using var path = RoundedPath(new RectangleF(rect.X, rect.Y, rect.Width, rect.Height), rect.Height / 2F);
            using var brush = new SolidBrush(PillIdle);
            g.FillPath(brush, path);
        }

        TextRenderer.DrawText(
            g,
            text,
            _bodyFont,
            rect,
            enabled ? color : TextMuted,
            TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis);
    }

    private static void DrawStatusDot(Graphics g, PointF center, Color color)
    {
        using var brush = new SolidBrush(color);
        g.FillEllipse(brush, center.X - 3F, center.Y - 3F, 6F, 6F);
    }

    private static PointF CenterOf(Rectangle rect) => new(rect.X + rect.Width / 2F, rect.Y + rect.Height / 2F);

    private static GraphicsPath RoundedPath(RectangleF r, float radius)
    {
        var path = new GraphicsPath();
        if (r.Width <= 0 || r.Height <= 0)
            return path;

        var d = radius * 2F;
        path.AddArc(r.X, r.Y, d, d, 180, 90);
        path.AddArc(r.Right - d, r.Y, d, d, 270, 90);
        path.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
        path.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }

    private static void DrawShareGlyph(Graphics g, PointF c, Color color)
    {
        using var pen = new Pen(color, 2F) { StartCap = LineCap.Round, EndCap = LineCap.Round };
        using var fill = new SolidBrush(color);
        var a = new PointF(c.X - 7F, c.Y + 1F);
        var b = new PointF(c.X + 7F, c.Y - 7F);
        var d = new PointF(c.X + 7F, c.Y + 8F);
        g.DrawLine(pen, a, b);
        g.DrawLine(pen, a, d);
        foreach (var p in new[] { a, b, d })
            g.FillEllipse(fill, p.X - 3.2F, p.Y - 3.2F, 6.4F, 6.4F);
    }

    private static void DrawMirrorGlyph(Graphics g, PointF c, Color color, Color circleFill)
    {
        using var pen = new Pen(color, 1.8F) { LineJoin = LineJoin.Round };
        using var mask = new SolidBrush(circleFill);

        using (var monitor = RoundedPath(new RectangleF(c.X - 13F, c.Y - 8F, 19F, 12.5F), 2.6F))
            g.DrawPath(pen, monitor);
        g.DrawLine(pen, c.X - 7.5F, c.Y + 8.2F, c.X + 1F, c.Y + 8.2F);

        using (var phone = RoundedPath(new RectangleF(c.X + 1.5F, c.Y - 1F, 10.5F, 15.5F), 2.6F))
        {
            g.FillPath(mask, phone);
            g.DrawPath(pen, phone);
        }
    }

    private static void DrawSignalGlyph(Graphics g, PointF c, Color color)
    {
        using var pen = new Pen(color, 1.9F) { StartCap = LineCap.Round, EndCap = LineCap.Round };
        using var fill = new SolidBrush(color);
        g.FillEllipse(fill, c.X - 3F, c.Y + 3F, 6F, 6F);
        g.DrawArc(pen, c.X - 8F, c.Y - 2.2F, 16F, 16F, 215, 110);
        g.DrawArc(pen, c.X - 13F, c.Y - 7.2F, 26F, 26F, 215, 110);
    }

    private static void DrawConcentricBadge(Graphics g, PointF c)
    {
        using var pen = new Pen(Color.FromArgb(118, 126, 146), 1.5F);
        using var fill = new SolidBrush(Color.FromArgb(96, 104, 124));
        g.FillEllipse(fill, c.X - 2.2F, c.Y - 2.2F, 4.4F, 4.4F);
        g.DrawEllipse(pen, c.X - 8F, c.Y - 8F, 16F, 16F);
        g.DrawEllipse(pen, c.X - 13.5F, c.Y - 13.5F, 27F, 27F);
    }

    private static void DrawPhoneGlyph(Graphics g, PointF c, Color color)
    {
        using var pen = new Pen(color, 2.2F) { LineJoin = LineJoin.Round };
        using var path = RoundedPath(new RectangleF(c.X - 8F, c.Y - 14F, 16F, 28F), 4.2F);
        g.DrawPath(pen, path);
    }

    private static void DrawPencilIcon(Graphics g, PointF c, Color color)
    {
        using var pen = new Pen(color, 1.7F) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round };
        var state = g.Save();
        g.TranslateTransform(c.X, c.Y);
        g.RotateTransform(-45F);
        using (var body = RoundedPath(new RectangleF(-8F, -2.7F, 13F, 5.4F), 1.4F))
            g.DrawPath(pen, body);
        g.DrawLine(pen, 5F, -2.7F, 8.6F, 0F);
        g.DrawLine(pen, 5F, 2.7F, 8.6F, 0F);
        g.DrawLine(pen, 8.6F, 0F, 11F, 0F);
        g.Restore(state);
    }

    private static void DrawCloseIcon(Graphics g, PointF c, Color color)
    {
        using var pen = new Pen(color, 1.7F) { StartCap = LineCap.Round, EndCap = LineCap.Round };
        g.DrawLine(pen, c.X - 6F, c.Y - 6F, c.X + 6F, c.Y + 6F);
        g.DrawLine(pen, c.X + 6F, c.Y - 6F, c.X - 6F, c.Y + 6F);
    }
}
