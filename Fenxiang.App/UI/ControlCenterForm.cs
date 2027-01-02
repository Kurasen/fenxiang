using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using Fenxiang.Core.Modem;
using WpfCultureInfo = System.Globalization.CultureInfo;
using WpfDrawingVisual = System.Windows.Media.DrawingVisual;
using WpfFlowDirection = System.Windows.FlowDirection;
using WpfFontFamily = System.Windows.Media.FontFamily;
using WpfFontStretches = System.Windows.FontStretches;
using WpfFontStyles = System.Windows.FontStyles;
using WpfFontWeight = System.Windows.FontWeight;
using WpfFontWeights = System.Windows.FontWeights;
using WpfFormattedText = System.Windows.Media.FormattedText;
using WpfPoint = System.Windows.Point;
using WpfRenderTargetBitmap = System.Windows.Media.Imaging.RenderTargetBitmap;
using WpfSolidColorBrush = System.Windows.Media.SolidColorBrush;
using WpfTextFormattingMode = System.Windows.Media.TextFormattingMode;
using WpfTextOptions = System.Windows.Media.TextOptions;
using WpfTextRenderingMode = System.Windows.Media.TextRenderingMode;
using WpfTextTrimming = System.Windows.TextTrimming;
using WpfTypeface = System.Windows.Media.Typeface;
using WpfColor = System.Windows.Media.Color;
using WpfPixelFormats = System.Windows.Media.PixelFormats;

namespace Fenxiang.App.UI;

/// <summary>
/// HarmonyOS-style control center shell: 华为分享, 超级终端 / 多屏协同 entry and
/// 通信共享. All background work (tray icon, polling, clipboard sync, modem engine)
/// stays in <see cref="StatusSettingsForm"/>, which this window drives through a
/// small internal surface and opens as the full settings window.
///
/// The window is a per-pixel-alpha layered flyout (UpdateLayeredWindow). Content is
/// rendered once into a cached premultiplied bitmap and each animation frame only
/// updates the destination position and the global alpha, so open/close motion is a
/// smooth slide + fade driven by a critically damped spring that can be reversed
/// mid-flight without jumping.
/// </summary>
internal sealed class ControlCenterForm : Form
{
    // ---- Design canvas (DIPs at 100% scaling) ----------------------------
    private const int DesignW = 448;
    private const int DesignH = 920;
    private const int ShadowPad = 14;
    private const int EdgeGap = 12;

    // ---- Motion tuning ----------------------------------------------------
    private const double SlideDistance = 52.0;
    private const double OmegaOpen = 27.0;
    private const double OmegaClose = 34.0;
    private const double SettleDistance = 0.0022;
    private const double SettleVelocity = 0.06;
    private const int RenderFrameMs = 7;
    private const int TrayToggleDebounceMs = 420;

    private static readonly Color BgColor = Color.FromArgb(241, 244, 249);
    private static readonly Color PanelBorder = Color.FromArgb(216, 221, 232);
    private static readonly Color CardColor = Color.White;
    private static readonly Color Accent = Color.FromArgb(10, 89, 247);
    private static readonly Color AccentHover = Color.FromArgb(6, 74, 212);
    private static readonly Color AccentSoft = Color.FromArgb(232, 240, 255);
    private static readonly Color TextPrimary = Color.FromArgb(18, 22, 30);
    private static readonly Color TextSecondary = Color.FromArgb(84, 93, 110);
    private static readonly Color TextMuted = Color.FromArgb(122, 131, 148);
    private static readonly Color CardBorder = Color.FromArgb(228, 232, 241);
    private static readonly Color TileIdle = Color.FromArgb(234, 238, 246);
    private static readonly Color TileIdleHover = Color.FromArgb(222, 227, 238);
    private static readonly Color PillIdle = Color.FromArgb(238, 241, 248);
    private static readonly Color PillIdleHover = Color.FromArgb(225, 231, 242);
    private static readonly Color Success = Color.FromArgb(12, 142, 92);
    private static readonly Color Danger = Color.FromArgb(203, 68, 68);
    private static readonly Color IconGray = Color.FromArgb(92, 101, 119);
    private static readonly Color SubtleDot = Color.FromArgb(180, 187, 200);

    // ---- Layout (design coordinates, panel-relative) ----------------------
    private static readonly Rectangle SettingsRect = new(344, 28, 36, 36);
    private static readonly Rectangle CloseRect = new(388, 28, 36, 36);
    private static readonly Rectangle TileCardRect = new(20, 88, 408, 130);
    private static readonly Rectangle TileShareRect = new(40, 106, 96, 98);
    private static readonly Rectangle TileMirrorRect = new(176, 106, 96, 98);
    private static readonly Rectangle TileModemRect = new(312, 106, 96, 98);
    private static readonly Rectangle SuperCardRect = new(20, 232, 408, 220);
    private static readonly Rectangle MirrorButtonRect = new(148, 396, 152, 38);
    private static readonly Rectangle ModemCardRect = new(20, 466, 408, 172);
    private static readonly Rectangle ModemPrimaryRect = new(40, 572, 164, 38);
    private static readonly Rectangle ModemRebindRect = new(214, 572, 92, 38);
    private static readonly Rectangle ModemUnbindRect = new(316, 572, 92, 38);
    private static readonly Rectangle ModemPrimaryWideRect = new(40, 572, 368, 38);
    private static readonly Rectangle ShareCardRect = new(20, 652, 408, 212);
    private static readonly Rectangle ShareSendRect = new(40, 760, 160, 38);
    private static readonly Rectangle ShareFolderRect = new(210, 760, 198, 38);
    private static readonly Rectangle ShareClipRect = new(40, 806, 368, 38);
    private static readonly Rectangle FooterRect = new(24, 878, 400, 22);
    private static readonly Rectangle PopoverRect = new(228, 72, 200, 144);
    private static readonly Rectangle PopoverAutoRect = new(236, 80, 184, 40);
    private static readonly Rectangle PopoverCheckUpdateRect = new(236, 120, 184, 40);
    private static readonly Rectangle PopoverMoreRect = new(236, 168, 184, 40);

    private enum PanelState
    {
        Hidden,
        Shown,
    }

    private readonly StatusSettingsForm _controller;
    private readonly System.Windows.Forms.Timer _uiTimer;
    private readonly System.Windows.Forms.Timer _animTimer;

    // Typography: every run is laid out and rasterized by WPF/DirectWrite in
    // TextFormattingMode.Display (GDI-compatible grid fitting) with grayscale
    // anti-aliasing, then alpha-blended into the cached layered surface (see
    // FlushText). This keeps CJK strokes smooth yet pixel-grid crisp at 12-14 px,
    // which neither GDI+ (soft, washed out) nor GDI TextRenderer (over-hinted,
    // blobby bold glyphs) achieves on a layered bitmap.
    private static readonly WpfFontFamily UiFamily = new("HarmonyOS Sans SC, Microsoft YaHei UI, Segoe UI");
    // The app runs with InvariantGlobalization, where named cultures throw.
    private static readonly WpfCultureInfo UiCulture = WpfCultureInfo.InvariantCulture;

    private readonly record struct UiTextStyle(double SizePx, WpfFontWeight Weight);

    private static readonly UiTextStyle TitleStyle = new(22.0, WpfFontWeights.Bold);
    private static readonly UiTextStyle VersionStyle = new(12.5, WpfFontWeights.Normal);
    private static readonly UiTextStyle CardTitleStyle = new(17.0, WpfFontWeights.Medium);
    private static readonly UiTextStyle EmphasisStyle = new(15.0, WpfFontWeights.Medium);
    private static readonly UiTextStyle BodyStyle = new(13.5, WpfFontWeights.Normal);
    private static readonly UiTextStyle SmallStyle = new(12.5, WpfFontWeights.Normal);
    private static readonly UiTextStyle ChipStyle = new(12.5, WpfFontWeights.Medium);
    private static readonly UiTextStyle TileStyle = new(13.0, WpfFontWeights.Medium);
    private static readonly UiTextStyle ButtonStyle = new(13.5, WpfFontWeights.Medium);

    private ControlCenterSnapshot _snap;
    private string? _hover;
    private bool _settingsOpen;
    private bool _allowExit;
    private bool _allowVisible;
    private bool _headlessStarted;
    private bool _dragOver;
    private bool _seenForeground;
    private long _lastAutoHideAt;
    private int _modalDepth;
    private bool _clipboardBusy;
    private string? _actionHint;
    private bool _actionHintOk;
    private long _actionHintUntil;
    private const long ActionHintDurationMs = 5000;

    // ---- Metrics ----------------------------------------------------------
    private double _scale = 1.0;
    private int _pad;
    private int _panelW;
    private int _panelH;
    private int _winW;
    private int _winH;
    private int _finalX;
    private int _finalY;

    // ---- Layered surface --------------------------------------------------
    private Bitmap? _surface;
    private IntPtr _hBitmap;
    private bool _dirty = true;

    // ---- Spring animation state ------------------------------------------
    private PanelState _state = PanelState.Hidden;
    private int _target;          // 1 = open, 0 = closed
    private double _p;            // 0 = hidden (offset + transparent), 1 = fully open
    private double _vel;          // d(_p)/dt
    private double _lastTickTime;
    private double _lastPresentTime;
    private bool _timerPeriodRaised;

    public ControlCenterForm(StatusSettingsForm controller)
    {
        _controller = controller;
        _controller.AttachControlCenter(ShowPanel, ToggleFromTray, ExitFromTray);
        _snap = _controller.GetControlCenterSnapshot();

        Text = "Fenxiang 控制中心";
        FormBorderStyle = FormBorderStyle.None;
        StartPosition = FormStartPosition.Manual;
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

        ComputeMetrics(force: true);

        _uiTimer = new System.Windows.Forms.Timer { Interval = 700 };
        _uiTimer.Tick += (_, _) => OnUiTick();
        _uiTimer.Start();

        _animTimer = new System.Windows.Forms.Timer { Interval = 1 };
        _animTimer.Tick += (_, _) => OnAnimTick();

        MouseMove += OnMouseMove;
        MouseLeave += (_, _) =>
        {
            _dragOver = false;
            if (_hover is not null)
            {
                _hover = null;
                Cursor = Cursors.Default;
                InvalidateSurface();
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
                InvalidateSurface();
            }
        };
        DragLeave += (_, _) =>
        {
            if (_dragOver)
            {
                _dragOver = false;
                InvalidateSurface();
            }
        };
        DragDrop += async (_, e) =>
        {
            _dragOver = false;
            InvalidateSurface();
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
            cp.ExStyle |= 0x00080000;  // WS_EX_LAYERED: per-pixel alpha, updated via UpdateLayeredWindow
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

    // The layered surface is composed through UpdateLayeredWindow; never let
    // WinForms paint over it with default background/fill.
    protected override void OnPaintBackground(PaintEventArgs e)
    {
    }

    protected override void OnPaint(PaintEventArgs e)
    {
    }

    protected override void OnActivated(EventArgs e)
    {
        base.OnActivated(e);
        _seenForeground = true;
    }

    protected override void OnDeactivate(EventArgs e)
    {
        base.OnDeactivate(e);
        if (_state == PanelState.Shown && _target == 1 && _modalDepth == 0)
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
            _dirty = true;
            // A cold start (double click / "send to") should show feedback right
            // away; after that the panel only opens from the tray icon.
            ShowPanel();
        }));
    }

    /// <summary>Slides the panel up from the bottom-right corner with a soft fade-in.</summary>
    internal void ShowPanel()
    {
        if (IsDisposed)
            return;

        if (_state == PanelState.Shown)
        {
            if (_target == 1)
            {
                ActivatePanel();
                return;
            }

            // Still closing: reverse from the current position and velocity so the
            // panel glides back without any visible jump.
            _snap = _controller.GetControlCenterSnapshot();
            _target = 1;
            _seenForeground = false;
            _dirty = true;
            ActivatePanel();
            Present();
            StartAnimTimer();
            return;
        }

        if (!IsHandleCreated)
            CreateHandle();

        ComputeMetrics(force: true);
        _p = 0;
        _vel = 0;
        _target = 1;
        _allowVisible = true;
        _seenForeground = false;
        _hover = null;
        _settingsOpen = false;
        _dragOver = false;
        _clipboardBusy = false;
        _actionHint = null;
        _state = PanelState.Shown;
        _snap = _controller.GetControlCenterSnapshot();
        _dirty = true;
        EnsureSurface();

        // Prime the layered surface while fully transparent so the window never
        // flashes an unpainted frame when it becomes visible.
        Present();
        Show();
        ActivatePanel();
        Present();
        StartAnimTimer();
    }

    /// <summary>Tray icon left click: open when hidden, slide away when already open.</summary>
    internal void ToggleFromTray()
    {
        if (IsDisposed)
            return;

        if (_state == PanelState.Shown && _target == 1)
        {
            HidePanel(autoHide: false);
            return;
        }

        // Clicking the tray icon first deactivates the open panel, which already makes
        // it slide away. Treat that same click as "close" instead of re-opening it.
        if (Environment.TickCount64 - _lastAutoHideAt < TrayToggleDebounceMs)
            return;

        ShowPanel();
    }

    internal void ExitFromTray()
    {
        StartupLog.Write("ui.exit_from_tray");
        _allowExit = true;
        StopAnimTimer();
        Close();
    }

    private void OnFormClosing(object? sender, FormClosingEventArgs e)
    {
        var cancel = !_allowExit && e.CloseReason == CloseReason.UserClosing;
        StartupLog.Write("ui.form_closing:" + e.CloseReason + (cancel ? ":cancelled" : string.Empty));
        if (cancel)
        {
            e.Cancel = true;
            HidePanel(autoHide: false);
        }
    }

    // ---- Metrics & placement ---------------------------------------------

    private bool ComputeMetrics(bool force = false)
    {
        var screen = Screen.PrimaryScreen ?? Screen.AllScreens[0];
        var work = screen.WorkingArea;

        var scale = Math.Min(
            (work.Width - 32) / (double)DesignW,
            (work.Height - 32) / (double)DesignH);
        scale = Math.Clamp(scale, 0.72, 1.0);

        var pad = (int)Math.Round(ShadowPad * scale);
        var panelW = (int)Math.Round(DesignW * scale);
        var panelH = (int)Math.Round(DesignH * scale);
        var winW = panelW + pad * 2;
        var winH = panelH + pad * 2;
        var gap = (int)Math.Round(EdgeGap * scale);

        var finalX = work.Right - gap - panelW - pad;
        var finalY = work.Bottom - gap - panelH - pad;
        if (finalX < work.Left + 4)
            finalX = work.Left + 4;
        if (finalY < work.Top + 4)
            finalY = work.Top + 4;

        var changed = Math.Abs(scale - _scale) > 0.0001
            || _pad != pad
            || _winW != winW
            || _winH != winH
            || _finalX != finalX
            || _finalY != finalY;
        if (!changed && !force)
            return false;

        _scale = scale;
        _pad = pad;
        _panelW = panelW;
        _panelH = panelH;
        _winW = winW;
        _winH = winH;
        _finalX = finalX;
        _finalY = finalY;

        ClientSize = new Size(winW, winH);
        ReleaseSurface();
        _dirty = true;
        return true;
    }

    // ---- Spring animation --------------------------------------------------

    private void StartAnimTimer()
    {
        if (_animTimer.Enabled)
            return;
        if (!_timerPeriodRaised)
        {
            timeBeginPeriod(1);
            _timerPeriodRaised = true;
        }

        _lastTickTime = Stopwatch.GetTimestamp() / (double)Stopwatch.Frequency;
        _lastPresentTime = 0;
        _animTimer.Start();
    }

    private void StopAnimTimer()
    {
        if (_animTimer.Enabled)
            _animTimer.Stop();
        if (_timerPeriodRaised)
        {
            timeEndPeriod(1);
            _timerPeriodRaised = false;
        }
    }

    private void OnAnimTick()
    {
        var now = Stopwatch.GetTimestamp() / (double)Stopwatch.Frequency;
        var dt = now - _lastTickTime;
        _lastTickTime = now;
        if (dt <= 0)
            return;
        if (dt > 0.05)
            dt = 0.05;

        var target = _target; // 0 or 1
        var omega = target == 1 ? OmegaOpen : OmegaClose;
        var d = _p - target;
        var b = _vel + omega * d;
        var e = Math.Exp(-omega * dt);

        // Exact critically damped spring step: smooth, monotonic and continuous in
        // both position and velocity, so reversing mid-flight never jumps.
        _p = target + (d + b * dt) * e;
        _vel = (_vel - omega * b * dt) * e;

        if (_p <= 0)
        {
            _p = 0;
            if (_vel < 0)
                _vel = 0;
        }
        else if (_p >= 1)
        {
            _p = 1;
            if (_vel > 0)
                _vel = 0;
        }

        var settled = Math.Abs(_p - target) < SettleDistance && Math.Abs(_vel) < SettleVelocity;
        if (settled)
        {
            _p = target;
            _vel = 0;
        }

        if (settled || (now - _lastPresentTime) * 1000.0 >= RenderFrameMs)
        {
            Present();
            _lastPresentTime = now;
        }

        if (!settled)
            return;

        StopAnimTimer();
        if (_target == 0)
            FinishHidden();
    }

    private void HidePanel(bool autoHide)
    {
        if (IsDisposed)
            return;
        if (_state != PanelState.Shown || _target == 0)
            return;

        if (autoHide)
            _lastAutoHideAt = Environment.TickCount64;

        _target = 0;
        if (_hover is not null)
        {
            _hover = null;
            Cursor = Cursors.Default;
            _dirty = true;
        }

        if (!IsHandleCreated || !Visible)
        {
            FinishHidden();
            return;
        }

        StartAnimTimer();
    }

    private void FinishHidden()
    {
        _state = PanelState.Hidden;
        _target = 0;
        _p = 0;
        _vel = 0;
        _hover = null;
        _settingsOpen = false;
        _dragOver = false;
        _dirty = true;
        if (IsHandleCreated && Visible)
        {
            _allowVisible = false;
            Hide();
        }
    }

    private void HideInstantly()
    {
        StopAnimTimer();
        _target = 0;
        _p = 0;
        _vel = 0;
        _hover = null;
        _settingsOpen = false;
        _dragOver = false;
        _dirty = true;
        _state = PanelState.Hidden;
        if (IsHandleCreated && Visible)
        {
            _allowVisible = false;
            Hide();
        }
    }

    // ---- Layered window rendering -----------------------------------------

    private void ReleaseSurface()
    {
        if (_hBitmap != IntPtr.Zero)
        {
            DeleteObject(_hBitmap);
            _hBitmap = IntPtr.Zero;
        }

        _surface?.Dispose();
        _surface = null;
        _textBitmap = null;
    }

    /// <summary>Marks the cached surface dirty and repaints it immediately when shown.</summary>
    private void InvalidateSurface()
    {
        _dirty = true;
        if (_state == PanelState.Shown && Visible)
            Present();
    }

    private void EnsureSurface()
    {
        if (_surface is null || _surface.Width != _winW || _surface.Height != _winH)
        {
            ReleaseSurface();
            _surface = new Bitmap(_winW, _winH, PixelFormat.Format32bppPArgb);
            _dirty = true;
        }

        if (!_dirty)
            return;

        _textOps.Clear();
        using (var g = Graphics.FromImage(_surface))
        {
            g.Clear(Color.FromArgb(0, 0, 0, 0));
            DrawFrame(g);
            FlushText();
        }

        if (_hBitmap != IntPtr.Zero)
            DeleteObject(_hBitmap);
        _hBitmap = _surface.GetHbitmap(Color.FromArgb(0));
        _dirty = false;
    }

    /// <summary>Blits the cached surface at the current spring position and alpha.</summary>
    private void Present()
    {
        if (!IsHandleCreated || _winW <= 0 || _winH <= 0)
            return;

        EnsureSurface();
        if (_hBitmap == IntPtr.Zero)
            return;

        var p = Math.Clamp(_p, 0.0, 1.0);
        var alpha = (byte)Math.Round(255 * Math.Clamp(p * 1.22, 0.0, 1.0));
        var offset = (int)Math.Round((1.0 - p) * SlideDistance * _scale);

        var dst = new POINT { X = _finalX, Y = _finalY + offset };
        var size = new SIZE { cx = _winW, cy = _winH };
        var src = new POINT { X = 0, Y = 0 };
        var blend = new BLENDFUNCTION
        {
            BlendOp = 0,             // AC_SRC_OVER
            BlendFlags = 0,
            SourceConstantAlpha = alpha,
            AlphaFormat = 1,         // AC_SRC_ALPHA
        };

        var screenDc = GetDC(IntPtr.Zero);
        var memDc = CreateCompatibleDC(screenDc);
        var old = SelectObject(memDc, _hBitmap);
        UpdateLayeredWindow(Handle, screenDc, ref dst, ref size, memDc, ref src, 0, ref blend, 2);
        SelectObject(memDc, old);
        DeleteDC(memDc);
        ReleaseDC(IntPtr.Zero, screenDc);
    }

    // ---- Coordinate helpers ----------------------------------------------

    private Rectangle R(int x, int y, int w, int h) => new(
        _pad + (int)Math.Round(x * _scale),
        _pad + (int)Math.Round(y * _scale),
        Math.Max(1, (int)Math.Round(w * _scale)),
        Math.Max(1, (int)Math.Round(h * _scale)));

    private Rectangle R(Rectangle r) => R(r.X, r.Y, r.Width, r.Height);

    private PointF P(float x, float y) => new(_pad + (float)(x * _scale), _pad + (float)(y * _scale));

    private float L(float v) => (float)(v * _scale);

    // ---- Text pipeline ----------------------------------------------------
    // Text runs are queued while the frame is drawn with GDI+ and rasterized
    // afterwards by WPF/DirectWrite (Display formatting mode, grayscale AA) into
    // a transparent layer that is then alpha-blended into the cached premultiplied
    // surface. Keep this section free of System.Drawing text APIs.

    private enum TextAlign
    {
        Left,
        Center,
        Right,
    }

    private enum TextTrim
    {
        None,
        Ellipsis,
    }

    private sealed record TextOp(
        string Text,
        UiTextStyle Style,
        Rectangle Rect,
        Color Color,
        TextAlign Align,
        TextTrim Trim);

    private readonly List<TextOp> _textOps = new();
    private WpfRenderTargetBitmap? _textBitmap;
    private byte[]? _textPixels;
    private byte[]? _surfacePixels;

    private void DrawText(
        string text,
        UiTextStyle style,
        Rectangle rect,
        Color color,
        TextAlign align = TextAlign.Left,
        TextTrim trim = TextTrim.None)
    {
        if (string.IsNullOrEmpty(text) || rect.Width <= 0 || rect.Height <= 0)
            return;
        _textOps.Add(new TextOp(text, style, rect, color, align, trim));
    }

    /// <summary>Width of a run in design pixels (unscaled).</summary>
    private static double MeasureText(string text, UiTextStyle style)
    {
        if (string.IsNullOrEmpty(text))
            return 0;
        var formatted = CreateFormattedText(text, style, style.SizePx, Color.Black);
        return formatted.WidthIncludingTrailingWhitespace;
    }

    private static WpfFormattedText CreateFormattedText(string text, UiTextStyle style, double sizePx, Color color)
    {
        var typeface = new WpfTypeface(UiFamily, WpfFontStyles.Normal, style.Weight, WpfFontStretches.Normal);
        var brush = new WpfSolidColorBrush(WpfColor.FromArgb(color.A, color.R, color.G, color.B));
        brush.Freeze();
        return new WpfFormattedText(
            text,
            UiCulture,
            WpfFlowDirection.LeftToRight,
            typeface,
            sizePx,
            brush,
            1.0)
        {
            Trimming = WpfTextTrimming.None,
        };
    }

    /// <summary>Rasterizes the queued runs and blends them into the cached surface.</summary>
    private void FlushText()
    {
        if (_textOps.Count == 0 || _surface is null || _winW <= 0 || _winH <= 0)
        {
            _textOps.Clear();
            return;
        }

        var visual = new WpfDrawingVisual();
        WpfTextOptions.SetTextFormattingMode(visual, WpfTextFormattingMode.Display);
        WpfTextOptions.SetTextRenderingMode(visual, WpfTextRenderingMode.Grayscale);
        var scale = _scale;
        using (var dc = visual.RenderOpen())
        {
            dc.DrawRectangle(System.Windows.Media.Brushes.Transparent, null, new System.Windows.Rect(0, 0, _winW, _winH));
            foreach (var op in _textOps)
            {
                var size = op.Style.SizePx * scale;
                var formatted = CreateFormattedText(op.Text, op.Style, size, op.Color);
                var natural = formatted.WidthIncludingTrailingWhitespace;
                double x;
                if (natural <= op.Rect.Width + 0.05 || op.Trim == TextTrim.None)
                {
                    x = op.Align switch
                    {
                        TextAlign.Center => op.Rect.X + (op.Rect.Width - natural) / 2.0,
                        TextAlign.Right => op.Rect.Right - natural,
                        _ => op.Rect.X,
                    };
                }
                else
                {
                    // Overflowing runs are truncated with an ellipsis, anchored left.
                    x = op.Rect.X;
                    formatted.MaxTextWidth = op.Rect.Width;
                    formatted.Trimming = WpfTextTrimming.CharacterEllipsis;
                }

                var y = op.Rect.Y + (op.Rect.Height - formatted.Height) / 2.0;
                dc.DrawText(formatted, new WpfPoint(Math.Round(x), Math.Round(y)));
            }
        }

        if (_textBitmap is null || _textBitmap.PixelWidth != _winW || _textBitmap.PixelHeight != _winH)
        {
            _textBitmap = new WpfRenderTargetBitmap(_winW, _winH, 96, 96, WpfPixelFormats.Pbgra32);
        }
        else
        {
            _textBitmap.Clear();
        }

        _textBitmap.Render(visual);

        var stride = _winW * 4;
        var length = stride * _winH;
        if (_surfacePixels is null || _surfacePixels.Length != length)
            _surfacePixels = new byte[length];
        if (_textPixels is null || _textPixels.Length != length)
            _textPixels = new byte[length];

        _textBitmap.CopyPixels(_textPixels, stride, 0);

        var data = _surface.LockBits(
            new Rectangle(0, 0, _winW, _winH),
            ImageLockMode.ReadWrite,
            PixelFormat.Format32bppPArgb);
        try
        {
            Marshal.Copy(data.Scan0, _surfacePixels, 0, length);
            var src = _textPixels;
            var dst = _surfacePixels;
            for (var i = 0; i < length; i += 4)
            {
                var a = src[i + 3];
                if (a == 0)
                    continue;
                if (a == 255)
                {
                    dst[i] = src[i];
                    dst[i + 1] = src[i + 1];
                    dst[i + 2] = src[i + 2];
                    dst[i + 3] = 255;
                    continue;
                }

                var inv = 255 - a;
                dst[i] = (byte)(src[i] + (dst[i] * inv + 127) / 255);
                dst[i + 1] = (byte)(src[i + 1] + (dst[i + 1] * inv + 127) / 255);
                dst[i + 2] = (byte)(src[i + 2] + (dst[i + 2] * inv + 127) / 255);
                dst[i + 3] = (byte)(a + (dst[i + 3] * inv + 127) / 255);
            }
            Marshal.Copy(dst, 0, data.Scan0, length);
        }
        finally
        {
            _surface.UnlockBits(data);
        }

        _textOps.Clear();
    }

    // ---- Controller plumbing ---------------------------------------------

    private void OnUiTick()
    {
        var fresh = _controller.GetControlCenterSnapshot();
        if (!Equals(fresh, _snap))
        {
            _snap = fresh;
            InvalidateSurface();
        }

        if (_actionHint is not null && Environment.TickCount64 >= _actionHintUntil)
        {
            _actionHint = null;
            InvalidateSurface();
        }

        // Safety net: if the panel lost the foreground without a Deactivate
        // notification (or never got activated), close it like a system flyout.
        if (_state == PanelState.Shown && _target == 1 && _modalDepth == 0 && !_dragOver
            && _seenForeground && GetForegroundWindow() != Handle)
            HidePanel(autoHide: true);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _uiTimer.Stop();
            _uiTimer.Dispose();
            StopAnimTimer();
            _animTimer.Dispose();
            ReleaseSurface();
        }

        base.Dispose(disposing);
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

    // ---- Hit testing & actions -------------------------------------------

    private string? HitTest(Point pixel)
    {
        var x = (float)((pixel.X - _pad) / _scale);
        var y = (float)((pixel.Y - _pad) / _scale);
        if (x < 0 || y < 0 || x > DesignW || y > DesignH)
            return null;

        bool In(Rectangle r) => x >= r.X && x <= r.Right && y >= r.Y && y <= r.Bottom;

        if (_settingsOpen)
        {
            if (In(PopoverAutoRect))
                return "autostart";
            if (In(PopoverCheckUpdateRect))
                return "checkupdate";
            if (In(PopoverMoreRect))
                return "settings";
            if (In(SettingsRect))
                return "settings_toggle";
            if (In(CloseRect))
                return "close";
            return In(PopoverRect) ? null : "popover_dismiss";
        }

        if (In(SettingsRect))
            return "settings_toggle";
        if (In(CloseRect))
            return "close";
        if (In(TileShareRect))
            return "folder";
        if (In(TileMirrorRect))
            return "mirror";
        if (In(TileModemRect))
            return _snap.ModemBusy ? null : _snap.ModemBound ? "modem_toggle" : "modem_bind";
        if (In(MirrorButtonRect))
            return "mirror";

        var primaryRect = _snap.ModemBound ? ModemPrimaryRect : ModemPrimaryWideRect;
        if (In(primaryRect) && !_snap.ModemBusy)
            return _snap.ModemBound ? "modem_toggle" : "modem_bind";

        var canRebind = _snap.ModemBound && !_snap.ModemBusy && !_snap.ModemConnected;
        if (canRebind && In(ModemRebindRect))
            return "modem_bind";
        if (canRebind && In(ModemUnbindRect))
            return "modem_unbind";

        if (In(ShareSendRect))
            return "send";
        if (In(ShareFolderRect))
            return "folder";
        if (In(ShareClipRect))
            return _clipboardBusy ? null : "sendclip";
        return null;
    }

    private async Task HandleActionAsync(string action)
    {
        try
        {
            switch (action)
            {
                case "settings_toggle":
                    _settingsOpen = !_settingsOpen;
                    break;
                case "popover_dismiss":
                    if (_settingsOpen)
                        _settingsOpen = false;
                    break;
                case "autostart":
                    _controller.SetAutoStart(!_snap.AutoStart);
                    _controller.RequestStatusRefresh();
                    break;
                case "checkupdate":
                    _controller.SetAutoCheckUpdate(!_snap.AutoCheckUpdate);
                    _controller.RequestStatusRefresh();
                    break;
                case "settings":
                    _settingsOpen = false;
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
                case "sendclip":
                    // Keep the panel open: the push reports its result inline in
                    // the footer (and still raises a toast), so the user can send
                    // again or pick another action without reopening the flyout.
                    await SendClipboardKeepOpenAsync();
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
            InvalidateSurface();
        }
    }

    /// <summary>
    /// Pushes the clipboard to the phone while leaving the flyout open. The pill
    /// shows a busy label during the IPC round-trip and the footer reports the
    /// outcome for a few seconds.
    /// </summary>
    private async Task SendClipboardKeepOpenAsync()
    {
        if (_clipboardBusy)
            return;

        _clipboardBusy = true;
        _actionHint = null;
        InvalidateSurface();
        try
        {
            var outcome = await _controller.SendClipboardTextAsync();
            _actionHint = outcome.Message;
            _actionHintOk = outcome.Ok;
            _actionHintUntil = Environment.TickCount64 + ActionHintDurationMs;
        }
        finally
        {
            _clipboardBusy = false;
            _controller.RequestStatusRefresh();
            _snap = _controller.GetControlCenterSnapshot();
            InvalidateSurface();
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
            if (_state == PanelState.Shown && IsHandleCreated && !IsDisposed)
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
            Cursor = hit is not null && hit != "popover_dismiss" ? Cursors.Hand : Cursors.Default;
            InvalidateSurface();
        }
    }

    // ---- Native interop ---------------------------------------------------

    [StructLayout(LayoutKind.Sequential)]
    private struct POINT
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SIZE
    {
        public int cx;
        public int cy;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    private struct BLENDFUNCTION
    {
        public byte BlendOp;
        public byte BlendFlags;
        public byte SourceConstantAlpha;
        public byte AlphaFormat;
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool UpdateLayeredWindow(
        IntPtr hwnd, IntPtr hdcDst, ref POINT pptDst, ref SIZE psize,
        IntPtr hdcSrc, ref POINT pptSrc, int crKey, ref BLENDFUNCTION pblend, int dwFlags);

    [DllImport("user32.dll")]
    private static extern IntPtr GetDC(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

    [DllImport("gdi32.dll")]
    private static extern IntPtr CreateCompatibleDC(IntPtr hdc);

    [DllImport("gdi32.dll")]
    private static extern bool DeleteDC(IntPtr hdc);

    [DllImport("gdi32.dll")]
    private static extern IntPtr SelectObject(IntPtr hdc, IntPtr obj);

    [DllImport("gdi32.dll")]
    private static extern bool DeleteObject(IntPtr obj);

    [DllImport("winmm.dll")]
    private static extern uint timeBeginPeriod(uint uPeriod);

    [DllImport("winmm.dll")]
    private static extern uint timeEndPeriod(uint uPeriod);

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

    // ---- Drawing ----------------------------------------------------------

    private void DrawFrame(Graphics g)
    {
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.PixelOffsetMode = PixelOffsetMode.HighQuality;
        _textOps.Clear();

        var panel = R(0, 0, DesignW, DesignH);
        DrawPanelShadow(g, panel);

        using (var path = RoundedPath(panel, L(26F)))
        using (var fill = new SolidBrush(BgColor))
        using (var border = new Pen(PanelBorder, 1F))
        {
            g.FillPath(fill, path);
            g.DrawPath(border, path);
        }

        DrawHeader(g);
        DrawTiles(g);
        DrawSuperCard(g);
        DrawModemCard(g);
        DrawShareCard(g);
        DrawFooter(g);
        DrawSettingsPopover(g);

        if (_dragOver)
        {
            using var pen = new Pen(Accent, Math.Max(2F, L(2.2F))) { Alignment = PenAlignment.Inset };
            using var path = RoundedPath(panel, L(26F));
            g.DrawPath(pen, path);
        }
    }

    private void DrawPanelShadow(Graphics g, Rectangle panel)
    {
        var radius = L(26F);
        var shift = (int)Math.Round(3 * _scale);
        var maxInflate = Math.Max(1, _pad - shift);
        var step = Math.Max(1, (int)Math.Round(2 * _scale));
        for (var i = maxInflate; i >= 1; i -= step)
        {
            var r = new RectangleF(
                panel.X - i,
                panel.Y - i + shift,
                panel.Width + i * 2,
                panel.Height + i * 2);
            using var path = RoundedPath(r, radius + i * 0.55F);
            using var brush = new SolidBrush(Color.FromArgb(6, 18, 30, 56));
            g.FillPath(brush, path);
        }
    }

    private void DrawHeader(Graphics g)
    {
        DrawText("控制中心", TitleStyle, R(24, 14, 280, 42), TextPrimary);
        DrawText("Fenxiang " + _snap.Version, VersionStyle, R(25, 57, 240, 22), TextSecondary);

        DrawIconButtonBackground(g, SettingsRect, _hover == "settings_toggle" || _settingsOpen);
        var pencilCenter = CenterOf(R(SettingsRect));
        WithGlyph(g, pencilCenter, L(1.1F), gg => DrawPencilGlyph(gg, TextPrimary));

        DrawIconButtonBackground(g, CloseRect, _hover == "close");
        var closeCenter = CenterOf(R(CloseRect));
        WithGlyph(g, closeCenter, L(1.08F), gg => DrawCloseGlyph(gg, TextPrimary));
    }

    private void DrawIconButtonBackground(Graphics g, Rectangle designRect, bool hovered)
    {
        if (!hovered)
            return;

        var rect = R(designRect);
        using var path = RoundedPath(new RectangleF(rect.X, rect.Y, rect.Width, rect.Height), rect.Height / 2F);
        using var brush = new SolidBrush(Color.FromArgb(225, 230, 240));
        g.FillPath(brush, path);
    }

    private void DrawTiles(Graphics g)
    {
        DrawCard(g, TileCardRect);
        DrawTile(g, TileShareRect, "华为分享", "share", _snap.ShareRunning, _hover == "folder");
        DrawTile(g, TileMirrorRect, "多屏协同", "mirror", false, _hover == "mirror");
        DrawTile(g, TileModemRect, "通信共享", "modem", _snap.ModemConnected, _hover is "modem_toggle" or "modem_bind");
    }

    private void DrawTile(Graphics g, Rectangle designRect, string label, string kind, bool active, bool hovered)
    {
        var cx = _pad + (designRect.X + designRect.Width / 2F) * (float)_scale;
        var cy = _pad + 138F * (float)_scale;
        var r = L(28F);
        var circle = new RectangleF(cx - r, cy - r, r * 2, r * 2);

        Color fill;
        if (active)
            fill = hovered ? AccentHover : Accent;
        else
            fill = hovered ? TileIdleHover : TileIdle;

        using (var brush = new SolidBrush(fill))
            g.FillEllipse(brush, circle);

        var fg = active ? Color.White : IconGray;
        WithGlyph(g, new PointF(cx, cy), L(1F), gg =>
        {
            switch (kind)
            {
                case "share":
                    DrawShareGlyph(gg, fg);
                    break;
                case "mirror":
                    DrawMirrorGlyph(gg, fg, fill);
                    break;
                default:
                    DrawSignalGlyph(gg, fg);
                    break;
            }
        });

        DrawText(
            label,
            TileStyle,
            R(designRect.X - 12, 169, designRect.Width + 24, 26),
            active ? TextPrimary : Color.FromArgb(44, 50, 64),
            TextAlign.Center);
    }

    private void DrawSuperCard(Graphics g)
    {
        DrawCard(g, SuperCardRect);
        DrawText(
            "超级终端",
            CardTitleStyle,
            R(40, 247, 240, 30),
            TextPrimary);
        WithGlyph(g, P(392, 262), L(1F), DrawConcentricBadge);

        var bound = _snap.ModemBound;
        var center = P(224, 318);
        var r = L(32F);
        using (var brush = new SolidBrush(bound ? AccentSoft : Color.FromArgb(240, 242, 248)))
            g.FillEllipse(brush, center.X - r, center.Y - r, r * 2, r * 2);
        WithGlyph(g, center, L(1.05F), gg => DrawPhoneGlyph(gg, bound ? Accent : Color.FromArgb(146, 153, 168)));

        DrawText(
            bound ? _snap.PeerDisplayName : "未绑定手机",
            EmphasisStyle,
            R(40, 357, 368, 28),
            bound ? TextPrimary : TextSecondary,
            TextAlign.Center,
            TextTrim.Ellipsis);

        DrawPill(
            g,
            R(MirrorButtonRect),
            "多屏协同",
            primary: true,
            enabled: true,
            hovered: _hover == "mirror");
    }

    private void DrawModemCard(Graphics g)
    {
        DrawCard(g, ModemCardRect);
        DrawText("通信共享", CardTitleStyle, R(40, 481, 220, 30), TextPrimary);

        string stateText;
        Color stateFg;
        Color stateBg;
        if (_snap.ModemConnected)
        {
            stateText = "已连接";
            stateFg = Success;
            stateBg = Color.FromArgb(226, 245, 237);
        }
        else if (_snap.ModemBusy)
        {
            stateText = "处理中";
            stateFg = Accent;
            stateBg = Color.FromArgb(231, 239, 255);
        }
        else if (_snap.ModemBound)
        {
            stateText = "已绑定";
            stateFg = Color.FromArgb(72, 86, 110);
            stateBg = Color.FromArgb(236, 240, 247);
        }
        else
        {
            stateText = "未绑定";
            stateFg = TextMuted;
            stateBg = Color.FromArgb(242, 244, 249);
        }

        DrawStatusChip(g, 408, 496, stateText, stateFg, stateBg);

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

        DrawText(
            title,
            EmphasisStyle,
            R(40, 513, 368, 28),
            _snap.ModemBound ? TextPrimary : TextSecondary,
            TextAlign.Left,
            TextTrim.Ellipsis);
        DrawText(detail, SmallStyle, R(40, 541, 368, 22), TextSecondary, TextAlign.Left, TextTrim.Ellipsis);

        var primaryText = _snap.ModemConnected
            ? "断开通信共享"
            : _snap.ModemDisconnecting
                ? "正在断开…"
                : _snap.ModemBusy
                    ? "处理中…"
                    : _snap.ModemBound ? "开启通信共享" : "首次绑定手机…";
        var primaryRect = _snap.ModemBound ? ModemPrimaryRect : ModemPrimaryWideRect;
        var primaryHover = _hover == (_snap.ModemBound ? "modem_toggle" : "modem_bind");
        DrawPill(g, R(primaryRect), primaryText, primary: true, enabled: !_snap.ModemBusy, hovered: primaryHover);

        if (_snap.ModemBound)
        {
            var canSecondary = !_snap.ModemBusy && !_snap.ModemConnected;
            DrawSoftButton(g, R(ModemRebindRect), "重新绑定", Accent, canSecondary, _hover == "modem_bind");
            DrawSoftButton(g, R(ModemUnbindRect), "解除绑定", Danger, canSecondary, _hover == "modem_unbind");
        }
    }

    private void DrawShareCard(Graphics g)
    {
        DrawCard(g, ShareCardRect);
        DrawText("华为分享", CardTitleStyle, R(40, 667, 240, 30), TextPrimary);

        string status;
        Color statusColor;
        Color dotColor;
        if (!_snap.ServiceReachable)
        {
            status = "后台服务未响应";
            statusColor = Danger;
            dotColor = Danger;
        }
        else if (_snap.Sending)
        {
            status = "正在发送文件…";
            statusColor = Accent;
            dotColor = Accent;
        }
        else if (_snap.ShareRunning)
        {
            status = "已开启 · 同一 Wi-Fi 下的手机可发现本机";
            statusColor = Success;
            dotColor = Success;
        }
        else
        {
            status = "已停止";
            statusColor = TextSecondary;
            dotColor = SubtleDot;
        }

        FillCircle(g, P(46, 711), L(3.2F), dotColor);
        DrawText(status, BodyStyle, R(56, 698, 352, 26), statusColor, TextAlign.Left, TextTrim.Ellipsis);

        var saveDir = string.IsNullOrWhiteSpace(_snap.SaveDirectory) ? "—" : _snap.SaveDirectory;
        DrawText("接收文件夹：" + saveDir, SmallStyle, R(40, 726, 368, 22), TextMuted, TextAlign.Left, TextTrim.Ellipsis);

        DrawPill(g, R(ShareSendRect), "发送文件…", primary: true, enabled: true, hovered: _hover == "send");
        DrawPill(g, R(ShareFolderRect), "打开接收文件夹", primary: false, enabled: true, hovered: _hover == "folder");
        DrawPill(g, R(ShareClipRect), _clipboardBusy ? "发送中…" : "发送剪贴板到手机", primary: false, enabled: _snap.ServiceReachable && !_clipboardBusy, hovered: _hover == "sendclip" && !_clipboardBusy);
    }

    private void DrawFooter(Graphics g)
    {
        string hint;
        Color color;
        if (_dragOver)
        {
            hint = "松开鼠标即可发送文件";
            color = Accent;
        }
        else if (_clipboardBusy)
        {
            hint = "正在发送剪贴板…";
            color = Accent;
        }
        else if (_actionHint is not null)
        {
            hint = _actionHint;
            color = _actionHintOk ? Success : Danger;
        }
        else
        {
            hint = _snap.Hint?.Trim() ?? string.Empty;
            var usable = hint.Length > 0
                && hint != "就绪。"
                && hint != "查询中…"
                && hint.Length <= 30
                && hint.IndexOfAny(new[] { '\r', '\n' }) < 0
                && !hint.Contains("失败", StringComparison.Ordinal)
                && !hint.Contains("Exception", StringComparison.OrdinalIgnoreCase)
                && !hint.Contains("error", StringComparison.OrdinalIgnoreCase);
            if (!usable)
                hint = "拖文件到窗口可直接发送 · 右上角设置";
            color = TextMuted;
        }

        DrawText(hint, SmallStyle, R(FooterRect), color, TextAlign.Center, TextTrim.Ellipsis);
    }

    private void DrawStatusChip(Graphics g, float designRight, float designCenterY, string text, Color fg, Color bg)
    {
        var textWidth = (int)Math.Ceiling(MeasureText(text, ChipStyle) * _scale) + 1;

        var padH = (int)Math.Round(10 * _scale);
        var dot = (int)Math.Round(6 * _scale);
        var gap = (int)Math.Round(5 * _scale);
        var height = (int)Math.Round(26 * _scale);
        var width = padH * 2 + dot + gap + textWidth;
        var right = _pad + (int)Math.Round(designRight * _scale);
        var centerY = _pad + (int)Math.Round(designCenterY * _scale);
        var rect = new Rectangle(right - width, centerY - height / 2, width, height);

        using (var path = RoundedPath(new RectangleF(rect.X, rect.Y, rect.Width, rect.Height), rect.Height / 2F))
        using (var brush = new SolidBrush(bg))
            g.FillPath(brush, path);

        FillCircle(g, new PointF(rect.X + padH + dot / 2F, rect.Y + rect.Height / 2F), dot / 2F, fg);

        var textRect = new Rectangle(rect.X + padH + dot + gap, rect.Y, textWidth, rect.Height);
        DrawText(text, ChipStyle, textRect, fg, TextAlign.Left);
    }

    private void DrawSettingsPopover(Graphics g)
    {
        if (!_settingsOpen)
            return;

        var rect = R(PopoverRect);
        var radius = L(16F);

        // Soft elevation shadow, layered like the cards but a touch deeper so the
        // popover reads as floating above the content behind it.
        for (var i = 3; i >= 1; i--)
        {
            var spread = L(i);
            var shadowRect = new RectangleF(
                rect.X - spread,
                rect.Y - spread + L(3F),
                rect.Width + spread * 2,
                rect.Height + spread * 2);
            using var shadowPath = RoundedPath(shadowRect, radius + spread * 0.5F);
            using var shadowBrush = new SolidBrush(Color.FromArgb(9, 18, 30, 56));
            g.FillPath(shadowBrush, shadowPath);
        }

        using (var path = RoundedPath(new RectangleF(rect.X + 0.5F, rect.Y + 0.5F, rect.Width - 1F, rect.Height - 1F), radius))
        using (var fill = new SolidBrush(CardColor))
        using (var border = new Pen(Color.FromArgb(214, 220, 232), 1F))
        {
            g.FillPath(fill, path);
            g.DrawPath(border, path);
        }

        if (_hover == "autostart")
            FillRounded(g, R(PopoverAutoRect), L(10F), PillIdle);
        if (_hover == "checkupdate")
            FillRounded(g, R(PopoverCheckUpdateRect), L(10F), PillIdle);
        if (_hover == "settings")
            FillRounded(g, R(PopoverMoreRect), L(10F), PillIdle);

        DrawText("开机自启", BodyStyle, R(252, 80, 110, 40), TextPrimary);
        DrawSwitch(g, R(374, 89, 40, 22), _snap.AutoStart);

        DrawText("自动检查更新", BodyStyle, R(252, 120, 120, 40), TextPrimary);
        DrawSwitch(g, R(374, 129, 40, 22), _snap.AutoCheckUpdate);

        var divider = R(244, 164, 168, 1);
        using (var brush = new SolidBrush(Color.FromArgb(232, 236, 243)))
            g.FillRectangle(brush, divider);

        DrawText("更多设置", BodyStyle, R(252, 168, 110, 40), TextPrimary);
        WithGlyph(g, P(403, 188), L(1F), gg => DrawChevronRightGlyph(gg, TextMuted));
    }

    private void DrawSwitch(Graphics g, Rectangle rect, bool on)
    {
        var radius = rect.Height / 2F;
        using (var path = RoundedPath(new RectangleF(rect.X, rect.Y, rect.Width, rect.Height), radius))
        using (var brush = new SolidBrush(on ? Accent : Color.FromArgb(206, 213, 226)))
            g.FillPath(brush, path);

        var inset = Math.Max(2, (int)Math.Round(2 * _scale));
        var thumb = rect.Height - inset * 2;
        var thumbX = on ? rect.Right - thumb - inset : rect.X + inset;
        using var thumbBrush = new SolidBrush(Color.White);
        g.FillEllipse(thumbBrush, thumbX, rect.Y + inset, thumb, thumb);
    }

    private static void FillRounded(Graphics g, Rectangle rect, float radius, Color color)
    {
        using var path = RoundedPath(new RectangleF(rect.X, rect.Y, rect.Width, rect.Height), radius);
        using var brush = new SolidBrush(color);
        g.FillPath(brush, path);
    }

    private void DrawCard(Graphics g, Rectangle designRect)
    {
        var rect = R(designRect);
        var radius = L(24F);

        using (var shadow = new SolidBrush(Color.FromArgb(9, 22, 38, 70)))
        using (var shadowPath = RoundedPath(new RectangleF(rect.X, rect.Y + L(2.5F), rect.Width, rect.Height), radius))
            g.FillPath(shadow, shadowPath);
        using (var shadow = new SolidBrush(Color.FromArgb(8, 22, 38, 70)))
        using (var shadowPath = RoundedPath(new RectangleF(rect.X, rect.Y + L(1F), rect.Width, rect.Height), radius))
            g.FillPath(shadow, shadowPath);

        using var path = RoundedPath(new RectangleF(rect.X + 0.5F, rect.Y + 0.5F, rect.Width - 1F, rect.Height - 1F), radius);
        using var fill = new SolidBrush(CardColor);
        using var border = new Pen(CardBorder, 1F);
        g.FillPath(fill, path);
        g.DrawPath(border, path);
    }

    private void DrawPill(Graphics g, Rectangle rect, string text, bool primary, bool enabled, bool hovered)
    {
        Color fill;
        if (!enabled)
            fill = Color.FromArgb(237, 240, 246);
        else if (primary)
            fill = hovered ? AccentHover : Accent;
        else
            fill = hovered ? PillIdleHover : PillIdle;

        using (var path = RoundedPath(new RectangleF(rect.X, rect.Y, rect.Width, rect.Height), rect.Height / 2F))
        using (var brush = new SolidBrush(fill))
            g.FillPath(brush, path);

        var fg = !enabled ? TextMuted : primary ? Color.White : TextPrimary;
        DrawText(text, primary ? ButtonStyle : ButtonStyle, rect, fg, TextAlign.Center, TextTrim.Ellipsis);
    }

    private void DrawSoftButton(Graphics g, Rectangle rect, string text, Color fg, bool enabled, bool hovered)
    {
        Color fill;
        if (!enabled)
            fill = Color.FromArgb(243, 245, 249);
        else if (hovered)
            fill = BlendWithWhite(fg, 0.86F);
        else
            fill = PillIdle;

        using (var path = RoundedPath(new RectangleF(rect.X, rect.Y, rect.Width, rect.Height), rect.Height / 2F))
        using (var brush = new SolidBrush(fill))
            g.FillPath(brush, path);

        DrawText(text, ButtonStyle, rect, enabled ? fg : TextMuted, TextAlign.Center, TextTrim.Ellipsis);
    }

    private static Color BlendWithWhite(Color c, float amount)
    {
        var t = Math.Clamp(amount, 0F, 1F);
        return Color.FromArgb(
            255,
            (int)Math.Round(255 - (255 - c.R) * t),
            (int)Math.Round(255 - (255 - c.G) * t),
            (int)Math.Round(255 - (255 - c.B) * t));
    }

    private static void FillCircle(Graphics g, PointF center, float radius, Color color)
    {
        using var brush = new SolidBrush(color);
        g.FillEllipse(brush, center.X - radius, center.Y - radius, radius * 2, radius * 2);
    }

    private static PointF CenterOf(Rectangle rect) => new(rect.X + rect.Width / 2F, rect.Y + rect.Height / 2F);

    private static GraphicsPath RoundedPath(RectangleF r, float radius)
    {
        var path = new GraphicsPath();
        if (r.Width <= 0 || r.Height <= 0)
            return path;

        var d = Math.Min(radius * 2F, Math.Min(r.Width, r.Height));
        path.AddArc(r.X, r.Y, d, d, 180, 90);
        path.AddArc(r.Right - d, r.Y, d, d, 270, 90);
        path.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
        path.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }

    private static void WithGlyph(Graphics g, PointF center, float scale, Action<Graphics> draw)
    {
        var state = g.Save();
        g.TranslateTransform(center.X, center.Y);
        if (Math.Abs(scale - 1F) > 0.001F)
            g.ScaleTransform(scale, scale);
        draw(g);
        g.Restore(state);
    }

    // ---- Glyphs (drawn around the origin; scaled by WithGlyph) ------------

    private static void DrawShareGlyph(Graphics g, Color color)
    {
        using var pen = new Pen(color, 2.2F) { StartCap = LineCap.Round, EndCap = LineCap.Round };
        using var fill = new SolidBrush(color);
        var a = new PointF(-8F, 1F);
        var b = new PointF(8F, -8F);
        var d = new PointF(8F, 8F);
        g.DrawLine(pen, a, b);
        g.DrawLine(pen, a, d);
        foreach (var p in new[] { a, b, d })
            g.FillEllipse(fill, p.X - 3.6F, p.Y - 3.6F, 7.2F, 7.2F);
    }

    private static void DrawMirrorGlyph(Graphics g, Color color, Color circleFill)
    {
        using var pen = new Pen(color, 1.9F) { LineJoin = LineJoin.Round };
        using var mask = new SolidBrush(circleFill);

        using (var monitor = RoundedPath(new RectangleF(-14F, -9.5F, 20F, 13F), 3F))
            g.DrawPath(pen, monitor);
        g.DrawLine(pen, -8.5F, 9F, 0.5F, 9F);

        using (var phone = RoundedPath(new RectangleF(1.5F, -1.5F, 11.5F, 17F), 3F))
        {
            g.FillPath(mask, phone);
            g.DrawPath(pen, phone);
        }
    }

    private static void DrawSignalGlyph(Graphics g, Color color)
    {
        using var pen = new Pen(color, 2F) { StartCap = LineCap.Round, EndCap = LineCap.Round };
        using var fill = new SolidBrush(color);
        g.FillEllipse(fill, -3.4F, 4F, 6.8F, 6.8F);
        g.DrawArc(pen, -8.5F, -1.6F, 17F, 17F, 215, 110);
        g.DrawArc(pen, -14F, -7.2F, 28F, 28F, 215, 110);
    }

    private static void DrawConcentricBadge(Graphics g)
    {
        using var pen = new Pen(Color.FromArgb(124, 132, 150), 1.6F);
        using var fill = new SolidBrush(Color.FromArgb(96, 104, 124));
        g.FillEllipse(fill, -2.4F, -2.4F, 4.8F, 4.8F);
        g.DrawEllipse(pen, -8F, -8F, 16F, 16F);
        g.DrawEllipse(pen, -14F, -14F, 28F, 28F);
    }

    private static void DrawPhoneGlyph(Graphics g, Color color)
    {
        using var pen = new Pen(color, 2.4F) { LineJoin = LineJoin.Round };
        using var path = RoundedPath(new RectangleF(-8F, -15F, 16F, 30F), 4.6F);
        g.DrawPath(pen, path);
    }

    private static void DrawPencilGlyph(Graphics g, Color color)
    {
        using var pen = new Pen(color, 1.8F) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round };
        g.RotateTransform(-45F);
        using (var body = RoundedPath(new RectangleF(-8F, -2.7F, 13F, 5.4F), 1.4F))
            g.DrawPath(pen, body);
        g.DrawLine(pen, 5F, -2.7F, 8.6F, 0F);
        g.DrawLine(pen, 5F, 2.7F, 8.6F, 0F);
        g.DrawLine(pen, 8.6F, 0F, 11F, 0F);
    }

    private static void DrawChevronRightGlyph(Graphics g, Color color)
    {
        using var pen = new Pen(color, 1.8F) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round };
        g.DrawLines(pen, new[] { new PointF(-2.6F, -4.8F), new PointF(2.2F, 0F), new PointF(-2.6F, 4.8F) });
    }

    private static void DrawCloseGlyph(Graphics g, Color color)
    {
        using var pen = new Pen(color, 1.9F) { StartCap = LineCap.Round, EndCap = LineCap.Round };
        g.DrawLine(pen, -6.2F, -6.2F, 6.2F, 6.2F);
        g.DrawLine(pen, 6.2F, -6.2F, -6.2F, 6.2F);
    }
}
