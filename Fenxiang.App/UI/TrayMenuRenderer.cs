using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

namespace Fenxiang.App.UI;

/// <summary>
/// Flat light tray menu that matches the control center: white surface, hairline
/// border, rounded hover pill, accent check mark and comfortable row height,
/// replacing the classic grey Win32 system renderer.
/// </summary>
internal sealed class TrayMenuRenderer : ToolStripProfessionalRenderer
{
    private static readonly Color MenuBack = Color.White;
    private static readonly Color MenuBorder = Color.FromArgb(222, 228, 238);
    private static readonly Color HoverFill = Color.FromArgb(235, 241, 251);
    private static readonly Color SeparatorColor = Color.FromArgb(222, 228, 237);
    private static readonly Color ItemText = Color.FromArgb(24, 29, 38);
    private static readonly Color ItemDisabled = Color.FromArgb(156, 164, 178);
    private static readonly Color Accent = Color.FromArgb(10, 89, 247);

    private const int HoverRadius = 6;

    public TrayMenuRenderer()
        : base(new TrayColorTable())
    {
        RoundedEdges = false;
    }

    protected override void OnRenderToolStripBackground(ToolStripRenderEventArgs e)
    {
        using var brush = new SolidBrush(MenuBack);
        e.Graphics.FillRectangle(brush, e.AffectedBounds);
    }

    protected override void OnRenderToolStripBorder(ToolStripRenderEventArgs e)
    {
        var bounds = new Rectangle(0, 0, e.ToolStrip.Width - 1, e.ToolStrip.Height - 1);
        using var pen = new Pen(MenuBorder);
        e.Graphics.DrawRectangle(pen, bounds);
    }

    protected override void OnRenderMenuItemBackground(ToolStripItemRenderEventArgs e)
    {
        if (e.Item.Selected && e.Item.Enabled && e.Item.Width > 0)
        {
            // Item painting runs in item-local coordinates.
            var g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            var rect = new RectangleF(0, 3, e.Item.Width - 3, e.Item.Height - 6);
            using var path = RoundedPath(rect, HoverRadius);
            using var brush = new SolidBrush(HoverFill);
            g.FillPath(brush, path);
        }
    }

    protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
    {
        var color = !e.Item.Enabled
            ? ItemDisabled
            : e.Item.Selected ? Color.FromArgb(10, 60, 160) : ItemText;

        var flags = TextFormatFlags.NoPadding
            | TextFormatFlags.NoPrefix
            | TextFormatFlags.SingleLine
            | TextFormatFlags.VerticalCenter
            | TextFormatFlags.Left;
        var rect = e.TextRectangle;
        rect.Width = Math.Max(rect.Width, e.Item.Width - rect.X);
        TextRenderer.DrawText(e.Graphics, e.Text, e.TextFont, rect, color, flags);
    }

    protected override void OnRenderSeparator(ToolStripSeparatorRenderEventArgs e)
    {
        // Item painting runs in item-local coordinates.
        var y = e.Item.Bounds.Height / 2;
        using var pen = new Pen(SeparatorColor);
        e.Graphics.DrawLine(pen, 12, y, Math.Max(12, e.Item.Bounds.Width - 12), y);
    }

    protected override void OnRenderItemCheck(ToolStripItemImageRenderEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        var b = e.ImageRectangle;
        if (b.Width <= 0 || b.Height <= 0)
            b = e.Item.Bounds;

        var cx = b.X + Math.Min(b.Width, 20) / 2F;
        var cy = b.Y + b.Height / 2F;
        using var pen = new Pen(Accent, 1.9F)
        {
            StartCap = LineCap.Round,
            EndCap = LineCap.Round,
            LineJoin = LineJoin.Round,
        };
        g.DrawLines(pen, new[]
        {
            new PointF(cx - 4.6F, cy + 0.4F),
            new PointF(cx - 1.2F, cy + 3.8F),
            new PointF(cx + 5.0F, cy - 3.4F),
        });
    }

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

    private sealed class TrayColorTable : ProfessionalColorTable
    {
        public override Color MenuBorder => Color.FromArgb(222, 228, 238);
        public override Color MenuItemBorder => Color.Transparent;
        public override Color MenuItemSelected => Color.FromArgb(235, 241, 251);
        public override Color MenuItemSelectedGradientBegin => Color.FromArgb(235, 241, 251);
        public override Color MenuItemSelectedGradientEnd => Color.FromArgb(235, 241, 251);
        public override Color ToolStripDropDownBackground => Color.White;
        public override Color ImageMarginGradientBegin => Color.White;
        public override Color ImageMarginGradientMiddle => Color.White;
        public override Color ImageMarginGradientEnd => Color.White;
        public override Color SeparatorDark => Color.FromArgb(232, 236, 243);
        public override Color SeparatorLight => Color.FromArgb(232, 236, 243);
        public override Color CheckBackground => Color.White;
        public override Color CheckSelectedBackground => Color.White;
        public override Color CheckPressedBackground => Color.White;
    }
}
