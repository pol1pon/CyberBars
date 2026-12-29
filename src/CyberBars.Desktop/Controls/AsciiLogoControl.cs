using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Threading;

namespace CyberBars.Desktop.Controls;

/// <summary>
/// Real-time 3D SDF-raymarched ASCII '#' cage logo inspired by scanrepo.dev.
/// Renders transparently over the dot-matrix canvas and pauses when minimized/hidden (0% CPU in tray).
/// </summary>
public sealed class AsciiLogoControl : Control
{
    private const string Ramp = " .:-=+*#%@";
    private readonly DispatcherTimer _timer;
    private readonly Typeface _monoTypeface;
    private float _time = 0.65f; // 3/4 perspective on frame 1
    private bool _hovered;

    public AsciiLogoControl()
    {
        Width = 84;
        Height = 84;
        Cursor = new Cursor(StandardCursorType.Hand);
        _monoTypeface = new Typeface(
            new FontFamily("JetBrains Mono, Cascadia Mono, SF Mono, Menlo, Consolas, monospace"),
            FontStyle.Normal,
            FontWeight.Bold);

        _timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(33) };
        _timer.Tick += (_, _) =>
        {
            _time += _hovered ? 0.085f : 0.045f;
            InvalidateVisual();
        };
    }

    public void SetAnimationActive(bool active)
    {
        if (active && !_timer.IsEnabled) _timer.Start();
        else if (!active && _timer.IsEnabled) _timer.Stop();
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        SetAnimationActive(true);
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        SetAnimationActive(false);
        base.OnDetachedFromVisualTree(e);
    }

    protected override void OnPointerEntered(PointerEventArgs e) { base.OnPointerEntered(e); _hovered = true; }
    protected override void OnPointerExited(PointerEventArgs e) { base.OnPointerExited(e); _hovered = false; }

    private static float SdRoundBox(float px, float py, float pz, float bx, float by, float bz, float r)
    {
        var qx = MathF.Abs(px) - bx;
        var qy = MathF.Abs(py) - by;
        var qz = MathF.Abs(pz) - bz;
        var mx = MathF.Max(qx, 0f);
        var my = MathF.Max(qy, 0f);
        var mz = MathF.Max(qz, 0f);
        return MathF.Sqrt(mx * mx + my * my + mz * mz) + MathF.Min(MathF.Max(qx, MathF.Max(qy, qz)), 0f) - r;
    }

    private static float EvaluateHashSdf(float x, float y, float z)
    {
        const float barOffset = 0.48f;
        const float barLen = 1.06f;
        const float barThick = 0.105f;
        const float barDepth = 0.28f;
        const float bevel = 0.045f;

        var v1 = SdRoundBox(x - barOffset, y, z, barThick, barLen, barDepth, bevel);
        var v2 = SdRoundBox(x + barOffset, y, z, barThick, barLen, barDepth, bevel);
        var h1 = SdRoundBox(x, y - barOffset, z, barLen, barThick, barDepth, bevel);
        var h2 = SdRoundBox(x, y + barOffset, z, barLen, barThick, barDepth, bevel);

        return MathF.Min(MathF.Min(v1, v2), MathF.Min(h1, h2));
    }

    private static readonly IBrush BrushSpec = new SolidColorBrush(Color.FromRgb(184, 255, 228));
    private static readonly IBrush BrushHigh = new SolidColorBrush(Color.FromRgb(0, 229, 153));
    private static readonly IBrush BrushMid = new SolidColorBrush(Color.FromRgb(16, 185, 129));
    private static readonly IBrush BrushLow = new SolidColorBrush(Color.FromRgb(14, 79, 56));

    public override void Render(DrawingContext context)
    {
        var w = Bounds.Width;
        var h = Bounds.Height;
        if (w <= 4 || h <= 4) return;

        var yaw = MathF.Sin(_time * 0.85f) * 0.56f;
        var pitch = MathF.Sin(_time * 0.6f) * 0.26f;
        var roll = MathF.Sin(_time * 0.45f) * 0.08f;
        var bob = MathF.Sin(_time * 1.4f) * 0.05f;

        var cy = MathF.Cos(yaw); var sy = MathF.Sin(yaw);
        var cp = MathF.Cos(pitch); var sp = MathF.Sin(pitch);
        var cr = MathF.Cos(roll); var sr = MathF.Sin(roll);

        var lx = -0.35f; var ly = -0.58f; var lz = 0.73f;
        var lLen = MathF.Sqrt(lx * lx + ly * ly + lz * lz);
        lx /= lLen; ly /= lLen; lz /= lLen;

        const int cols = 20;
        const int rows = 16;
        var cellW = w / cols;
        var cellH = h / rows;

        for (var r = 0; r < rows; r++)
        {
            var ny = ((r + 0.5f) / rows * 2f - 1f) * 1.30f + bob;
            for (var c = 0; c < cols; c++)
            {
                var nx = ((c + 0.5f) / cols * 2f - 1f) * 1.30f;

                var roX = 0f; var roY = 0f; var roZ = 2.85f;
                var rdX = nx * 0.41f; var rdY = ny * 0.41f; var rdZ = -1f;
                var rdLen = MathF.Sqrt(rdX * rdX + rdY * rdY + rdZ * rdZ);
                rdX /= rdLen; rdY /= rdLen; rdZ /= rdLen;

                var t = 0.2f;
                var hit = false;
                float hx = 0, hy = 0, hz = 0;

                for (var step = 0; step < 26; step++)
                {
                    var px = roX + rdX * t;
                    var py = roY + rdY * t;
                    var pz = roZ + rdZ * t;

                    var rx = px * cr + py * sr;
                    var ry = -px * sr + py * cr;
                    var py2 = ry * cp - pz * sp;
                    var pz2 = ry * sp + pz * cp;

                    var ox = rx * cy + pz2 * sy;
                    var oy = py2;
                    var oz = -rx * sy + pz2 * cy;

                    var d = EvaluateHashSdf(ox, oy, oz);
                    if (d < 0.018f)
                    {
                        hit = true;
                        hx = ox; hy = oy; hz = oz;
                        break;
                    }
                    t += d;
                    if (t > 5.5f) break;
                }

                if (!hit) continue;

                const float eps = 0.01f;
                var gx = EvaluateHashSdf(hx + eps, hy, hz) - EvaluateHashSdf(hx - eps, hy, hz);
                var gy = EvaluateHashSdf(hx, hy + eps, hz) - EvaluateHashSdf(hx, hy - eps, hz);
                var gz = EvaluateHashSdf(hx, hy, hz + eps) - EvaluateHashSdf(hx, hy, hz - eps);
                var gLen = MathF.Sqrt(gx * gx + gy * gy + gz * gz);
                if (gLen > 0.0001f) { gx /= gLen; gy /= gLen; gz /= gLen; }

                var vnx1 = gx * cy - gz * sy;
                var vnz1 = gx * sy + gz * cy;
                var vny2 = gy * cp + vnz1 * sp;
                var vnz2 = -gy * sp + vnz1 * cp;
                var vnx = vnx1 * cr - vny2 * sr;
                var vny = vnx1 * sr + vny2 * cr;
                var vnz = vnz2;

                var diff = MathF.Max(0f, vnx * lx + vny * ly + vnz * lz);
                var rim = MathF.Pow(MathF.Max(0f, 1f - MathF.Abs(vnz)), 2.2f) * 0.25f;
                var spec = MathF.Pow(MathF.Max(0f, vnz * 0.6f + diff * 0.5f), 8f) * (_hovered ? 0.55f : 0.35f);
                var lum = Math.Clamp(0.18f + diff * 0.72f + rim + spec, 0f, 1f);

                var chIdx = Math.Clamp((int)(lum * (Ramp.Length - 1)), 1, Ramp.Length - 1);
                var brush = lum > 0.85f ? BrushSpec
                    : (lum > 0.55f ? BrushHigh : (lum > 0.32f ? BrushMid : BrushLow));

                var ft = new FormattedText(
                    Ramp[chIdx].ToString(),
                    CultureInfo.InvariantCulture,
                    FlowDirection.LeftToRight,
                    _monoTypeface,
                    6.8,
                    brush);

                context.DrawText(ft, new Point(c * cellW, r * cellH));
            }
        }
    }
}
