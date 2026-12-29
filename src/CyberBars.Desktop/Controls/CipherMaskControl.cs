using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Threading;

namespace CyberBars.Desktop.Controls;

/// <summary>
/// Live mutating emerald-green cyber cipher overlay for hiding sensitive subscription URLs.
/// Stops its timer automatically when hidden or minimized (0% CPU).
/// </summary>
public sealed class CipherMaskControl : Control
{
    private const string Alphabet = "0123456789ABCDEFabcdef#$%&*+=~<>[]{}░▒";
    private const int GlyphCount = 128;

    private static readonly Typeface MonoFace = new(
        new FontFamily("JetBrains Mono, Cascadia Mono, SF Mono, Menlo, Consolas, monospace"),
        FontStyle.Normal,
        FontWeight.Medium);

    private static readonly IBrush BrushBright = new SolidColorBrush(Color.Parse("#00E599"));
    private static readonly IBrush BrushMid = new SolidColorBrush(Color.Parse("#10B981"));
    private static readonly IBrush BrushDim = new SolidColorBrush(Color.Parse("#0F6B4E"));
    private static readonly IBrush BrushBg = new SolidColorBrush(Color.Parse("#0D1218"));

    private readonly DispatcherTimer _timer;
    private readonly Random _rng = new(1337);
    private readonly char[] _chars = new char[GlyphCount];
    private readonly byte[] _heat = new byte[GlyphCount];
    private bool _animationAllowed = true;

    public CipherMaskControl()
    {
        ClipToBounds = true;
        Cursor = new Avalonia.Input.Cursor(Avalonia.Input.StandardCursorType.Ibeam);

        for (var i = 0; i < GlyphCount; i++)
        {
            _chars[i] = NextGlyph(i);
            _heat[i] = (byte)(i % 7 == 0 ? 2 : (i % 3 == 0 ? 1 : 0));
        }

        _timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(85) };
        _timer.Tick += (_, _) =>
        {
            MutateStep();
            InvalidateVisual();
        };

        PropertyChanged += (_, e) =>
        {
            if (e.Property == IsVisibleProperty)
                SyncTimer();
        };
    }

    public void SetAnimationActive(bool active)
    {
        _animationAllowed = active;
        SyncTimer();
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        SyncTimer();
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        _timer.Stop();
        base.OnDetachedFromVisualTree(e);
    }

    private void SyncTimer()
    {
        if (_animationAllowed && IsVisible && VisualRoot != null)
        {
            if (!_timer.IsEnabled) _timer.Start();
        }
        else
        {
            if (_timer.IsEnabled) _timer.Stop();
        }
    }

    private char NextGlyph(int index)
    {
        if (index % 5 == 4) return '·';
        return Alphabet[_rng.Next(Alphabet.Length)];
    }

    private void MutateStep()
    {
        for (var i = 0; i < GlyphCount; i++)
        {
            if (_heat[i] > 0) _heat[i]--;
        }

        var changes = _rng.Next(4, 9);
        for (var k = 0; k < changes; k++)
        {
            var idx = _rng.Next(GlyphCount);
            if (idx % 5 == 4) continue;
            _chars[idx] = NextGlyph(idx);
            _heat[idx] = 3;
        }
    }

    public override void Render(DrawingContext context)
    {
        var bounds = Bounds;
        if (bounds.Width <= 4 || bounds.Height <= 4) return;

        context.FillRectangle(BrushBg, new Rect(0, 0, bounds.Width, bounds.Height));

        const double fontSize = 11.5;
        const double charStep = 7.4;
        var y = (bounds.Height - 15) * 0.5;
        var x = 10.0;

        var tag = new FormattedText("ENC://", CultureInfo.InvariantCulture, FlowDirection.LeftToRight, MonoFace, fontSize, BrushBright);
        context.DrawText(tag, new Point(x, y));
        x += tag.Width + 4;

        var maxX = bounds.Width - 10;
        for (var i = 0; i < GlyphCount && x + charStep <= maxX; i++)
        {
            var ch = _chars[i];
            var brush = ch == '·'
                ? BrushDim
                : (_heat[i] >= 2 ? BrushBright : (_heat[i] == 1 ? BrushMid : BrushDim));

            var ft = new FormattedText(ch.ToString(), CultureInfo.InvariantCulture, FlowDirection.LeftToRight, MonoFace, fontSize, brush);
            context.DrawText(ft, new Point(x, y));
            x += charStep;
        }
    }
}
