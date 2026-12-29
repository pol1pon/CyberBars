using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;

namespace CyberBars.Desktop.Controls;

public sealed class DitherDividerControl : Control
{
    private static readonly IBrush[] BrushesByCol =
    [
        new SolidColorBrush(Color.FromArgb(190, 118, 131, 144)),
        new SolidColorBrush(Color.FromArgb(125, 118, 131, 144)),
        new SolidColorBrush(Color.FromArgb(70, 118, 131, 144)),
        new SolidColorBrush(Color.FromArgb(35, 118, 131, 144))
    ];

    public DitherDividerControl()
    {
        Width = 26;
        Height = 14;
        VerticalAlignment = Avalonia.Layout.VerticalAlignment.Center;
    }

    public override void Render(DrawingContext context)
    {
        for (var c = 0; c < 4; c++)
        {
            for (var r = 0; r < 3; r++)
            {
                if ((r + c) % 2 == 1 && c >= 2) continue;
                context.FillRectangle(BrushesByCol[c], new Rect(c * 6, 1 + r * 4, 3, 3));
            }
        }
    }
}
