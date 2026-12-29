using Avalonia;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using CyberBars.Core.Models;
using CyberBars.Desktop.Views;

namespace CyberBars.Desktop.Services;

/// <summary>
/// Captures all 9 required QA screenshots deterministically using Avalonia RenderTargetBitmap
/// and exits cleanly without touching real VPN processes or user configs.
/// </summary>
internal static class QaSuiteRunner
{
    public static async Task RunAsync(MainWindow window, string outputDir)
    {
        var fullOutDir = Path.GetFullPath(outputDir);
        Directory.CreateDirectory(fullOutDir);

        // Stop the continuous logo animation timer during deterministic captures
        window.LogoControl.SetAnimationActive(false);

        // Show briefly or force measure/arrange for headless/offscreen deterministic capture
        window.Width = 960;
        window.Height = 740;
        window.Show();
        await FlushLayoutAsync();

        // 01: Apps demo (Connected + realistic placeholder data)
        window.ApplyDemoStateForQa();
        window.SwitchTab(0);
        await CaptureWindowAsync(window, 960, 740, Path.Combine(fullOutDir, "01_apps_demo.png"));

        // 02: Apps empty state
        window.ApplyEmptyStateForQa();
        window.SwitchTab(0);
        await CaptureWindowAsync(window, 960, 740, Path.Combine(fullOutDir, "02_apps_empty.png"));

        // 03: Logs tab
        window.ApplyDemoStateForQa();
        window.SwitchTab(1);
        await CaptureWindowAsync(window, 960, 740, Path.Combine(fullOutDir, "03_logs.png"));

        // 04: Security / Kill Switch tab with active processes
        window.SwitchTab(2);
        await CaptureWindowAsync(window, 960, 740, Path.Combine(fullOutDir, "04_security.png"));

        // 05: Settings tab
        window.SwitchTab(3);
        await CaptureWindowAsync(window, 960, 740, Path.Combine(fullOutDir, "05_settings.png"));

        // 06: EditApp modal rendered over dimmed MainWindow (with Delete + Filter + Save)
        window.SwitchTab(0);
        var sampleEntry = new AppEntry
        {
            Name = "Google Chrome",
            ExePath = OperatingSystem.IsMacOS()
                ? "/Applications/Google Chrome.app"
                : @"C:\Program Files\Google\Chrome\Application\chrome.exe",
            MatchMode = AppMatchMode.Folder,
            ServerTag = "🇳🇱 Netherlands — Hysteria2"
        };
        var demoNodes = new List<ProxyNode>
        {
            new() { Tag = "🇩🇪 Germany — VLESS Reality" },
            new() { Tag = "🇳🇱 Netherlands — Hysteria2" },
            new() { Tag = "🇫🇮 Finland — VLESS XHTTP" }
        };
        var modal = new AddAppWindow(sampleEntry, demoNodes, AppMatchMode.Folder);
        var modalCard = modal.DetachCardForPreview();
        window.SetModalPreviewForQa(true, modalCard);
        await CaptureWindowAsync(window, 960, 740, Path.Combine(fullOutDir, "06_modal_add_app.png"));
        window.SetModalPreviewForQa(false);

        // 07: Minimum size (860x640)
        window.ApplyDemoStateForQa();
        window.SwitchTab(0);
        await CaptureWindowAsync(window, 860, 640, Path.Combine(fullOutDir, "07_min_size.png"));

        // 08: Large size (1280x820)
        window.ApplyDemoStateForQa();
        window.SwitchTab(0);
        await CaptureWindowAsync(window, 1280, 820, Path.Combine(fullOutDir, "08_max_size.png"));

        // 09: Error state + disabled controls
        window.ApplyErrorStateForQa();
        await CaptureWindowAsync(window, 960, 740, Path.Combine(fullOutDir, "09_error_state.png"));

        // 10: Update banner visible
        window.ApplyUpdateBannerForQa();
        window.SwitchTab(0);
        await CaptureWindowAsync(window, 960, 740, Path.Combine(fullOutDir, "10_update_banner.png"));

        Console.WriteLine($"[qa-suite] Captured 10 screenshots to {fullOutDir}");
        window.ForceExit();
    }

    private static async Task CaptureWindowAsync(MainWindow window, int width, int height, string filePath)
    {
        window.Width = width;
        window.Height = height;

        // Re-apply layout pass synchronously after size/content change
        window.Measure(new Size(width, height));
        window.Arrange(new Rect(0, 0, width, height));
        window.UpdateLayout();
        await FlushLayoutAsync();

        var pixelSize = new PixelSize(width, height);
        using var rtb = new RenderTargetBitmap(pixelSize, new Vector(96, 96));
        rtb.Render(window);
        rtb.Save(filePath);
    }

    private static async Task FlushLayoutAsync()
    {
        await Dispatcher.UIThread.InvokeAsync(() => { }, DispatcherPriority.Render);
        await Task.Delay(30);
        await Dispatcher.UIThread.InvokeAsync(() => { }, DispatcherPriority.Background);
    }
}
