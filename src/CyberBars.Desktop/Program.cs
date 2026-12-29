using Avalonia;
using CyberBars.Core.Platform.MacOs;
using CyberBars.Core.Platform.Windows;

namespace CyberBars.Desktop;

internal static class Program
{
    private static Mutex? _singleInstanceMutex;
    internal static string? QaOutputDir { get; private set; }

    [STAThread]
    public static int Main(string[] args)
    {
        if (args.Length >= 3 && args[0] == "--core-host" && int.TryParse(args[1], out var parentPid))
        {
            if (OperatingSystem.IsMacOS())
                MacOsElevatedBridge.RunHost(parentPid, args[2]);
            else
                WindowsElevatedBridge.RunHost(parentPid, args[2]);
            return 0;
        }

        for (var i = 0; i < args.Length - 1; i++)
        {
            if (args[i] == "--qa-suite")
            {
                QaOutputDir = args[i + 1];
                break;
            }
        }

        if (!string.IsNullOrEmpty(QaOutputDir))
        {
            return BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
        }

        _singleInstanceMutex = new Mutex(true, "CyberBars_SingleInstance", out var createdNew);
        if (!createdNew)
            return 0;

        try
        {
            return BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
        }
        finally
        {
            _singleInstanceMutex.ReleaseMutex();
            _singleInstanceMutex.Dispose();
        }
    }

    public static AppBuilder BuildAvaloniaApp()
        => AppBuilder.Configure<App>()
            .UsePlatformDetect()
            .WithInterFont()
            .LogToTrace();
}
