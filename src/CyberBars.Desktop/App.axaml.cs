using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Threading;
using CyberBars.Desktop.Services;
using CyberBars.Desktop.Views;

namespace CyberBars.Desktop;

public partial class App : Application
{
    private MainWindow? _mainWindow;

    public override void Initialize()
    {
        AvaloniaXamlLoader.Load(this);
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var icon = TrayIconFactory.CreateWindowIcon(32);
            _mainWindow = new MainWindow
            {
                Icon = icon
            };
            desktop.MainWindow = _mainWindow;

            if (!string.IsNullOrEmpty(Program.QaOutputDir))
            {
                desktop.ShutdownMode = ShutdownMode.OnExplicitShutdown;
                var qaDir = Program.QaOutputDir;
                Dispatcher.UIThread.Post(async () =>
                {
                    try
                    {
                        await QaSuiteRunner.RunAsync(_mainWindow, qaDir);
                        desktop.Shutdown(0);
                    }
                    catch (Exception ex)
                    {
                        Console.Error.WriteLine($"[qa-suite] FAILED: {ex}");
                        desktop.Shutdown(1);
                    }
                });
                base.OnFrameworkInitializationCompleted();
                return;
            }

            desktop.ShutdownMode = ShutdownMode.OnExplicitShutdown;

            var menu = new NativeMenu();
            var openItem = new NativeMenuItem("Открыть CyberBars");
            openItem.Click += (_, _) => _mainWindow.RestoreFromTray();
            var exitItem = new NativeMenuItem("Выход");
            exitItem.Click += async (_, _) =>
            {
                var closed = await _mainWindow.ForceExitWithConfirmAsync();
                if (closed) desktop.Shutdown();
            };
            menu.Add(openItem);
            menu.Add(new NativeMenuItemSeparator());
            menu.Add(exitItem);

            var tray = new TrayIcon
            {
                Icon = icon,
                ToolTipText = "CyberBars — Split-Tunnel VPN Launcher",
                Menu = menu,
                IsVisible = true
            };
            tray.Clicked += (_, _) => _mainWindow.RestoreFromTray();

            var icons = new TrayIcons { tray };
            TrayIcon.SetIcons(this, icons);
        }

        base.OnFrameworkInitializationCompleted();
    }
}
