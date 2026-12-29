namespace CyberBars.Core.Platform.MacOs;

public sealed class MacOsPlatformService : IPlatformService
{
    public bool IsWindows => false;
    public bool IsMacOs => true;
    public string PlatformDisplayName => "macOS";
    public string ShortcutModifier => "Cmd";
    public string AppExtensionHint => "приложение (.app)";
    public string KillSwitchDescription => "При завершении или сбое sing-box все запущенные приложения завершаются через POSIX Process Group (SIGTERM → SIGKILL).";
    public IPathProvider Paths { get; }
    public IProcessSupervisor Supervisor { get; }
    public IShellLauncher Shell { get; }
    public IElevatedCoreBridge CoreBridge { get; }

    public MacOsPlatformService(string? overrideDataDir = null)
    {
        Paths = new MacOsPathProvider(overrideDataDir);
        Supervisor = new MacOsProcessSupervisor();
        Shell = new MacOsShellLauncher();
        CoreBridge = new MacOsElevatedBridge();
    }

    public IProcessSupervisor CreateCoreSupervisor() => new MacOsProcessSupervisor();
}
