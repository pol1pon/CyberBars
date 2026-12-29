namespace CyberBars.Core.Platform.Windows;

public sealed class WindowsPlatformService : IPlatformService
{
    public bool IsWindows => true;
    public bool IsMacOs => false;
    public string PlatformDisplayName => "Windows";
    public string ShortcutModifier => "Ctrl";
    public string AppExtensionHint => ".exe или ярлык (.lnk)";
    public string KillSwitchDescription => "При завершении или сбое sing-box все запущенные приложения автоматически закрываются ядром ОС через Win32 Job Object (KILL_ON_JOB_CLOSE).";
    public IPathProvider Paths { get; }
    public IProcessSupervisor Supervisor { get; }
    public IShellLauncher Shell { get; }
    public IElevatedCoreBridge CoreBridge { get; }

    public WindowsPlatformService(string? overrideDataDir = null)
    {
        Paths = new WindowsPathProvider(overrideDataDir);
        Supervisor = new WindowsProcessSupervisor();
        Shell = new WindowsShellLauncher();
        CoreBridge = new WindowsElevatedBridge();
    }

    public IProcessSupervisor CreateCoreSupervisor() => new WindowsProcessSupervisor();
}
