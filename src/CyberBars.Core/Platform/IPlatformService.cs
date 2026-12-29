using System.Diagnostics;

namespace CyberBars.Core.Platform;

public interface IPathProvider
{
    string DataDirectory { get; }
    string LogsDirectory { get; }
    string ConfigPath { get; }
    string SingBoxConfigPath { get; }
    string XrayConfigPath { get; }
    string SingBoxBinaryName { get; }
    string XrayBinaryName { get; }
    string? LocateBinary(string binaryName);
    void EnsureExecutable(string binaryPath);
}

public interface IProcessSupervisor : IDisposable
{
    string MechanismName { get; }
    void TrackProcess(Process process);
    IReadOnlyList<(int Pid, string Name)> GetActiveProcesses();
    void TerminateAll();
}

public interface IShellLauncher
{
    void OpenFolder(string folderPath);
    void OpenFile(string filePath);
    string? ResolveAppShortcut(string path);
    bool IsSupportedAppPath(string path);
    bool IsSharedFolder(string path);
    bool IsAutoStartEnabled();
    bool SetAutoStart(bool enabled, string? executablePath = null);
}

public interface IElevatedCoreBridge : IDisposable
{
    bool IsCurrentProcessElevated { get; }
    bool IsConnected { get; }
    event Action<string>? LogReceived;
    event Action<string>? UnexpectedExit;
    Task<bool> StartSingBoxAsync(string singBoxPath, string configPath, CancellationToken ct = default);
    void StopSingBox();
    void ApplyFirewallBlock(IReadOnlyList<string> exePaths);
    void ClearFirewallBlock();
}

public interface ITrayService : IDisposable
{
    bool IsSupported { get; }
    event Action? OpenRequested;
    event Action? DisconnectRequested;
    event Action? ExitRequested;
    void Initialize();
    void UpdateStatus(string statusText, bool isConnected);
    void ShowNotification(string title, string message);
}

public interface IPlatformService
{
    bool IsWindows { get; }
    bool IsMacOs { get; }
    string PlatformDisplayName { get; }
    string ShortcutModifier { get; }
    string AppExtensionHint { get; }
    string KillSwitchDescription { get; }
    IPathProvider Paths { get; }
    IProcessSupervisor Supervisor { get; }
    IShellLauncher Shell { get; }
    IElevatedCoreBridge CoreBridge { get; }
    IProcessSupervisor CreateCoreSupervisor();
}
