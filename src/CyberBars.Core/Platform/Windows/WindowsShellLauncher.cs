using System.Diagnostics;

namespace CyberBars.Core.Platform.Windows;

public sealed class WindowsShellLauncher : IShellLauncher
{
    public void OpenFolder(string folderPath)
    {
        if (!Directory.Exists(folderPath)) return;
        Process.Start(new ProcessStartInfo("explorer.exe", folderPath) { UseShellExecute = true });
    }

    public void OpenFile(string filePath)
    {
        if (!File.Exists(filePath)) return;
        Process.Start(new ProcessStartInfo(filePath) { UseShellExecute = true });
    }

    public string? ResolveAppShortcut(string path)
    {
        if (!path.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
            return File.Exists(path) ? path : null;

        if (!OperatingSystem.IsWindows())
            return null;

        try
        {
            var shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType == null) return null;

            dynamic shell = Activator.CreateInstance(shellType)!;
            dynamic shortcut = shell.CreateShortcut(path);
            string? target = shortcut.TargetPath;
            return !string.IsNullOrWhiteSpace(target) && File.Exists(target) ? target : null;
        }
        catch
        {
            return null;
        }
    }

    public bool IsSupportedAppPath(string path)
        => !string.IsNullOrWhiteSpace(path)
           && path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
           && File.Exists(path);

    public bool IsSharedFolder(string path)
    {
        var dir = Path.GetDirectoryName(path) ?? string.Empty;
        return dir.Equals(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), StringComparison.OrdinalIgnoreCase)
               || dir.Equals(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"), StringComparison.OrdinalIgnoreCase)
               || dir.Equals(Environment.GetFolderPath(Environment.SpecialFolder.System), StringComparison.OrdinalIgnoreCase);
    }
}
