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

    private const string RunRegKey = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    private const string RunValueName = "CyberBars";

    public bool IsAutoStartEnabled()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = "reg.exe",
                ArgumentList = { "query", RunRegKey, "/v", RunValueName },
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            if (proc == null) return false;
            proc.WaitForExit(3000);
            return proc.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    public bool SetAutoStart(bool enabled, string? executablePath = null)
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "reg.exe",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };

            if (enabled)
            {
                var exe = !string.IsNullOrWhiteSpace(executablePath) ? executablePath : Environment.ProcessPath;
                if (string.IsNullOrWhiteSpace(exe)) return false;
                psi.ArgumentList.Add("add");
                psi.ArgumentList.Add(RunRegKey);
                psi.ArgumentList.Add("/v");
                psi.ArgumentList.Add(RunValueName);
                psi.ArgumentList.Add("/t");
                psi.ArgumentList.Add("REG_SZ");
                psi.ArgumentList.Add("/d");
                psi.ArgumentList.Add($"\"{exe}\"");
                psi.ArgumentList.Add("/f");
            }
            else
            {
                psi.ArgumentList.Add("delete");
                psi.ArgumentList.Add(RunRegKey);
                psi.ArgumentList.Add("/v");
                psi.ArgumentList.Add(RunValueName);
                psi.ArgumentList.Add("/f");
            }

            using var proc = Process.Start(psi);
            if (proc == null) return false;
            proc.WaitForExit(3000);
            return proc.ExitCode == 0 || (!enabled && !IsAutoStartEnabled());
        }
        catch
        {
            return false;
        }
    }
}
