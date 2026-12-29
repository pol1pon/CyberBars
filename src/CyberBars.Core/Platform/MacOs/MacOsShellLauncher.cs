using System.Diagnostics;
using System.Text.RegularExpressions;

namespace CyberBars.Core.Platform.MacOs;

public sealed partial class MacOsShellLauncher : IShellLauncher
{
    public void OpenFolder(string folderPath)
    {
        if (!Directory.Exists(folderPath)) return;
        Process.Start(new ProcessStartInfo("open", $"\"{folderPath}\"") { UseShellExecute = false });
    }

    public void OpenFile(string filePath)
    {
        if (!File.Exists(filePath)) return;
        Process.Start(new ProcessStartInfo("open", $"-t \"{filePath}\"") { UseShellExecute = false });
    }

    public string? ResolveAppShortcut(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return null;

        var clean = path.TrimEnd('/', '\\');

        // Resolve .app bundle to its main Mach-O executable inside Contents/MacOS/.
        if (clean.EndsWith(".app", StringComparison.OrdinalIgnoreCase) && Directory.Exists(clean))
        {
            var plistPath = Path.Combine(clean, "Contents", "Info.plist");
            var macOsDir = Path.Combine(clean, "Contents", "MacOS");
            if (File.Exists(plistPath))
            {
                try
                {
                    var content = File.ReadAllText(plistPath);
                    var match = BundleExecRegex().Match(content);
                    if (match.Success)
                    {
                        var execName = match.Groups[1].Value.Trim();
                        var candidate = Path.Combine(macOsDir, execName);
                        if (File.Exists(candidate))
                            return candidate;
                    }
                }
                catch { }

                // Support binary Info.plist (bplist00) via macOS PlistBuddy
                if (OperatingSystem.IsMacOS())
                {
                    try
                    {
                        using var pb = Process.Start(new ProcessStartInfo
                        {
                            FileName = "/usr/libexec/PlistBuddy",
                            ArgumentList = { "-c", "Print :CFBundleExecutable", plistPath },
                            UseShellExecute = false,
                            CreateNoWindow = true,
                            RedirectStandardOutput = true,
                            RedirectStandardError = true
                        });
                        if (pb != null)
                        {
                            var execName = pb.StandardOutput.ReadToEnd().Trim();
                            pb.WaitForExit(1000);
                            if (pb.ExitCode == 0 && !string.IsNullOrWhiteSpace(execName))
                            {
                                var candidate = Path.Combine(macOsDir, execName);
                                if (File.Exists(candidate))
                                    return candidate;
                            }
                        }
                    }
                    catch { }
                }
            }

            if (Directory.Exists(macOsDir))
            {
                var first = Directory.EnumerateFiles(macOsDir).FirstOrDefault();
                if (!string.IsNullOrEmpty(first))
                    return first;
            }
        }

        return File.Exists(clean) ? clean : null;
    }

    public bool IsSupportedAppPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return false;

        var clean = path.TrimEnd('/', '\\');
        if (clean.EndsWith(".app", StringComparison.OrdinalIgnoreCase))
            return Directory.Exists(clean);

        return File.Exists(clean);
    }

    public bool IsSharedFolder(string path)
    {
        var clean = path.TrimEnd('/', '\\');
        // A macOS .app bundle is self-contained — Folder mode matches only inside Foo.app/.
        if (clean.EndsWith(".app", StringComparison.OrdinalIgnoreCase))
            return false;

        var dir = Path.GetDirectoryName(clean) ?? string.Empty;
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return dir.Equals("/Applications", StringComparison.OrdinalIgnoreCase)
               || dir.Equals(Path.Combine(home, "Applications"), StringComparison.OrdinalIgnoreCase)
               || dir.Equals(Path.Combine(home, "Desktop"), StringComparison.OrdinalIgnoreCase)
               || dir.Equals(Path.Combine(home, "Downloads"), StringComparison.OrdinalIgnoreCase);
    }

    private const string LaunchAgentLabel = "com.cyberbars.launcher";

    private static string LaunchAgentPath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Library", "LaunchAgents", $"{LaunchAgentLabel}.plist");

    public bool IsAutoStartEnabled()
        => OperatingSystem.IsMacOS() && File.Exists(LaunchAgentPath);

    public bool SetAutoStart(bool enabled, string? executablePath = null)
    {
        if (!OperatingSystem.IsMacOS()) return false;
        try
        {
            var plistPath = LaunchAgentPath;
            if (!enabled)
            {
                if (File.Exists(plistPath))
                    File.Delete(plistPath);
                return true;
            }

            var exe = !string.IsNullOrWhiteSpace(executablePath) ? executablePath : Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(exe)) return false;

            var dir = Path.GetDirectoryName(plistPath);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);

            File.WriteAllText(plistPath, BuildLaunchAgentPlist(exe));
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static string BuildLaunchAgentPlist(string executablePath)
    {
        var clean = executablePath.TrimEnd('/', '\\');
        var appIdx = clean.IndexOf(".app/", StringComparison.OrdinalIgnoreCase);
        var bundlePath = appIdx > 0
            ? clean[..(appIdx + 4)]
            : (clean.EndsWith(".app", StringComparison.OrdinalIgnoreCase) ? clean : null);

        var escapedTarget = System.Security.SecurityElement.Escape(bundlePath ?? clean) ?? clean;
        var argsXml = bundlePath != null
            ? $"    <string>/usr/bin/open</string>\n    <string>-a</string>\n    <string>{escapedTarget}</string>"
            : $"    <string>{escapedTarget}</string>";

        return $"""
                <?xml version="1.0" encoding="UTF-8"?>
                <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
                <plist version="1.0">
                <dict>
                  <key>Label</key>
                  <string>{LaunchAgentLabel}</string>
                  <key>ProgramArguments</key>
                  <array>
                {argsXml}
                  </array>
                  <key>RunAtLoad</key>
                  <true/>
                </dict>
                </plist>
                """;
    }

    [GeneratedRegex(@"<key>\s*CFBundleExecutable\s*</key>\s*<string>\s*([^<]+?)\s*</string>", RegexOptions.IgnoreCase | RegexOptions.Singleline)]
    private static partial Regex BundleExecRegex();
}
