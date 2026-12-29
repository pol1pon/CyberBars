using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using CyberBars.Core.Models;

namespace CyberBars.Core.Platform.Windows;

/// <summary>
/// Manages Windows Defender Firewall outbound block rules ("CyberBars_Block_*")
/// so listed apps can NEVER leak traffic to the system internet when VPN is off.
/// </summary>
public static class WindowsFirewallGuard
{
    public const string RulePrefix = "CyberBars_Block_";

    public static List<string> ExpandAppExecutables(IReadOnlyList<AppEntry> apps, IShellLauncher shell)
    {
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var app in apps)
        {
            if (string.IsNullOrWhiteSpace(app.ExePath))
                continue;

            var resolved = shell.ResolveAppShortcut(app.ExePath) ?? app.ExePath;
            if (File.Exists(resolved) && resolved.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                result.Add(resolved);

            if (app.MatchMode == AppMatchMode.Folder && !shell.IsSharedFolder(resolved))
            {
                var dir = Path.GetDirectoryName(resolved);
                if (!string.IsNullOrWhiteSpace(dir) && Directory.Exists(dir))
                {
                    try
                    {
                        var count = 0;
                        foreach (var exe in Directory.EnumerateFiles(dir, "*.exe", SearchOption.AllDirectories))
                        {
                            result.Add(exe);
                            if (++count >= 30) break;
                        }
                    }
                    catch { }
                }
            }
            else if (app.MatchMode == AppMatchMode.Name)
            {
                // For auto-updating apps (e.g. Local\Discord\app-1.0.9163\Discord.exe),
                // scan sibling versioned folders in the parent directory so updates stay blocked too.
                var exeName = Path.GetFileName(resolved);
                var dir = Path.GetDirectoryName(resolved);
                var parentDir = !string.IsNullOrWhiteSpace(dir) ? Path.GetDirectoryName(dir) : null;
                if (!string.IsNullOrWhiteSpace(exeName) &&
                    !string.IsNullOrWhiteSpace(parentDir) &&
                    Directory.Exists(parentDir) &&
                    !shell.IsSharedFolder(Path.Combine(parentDir, exeName)))
                {
                    try
                    {
                        var count = 0;
                        foreach (var match in Directory.EnumerateFiles(parentDir, exeName, SearchOption.AllDirectories))
                        {
                            result.Add(match);
                            if (++count >= 10) break;
                        }
                    }
                    catch { }
                }
            }
        }

        return result.ToList();
    }

    public static void ApplyBlockRules(IReadOnlyList<string> exePaths)
    {
        if (!OperatingSystem.IsWindows()) return;

        var validPaths = exePaths
            .Where(p => !string.IsNullOrWhiteSpace(p) && File.Exists(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var sb = new StringBuilder();
        sb.AppendLine($"Get-NetFirewallRule -DisplayName '{RulePrefix}*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue");

        foreach (var exe in validPaths)
        {
            var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(exe.ToLowerInvariant())))[..12];
            var ruleName = $"{RulePrefix}{hash}";
            var escapedPath = exe.Replace("'", "''");
            sb.AppendLine($"New-NetFirewallRule -DisplayName '{ruleName}' -Direction Outbound -Action Block -Program '{escapedPath}' -Profile Any -Enabled True -ErrorAction SilentlyContinue | Out-Null");
        }

        RunPowerShellEncoded(sb.ToString(), timeoutMs: 12000);
    }

    public static void ClearAllBlockRules()
    {
        if (!OperatingSystem.IsWindows()) return;

        var script = $"Get-NetFirewallRule -DisplayName '{RulePrefix}*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue";
        RunPowerShellEncoded(script, timeoutMs: 8000);
    }

    private static void RunPowerShellEncoded(string script, int timeoutMs)
    {
        try
        {
            var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
            using var proc = Process.Start(new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand {encoded}",
                UseShellExecute = false,
                CreateNoWindow = true
            });
            proc?.WaitForExit(timeoutMs);
        }
        catch { }
    }
}
