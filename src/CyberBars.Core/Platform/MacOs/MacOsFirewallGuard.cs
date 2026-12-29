using System.Diagnostics;
using System.Text.Json;
using CyberBars.Core.Models;

namespace CyberBars.Core.Platform.MacOs;

/// <summary>
/// Manages macOS Application Firewall (socketfilterfw) rules for listed .app bundles
/// and Mach-O executables so they remain isolated when VPN is off.
/// Persists managed paths to disk so removed apps are properly unblocked across restarts.
/// </summary>
public static class MacOsFirewallGuard
{
    private const string SocketFilterFw = "/usr/libexec/ApplicationFirewall/socketfilterfw";
    private static readonly object Sync = new();
    private static HashSet<string>? _currentlyBlocked;

    private static string StateFilePath
    {
        get
        {
            var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            var dir = !string.IsNullOrWhiteSpace(home)
                ? Path.Combine(home, "Library", "Application Support", "CyberBars")
                : Path.GetTempPath();
            return Path.Combine(dir, "firewall-state.json");
        }
    }

    public static List<string> ExpandAppTargets(IReadOnlyList<AppEntry> apps, IShellLauncher shell)
    {
        var result = new HashSet<string>(StringComparer.Ordinal);

        foreach (var app in apps)
        {
            if (string.IsNullOrWhiteSpace(app.ExePath))
                continue;

            var clean = app.ExePath.TrimEnd('/', '\\');
            if (clean.EndsWith(".app", StringComparison.OrdinalIgnoreCase) && Directory.Exists(clean))
            {
                result.Add(clean);
                var resolved = shell.ResolveAppShortcut(clean);
                if (!string.IsNullOrEmpty(resolved) && File.Exists(resolved))
                    result.Add(resolved);
            }
            else if (File.Exists(clean))
            {
                result.Add(clean);
            }
        }

        return result.ToList();
    }

    public static void ApplyBlockRules(IReadOnlyList<string> paths)
    {
        if (!OperatingSystem.IsMacOS() || !File.Exists(SocketFilterFw))
            return;

        lock (Sync)
        {
            var current = LoadStateLocked();
            var next = new HashSet<string>(paths.Where(p => !string.IsNullOrWhiteSpace(p)), StringComparer.Ordinal);

            // Remove rules for apps no longer in the list
            foreach (var old in current.Except(next))
            {
                RunFw("--unblockapp", old);
                RunFw("--remove", old);
            }

            if (next.Count > 0)
            {
                RunFw("--setglobalstate", "on");
                foreach (var target in next)
                {
                    if (!File.Exists(target) && !Directory.Exists(target))
                        continue;
                    RunFw("--add", target);
                    RunFw("--blockapp", target);
                }
            }

            _currentlyBlocked = next;
            SaveStateLocked(next);
        }
    }

    public static void ClearAllBlockRules()
    {
        if (!OperatingSystem.IsMacOS() || !File.Exists(SocketFilterFw))
            return;

        lock (Sync)
        {
            var current = LoadStateLocked();
            foreach (var target in current)
            {
                RunFw("--unblockapp", target);
                RunFw("--remove", target);
            }
            current.Clear();
            _currentlyBlocked = current;
            SaveStateLocked(current);
        }
    }

    private static HashSet<string> LoadStateLocked()
    {
        if (_currentlyBlocked != null)
            return _currentlyBlocked;

        var loaded = new HashSet<string>(StringComparer.Ordinal);
        try
        {
            if (File.Exists(StateFilePath))
            {
                var items = JsonSerializer.Deserialize<List<string>>(File.ReadAllText(StateFilePath));
                if (items != null)
                {
                    foreach (var item in items.Where(i => !string.IsNullOrWhiteSpace(i)))
                        loaded.Add(item);
                }
            }
        }
        catch { }

        _currentlyBlocked = loaded;
        return loaded;
    }

    private static void SaveStateLocked(HashSet<string> items)
    {
        try
        {
            var path = StateFilePath;
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);
            File.WriteAllText(path, JsonSerializer.Serialize(items.ToList()));
        }
        catch { }
    }

    private static void RunFw(params string[] args)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = SocketFilterFw,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            foreach (var a in args)
                psi.ArgumentList.Add(a);

            using var proc = Process.Start(psi);
            proc?.WaitForExit(3000);
        }
        catch { }
    }
}
