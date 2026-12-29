using System.Text.RegularExpressions;
using CyberBars.Core.Models;
using CyberBars.Core.Platform;

namespace CyberBars.Core.Services;

/// <summary>
/// Automatically selects the optimal traffic matching mode (Folder / Path / Name)
/// for an added application so the user doesn't have to configure it manually.
/// </summary>
public static partial class AppMatchModeDetector
{
    private static readonly HashSet<string> VersionedOrMultiInstanceExes = new(StringComparer.OrdinalIgnoreCase)
    {
        "Discord.exe",
        "DiscordPTB.exe",
        "DiscordCanary.exe",
        "Update.exe",
        "Telegram.exe",
        "Spotify.exe",
        "Slack.exe",
        "Teams.exe",
        "ms-teams.exe",
        "WhatsApp.exe"
    };

    public static AppMatchMode Detect(string exePath, IShellLauncher shell)
    {
        if (string.IsNullOrWhiteSpace(exePath))
            return AppMatchMode.Folder;

        var clean = exePath.TrimEnd('/', '\\');

        // 1. macOS .app bundle: always Folder — matches the entire bundle (including Helpers / XPC / Renderers).
        if (clean.EndsWith(".app", StringComparison.OrdinalIgnoreCase))
            return AppMatchMode.Folder;

        var fileName = Path.GetFileName(clean);
        var dir = Path.GetDirectoryName(clean) ?? string.Empty;
        var dirName = Path.GetFileName(dir.TrimEnd('/', '\\'));

        // 2. Squirrel / Electron auto-updating apps (e.g. Local\Discord\app-1.0.9163\Discord.exe)
        //    or WindowsApps (MSIX/UWP versioned package folders) — folder path changes on every update,
        //    so matching by process name keeps VPN working reliably across updates.
        if (IsVersionedFolder(dirName) ||
            clean.Contains(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase) ||
            clean.Contains("/WindowsApps/", StringComparison.OrdinalIgnoreCase) ||
            VersionedOrMultiInstanceExes.Contains(fileName))
        {
            return AppMatchMode.Name;
        }

        // 3. Shared or system folders (Desktop, Downloads, System32, /Applications, /usr/bin, drive root, Program Files root):
        //    never match the entire folder or we'd hijack unrelated programs. Use exact executable path.
        if (shell.IsSharedFolder(clean) || IsGenericRootFolder(dir))
            return AppMatchMode.Path;

        // 4. Dedicated application folder (e.g. Chrome, Firefox, Antigravity, VS Code, games, IDEs):
        //    match the entire folder so child helpers, GPU processes, language servers and launchers
        //    all route cleanly through VPN.
        return AppMatchMode.Folder;
    }

    public static string DescribeReason(AppMatchMode mode) => mode switch
    {
        AppMatchMode.Folder => "Вся папка (авто)",
        AppMatchMode.Path => "По пути (авто)",
        AppMatchMode.Name => "По имени (авто)",
        _ => "Авто"
    };

    private static bool IsVersionedFolder(string folderName)
    {
        if (string.IsNullOrWhiteSpace(folderName))
            return false;

        return VersionFolderRegex().IsMatch(folderName);
    }

    private static bool IsGenericRootFolder(string dir)
    {
        if (string.IsNullOrWhiteSpace(dir))
            return true;

        var trimmed = dir.TrimEnd('/', '\\');
        // Drive root like "C:" or "/"
        if (trimmed.Length <= 2)
            return true;

        var last = Path.GetFileName(trimmed);
        return last.Equals("Program Files", StringComparison.OrdinalIgnoreCase)
               || last.Equals("Program Files (x86)", StringComparison.OrdinalIgnoreCase)
               || last.Equals("Programs", StringComparison.OrdinalIgnoreCase)
               || last.Equals("Windows", StringComparison.OrdinalIgnoreCase)
               || last.Equals("System32", StringComparison.OrdinalIgnoreCase)
               || last.Equals("SysWOW64", StringComparison.OrdinalIgnoreCase)
               || last.Equals("bin", StringComparison.OrdinalIgnoreCase)
               || last.Equals("sbin", StringComparison.OrdinalIgnoreCase)
               || last.Equals("Applications", StringComparison.OrdinalIgnoreCase);
    }

    [GeneratedRegex(@"^(app|v|ver|version|release)?[-_.]?\d+\.\d+(\.\d+)*$", RegexOptions.IgnoreCase)]
    private static partial Regex VersionFolderRegex();
}
