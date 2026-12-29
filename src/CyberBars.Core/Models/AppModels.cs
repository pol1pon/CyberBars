using System.Text.RegularExpressions;
using CyberBars.Core.Services;

namespace CyberBars.Core.Models;

public enum AppMatchMode
{
    Folder,
    Path,
    Name
}

public sealed class AppConfig
{
    public string SubscriptionUrl { get; set; } = string.Empty;
    public string SelectedServerTag { get; set; } = string.Empty;
    public string SubscriptionUserInfoRaw { get; set; } = string.Empty;
    public DateTime? LastUpdatedUtc { get; set; }
    public bool MinimizeToTray { get; set; } = true;
    public bool AutoPingOnConnect { get; set; } = true;
    public bool KillAppsOnDisconnect { get; set; } = true;
    public List<AppEntry> Apps { get; set; } = new();
    public List<ProxyNode> CachedNodes { get; set; } = new();
}

public sealed class AppEntry
{
    public string Name { get; set; } = string.Empty;
    public string ExePath { get; set; } = string.Empty;
    public bool MatchByName { get; set; }
    public AppMatchMode MatchMode { get; set; } = AppMatchMode.Folder;
    public string ServerTag { get; set; } = string.Empty;

    public string GetProcessName() => Path.GetFileName(ExePath);

    public string? GetFolderRegex()
    {
        if (string.IsNullOrWhiteSpace(ExePath))
            return null;

        // If a macOS .app bundle path was stored directly, match everything inside the bundle.
        var cleanPath = ExePath.TrimEnd('/', '\\');
        if (cleanPath.EndsWith(".app", StringComparison.OrdinalIgnoreCase))
        {
            var appRoot = cleanPath + "/";
            return "(?i)^" + Regex.Escape(appRoot);
        }

        var dir = Path.GetDirectoryName(ExePath);
        if (string.IsNullOrWhiteSpace(dir))
            return null;

        var sep = dir.Contains('/') && !dir.Contains('\\') ? '/' : Path.DirectorySeparatorChar;
        if (!dir.EndsWith(sep))
            dir += sep;

        return "(?i)^" + Regex.Escape(dir);
    }
}

public sealed class ProxyNode
{
    public string Tag { get; set; } = string.Empty;
    public string Protocol { get; set; } = string.Empty;
    public string RawUri { get; set; } = string.Empty;
    public string Server { get; set; } = string.Empty;
    public int Port { get; set; }
    public string UuidOrPassword { get; set; } = string.Empty;
    public string Method { get; set; } = string.Empty;
    public string Flow { get; set; } = string.Empty;
    public string Security { get; set; } = "none";
    public string Sni { get; set; } = string.Empty;
    public string Fingerprint { get; set; } = string.Empty;
    public string PublicKey { get; set; } = string.Empty;
    public string ShortId { get; set; } = string.Empty;
    public string Alpn { get; set; } = string.Empty;
    public bool AllowInsecure { get; set; }
    public string TransportType { get; set; } = "tcp";
    public string Host { get; set; } = string.Empty;
    public string Path { get; set; } = string.Empty;
    public string ServiceName { get; set; } = string.Empty;
    public string ObfsType { get; set; } = string.Empty;
    public string ObfsPassword { get; set; } = string.Empty;
    public int UpMbps { get; set; }
    public int DownMbps { get; set; }
    public string SpiderX { get; set; } = string.Empty;
    public string XhttpMode { get; set; } = string.Empty;
    public string XhttpExtraJson { get; set; } = string.Empty;
    public string Encryption { get; set; } = "none";
    public int AlterId { get; set; }
    public string Username { get; set; } = string.Empty;
    public string CongestionControl { get; set; } = string.Empty;
    public string ServerPorts { get; set; } = string.Empty;
    public string WireGuardLocalAddress { get; set; } = string.Empty;
    public string WireGuardPresharedKey { get; set; } = string.Empty;
    public string WireGuardReserved { get; set; } = string.Empty;
    public int Mtu { get; set; }
    public string RawOutboundJson { get; set; } = string.Empty;

    public bool RequiresXrayCore =>
        TransportType.Equals("xhttp", StringComparison.OrdinalIgnoreCase);

    public override string ToString()
    {
        var clean = Tag?.Trim();
        return string.IsNullOrWhiteSpace(clean) ? $"{Server}:{Port}" : clean;
    }
}

public sealed class SubscriptionUserInfo
{
    public long Upload { get; init; }
    public long Download { get; init; }
    public long Total { get; init; }
    public long ExpireUnix { get; init; }

    public static SubscriptionUserInfo? Parse(string? header)
    {
        if (string.IsNullOrWhiteSpace(header))
            return null;

        long upload = 0, download = 0, total = 0, expire = 0;
        var foundAny = false;

        foreach (var part in header.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var idx = part.IndexOf('=');
            if (idx <= 0) continue;

            var key = part[..idx].Trim().ToLowerInvariant();
            var valueStr = part[(idx + 1)..].Trim();
            if (!long.TryParse(valueStr, out var val)) continue;

            foundAny = true;
            switch (key)
            {
                case "upload": upload = val; break;
                case "download": download = val; break;
                case "total": total = val; break;
                case "expire": expire = val; break;
            }
        }

        return foundAny
            ? new SubscriptionUserInfo { Upload = upload, Download = download, Total = total, ExpireUnix = expire }
            : null;
    }

    public string FormatSummary()
    {
        var used = Upload + Download;
        var parts = new List<string>();

        if (Total > 0)
        {
            var remaining = Math.Max(0, Total - used);
            parts.Add($"Использовано: {FormatBytes(used)}  |  Остаток: {FormatBytes(remaining)}  |  Всего: {FormatBytes(Total)}");
        }
        else if (used > 0)
        {
            parts.Add($"Использовано: {FormatBytes(used)} (безлимит)");
        }

        if (ExpireUnix > 0)
        {
            var dt = DateTimeOffset.FromUnixTimeSeconds(ExpireUnix).ToLocalTime();
            parts.Add($"До: {dt:dd.MM.yyyy}");
        }

        return parts.Count > 0 ? string.Join("  |  ", parts) : "Информация о трафике отсутствует";
    }

    private static string FormatBytes(long bytes)
    {
        const double kb = 1024.0;
        const double mb = kb * 1024.0;
        const double gb = mb * 1024.0;

        if (bytes >= gb) return $"{bytes / gb:F2} ГБ";
        if (bytes >= mb) return $"{bytes / mb:F1} МБ";
        if (bytes >= kb) return $"{bytes / kb:F0} КБ";
        return $"{bytes} Б";
    }
}
