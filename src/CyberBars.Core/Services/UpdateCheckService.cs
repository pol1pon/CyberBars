using System.Net.Http.Headers;
using System.Text.Json;

namespace CyberBars.Core.Services;

public sealed record UpdateReleaseInfo(
    string TagName,
    Version ParsedVersion,
    string HtmlUrl,
    string? DirectDownloadUrl);

/// <summary>
/// Lightweight background checker for newer CyberBars releases on GitHub.
/// Never throws on network errors or rate limits — returns null silently.
/// </summary>
public static class UpdateCheckService
{
    public const string DefaultOwnerRepo = "pol1pon/CyberBars";

    private static readonly HttpClient Http = new()
    {
        Timeout = TimeSpan.FromSeconds(8)
    };

    public static async Task<UpdateReleaseInfo?> CheckForUpdateAsync(
        Version currentVersion,
        bool isMacOs,
        string ownerRepo = DefaultOwnerRepo,
        CancellationToken ct = default)
    {
        try
        {
            var apiUrl = $"https://api.github.com/repos/{ownerRepo}/releases/latest";
            using var req = new HttpRequestMessage(HttpMethod.Get, apiUrl);
            req.Headers.UserAgent.Clear();
            req.Headers.UserAgent.Add(new ProductInfoHeaderValue("CyberBars", FormatVersion(currentVersion)));
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));

            using var resp = await Http.SendAsync(req, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
                return null;

            var json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            var info = ParseReleaseJson(json, isMacOs);
            if (info == null)
                return null;

            return IsNewerVersion(info.ParsedVersion, currentVersion) ? info : null;
        }
        catch
        {
            return null;
        }
    }

    public static UpdateReleaseInfo? ParseReleaseJson(string json, bool isMacOs)
    {
        if (string.IsNullOrWhiteSpace(json))
            return null;

        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return null;

            if (root.TryGetProperty("draft", out var draft) && draft.ValueKind == JsonValueKind.True)
                return null;
            if (root.TryGetProperty("prerelease", out var pre) && pre.ValueKind == JsonValueKind.True)
                return null;

            var tagName = root.TryGetProperty("tag_name", out var tagEl) ? tagEl.GetString()?.Trim() : null;
            var htmlUrl = root.TryGetProperty("html_url", out var urlEl) ? urlEl.GetString()?.Trim() : null;
            if (string.IsNullOrWhiteSpace(tagName) || string.IsNullOrWhiteSpace(htmlUrl))
                return null;

            var parsed = TryParseTagVersion(tagName);
            if (parsed == null)
                return null;

            string? directUrl = null;
            if (root.TryGetProperty("assets", out var assets) && assets.ValueKind == JsonValueKind.Array)
            {
                foreach (var asset in assets.EnumerateArray())
                {
                    var name = asset.TryGetProperty("name", out var nEl) ? nEl.GetString() ?? string.Empty : string.Empty;
                    var dl = asset.TryGetProperty("browser_download_url", out var dlEl) ? dlEl.GetString() : null;
                    if (string.IsNullOrWhiteSpace(dl)) continue;

                    if (isMacOs && (name.EndsWith(".dmg", StringComparison.OrdinalIgnoreCase) ||
                                    name.EndsWith(".tar.gz", StringComparison.OrdinalIgnoreCase)))
                    {
                        directUrl = dl;
                        break;
                    }
                    if (!isMacOs && name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                    {
                        directUrl = dl;
                        break;
                    }
                }
            }

            return new UpdateReleaseInfo(tagName, parsed, htmlUrl, directUrl);
        }
        catch
        {
            return null;
        }
    }

    public static Version? TryParseTagVersion(string? tag)
    {
        if (string.IsNullOrWhiteSpace(tag))
            return null;

        var clean = tag.Trim().TrimStart('v', 'V');
        var dashIdx = clean.IndexOf('-');
        if (dashIdx > 0)
            clean = clean[..dashIdx];

        return Version.TryParse(clean, out var v) ? NormalizeVersion(v) : null;
    }

    public static bool IsNewerVersion(Version candidate, Version current)
        => NormalizeVersion(candidate) > NormalizeVersion(current);

    public static string FormatVersion(Version v)
    {
        var n = NormalizeVersion(v);
        return $"{n.Major}.{n.Minor}.{n.Build}";
    }

    private static Version NormalizeVersion(Version v)
        => new(Math.Max(0, v.Major), Math.Max(0, v.Minor), Math.Max(0, v.Build));
}
