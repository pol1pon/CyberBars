using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.RegularExpressions;
using CyberBars.Core.Models;

namespace CyberBars.Core.Services;

public sealed record SubscriptionFetchResult(
    List<ProxyNode> Nodes,
    string? RawUserInfo,
    SubscriptionUserInfo? UserInfo);

public sealed partial class SubscriptionService
{
    private static readonly HttpClient Http = new()
    {
        Timeout = TimeSpan.FromSeconds(25)
    };

    private static readonly (string Name, string Version)[] UserAgents =
    [
        ("sing-box", "1.14.12"),
        ("v2rayNG", "1.9.30"),
        ("HiddifyNext", "2.5.7"),
        ("ClashMeta", "1.18.0")
    ];

    private static readonly HashSet<string> NonProxySingBoxTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "direct", "block", "dns", "selector", "urltest"
    };

    public async Task<SubscriptionFetchResult> FetchAsync(string input, CancellationToken ct = default)
    {
        var trimmed = input.Trim();
        if (string.IsNullOrWhiteSpace(trimmed))
            throw new ArgumentException("Укажите URL подписки или прямую ссылку на сервер.");

        // 1. Direct proxy URI(s) or raw Base64/JSON/YAML pasted directly into the field
        if (!trimmed.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
            !trimmed.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            var directNodes = ParseSubscriptionBody(trimmed);
            if (directNodes.Count > 0)
                return new SubscriptionFetchResult(directNodes, null, null);

            throw new ArgumentException("Укажите корректный HTTP/HTTPS URL подписки или ссылку vless/vmess/trojan/ss/hysteria2/tuic.");
        }

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
            throw new ArgumentException("Укажите корректный HTTP/HTTPS URL подписки.");

        SubscriptionFetchResult? bestFallback = null;
        Exception? lastError = null;

        foreach (var (uaName, uaVer) in UserAgents)
        {
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, uri);
                request.Headers.UserAgent.Clear();
                request.Headers.UserAgent.Add(new ProductInfoHeaderValue(uaName, uaVer));

                using var response = await Http.SendAsync(request, ct).ConfigureAwait(false);
                response.EnsureSuccessStatusCode();

                string? rawUserInfo = null;
                if (response.Headers.TryGetValues("subscription-userinfo", out var values))
                    rawUserInfo = values.FirstOrDefault();

                var body = (await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false)).Trim();
                var nodes = ParseSubscriptionBody(body);
                var result = new SubscriptionFetchResult(nodes, rawUserInfo, SubscriptionUserInfo.Parse(rawUserInfo));

                if (nodes.Count > 0 && !LooksLikeOutdatedPlaceholder(nodes))
                    return result;

                bestFallback ??= result;
            }
            catch (TaskCanceledException ex) when (!ct.IsCancellationRequested)
            {
                // Network timeout: no point waiting 25s x 4 User-Agents on an unreachable host.
                lastError = new TimeoutException("Превышено время ожидания ответа от сервера подписки.", ex);
                break;
            }
            catch (HttpRequestException ex) when (ex.StatusCode == null)
            {
                // DNS / connection refused / offline: retrying with other User-Agents won't help.
                lastError = ex;
                break;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                lastError = ex;
            }
        }

        if (bestFallback != null)
            return bestFallback;

        throw lastError ?? new InvalidOperationException("Не удалось загрузить подписку.");
    }

    /// <summary>
    /// Parses any supported subscription payload:
    /// - Plain text or Base64/URL-safe Base64 URI lists (vless/vmess/trojan/ss/hysteria2/tuic/socks)
    /// - sing-box JSON ({ "outbounds": [...] })
    /// - SIP008 Shadowsocks JSON ({ "servers": [...] })
    /// - Clash / Mihomo YAML (proxies: ...)
    /// </summary>
    public static List<ProxyNode> ParseSubscriptionBody(string body)
    {
        if (string.IsNullOrWhiteSpace(body))
            return [];

        var trimmed = body.Trim().TrimStart('\uFEFF');

        // A. JSON formats (sing-box outbounds or SIP008 servers)
        if (trimmed.StartsWith('{') || trimmed.StartsWith('['))
        {
            var jsonNodes = TryParseJsonSubscription(trimmed);
            if (jsonNodes.Count > 0)
                return DeduplicateTags(jsonNodes);
        }

        // B. Base64-encoded JSON / YAML / URI list
        var decodedText = trimmed;
        if (!ContainsProxyScheme(trimmed) && !LooksLikeClashYaml(trimmed) &&
            ProxyUriParser.TryDecodeBase64(trimmed, out var b64Decoded))
        {
            var b64Trim = b64Decoded.Trim().TrimStart('\uFEFF');
            if (b64Trim.StartsWith('{') || b64Trim.StartsWith('['))
            {
                var jsonNodes = TryParseJsonSubscription(b64Trim);
                if (jsonNodes.Count > 0)
                    return DeduplicateTags(jsonNodes);
            }
            decodedText = b64Trim;
        }

        // C. Clash / Mihomo YAML format
        if (LooksLikeClashYaml(decodedText))
        {
            var clashNodes = TryParseClashYaml(decodedText);
            if (clashNodes.Count > 0)
                return DeduplicateTags(clashNodes);
        }

        // D. Line-by-line URI list
        var uriNodes = new List<ProxyNode>();
        foreach (var line in decodedText.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var node = ProxyUriParser.Parse(line);
            if (node != null)
                uriNodes.Add(node);
        }

        return DeduplicateTags(uriNodes);
    }

    private static List<ProxyNode> TryParseJsonSubscription(string json)
    {
        var nodes = new List<ProxyNode>();
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            // 1. sing-box JSON: { "outbounds": [ ... ] }
            if (root.ValueKind == JsonValueKind.Object &&
                root.TryGetProperty("outbounds", out var outbounds) &&
                outbounds.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in outbounds.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Object) continue;
                    var type = GetStr(item, "type");
                    if (string.IsNullOrWhiteSpace(type) || NonProxySingBoxTypes.Contains(type))
                        continue;

                    var server = GetStr(item, "server");
                    var port = GetInt(item, "server_port");
                    var tag = GetStr(item, "tag").Trim();
                    if (string.IsNullOrWhiteSpace(tag))
                        tag = !string.IsNullOrWhiteSpace(server) ? $"{server}:{port}" : type;

                    nodes.Add(new ProxyNode
                    {
                        Protocol = type.ToLowerInvariant(),
                        Tag = tag,
                        Server = server,
                        Port = port,
                        RawUri = $"singbox-json://{tag}",
                        RawOutboundJson = item.GetRawText()
                    });
                }
                return nodes;
            }

            // 2. SIP008 Shadowsocks JSON: { "servers": [ ... ] } or raw array [ { "server": ..., "method": ... } ]
            JsonElement serversArr = default;
            if (root.ValueKind == JsonValueKind.Object &&
                root.TryGetProperty("servers", out var sArr) &&
                sArr.ValueKind == JsonValueKind.Array)
            {
                serversArr = sArr;
            }
            else if (root.ValueKind == JsonValueKind.Array)
            {
                serversArr = root;
            }

            if (serversArr.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in serversArr.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Object) continue;
                    var server = GetStr(item, "server");
                    var port = GetInt(item, "server_port");
                    var method = GetStr(item, "method");
                    var password = GetStr(item, "password");
                    if (string.IsNullOrWhiteSpace(server) || port <= 0 || string.IsNullOrWhiteSpace(method))
                        continue;

                    var remarks = GetStr(item, "remarks", GetStr(item, "name")).Trim();
                    nodes.Add(new ProxyNode
                    {
                        Protocol = "shadowsocks",
                        Tag = string.IsNullOrWhiteSpace(remarks) ? $"{server}:{port}" : remarks,
                        Server = server,
                        Port = port,
                        Method = method,
                        UuidOrPassword = password,
                        RawUri = $"sip008://{server}:{port}"
                    });
                }
            }
        }
        catch { }

        return nodes;
    }

    private static bool LooksLikeClashYaml(string text)
        => text.Contains("proxies:", StringComparison.OrdinalIgnoreCase) &&
           (text.Contains("server:", StringComparison.OrdinalIgnoreCase) || text.Contains("type:", StringComparison.OrdinalIgnoreCase));

    private static List<ProxyNode> TryParseClashYaml(string yaml)
    {
        var nodes = new List<ProxyNode>();
        var lines = yaml.Split(['\r', '\n']);
        var inProxies = false;
        Dictionary<string, string>? current = null;
        string? subSection = null;

        void FlushCurrent()
        {
            if (current == null) return;
            var node = BuildNodeFromClashMap(current);
            if (node != null) nodes.Add(node);
            current = null;
            subSection = null;
        }

        foreach (var rawLine in lines)
        {
            var trimmed = rawLine.Trim();
            if (string.IsNullOrEmpty(trimmed) || trimmed.StartsWith('#'))
                continue;

            var indent = rawLine.Length - rawLine.TrimStart(' ').Length;

            if (indent == 0)
            {
                if (trimmed.Equals("proxies:", StringComparison.OrdinalIgnoreCase))
                {
                    inProxies = true;
                    continue;
                }
                if (inProxies && trimmed.EndsWith(':'))
                {
                    FlushCurrent();
                    inProxies = false;
                    continue;
                }
            }

            if (!inProxies) continue;

            // Inline flow object: - { name: ..., type: vless, server: ... }
            if (trimmed.StartsWith("- {", StringComparison.Ordinal))
            {
                FlushCurrent();
                var map = ParseInlineFlowMap(trimmed[2..]);
                var node = BuildNodeFromClashMap(map);
                if (node != null) nodes.Add(node);
                continue;
            }

            if (trimmed.StartsWith("- ", StringComparison.Ordinal))
            {
                FlushCurrent();
                current = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                AddKeyVal(current, trimmed[2..], null, ref subSection);
                continue;
            }

            if (current != null)
            {
                if (indent <= 4 && trimmed.EndsWith(':'))
                {
                    subSection = trimmed[..^1].Trim().ToLowerInvariant();
                }
                else
                {
                    AddKeyVal(current, trimmed, indent >= 6 ? subSection : null, ref subSection);
                }
            }
        }

        FlushCurrent();
        return nodes;
    }

    private static Dictionary<string, string> ParseInlineFlowMap(string flow)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var inner = flow.Trim();
        if (inner.StartsWith('{')) inner = inner[1..];
        if (inner.EndsWith('}')) inner = inner[..^1];

        foreach (Match m in FlowPairRegex().Matches(inner))
        {
            var k = Unquote(m.Groups[1].Value);
            var v = Unquote(m.Groups[2].Value);
            if (!string.IsNullOrEmpty(k))
                map[k] = v;
        }
        return map;
    }

    private static void AddKeyVal(Dictionary<string, string> map, string line, string? prefix, ref string? subSection)
    {
        var colon = line.IndexOf(':');
        if (colon <= 0) return;
        var key = Unquote(line[..colon]);
        var val = Unquote(line[(colon + 1)..]);
        if (string.IsNullOrEmpty(val))
        {
            subSection = key.ToLowerInvariant();
            return;
        }
        var fullKey = string.IsNullOrEmpty(prefix) ? key : $"{prefix}.{key}";
        map[fullKey] = val;
        if (!string.IsNullOrEmpty(prefix) && !map.ContainsKey(key))
            map[key] = val;
    }

    private static ProxyNode? BuildNodeFromClashMap(Dictionary<string, string> m)
    {
        string Get(params string[] keys)
        {
            foreach (var k in keys)
                if (m.TryGetValue(k, out var v) && !string.IsNullOrWhiteSpace(v))
                    return v;
            return string.Empty;
        }

        var type = Get("type").ToLowerInvariant();
        var server = Get("server");
        if (!int.TryParse(Get("port"), out var port) || port <= 0 || string.IsNullOrWhiteSpace(server))
            return null;

        var name = Get("name").Trim();
        if (string.IsNullOrWhiteSpace(name)) name = $"{server}:{port}";

        var tls = IsTruthy(Get("tls"));
        var pbk = Get("reality-opts.public-key", "public-key");
        var sid = Get("reality-opts.short-id", "short-id");
        var security = !string.IsNullOrEmpty(pbk) ? "reality" : (tls ? "tls" : "none");
        var net = Get("network").ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(net)) net = "tcp";

        var proto = type switch
        {
            "ss" => "shadowsocks",
            "hy2" => "hysteria2",
            "hy" => "hysteria",
            "wg" => "wireguard",
            "socks5" => "socks",
            _ => type
        };

        if (proto is not ("vless" or "vmess" or "trojan" or "shadowsocks" or "hysteria2" or "hysteria" or "tuic" or "anytls" or "wireguard" or "ssh" or "socks" or "http"))
            return null;

        int.TryParse(Get("mtu"), out var mtu);

        return new ProxyNode
        {
            Protocol = proto,
            Tag = name,
            RawUri = $"clash://{proto}/{server}:{port}#{name}",
            Server = server,
            Port = port,
            UuidOrPassword = proto is "vless" or "vmess" ? Get("uuid") : (proto == "wireguard" ? Get("private-key") : Get("password", "auth-str")),
            Username = proto is "tuic" ? Get("uuid") : Get("username", "user"),
            Method = Get("cipher", "method"),
            Flow = Get("flow"),
            Security = proto is "trojan" or "hysteria2" or "hysteria" or "tuic" or "anytls" ? "tls" : security,
            Sni = Get("servername", "sni"),
            Fingerprint = Get("client-fingerprint", "fingerprint"),
            PublicKey = proto == "wireguard" ? Get("public-key") : pbk,
            ShortId = sid,
            AllowInsecure = IsTruthy(Get("skip-cert-verify", "insecure")),
            TransportType = net,
            Host = Get("ws-opts.headers.Host", "headers.Host", "host"),
            Path = Get("ws-opts.path", "path"),
            ServiceName = Get("grpc-opts.grpc-service-name", "grpc-service-name"),
            ObfsType = Get("obfs"),
            ObfsPassword = Get("obfs-password"),
            CongestionControl = Get("congestion-controller", "congestion-control"),
            Encryption = Get("cipher", "auto"),
            WireGuardLocalAddress = Get("ip", "address"),
            WireGuardPresharedKey = Get("pre-shared-key", "preshared-key"),
            WireGuardReserved = Get("reserved"),
            Mtu = mtu
        };
    }

    private static List<ProxyNode> DeduplicateTags(List<ProxyNode> nodes)
    {
        var usedTags = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var node in nodes)
        {
            if (usedTags.TryGetValue(node.Tag, out var count))
            {
                count++;
                usedTags[node.Tag] = count;
                node.Tag = $"{node.Tag} ({count})";
            }
            else
            {
                usedTags[node.Tag] = 1;
            }
        }
        return nodes;
    }

    private static bool LooksLikeOutdatedPlaceholder(List<ProxyNode> nodes)
        => nodes.Count > 0 && nodes.All(n =>
            n.Tag.Contains("устарел", StringComparison.OrdinalIgnoreCase) ||
            n.Tag.Contains("outdated", StringComparison.OrdinalIgnoreCase) ||
            n.Tag.Contains("update app", StringComparison.OrdinalIgnoreCase));

    private static bool ContainsProxyScheme(string text)
        => text.Contains("vless://", StringComparison.OrdinalIgnoreCase)
           || text.Contains("vmess://", StringComparison.OrdinalIgnoreCase)
           || text.Contains("trojan://", StringComparison.OrdinalIgnoreCase)
           || text.Contains("ss://", StringComparison.OrdinalIgnoreCase)
           || text.Contains("hysteria2://", StringComparison.OrdinalIgnoreCase)
           || text.Contains("hy2://", StringComparison.OrdinalIgnoreCase)
           || text.Contains("hysteria://", StringComparison.OrdinalIgnoreCase)
           || text.Contains("hy://", StringComparison.OrdinalIgnoreCase)
           || text.Contains("tuic://", StringComparison.OrdinalIgnoreCase)
           || text.Contains("anytls://", StringComparison.OrdinalIgnoreCase)
           || text.Contains("wireguard://", StringComparison.OrdinalIgnoreCase)
           || text.Contains("wg://", StringComparison.OrdinalIgnoreCase)
           || text.Contains("ssh://", StringComparison.OrdinalIgnoreCase)
           || text.Contains("socks://", StringComparison.OrdinalIgnoreCase)
           || text.Contains("socks5://", StringComparison.OrdinalIgnoreCase)
           || text.Contains("http-proxy://", StringComparison.OrdinalIgnoreCase)
           || text.Contains("https-proxy://", StringComparison.OrdinalIgnoreCase);

    private static string Unquote(string s)
    {
        var t = s.Trim();
        if (t.Length >= 2 && ((t[0] == '"' && t[^1] == '"') || (t[0] == '\'' && t[^1] == '\'')))
            return t[1..^1];
        return t;
    }

    private static bool IsTruthy(string v)
        => v is "1" or "true" or "True" or "TRUE" or "yes";

    private static string GetStr(JsonElement el, string prop, string fallback = "")
        => el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.String ? (v.GetString() ?? fallback) : fallback;

    private static int GetInt(JsonElement el, string prop)
        => el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var n) ? n : 0;

    [GeneratedRegex(@"([A-Za-z0-9_\-]+)\s*:\s*(""[^""]*""|'[^']*'|[^,\}]+)")]
    private static partial Regex FlowPairRegex();
}
