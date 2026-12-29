using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization.Metadata;
using CyberBars.Core.Models;

namespace CyberBars.Core.Services;

public enum SingBoxSchemaVersion
{
    Legacy110,
    Modern111,
    Modern112Plus
}

public static class SingBoxConfigGenerator
{
    public const int PingMixedPort = 47809;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        TypeInfoResolver = new DefaultJsonTypeInfoResolver()
    };

    public static SingBoxSchemaVersion DetectSchemaVersion(Version? version)
    {
        if (version == null) return SingBoxSchemaVersion.Modern111;
        if (version.Major < 1 || (version.Major == 1 && version.Minor <= 10)) return SingBoxSchemaVersion.Legacy110;
        if (version.Major == 1 && version.Minor == 11) return SingBoxSchemaVersion.Modern111;
        return SingBoxSchemaVersion.Modern112Plus;
    }

    public static string GetNodeKey(ProxyNode node)
        => !string.IsNullOrWhiteSpace(node.RawUri)
            ? node.RawUri
            : $"{node.Protocol}|{node.Server}:{node.Port}|{node.Tag}";

    public static ProxyNode ResolveNodeForApp(AppEntry app, ProxyNode defaultNode, IReadOnlyList<ProxyNode>? allNodes)
    {
        if (string.IsNullOrWhiteSpace(app.ServerTag) || allNodes == null || allNodes.Count == 0)
            return defaultNode;

        var match = allNodes.FirstOrDefault(n => n.Tag.Equals(app.ServerTag, StringComparison.OrdinalIgnoreCase));
        return match ?? defaultNode;
    }

    public static List<(string OutboundTag, string DnsTag, ProxyNode Node)> CollectActiveNodes(
        ProxyNode defaultNode,
        IReadOnlyList<AppEntry> apps,
        IReadOnlyList<ProxyNode>? allNodes)
    {
        var result = new List<(string OutboundTag, string DnsTag, ProxyNode Node)>
        {
            ("proxy", "dns-remote", defaultNode)
        };
        var seen = new Dictionary<string, int>(StringComparer.Ordinal)
        {
            [GetNodeKey(defaultNode)] = 0
        };

        var extraIdx = 1;
        foreach (var app in apps)
        {
            var resolved = ResolveNodeForApp(app, defaultNode, allNodes);
            var key = GetNodeKey(resolved);
            if (!seen.ContainsKey(key))
            {
                seen[key] = result.Count;
                result.Add(($"proxy-{extraIdx}", $"dns-remote-{extraIdx}", resolved));
                extraIdx++;
            }
        }

        return result;
    }

    public static string GenerateJson(
        ProxyNode node,
        IReadOnlyList<AppEntry> apps,
        SingBoxSchemaVersion schema,
        bool blockOnly = false,
        int? xraySocksPort = null,
        string? xrayExePath = null,
        bool isMacOs = false)
    {
        IReadOnlyDictionary<string, int>? xrayPorts = xraySocksPort.HasValue
            ? new Dictionary<string, int>(StringComparer.Ordinal) { [GetNodeKey(node)] = xraySocksPort.Value }
            : null;

        return GenerateJson(node, apps, schema, blockOnly, [node], xrayPorts, xrayExePath, isMacOs);
    }

    public static string GenerateJson(
        ProxyNode defaultNode,
        IReadOnlyList<AppEntry> apps,
        SingBoxSchemaVersion schema,
        bool blockOnly,
        IReadOnlyList<ProxyNode>? allNodes,
        IReadOnlyDictionary<string, int>? xraySocksPortsByKey,
        string? xrayExePath = null,
        bool isMacOs = false)
    {
        var activeNodes = CollectActiveNodes(defaultNode, apps, allNodes);
        var keyToTags = activeNodes.ToDictionary(x => GetNodeKey(x.Node), x => (x.OutboundTag, x.DnsTag), StringComparer.Ordinal);

        var groups = new List<AppRouteGroup>();
        foreach (var (outboundTag, dnsTag, _) in activeNodes)
        {
            var groupApps = apps.Where(a =>
            {
                var target = ResolveNodeForApp(a, defaultNode, allNodes);
                return keyToTags[GetNodeKey(target)].OutboundTag == outboundTag;
            }).ToList();

            var folderRegexes = groupApps
                .Where(a => !string.IsNullOrWhiteSpace(a.ExePath) &&
                            (a.MatchMode == AppMatchMode.Folder ||
                             a.ExePath.TrimEnd('/', '\\').EndsWith(".app", StringComparison.OrdinalIgnoreCase)))
                .Select(a => a.GetFolderRegex())
                .Where(r => !string.IsNullOrWhiteSpace(r))
                .Cast<string>()
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            var paths = groupApps
                .Where(a => a.MatchMode == AppMatchMode.Path &&
                            !string.IsNullOrWhiteSpace(a.ExePath) &&
                            !a.ExePath.TrimEnd('/', '\\').EndsWith(".app", StringComparison.OrdinalIgnoreCase))
                .Select(a => a.ExePath)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            var names = groupApps
                .Where(a => a.MatchMode == AppMatchMode.Name && !string.IsNullOrWhiteSpace(a.ExePath))
                .Select(a => a.GetProcessName())
                .Where(n => !string.IsNullOrWhiteSpace(n))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            if (folderRegexes.Count > 0 || paths.Count > 0 || names.Count > 0)
                groups.Add(new AppRouteGroup(outboundTag, dnsTag, folderRegexes, paths, names));
        }

        var endpoints = new JsonArray();
        var outbounds = BuildOutbounds(activeNodes, schema, xraySocksPortsByKey, endpoints);

        var root = new JsonObject
        {
            ["log"] = new JsonObject { ["level"] = "info", ["timestamp"] = true },
            ["dns"] = BuildDns(activeNodes, groups, schema),
            ["inbounds"] = new JsonArray
            {
                BuildTunInbound(schema, isMacOs),
                new JsonObject
                {
                    ["type"] = "mixed",
                    ["tag"] = "ping-in",
                    ["listen"] = "127.0.0.1",
                    ["listen_port"] = PingMixedPort
                }
            },
            ["outbounds"] = outbounds,
            ["route"] = BuildRoute(groups, schema, blockOnly, xrayExePath)
        };

        if (endpoints.Count > 0)
            root["endpoints"] = endpoints;

        return root.ToJsonString(JsonOptions);
    }

    private sealed record AppRouteGroup(
        string OutboundTag,
        string DnsTag,
        List<string> FolderRegexes,
        List<string> Paths,
        List<string> Names);

    private static JsonObject BuildDns(
        List<(string OutboundTag, string DnsTag, ProxyNode Node)> activeNodes,
        List<AppRouteGroup> groups,
        SingBoxSchemaVersion schema)
    {
        var servers = new JsonArray();
        foreach (var (outboundTag, dnsTag, _) in activeNodes)
        {
            if (schema == SingBoxSchemaVersion.Modern112Plus)
                servers.Add(new JsonObject { ["tag"] = dnsTag, ["type"] = "udp", ["server"] = "1.1.1.1", ["detour"] = outboundTag });
            else
                servers.Add(new JsonObject { ["tag"] = dnsTag, ["address"] = "1.1.1.1", ["detour"] = outboundTag });
        }

        if (schema == SingBoxSchemaVersion.Modern112Plus)
            servers.Add(new JsonObject { ["tag"] = "dns-local", ["type"] = "udp", ["server"] = "8.8.8.8" });
        else
            servers.Add(new JsonObject { ["tag"] = "dns-local", ["address"] = "8.8.8.8", ["detour"] = "direct" });

        var rules = new JsonArray();
        foreach (var g in groups)
        {
            if (g.Paths.Count > 0)
                rules.Add(new JsonObject { ["process_path"] = ToJsonArray(g.Paths), ["server"] = g.DnsTag });
        }
        foreach (var g in groups)
        {
            if (g.FolderRegexes.Count > 0)
                rules.Add(new JsonObject { ["process_path_regex"] = ToJsonArray(g.FolderRegexes), ["server"] = g.DnsTag });
        }
        foreach (var g in groups)
        {
            if (g.Names.Count > 0)
                rules.Add(new JsonObject { ["process_name"] = ToJsonArray(g.Names), ["server"] = g.DnsTag });
        }

        return new JsonObject
        {
            ["servers"] = servers,
            ["rules"] = rules,
            ["final"] = "dns-local",
            ["strategy"] = "ipv4_only"
        };
    }

    private static JsonObject BuildTunInbound(SingBoxSchemaVersion schema, bool isMacOs)
    {
        var tun = new JsonObject
        {
            ["type"] = "tun",
            ["tag"] = "tun-in",
            ["auto_route"] = true,
            ["strict_route"] = false,
            ["stack"] = "mixed",
            ["route_exclude_address"] = new JsonArray(
                "127.0.0.0/8",
                "10.0.0.0/8",
                "100.64.0.0/10",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "169.254.0.0/16")
        };

        // macOS requires utun* interface names; omitting lets the OS allocate utunN automatically.
        if (!isMacOs)
            tun["interface_name"] = "CyberBarsTUN";

        if (schema == SingBoxSchemaVersion.Legacy110)
        {
            tun["inet4_address"] = "198.18.42.1/30";
            tun["sniff"] = true;
            tun["sniff_override_destination"] = false;
        }
        else
        {
            tun["address"] = new JsonArray("198.18.42.1/30");
        }

        return tun;
    }

    private static JsonArray BuildOutbounds(
        List<(string OutboundTag, string DnsTag, ProxyNode Node)> activeNodes,
        SingBoxSchemaVersion schema,
        IReadOnlyDictionary<string, int>? xraySocksPortsByKey,
        JsonArray endpoints)
    {
        var outbounds = new JsonArray();
        foreach (var (outboundTag, _, node) in activeNodes)
        {
            var key = GetNodeKey(node);
            int? xrayPort = xraySocksPortsByKey != null && xraySocksPortsByKey.TryGetValue(key, out var p) ? p : null;

            var isModernWireGuard = schema == SingBoxSchemaVersion.Modern112Plus
                && !xrayPort.HasValue
                && string.IsNullOrWhiteSpace(node.RawOutboundJson)
                && node.Protocol.Equals("wireguard", StringComparison.OrdinalIgnoreCase);

            if (isModernWireGuard)
            {
                endpoints.Add(BuildWireGuardEndpoint(node, outboundTag));
                continue;
            }

            var proxyOutbound = xrayPort.HasValue
                ? new JsonObject
                {
                    ["type"] = "socks",
                    ["tag"] = outboundTag,
                    ["server"] = "127.0.0.1",
                    ["server_port"] = xrayPort.Value
                }
                : BuildProxyOutbound(node, outboundTag);
            outbounds.Add(proxyOutbound);
        }

        outbounds.Add(new JsonObject { ["type"] = "direct", ["tag"] = "direct" });

        if (schema == SingBoxSchemaVersion.Legacy110)
        {
            outbounds.Add(new JsonObject { ["type"] = "block", ["tag"] = "block" });
            outbounds.Add(new JsonObject { ["type"] = "dns", ["tag"] = "dns-out" });
        }

        return outbounds;
    }

    private static JsonObject BuildWireGuardEndpoint(ProxyNode node, string tag = "proxy")
    {
        var addrs = (string.IsNullOrWhiteSpace(node.WireGuardLocalAddress) ? "10.0.0.2/32" : node.WireGuardLocalAddress)
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        var peer = new JsonObject
        {
            ["address"] = node.Server,
            ["port"] = node.Port > 0 ? node.Port : 51820,
            ["public_key"] = node.PublicKey,
            ["allowed_ips"] = new JsonArray("0.0.0.0/0", "::/0")
        };
        if (!string.IsNullOrWhiteSpace(node.WireGuardPresharedKey))
            peer["pre_shared_key"] = node.WireGuardPresharedKey;

        var reserved = ParseReservedBytes(node.WireGuardReserved);
        if (reserved != null)
            peer["reserved"] = reserved;

        var ep = new JsonObject
        {
            ["type"] = "wireguard",
            ["tag"] = tag,
            ["address"] = ToJsonArray(addrs),
            ["private_key"] = node.UuidOrPassword,
            ["peers"] = new JsonArray { peer }
        };
        if (node.Mtu > 0) ep["mtu"] = node.Mtu;
        return ep;
    }

    private static JsonArray? ParseReservedBytes(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var arr = new JsonArray();
        foreach (var part in raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (byte.TryParse(part, out var b)) arr.Add((int)b);
        }
        return arr.Count == 3 ? arr : null;
    }

    private static JsonObject BuildProxyOutbound(ProxyNode node, string tag = "proxy")
    {
        // If imported directly from a sing-box JSON subscription, preserve all native fields verbatim.
        if (!string.IsNullOrWhiteSpace(node.RawOutboundJson))
        {
            try
            {
                if (JsonNode.Parse(node.RawOutboundJson) is JsonObject rawObj)
                {
                    rawObj["tag"] = tag;
                    return rawObj;
                }
            }
            catch { }
        }

        var obj = new JsonObject
        {
            ["tag"] = tag,
            ["server"] = node.Server,
            ["server_port"] = node.Port
        };

        switch (node.Protocol.ToLowerInvariant())
        {
            case "vless":
                obj["type"] = "vless";
                obj["uuid"] = node.UuidOrPassword;
                if (!string.IsNullOrWhiteSpace(node.Flow))
                    obj["flow"] = node.Flow;
                ApplyTls(obj, node);
                ApplyTransport(obj, node);
                break;

            case "vmess":
                obj["type"] = "vmess";
                obj["uuid"] = node.UuidOrPassword;
                obj["security"] = string.IsNullOrWhiteSpace(node.Encryption) || node.Encryption == "none" ? "auto" : node.Encryption;
                if (node.AlterId > 0) obj["alter_id"] = node.AlterId;
                ApplyTls(obj, node);
                ApplyTransport(obj, node);
                break;

            case "trojan":
                obj["type"] = "trojan";
                obj["password"] = node.UuidOrPassword;
                ApplyTls(obj, node);
                ApplyTransport(obj, node);
                break;

            case "shadowsocks":
                obj["type"] = "shadowsocks";
                obj["method"] = node.Method;
                obj["password"] = node.UuidOrPassword;
                break;

            case "hysteria2":
                obj["type"] = "hysteria2";
                obj["password"] = node.UuidOrPassword;
                if (!string.IsNullOrWhiteSpace(node.ServerPorts))
                {
                    var ports = node.ServerPorts.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                    if (ports.Length > 0) obj["server_ports"] = ToJsonArray(ports);
                }
                if (node.UpMbps > 0) obj["up_mbps"] = node.UpMbps;
                if (node.DownMbps > 0) obj["down_mbps"] = node.DownMbps;
                if (!string.IsNullOrWhiteSpace(node.ObfsType))
                    obj["obfs"] = new JsonObject { ["type"] = node.ObfsType, ["password"] = node.ObfsPassword };

                var hyTls = new JsonObject { ["enabled"] = true };
                if (!string.IsNullOrWhiteSpace(node.Sni)) hyTls["server_name"] = node.Sni;
                if (node.AllowInsecure) hyTls["insecure"] = true;
                if (!string.IsNullOrWhiteSpace(node.Alpn))
                {
                    var alpnItems = node.Alpn.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                    if (alpnItems.Length > 0) hyTls["alpn"] = ToJsonArray(alpnItems);
                }
                obj["tls"] = hyTls;
                break;

            case "tuic":
                obj["type"] = "tuic";
                obj["uuid"] = node.Username;
                obj["password"] = node.UuidOrPassword;
                if (!string.IsNullOrWhiteSpace(node.CongestionControl))
                    obj["congestion_control"] = node.CongestionControl;
                var tuicTls = new JsonObject { ["enabled"] = true };
                if (!string.IsNullOrWhiteSpace(node.Sni)) tuicTls["server_name"] = node.Sni;
                if (node.AllowInsecure) tuicTls["insecure"] = true;
                if (!string.IsNullOrWhiteSpace(node.Alpn))
                {
                    var alpnItems = node.Alpn.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                    if (alpnItems.Length > 0) tuicTls["alpn"] = ToJsonArray(alpnItems);
                }
                obj["tls"] = tuicTls;
                break;

            case "socks":
                obj["type"] = "socks";
                obj["version"] = "5";
                if (!string.IsNullOrWhiteSpace(node.Username)) obj["username"] = node.Username;
                if (!string.IsNullOrWhiteSpace(node.UuidOrPassword)) obj["password"] = node.UuidOrPassword;
                break;

            case "http":
                obj["type"] = "http";
                if (!string.IsNullOrWhiteSpace(node.Username)) obj["username"] = node.Username;
                if (!string.IsNullOrWhiteSpace(node.UuidOrPassword)) obj["password"] = node.UuidOrPassword;
                ApplyTls(obj, node);
                break;

            case "hysteria":
                obj["type"] = "hysteria";
                if (!string.IsNullOrWhiteSpace(node.UuidOrPassword)) obj["auth_str"] = node.UuidOrPassword;
                obj["up_mbps"] = node.UpMbps > 0 ? node.UpMbps : 50;
                obj["down_mbps"] = node.DownMbps > 0 ? node.DownMbps : 100;
                if (!string.IsNullOrWhiteSpace(node.ObfsPassword)) obj["obfs"] = node.ObfsPassword;
                var hy1Tls = new JsonObject { ["enabled"] = true };
                if (!string.IsNullOrWhiteSpace(node.Sni)) hy1Tls["server_name"] = node.Sni;
                if (node.AllowInsecure) hy1Tls["insecure"] = true;
                if (!string.IsNullOrWhiteSpace(node.Alpn))
                {
                    var alpnItems = node.Alpn.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                    if (alpnItems.Length > 0) hy1Tls["alpn"] = ToJsonArray(alpnItems);
                }
                obj["tls"] = hy1Tls;
                break;

            case "anytls":
                obj["type"] = "anytls";
                obj["password"] = node.UuidOrPassword;
                ApplyTls(obj, node);
                break;

            case "ssh":
                obj["type"] = "ssh";
                obj["user"] = string.IsNullOrWhiteSpace(node.Username) ? "root" : node.Username;
                if (!string.IsNullOrWhiteSpace(node.UuidOrPassword)) obj["password"] = node.UuidOrPassword;
                break;

            case "wireguard":
                // Legacy 1.10/1.11 fallback (1.12+ uses endpoints via BuildWireGuardEndpoint)
                obj["type"] = "wireguard";
                obj["local_address"] = ToJsonArray((string.IsNullOrWhiteSpace(node.WireGuardLocalAddress) ? "10.0.0.2/32" : node.WireGuardLocalAddress)
                    .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                obj["private_key"] = node.UuidOrPassword;
                obj["peer_public_key"] = node.PublicKey;
                if (!string.IsNullOrWhiteSpace(node.WireGuardPresharedKey)) obj["pre_shared_key"] = node.WireGuardPresharedKey;
                if (node.Mtu > 0) obj["mtu"] = node.Mtu;
                break;

            default:
                throw new NotSupportedException($"Протокол не поддерживается: {node.Protocol}");
        }

        return obj;
    }

    private static void ApplyTls(JsonObject obj, ProxyNode node)
    {
        var sec = node.Security.ToLowerInvariant();
        if (sec != "tls" && sec != "reality") return;

        var tls = new JsonObject { ["enabled"] = true };
        if (!string.IsNullOrWhiteSpace(node.Sni)) tls["server_name"] = node.Sni;
        if (node.AllowInsecure) tls["insecure"] = true;
        if (!string.IsNullOrWhiteSpace(node.Alpn))
        {
            var alpnItems = node.Alpn.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (alpnItems.Length > 0) tls["alpn"] = ToJsonArray(alpnItems);
        }

        var fp = !string.IsNullOrWhiteSpace(node.Fingerprint)
            ? node.Fingerprint
            : (sec == "reality" ? "chrome" : string.Empty);
        if (!string.IsNullOrWhiteSpace(fp))
            tls["utls"] = new JsonObject { ["enabled"] = true, ["fingerprint"] = fp };

        if (sec == "reality")
        {
            var reality = new JsonObject { ["enabled"] = true, ["public_key"] = node.PublicKey };
            if (!string.IsNullOrWhiteSpace(node.ShortId)) reality["short_id"] = node.ShortId;
            tls["reality"] = reality;
        }

        obj["tls"] = tls;
    }

    private static void ApplyTransport(JsonObject obj, ProxyNode node)
    {
        switch (node.TransportType.ToLowerInvariant())
        {
            case "ws":
                var ws = new JsonObject { ["type"] = "ws", ["path"] = string.IsNullOrWhiteSpace(node.Path) ? "/" : node.Path };
                if (!string.IsNullOrWhiteSpace(node.Host)) ws["headers"] = new JsonObject { ["Host"] = node.Host };
                obj["transport"] = ws;
                break;

            case "grpc":
                obj["transport"] = new JsonObject { ["type"] = "grpc", ["service_name"] = node.ServiceName };
                break;

            case "http":
                var http = new JsonObject { ["type"] = "http" };
                if (!string.IsNullOrWhiteSpace(node.Host))
                    http["host"] = ToJsonArray(node.Host.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                if (!string.IsNullOrWhiteSpace(node.Path)) http["path"] = node.Path;
                obj["transport"] = http;
                break;

            case "httpupgrade":
                var hu = new JsonObject { ["type"] = "httpupgrade" };
                if (!string.IsNullOrWhiteSpace(node.Host)) hu["host"] = node.Host;
                if (!string.IsNullOrWhiteSpace(node.Path)) hu["path"] = node.Path;
                obj["transport"] = hu;
                break;
        }
    }

    private static JsonObject BuildRoute(
        List<AppRouteGroup> groups,
        SingBoxSchemaVersion schema,
        bool blockOnly,
        string? xrayExePath)
    {
        var rules = new JsonArray();
        if (schema == SingBoxSchemaVersion.Legacy110)
        {
            rules.Add(new JsonObject { ["protocol"] = "dns", ["outbound"] = "dns-out" });
        }
        else
        {
            rules.Add(new JsonObject { ["action"] = "sniff" });
            rules.Add(new JsonObject { ["protocol"] = "dns", ["action"] = "hijack-dns" });
        }

        if (!string.IsNullOrWhiteSpace(xrayExePath))
            rules.Add(new JsonObject { ["process_path"] = new JsonArray(xrayExePath), ["outbound"] = "direct" });

        // Bypass other VPN daemons/clients so CyberBars never loops or conflicts with them.
        rules.Add(new JsonObject
        {
            ["process_name"] = new JsonArray(
                "wireguard.exe", "openvpn.exe", "amneziawg.exe", "AmneziaVPN.exe",
                "v2ray.exe", "v2rayN.exe", "hiddify.exe", "Happ.exe",
                "nekobox_core.exe", "nekoray_core.exe", "mihomo.exe", "clash-verge.exe",
                "warp-svc.exe", "tailscaled.exe", "Outline.exe", "OutlineClient.exe",
                "wireguard-go", "openvpn", "tailscaled", "warp-svc", "AmneziaVPN", "Hiddify", "Happ"),
            ["outbound"] = "direct"
        });

        rules.Add(new JsonObject { ["inbound"] = new JsonArray("ping-in"), ["outbound"] = "proxy" });

        // Exact executable paths first (highest specificity), then folder regexes, then process names.
        foreach (var g in groups)
        {
            if (g.Paths.Count > 0)
                AddProcessRules(rules, "process_path", g.Paths, schema, blockOnly, g.OutboundTag);
        }
        foreach (var g in groups)
        {
            if (g.FolderRegexes.Count > 0)
                AddProcessRules(rules, "process_path_regex", g.FolderRegexes, schema, blockOnly, g.OutboundTag);
        }
        foreach (var g in groups)
        {
            if (g.Names.Count > 0)
                AddProcessRules(rules, "process_name", g.Names, schema, blockOnly, g.OutboundTag);
        }

        var route = new JsonObject
        {
            ["auto_detect_interface"] = true,
            ["rules"] = rules,
            ["final"] = "direct"
        };

        if (schema == SingBoxSchemaVersion.Modern112Plus)
            route["default_domain_resolver"] = "dns-local";

        return route;
    }

    private static void AddProcessRules(
        JsonArray rules,
        string matcherKey,
        List<string> values,
        SingBoxSchemaVersion schema,
        bool blockOnly,
        string outboundTag = "proxy")
    {
        var ipv6Rule = new JsonObject { [matcherKey] = ToJsonArray(values), ["ip_version"] = 6 };
        if (schema == SingBoxSchemaVersion.Legacy110) ipv6Rule["outbound"] = "block";
        else ipv6Rule["action"] = "reject";
        rules.Add(ipv6Rule);

        var mainRule = new JsonObject { [matcherKey] = ToJsonArray(values) };
        if (blockOnly)
        {
            if (schema == SingBoxSchemaVersion.Legacy110) mainRule["outbound"] = "block";
            else mainRule["action"] = "reject";
        }
        else
        {
            mainRule["outbound"] = outboundTag;
        }
        rules.Add(mainRule);
    }

    private static JsonArray ToJsonArray(IEnumerable<string> items)
    {
        var arr = new JsonArray();
        foreach (var item in items) arr.Add(item);
        return arr;
    }
}
