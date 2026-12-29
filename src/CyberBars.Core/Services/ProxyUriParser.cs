using System.Text;
using System.Text.Json;
using CyberBars.Core.Models;

namespace CyberBars.Core.Services;

public static class ProxyUriParser
{
    public static ProxyNode? Parse(string line)
    {
        if (string.IsNullOrWhiteSpace(line))
            return null;

        var trimmed = line.Trim();
        if (trimmed.StartsWith("vless://", StringComparison.OrdinalIgnoreCase))
            return ParseVless(trimmed);

        if (trimmed.StartsWith("vmess://", StringComparison.OrdinalIgnoreCase))
            return ParseVmess(trimmed);

        if (trimmed.StartsWith("trojan://", StringComparison.OrdinalIgnoreCase))
            return ParseTrojan(trimmed);

        if (trimmed.StartsWith("ss://", StringComparison.OrdinalIgnoreCase))
            return ParseShadowsocks(trimmed);

        if (trimmed.StartsWith("hysteria2://", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("hy2://", StringComparison.OrdinalIgnoreCase))
            return ParseHysteria2(trimmed);

        if (trimmed.StartsWith("hysteria://", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("hy://", StringComparison.OrdinalIgnoreCase))
            return ParseHysteria1(trimmed);

        if (trimmed.StartsWith("tuic://", StringComparison.OrdinalIgnoreCase))
            return ParseTuic(trimmed);

        if (trimmed.StartsWith("anytls://", StringComparison.OrdinalIgnoreCase))
            return ParseAnyTls(trimmed);

        if (trimmed.StartsWith("wireguard://", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("wg://", StringComparison.OrdinalIgnoreCase))
            return ParseWireGuard(trimmed);

        if (trimmed.StartsWith("ssh://", StringComparison.OrdinalIgnoreCase))
            return ParseSsh(trimmed);

        if (trimmed.StartsWith("socks://", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("socks5://", StringComparison.OrdinalIgnoreCase))
            return ParseSocks(trimmed);

        if (trimmed.StartsWith("http-proxy://", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("https-proxy://", StringComparison.OrdinalIgnoreCase))
            return ParseHttpProxy(trimmed);

        return null;
    }

    private static ProxyNode? ParseVless(string raw)
    {
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri))
            return null;

        var uuid = Uri.UnescapeDataString(uri.UserInfo);
        if (string.IsNullOrWhiteSpace(uuid) || string.IsNullOrWhiteSpace(uri.Host) || uri.Port <= 0)
            return null;

        var query = ParseQuery(uri.Query);
        var tag = DecodeFragment(uri.Fragment, $"{uri.Host}:{uri.Port}");

        var transport = GetParam(query, "type", GetParam(query, "net", "tcp")).ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(transport)) transport = "tcp";

        var security = GetParam(query, "security", "none").ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(security)) security = "none";

        return new ProxyNode
        {
            Protocol = "vless",
            RawUri = raw,
            Tag = tag,
            Server = StripIpv6Brackets(uri.Host),
            Port = uri.Port,
            UuidOrPassword = uuid,
            Flow = GetParam(query, "flow"),
            Security = security,
            Sni = GetParam(query, "sni", GetParam(query, "peer")),
            Fingerprint = GetParam(query, "fp"),
            PublicKey = GetParam(query, "pbk"),
            ShortId = GetParam(query, "sid"),
            Alpn = GetParam(query, "alpn"),
            AllowInsecure = IsTruthy(GetParam(query, "allowInsecure", GetParam(query, "insecure"))),
            TransportType = transport,
            Host = GetParam(query, "host"),
            Path = GetParam(query, "path"),
            ServiceName = GetParam(query, "serviceName"),
            SpiderX = GetParam(query, "spx"),
            XhttpMode = GetParam(query, "mode"),
            XhttpExtraJson = GetParam(query, "extra"),
            Encryption = GetParam(query, "encryption", "none")
        };
    }

    private static ProxyNode? ParseTrojan(string raw)
    {
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri))
            return null;

        var password = Uri.UnescapeDataString(uri.UserInfo);
        if (string.IsNullOrWhiteSpace(password) || string.IsNullOrWhiteSpace(uri.Host) || uri.Port <= 0)
            return null;

        var query = ParseQuery(uri.Query);
        var tag = DecodeFragment(uri.Fragment, $"{uri.Host}:{uri.Port}");

        var transport = GetParam(query, "type", GetParam(query, "net", "tcp")).ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(transport)) transport = "tcp";

        var security = GetParam(query, "security", "tls").ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(security)) security = "tls";

        return new ProxyNode
        {
            Protocol = "trojan",
            RawUri = raw,
            Tag = tag,
            Server = StripIpv6Brackets(uri.Host),
            Port = uri.Port,
            UuidOrPassword = password,
            Security = security,
            Sni = GetParam(query, "sni", GetParam(query, "peer")),
            Fingerprint = GetParam(query, "fp"),
            PublicKey = GetParam(query, "pbk"),
            ShortId = GetParam(query, "sid"),
            Alpn = GetParam(query, "alpn"),
            AllowInsecure = IsTruthy(GetParam(query, "allowInsecure", GetParam(query, "insecure"))),
            TransportType = transport,
            Host = GetParam(query, "host"),
            Path = GetParam(query, "path"),
            ServiceName = GetParam(query, "serviceName")
        };
    }

    private static ProxyNode? ParseShadowsocks(string raw)
    {
        var body = raw["ss://".Length..];
        var tag = string.Empty;

        var hashIdx = body.IndexOf('#');
        if (hashIdx >= 0)
        {
            tag = DecodeFragment(body[hashIdx..], string.Empty);
            body = body[..hashIdx];
        }

        var qIdx = body.IndexOf('?');
        if (qIdx >= 0)
            body = body[..qIdx];

        string method, password, server;
        int port;

        var atIdx = body.LastIndexOf('@');
        if (atIdx >= 0)
        {
            var userPart = body[..atIdx];
            var hostPortPart = body[(atIdx + 1)..];
            if (!TryParseHostPort(hostPortPart, out server, out port)) return null;

            string decodedUser;
            if (userPart.Contains(':'))
                decodedUser = Uri.UnescapeDataString(userPart);
            else if (!TryDecodeBase64(userPart, out decodedUser))
                return null;

            var colonIdx = decodedUser.IndexOf(':');
            if (colonIdx <= 0) return null;

            method = decodedUser[..colonIdx];
            password = decodedUser[(colonIdx + 1)..];
        }
        else
        {
            if (!TryDecodeBase64(body, out var decoded)) return null;
            var innerAt = decoded.LastIndexOf('@');
            if (innerAt <= 0) return null;

            var credPart = decoded[..innerAt];
            var hostPortPart = decoded[(innerAt + 1)..];
            var colonIdx = credPart.IndexOf(':');
            if (colonIdx <= 0) return null;

            method = credPart[..colonIdx];
            password = credPart[(colonIdx + 1)..];
            if (!TryParseHostPort(hostPortPart, out server, out port)) return null;
        }

        if (string.IsNullOrWhiteSpace(tag))
            tag = $"{server}:{port}";

        return new ProxyNode
        {
            Protocol = "shadowsocks",
            RawUri = raw,
            Tag = tag,
            Server = StripIpv6Brackets(server),
            Port = port,
            Method = method,
            UuidOrPassword = password,
            Security = "none",
            TransportType = "tcp"
        };
    }

    private static ProxyNode? ParseHysteria2(string raw)
    {
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri))
            return null;

        var password = Uri.UnescapeDataString(uri.UserInfo);
        if (string.IsNullOrWhiteSpace(password) || string.IsNullOrWhiteSpace(uri.Host))
            return null;

        var port = uri.Port > 0 ? uri.Port : 443;
        var query = ParseQuery(uri.Query);
        var tag = DecodeFragment(uri.Fragment, $"{uri.Host}:{port}");

        int.TryParse(GetParam(query, "upmbps", GetParam(query, "up")), out var upMbps);
        int.TryParse(GetParam(query, "downmbps", GetParam(query, "down")), out var downMbps);
        var mport = GetParam(query, "mport");

        return new ProxyNode
        {
            Protocol = "hysteria2",
            RawUri = raw,
            Tag = tag,
            Server = StripIpv6Brackets(uri.Host),
            Port = port,
            UuidOrPassword = password,
            Security = "tls",
            Sni = GetParam(query, "sni", GetParam(query, "peer")),
            Alpn = GetParam(query, "alpn"),
            AllowInsecure = IsTruthy(GetParam(query, "insecure", GetParam(query, "allowInsecure"))),
            ObfsType = GetParam(query, "obfs"),
            ObfsPassword = GetParam(query, "obfs-password"),
            UpMbps = upMbps > 0 ? upMbps : 0,
            DownMbps = downMbps > 0 ? downMbps : 0,
            ServerPorts = NormalizePortRange(mport)
        };
    }

    private static ProxyNode? ParseVmess(string raw)
    {
        var body = raw["vmess://".Length..].Trim();
        if (string.IsNullOrWhiteSpace(body)) return null;

        // Classic V2RayN Base64 JSON format: vmess://<base64-json>
        if (!body.Contains('@') && TryDecodeBase64(body, out var jsonText) && jsonText.TrimStart().StartsWith('{'))
        {
            try
            {
                using var doc = JsonDocument.Parse(jsonText);
                var root = doc.RootElement;
                var server = GetJsonString(root, "add");
                var uuid = GetJsonString(root, "id");
                var port = GetJsonInt(root, "port");
                if (string.IsNullOrWhiteSpace(server) || string.IsNullOrWhiteSpace(uuid) || port <= 0)
                    return null;

                var ps = GetJsonString(root, "ps").Trim();
                var tlsRaw = GetJsonString(root, "tls").ToLowerInvariant();
                var security = tlsRaw is "tls" or "1" or "true" ? "tls" : "none";
                var net = GetJsonString(root, "net").ToLowerInvariant();
                if (string.IsNullOrWhiteSpace(net)) net = "tcp";
                var scy = GetJsonString(root, "scy");
                if (string.IsNullOrWhiteSpace(scy)) scy = "auto";

                return new ProxyNode
                {
                    Protocol = "vmess",
                    RawUri = raw,
                    Tag = string.IsNullOrWhiteSpace(ps) ? $"{server}:{port}" : ps,
                    Server = StripIpv6Brackets(server),
                    Port = port,
                    UuidOrPassword = uuid,
                    AlterId = GetJsonInt(root, "aid"),
                    Encryption = scy,
                    Security = security,
                    Sni = GetJsonString(root, "sni", GetJsonString(root, "host")),
                    Fingerprint = GetJsonString(root, "fp"),
                    Alpn = GetJsonString(root, "alpn"),
                    TransportType = net,
                    Host = GetJsonString(root, "host"),
                    Path = GetJsonString(root, "path"),
                    ServiceName = GetJsonString(root, "path")
                };
            }
            catch
            {
                return null;
            }
        }

        // Standard URI format: vmess://uuid@host:port?type=ws&security=tls...#tag
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri))
            return null;

        var id = Uri.UnescapeDataString(uri.UserInfo);
        if (string.IsNullOrWhiteSpace(id) || string.IsNullOrWhiteSpace(uri.Host) || uri.Port <= 0)
            return null;

        var query = ParseQuery(uri.Query);
        var tag = DecodeFragment(uri.Fragment, $"{uri.Host}:{uri.Port}");
        var transport = GetParam(query, "type", GetParam(query, "net", "tcp")).ToLowerInvariant();
        var sec = GetParam(query, "security", GetParam(query, "tls", "none")).ToLowerInvariant();
        if (sec is "1" or "true") sec = "tls";

        return new ProxyNode
        {
            Protocol = "vmess",
            RawUri = raw,
            Tag = tag,
            Server = StripIpv6Brackets(uri.Host),
            Port = uri.Port,
            UuidOrPassword = id,
            Encryption = GetParam(query, "encryption", GetParam(query, "scy", "auto")),
            Security = sec,
            Sni = GetParam(query, "sni", GetParam(query, "peer")),
            Fingerprint = GetParam(query, "fp"),
            Alpn = GetParam(query, "alpn"),
            AllowInsecure = IsTruthy(GetParam(query, "allowInsecure", GetParam(query, "insecure"))),
            TransportType = transport,
            Host = GetParam(query, "host"),
            Path = GetParam(query, "path"),
            ServiceName = GetParam(query, "serviceName")
        };
    }

    private static ProxyNode? ParseTuic(string raw)
    {
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri))
            return null;

        if (string.IsNullOrWhiteSpace(uri.Host)) return null;
        var port = uri.Port > 0 ? uri.Port : 443;
        var userInfo = Uri.UnescapeDataString(uri.UserInfo);
        var colonIdx = userInfo.IndexOf(':');
        if (colonIdx <= 0) return null;

        var uuid = userInfo[..colonIdx];
        var password = userInfo[(colonIdx + 1)..];
        var query = ParseQuery(uri.Query);
        var tag = DecodeFragment(uri.Fragment, $"{uri.Host}:{port}");

        return new ProxyNode
        {
            Protocol = "tuic",
            RawUri = raw,
            Tag = tag,
            Server = StripIpv6Brackets(uri.Host),
            Port = port,
            Username = uuid,
            UuidOrPassword = password,
            Security = "tls",
            Sni = GetParam(query, "sni", GetParam(query, "peer")),
            Alpn = GetParam(query, "alpn", "h3"),
            AllowInsecure = IsTruthy(GetParam(query, "allow_insecure", GetParam(query, "insecure", GetParam(query, "allowInsecure")))),
            CongestionControl = GetParam(query, "congestion_control", "bbr")
        };
    }

    private static ProxyNode? ParseSocks(string raw)
    {
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri))
            return null;

        if (string.IsNullOrWhiteSpace(uri.Host) || uri.Port <= 0)
            return null;

        var tag = DecodeFragment(uri.Fragment, $"{uri.Host}:{uri.Port}");
        var username = string.Empty;
        var password = string.Empty;

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            var ui = Uri.UnescapeDataString(uri.UserInfo);
            if (!ui.Contains(':') && TryDecodeBase64(ui, out var decodedUi) && decodedUi.Contains(':'))
                ui = decodedUi;
            var idx = ui.IndexOf(':');
            if (idx > 0)
            {
                username = ui[..idx];
                password = ui[(idx + 1)..];
            }
            else
            {
                username = ui;
            }
        }

        return new ProxyNode
        {
            Protocol = "socks",
            RawUri = raw,
            Tag = tag,
            Server = StripIpv6Brackets(uri.Host),
            Port = uri.Port,
            Username = username,
            UuidOrPassword = password,
            Security = "none",
            TransportType = "tcp"
        };
    }

    private static ProxyNode? ParseHysteria1(string raw)
    {
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri))
            return null;
        if (string.IsNullOrWhiteSpace(uri.Host)) return null;

        var port = uri.Port > 0 ? uri.Port : 443;
        var query = ParseQuery(uri.Query);
        var tag = DecodeFragment(uri.Fragment, $"{uri.Host}:{port}");
        int.TryParse(GetParam(query, "upmbps", GetParam(query, "up")), out var upMbps);
        int.TryParse(GetParam(query, "downmbps", GetParam(query, "down")), out var downMbps);

        return new ProxyNode
        {
            Protocol = "hysteria",
            RawUri = raw,
            Tag = tag,
            Server = StripIpv6Brackets(uri.Host),
            Port = port,
            UuidOrPassword = GetParam(query, "auth", Uri.UnescapeDataString(uri.UserInfo)),
            Security = "tls",
            Sni = GetParam(query, "peer", GetParam(query, "sni")),
            Alpn = GetParam(query, "alpn", "h3"),
            AllowInsecure = IsTruthy(GetParam(query, "insecure", GetParam(query, "allowInsecure"))),
            ObfsPassword = GetParam(query, "obfsParam", GetParam(query, "obfs")),
            UpMbps = upMbps > 0 ? upMbps : 50,
            DownMbps = downMbps > 0 ? downMbps : 100
        };
    }

    private static ProxyNode? ParseAnyTls(string raw)
    {
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri))
            return null;
        var password = Uri.UnescapeDataString(uri.UserInfo);
        if (string.IsNullOrWhiteSpace(password) || string.IsNullOrWhiteSpace(uri.Host))
            return null;

        var port = uri.Port > 0 ? uri.Port : 443;
        var query = ParseQuery(uri.Query);
        var tag = DecodeFragment(uri.Fragment, $"{uri.Host}:{port}");

        return new ProxyNode
        {
            Protocol = "anytls",
            RawUri = raw,
            Tag = tag,
            Server = StripIpv6Brackets(uri.Host),
            Port = port,
            UuidOrPassword = password,
            Security = "tls",
            Sni = GetParam(query, "sni", GetParam(query, "peer")),
            Fingerprint = GetParam(query, "fp"),
            Alpn = GetParam(query, "alpn"),
            AllowInsecure = IsTruthy(GetParam(query, "insecure", GetParam(query, "allowInsecure")))
        };
    }

    private static ProxyNode? ParseWireGuard(string raw)
    {
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri))
            return null;
        var privKey = Uri.UnescapeDataString(uri.UserInfo);
        if (string.IsNullOrWhiteSpace(privKey) || string.IsNullOrWhiteSpace(uri.Host))
            return null;

        var port = uri.Port > 0 ? uri.Port : 51820;
        var query = ParseQuery(uri.Query);
        var tag = DecodeFragment(uri.Fragment, $"{uri.Host}:{port}");
        int.TryParse(GetParam(query, "mtu"), out var mtu);

        return new ProxyNode
        {
            Protocol = "wireguard",
            RawUri = raw,
            Tag = tag,
            Server = StripIpv6Brackets(uri.Host),
            Port = port,
            UuidOrPassword = privKey,
            PublicKey = GetParam(query, "publickey", GetParam(query, "pbk")),
            WireGuardPresharedKey = GetParam(query, "presharedkey", GetParam(query, "psk")),
            WireGuardLocalAddress = GetParam(query, "address", "10.0.0.2/32"),
            WireGuardReserved = GetParam(query, "reserved"),
            Mtu = mtu > 0 ? mtu : 1420
        };
    }

    private static ProxyNode? ParseSsh(string raw)
    {
        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri))
            return null;
        if (string.IsNullOrWhiteSpace(uri.Host)) return null;

        var port = uri.Port > 0 ? uri.Port : 22;
        var tag = DecodeFragment(uri.Fragment, $"{uri.Host}:{port}");
        var ui = Uri.UnescapeDataString(uri.UserInfo);
        var colon = ui.IndexOf(':');
        var user = colon > 0 ? ui[..colon] : ui;
        var pass = colon > 0 ? ui[(colon + 1)..] : string.Empty;

        return new ProxyNode
        {
            Protocol = "ssh",
            RawUri = raw,
            Tag = tag,
            Server = StripIpv6Brackets(uri.Host),
            Port = port,
            Username = string.IsNullOrWhiteSpace(user) ? "root" : user,
            UuidOrPassword = pass
        };
    }

    private static ProxyNode? ParseHttpProxy(string raw)
    {
        var isTls = raw.StartsWith("https-proxy://", StringComparison.OrdinalIgnoreCase);
        var normalized = isTls ? "https://" + raw["https-proxy://".Length..] : "http://" + raw["http-proxy://".Length..];
        if (!Uri.TryCreate(normalized, UriKind.Absolute, out var uri))
            return null;
        if (string.IsNullOrWhiteSpace(uri.Host) || uri.Port <= 0)
            return null;

        var tag = DecodeFragment(uri.Fragment, $"{uri.Host}:{uri.Port}");
        var ui = Uri.UnescapeDataString(uri.UserInfo);
        var colon = ui.IndexOf(':');
        var user = colon > 0 ? ui[..colon] : ui;
        var pass = colon > 0 ? ui[(colon + 1)..] : string.Empty;

        return new ProxyNode
        {
            Protocol = "http",
            RawUri = raw,
            Tag = tag,
            Server = StripIpv6Brackets(uri.Host),
            Port = uri.Port,
            Username = user,
            UuidOrPassword = pass,
            Security = isTls ? "tls" : "none",
            Sni = isTls ? StripIpv6Brackets(uri.Host) : string.Empty
        };
    }

    private static string NormalizePortRange(string mport)
    {
        if (string.IsNullOrWhiteSpace(mport)) return string.Empty;
        // Convert "20000-30000,40000-45000" -> "20000:30000,40000:45000" for sing-box server_ports
        return mport.Trim().Replace('-', ':');
    }

    private static string GetJsonString(JsonElement el, string prop, string fallback = "")
    {
        if (!el.TryGetProperty(prop, out var val)) return fallback;
        return val.ValueKind switch
        {
            JsonValueKind.String => val.GetString() ?? fallback,
            JsonValueKind.Number => val.GetRawText(),
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
            _ => fallback
        };
    }

    private static int GetJsonInt(JsonElement el, string prop)
    {
        if (!el.TryGetProperty(prop, out var val)) return 0;
        if (val.ValueKind == JsonValueKind.Number && val.TryGetInt32(out var n)) return n;
        if (val.ValueKind == JsonValueKind.String && int.TryParse(val.GetString(), out var s)) return s;
        return 0;
    }

    public static bool TryDecodeBase64(string input, out string decoded)
    {
        decoded = string.Empty;
        if (string.IsNullOrWhiteSpace(input))
            return false;

        var normalized = new string(input.Where(c => !char.IsWhiteSpace(c)).ToArray())
            .Replace('-', '+')
            .Replace('_', '/');

        var mod = normalized.Length % 4;
        if (mod == 2) normalized += "==";
        else if (mod == 3) normalized += "=";
        else if (mod == 1) return false;

        try
        {
            var bytes = Convert.FromBase64String(normalized);
            decoded = Encoding.UTF8.GetString(bytes);
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static string StripEmojis(string input)
    {
        if (string.IsNullOrEmpty(input))
            return string.Empty;

        var sb = new StringBuilder(input.Length);
        var lastWasSpace = true;

        foreach (var rune in input.EnumerateRunes())
        {
            var v = rune.Value;
            if ((v >= 0x1F000 && v <= 0x1FFFF) ||
                (v >= 0xFE00 && v <= 0xFE0F) ||
                v == 0x200D ||
                v == 0x20E3 ||
                (v >= 0x2600 && v <= 0x27BF))
            {
                continue;
            }

            if (Rune.IsWhiteSpace(rune))
            {
                if (!lastWasSpace)
                {
                    sb.Append(' ');
                    lastWasSpace = true;
                }
            }
            else
            {
                sb.Append(rune);
                lastWasSpace = false;
            }
        }

        return sb.ToString().Trim();
    }

    private static bool TryParseHostPort(string hostPort, out string host, out int port)
    {
        host = string.Empty;
        port = 0;
        if (string.IsNullOrWhiteSpace(hostPort)) return false;

        if (hostPort.StartsWith('['))
        {
            var closeIdx = hostPort.IndexOf(']');
            if (closeIdx <= 1 || closeIdx + 2 >= hostPort.Length || hostPort[closeIdx + 1] != ':') return false;
            host = hostPort[1..closeIdx];
            return int.TryParse(hostPort[(closeIdx + 2)..], out port) && port > 0;
        }

        var colonIdx = hostPort.LastIndexOf(':');
        if (colonIdx <= 0 || colonIdx + 1 >= hostPort.Length) return false;
        host = hostPort[..colonIdx];
        return int.TryParse(hostPort[(colonIdx + 1)..], out port) && port > 0;
    }

    private static Dictionary<string, string> ParseQuery(string query)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(query)) return result;

        var q = query.StartsWith('?') ? query[1..] : query;
        foreach (var pair in q.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var idx = pair.IndexOf('=');
            if (idx <= 0) continue;
            var key = Uri.UnescapeDataString(pair[..idx].Replace('+', ' '));
            var val = Uri.UnescapeDataString(pair[(idx + 1)..].Replace('+', ' '));
            result[key] = val;
        }
        return result;
    }

    private static string GetParam(Dictionary<string, string> query, string key, string fallback = "")
        => query.TryGetValue(key, out var val) && !string.IsNullOrWhiteSpace(val) ? val : fallback;

    private static string DecodeFragment(string fragment, string fallback)
    {
        if (string.IsNullOrWhiteSpace(fragment)) return fallback;
        var f = fragment.StartsWith('#') ? fragment[1..] : fragment;
        try
        {
            var unescaped = Uri.UnescapeDataString(f).Trim();
            return string.IsNullOrWhiteSpace(unescaped) ? fallback : unescaped;
        }
        catch
        {
            var cleaned = f.Trim();
            return string.IsNullOrWhiteSpace(cleaned) ? fallback : cleaned;
        }
    }

    private static string StripIpv6Brackets(string host)
        => host.StartsWith('[') && host.EndsWith(']') ? host[1..^1] : host;

    private static bool IsTruthy(string value)
        => value == "1" || value.Equals("true", StringComparison.OrdinalIgnoreCase);
}
