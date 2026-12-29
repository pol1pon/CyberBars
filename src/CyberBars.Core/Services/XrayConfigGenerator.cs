using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization.Metadata;
using CyberBars.Core.Models;

namespace CyberBars.Core.Services;

public static class XrayConfigGenerator
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        TypeInfoResolver = new DefaultJsonTypeInfoResolver()
    };

    public static string GenerateJson(ProxyNode node, int localSocksPort = 10808)
    {
        var vlessSettings = new JsonObject
        {
            ["address"] = node.Server,
            ["port"] = node.Port,
            ["id"] = node.UuidOrPassword,
            ["encryption"] = string.IsNullOrWhiteSpace(node.Encryption) ? "none" : node.Encryption
        };
        if (!string.IsNullOrWhiteSpace(node.Flow))
            vlessSettings["flow"] = node.Flow;

        var xhttpSettings = new JsonObject
        {
            ["path"] = string.IsNullOrWhiteSpace(node.Path) ? "/" : node.Path
        };
        if (!string.IsNullOrWhiteSpace(node.Host))
            xhttpSettings["host"] = node.Host;
        if (!string.IsNullOrWhiteSpace(node.XhttpMode))
            xhttpSettings["mode"] = node.XhttpMode;

        if (!string.IsNullOrWhiteSpace(node.XhttpExtraJson))
        {
            try
            {
                var parsedExtra = JsonNode.Parse(node.XhttpExtraJson);
                if (parsedExtra != null)
                    xhttpSettings["extra"] = parsedExtra;
            }
            catch { }
        }

        var streamSettings = new JsonObject
        {
            ["network"] = "xhttp",
            ["xhttpSettings"] = xhttpSettings
        };

        var sec = node.Security.ToLowerInvariant();
        if (sec == "reality")
        {
            streamSettings["security"] = "reality";
            var reality = new JsonObject
            {
                ["serverName"] = node.Sni,
                ["fingerprint"] = string.IsNullOrWhiteSpace(node.Fingerprint) ? "chrome" : node.Fingerprint,
                ["publicKey"] = node.PublicKey
            };
            if (!string.IsNullOrWhiteSpace(node.ShortId))
                reality["shortId"] = node.ShortId;
            if (!string.IsNullOrWhiteSpace(node.SpiderX))
                reality["spiderX"] = node.SpiderX;

            streamSettings["realitySettings"] = reality;
        }
        else if (sec == "tls")
        {
            streamSettings["security"] = "tls";
            var tls = new JsonObject();
            if (!string.IsNullOrWhiteSpace(node.Sni))
                tls["serverName"] = node.Sni;
            if (!string.IsNullOrWhiteSpace(node.Fingerprint))
                tls["fingerprint"] = node.Fingerprint;
            if (node.AllowInsecure)
                tls["allowInsecure"] = true;
            if (!string.IsNullOrWhiteSpace(node.Alpn))
            {
                var alpnArr = new JsonArray();
                foreach (var a in node.Alpn.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    alpnArr.Add(a);
                if (alpnArr.Count > 0)
                    tls["alpn"] = alpnArr;
            }
            streamSettings["tlsSettings"] = tls;
        }

        var root = new JsonObject
        {
            ["log"] = new JsonObject { ["loglevel"] = "warning" },
            ["inbounds"] = new JsonArray
            {
                new JsonObject
                {
                    ["tag"] = "socks-in",
                    ["listen"] = "127.0.0.1",
                    ["port"] = localSocksPort,
                    ["protocol"] = "socks",
                    ["settings"] = new JsonObject
                    {
                        ["auth"] = "noauth",
                        ["udp"] = true
                    }
                }
            },
            ["outbounds"] = new JsonArray
            {
                new JsonObject
                {
                    ["tag"] = "proxy",
                    ["protocol"] = "vless",
                    ["settings"] = vlessSettings,
                    ["streamSettings"] = streamSettings
                }
            }
        };

        return root.ToJsonString(JsonOptions);
    }
}
