using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using CyberBars.Core.Models;

namespace CyberBars.Core.Services;

public sealed record PingResult(bool Success, long Ms, string Method);

public static class PingService
{
    private static readonly string[] ProbeUrls =
    [
        "http://cp.cloudflare.com/generate_204",
        "http://www.gstatic.com/generate_204"
    ];

    public static async Task<PingResult> TestConnectedTunnelPingAsync(int proxyPort, CancellationToken ct = default)
    {
        using var handler = new HttpClientHandler
        {
            Proxy = new WebProxy($"http://127.0.0.1:{proxyPort}"),
            UseProxy = true
        };
        using var client = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(5)
        };

        foreach (var url in ProbeUrls)
        {
            try
            {
                var sw = Stopwatch.StartNew();
                using var resp = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
                sw.Stop();
                if (resp.IsSuccessStatusCode || resp.StatusCode == HttpStatusCode.NoContent)
                    return new PingResult(true, sw.ElapsedMilliseconds, "VPN");
            }
            catch { }
        }

        return new PingResult(false, -1, "VPN");
    }

    public static async Task<PingResult> TestDirectPingAsync(ProxyNode node, CancellationToken ct = default)
    {
        try
        {
            using var tcp = new TcpClient();
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(3));

            var sw = Stopwatch.StartNew();
            await tcp.ConnectAsync(node.Server, node.Port, timeoutCts.Token).ConfigureAwait(false);
            sw.Stop();
            return new PingResult(true, sw.ElapsedMilliseconds, "TCP");
        }
        catch { }

        try
        {
            using var ping = new Ping();
            var reply = await ping.SendPingAsync(node.Server, 3000).ConfigureAwait(false);
            if (reply.Status == IPStatus.Success)
                return new PingResult(true, reply.RoundtripTime, "ICMP");
        }
        catch { }

        return new PingResult(false, -1, "TCP/ICMP");
    }
}
