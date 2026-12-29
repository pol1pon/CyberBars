using System.Diagnostics;
using CyberBars.Core.Models;
using CyberBars.Core.Platform;
using CyberBars.Core.Platform.MacOs;
using CyberBars.Core.Platform.Windows;
using CyberBars.Core.Services;
using Xunit;

namespace CyberBars.Tests;

public sealed class CoreTests
{
    [Fact]
    public void PlatformBinaryNames_MatchOs()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"cb_test_{Guid.NewGuid():N}");
        try
        {
            var win = new WindowsPathProvider(tempDir);
            var mac = new MacOsPathProvider(tempDir);

            Assert.Equal("sing-box.exe", win.SingBoxBinaryName);
            Assert.Equal("xray.exe", win.XrayBinaryName);
            Assert.Equal("sing-box", mac.SingBoxBinaryName);
            Assert.Equal("xray", mac.XrayBinaryName);
            Assert.DoesNotContain(".exe", mac.SingBoxBinaryName, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(".exe", mac.XrayBinaryName, StringComparison.OrdinalIgnoreCase);
            Assert.Null(win.LocateBinary("nonexistent-binary.exe"));
            Assert.Null(mac.LocateBinary("nonexistent-binary"));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void PathProviders_ConfigLogDataPaths_AndMacOsNeverWritesInsideAppBundle()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"cb_paths_{Guid.NewGuid():N}");
        try
        {
            var win = new WindowsPathProvider(tempDir);
            Assert.Equal(Path.Combine(tempDir, "config.json"), win.ConfigPath);
            Assert.Equal(Path.Combine(tempDir, "logs"), win.LogsDirectory);
            Assert.Equal(Path.Combine(tempDir, "sing-box-active.json"), win.SingBoxConfigPath);
            Assert.Equal(Path.Combine(tempDir, "xray-active.json"), win.XrayConfigPath);

            var macTemp = Path.Combine(tempDir, "mac_data");
            var mac = new MacOsPathProvider(macTemp);
            Assert.Equal(Path.Combine(macTemp, "config.json"), mac.ConfigPath);
            Assert.Equal(Path.Combine(macTemp, "logs"), mac.LogsDirectory);
            Assert.Equal(Path.Combine(macTemp, "sing-box-active.json"), mac.SingBoxConfigPath);
            Assert.Equal(Path.Combine(macTemp, "xray-active.json"), mac.XrayConfigPath);
            Assert.DoesNotContain(".app" + Path.DirectorySeparatorChar + "Contents", mac.DataDirectory, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(".app" + Path.DirectorySeparatorChar + "Contents", mac.LogsDirectory, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void ConfigStore_RoundTrip_AndMissingFileFallback()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"cb_cfg_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var store = new ConfigStore(Path.Combine(tempDir, "config.json"));
            var empty = store.Load();
            Assert.Empty(empty.Apps);
            Assert.True(empty.MinimizeToTray);

            var cfg = new AppConfig
            {
                SubscriptionUrl = "https://example.com/sub/abc",
                AutoPingOnConnect = false,
                Apps = [new AppEntry { Name = "Test", ExePath = "/Applications/Test.app", MatchMode = AppMatchMode.Folder }]
            };
            store.Save(cfg);

            var loaded = store.Load();
            Assert.Equal("https://example.com/sub/abc", loaded.SubscriptionUrl);
            Assert.False(loaded.AutoPingOnConnect);
            Assert.Single(loaded.Apps);
            Assert.Equal("Test", loaded.Apps[0].Name);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void ConfigStore_CorruptJson_ReturnsDefaultConfig()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"cb_corrupt_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var cfgPath = Path.Combine(tempDir, "config.json");
            File.WriteAllText(cfgPath, "{ this is not valid json !!!");

            var store = new ConfigStore(cfgPath);
            var loaded = store.Load();

            Assert.NotNull(loaded);
            Assert.Empty(loaded.Apps);
            Assert.True(loaded.MinimizeToTray);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public async Task MissingBinary_StartAsync_ReturnsFalseAndSetsErrorState()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"cb_nobin_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var fakePlatform = new FakeMissingBinaryPlatform(tempDir);
            using var runner = new SingBoxRunner(fakePlatform);
            var logs = new List<string>();
            runner.LogReceived += logs.Add;

            var node = ProxyUriParser.Parse("hysteria2://pass123@5.6.7.8:443?sni=example.com#NL")!;
            var started = await runner.StartAsync(node, Array.Empty<AppEntry>());

            Assert.False(started);
            Assert.Equal(VpnState.Error, runner.State);
            Assert.Contains(logs, l => l.Contains("sing-box.exe", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void ProcessSupervisor_TrackAndTerminate_ExitsCleanly()
    {
        if (!OperatingSystem.IsWindows())
            return;

        using var supervisor = new WindowsProcessSupervisor();
        var proc = Process.Start(new ProcessStartInfo
        {
            FileName = "cmd.exe",
            Arguments = "/c ping -n 30 127.0.0.1 >nul",
            UseShellExecute = false,
            CreateNoWindow = true
        });
        Assert.NotNull(proc);

        var pid = proc!.Id;
        supervisor.TrackProcess(proc);
        var active = supervisor.GetActiveProcesses();
        Assert.Contains(active, p => p.Pid == pid);

        supervisor.TerminateAll();
        Assert.Empty(supervisor.GetActiveProcesses());

        var exited = false;
        try
        {
            using var check = Process.GetProcessById(pid);
            exited = check.WaitForExit(5000);
        }
        catch (ArgumentException)
        {
            exited = true;
        }
        Assert.True(exited);
    }

    [Fact]
    public void ProxyUriParser_ParsesVlessTrojanSsAndHysteria2_AndPreservesEmojis()
    {
        var vless = ProxyUriParser.Parse(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?type=xhttp&security=reality&pbk=KEY&fp=chrome&sni=example.com&sid=abcd&mode=packet-up&path=%2Ftest#🇩🇪Germany-VLESS🦐");
        Assert.NotNull(vless);
        Assert.Equal("vless", vless!.Protocol);
        Assert.True(vless.RequiresXrayCore);
        Assert.Equal("packet-up", vless.XhttpMode);
        Assert.Equal("🇩🇪Germany-VLESS🦐", vless.Tag);

        var trojan = ProxyUriParser.Parse("trojan://secretpass@9.9.9.9:443?sni=example.org#US-Trojan");
        Assert.NotNull(trojan);
        Assert.Equal("trojan", trojan!.Protocol);
        Assert.False(trojan.RequiresXrayCore);
        Assert.Equal("US-Trojan", trojan.Tag);

        var ss = ProxyUriParser.Parse("ss://YWVzLTI1Ni1nY206c2VjcmV0@10.0.0.1:8388#FI-SS");
        Assert.NotNull(ss);
        Assert.Equal("shadowsocks", ss!.Protocol);
        Assert.Equal(8388, ss.Port);
        Assert.Equal("FI-SS", ss.Tag);

        var hy2 = ProxyUriParser.Parse(
            "hysteria2://pass123@5.6.7.8:443?sni=example.com&obfs=salamander&obfs-password=opass#NL-Hy2");
        Assert.NotNull(hy2);
        Assert.Equal("hysteria2", hy2!.Protocol);
        Assert.False(hy2.RequiresXrayCore);
        Assert.Equal("salamander", hy2.ObfsType);
    }

    [Fact]
    public void SingBoxAndXrayConfigGenerators_ProduceExpectedOutput()
    {
        var hy2 = ProxyUriParser.Parse("hysteria2://pass123@5.6.7.8:443?sni=example.com#NL")!;
        var apps = new List<AppEntry>
        {
            new() { Name = "Safari", ExePath = "/Applications/Safari.app", MatchMode = AppMatchMode.Folder }
        };

        var winJson = SingBoxConfigGenerator.GenerateJson(hy2, apps, SingBoxSchemaVersion.Modern112Plus, isMacOs: false);
        var macJson = SingBoxConfigGenerator.GenerateJson(hy2, apps, SingBoxSchemaVersion.Modern112Plus, isMacOs: true);

        Assert.Contains("\"interface_name\"", winJson);
        Assert.DoesNotContain("\"interface_name\"", macJson);
        Assert.Contains("process_path_regex", macJson);

        var vlessXhttp = ProxyUriParser.Parse(
            "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?type=xhttp&security=reality&pbk=PUBKEY&fp=chrome&sni=example.com&sid=abcd&path=%2Fxhttp#XrayNode")!;
        var xrayJson = XrayConfigGenerator.GenerateJson(vlessXhttp, 10808);
        Assert.Contains("\"network\": \"xhttp\"", xrayJson);
        Assert.Contains("\"security\": \"reality\"", xrayJson);
        Assert.Contains("\"publicKey\": \"PUBKEY\"", xrayJson);
        Assert.Contains("\"port\": 10808", xrayJson);
    }

    [Fact]
    public void MacOsShellLauncher_HandlesAppBundleTrailingSlash_AndFolderRegex()
    {
        var launcher = new MacOsShellLauncher();
        Assert.False(launcher.IsSharedFolder("/Applications/Foo.app"));
        Assert.False(launcher.IsSharedFolder("/Applications/Foo.app/"));

        var entry = new AppEntry { Name = "Foo", ExePath = "/Applications/Foo.app/", MatchMode = AppMatchMode.Folder };
        Assert.Equal(@"(?i)^/Applications/Foo\.app/", entry.GetFolderRegex());
    }

    [Fact]
    public void SingBoxConfigGenerator_DnsLocalUsesDirectUdp_AndLogOmitsDisableColor()
    {
        var hy2 = ProxyUriParser.Parse("hysteria2://pass123@5.6.7.8:443?sni=example.com#NL")!;
        var json = SingBoxConfigGenerator.GenerateJson(hy2, Array.Empty<AppEntry>(), SingBoxSchemaVersion.Modern112Plus, isMacOs: true);

        Assert.DoesNotContain("disable_color", json, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("\"tag\": \"dns-local\"", json);
        Assert.Contains("\"type\": \"udp\"", json);
        Assert.Contains("\"server\": \"8.8.8.8\"", json);
        Assert.Contains("198.18.42.1/30", json);
        Assert.Contains("100.64.0.0/10", json);
        Assert.Contains("47809", json);
        Assert.Contains("wireguard.exe", json);
    }

    [Fact]
    public void SubscriptionService_ParsesAllFormats_VmessTuicSocksSingBoxJsonSip008ClashYaml()
    {
        // 1. VMess Base64 JSON + TUIC + SOCKS5 + Hysteria2 mport
        var vmessJson = """{"v":"2","ps":"JP-VMess","add":"1.1.1.2","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","net":"ws","host":"cdn.example.com","path":"/ws","tls":"tls"}""";
        var vmessUri = "vmess://" + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(vmessJson));
        var multiUriBody = string.Join("\n", [
            vmessUri,
            "tuic://11111111-2222-3333-4444-555555555555:secret@2.2.2.2:443?sni=tuic.example.com&alpn=h3&congestion_control=bbr#SG-TUIC",
            "socks5://user:pass@3.3.3.3:1080#Direct-SOCKS",
            "hysteria2://pw@4.4.4.4:443?mport=20000-30000&sni=hy.example.com#Hy2-Hop"
        ]);
        var uriNodes = SubscriptionService.ParseSubscriptionBody(multiUriBody);
        Assert.Equal(4, uriNodes.Count);
        Assert.Equal("vmess", uriNodes[0].Protocol);
        Assert.Equal("tuic", uriNodes[1].Protocol);
        Assert.Equal("socks", uriNodes[2].Protocol);
        Assert.Equal("20000:30000", uriNodes[3].ServerPorts);

        var hy2Cfg = SingBoxConfigGenerator.GenerateJson(uriNodes[3], Array.Empty<AppEntry>(), SingBoxSchemaVersion.Modern112Plus);
        Assert.Contains("\"server_ports\"", hy2Cfg);
        Assert.Contains("20000:30000", hy2Cfg);

        // 2. sing-box JSON subscription
        var sbSub = """
        {
          "outbounds": [
            { "type": "vless", "tag": "DE-SingBox", "server": "5.5.5.5", "server_port": 443, "uuid": "abc" },
            { "type": "direct", "tag": "direct" },
            { "type": "selector", "tag": "select", "outbounds": ["DE-SingBox"] }
          ]
        }
        """;
        var sbNodes = SubscriptionService.ParseSubscriptionBody(sbSub);
        Assert.Single(sbNodes);
        Assert.Equal("DE-SingBox", sbNodes[0].Tag);
        Assert.NotEmpty(sbNodes[0].RawOutboundJson);

        // 3. SIP008 JSON subscription
        var sip008 = """{"version":1,"servers":[{"remarks":"FR-SIP008","server":"6.6.6.6","server_port":8388,"method":"aes-256-gcm","password":"pw"}]}""";
        var sipNodes = SubscriptionService.ParseSubscriptionBody(sip008);
        Assert.Single(sipNodes);
        Assert.Equal("FR-SIP008", sipNodes[0].Tag);

        // 4. Clash / Mihomo YAML subscription
        var clashYaml = """
        proxies:
          - name: "NL-Clash-VLESS"
            type: vless
            server: 7.7.7.7
            port: 443
            uuid: 11111111-2222-3333-4444-555555555555
            tls: true
            servername: example.com
            network: ws
          - { name: "US-Clash-Trojan", type: trojan, server: 8.8.8.8, port: 443, password: "pw", sni: "t.example.com" }
        """;
        var clashNodes = SubscriptionService.ParseSubscriptionBody(clashYaml);
        Assert.Equal(2, clashNodes.Count);
        Assert.Equal("NL-Clash-VLESS", clashNodes[0].Tag);
        Assert.Equal("US-Clash-Trojan", clashNodes[1].Tag);
    }

    [Fact]
    public void AllModernProtocols_ParseAndGenerateValidSingBoxConfig()
    {
        var anytls = ProxyUriParser.Parse("anytls://pw123@1.2.3.4:443?sni=a.example.com&fp=chrome#DE-AnyTLS")!;
        var hy1 = ProxyUriParser.Parse("hysteria://1.2.3.4:443?auth=pw&peer=h.example.com&upmbps=50&downmbps=100#NL-Hy1")!;
        var wg = ProxyUriParser.Parse("wireguard://PRIVKEY@1.2.3.4:51820?publickey=PUBKEY&address=10.0.0.2/32&mtu=1420&reserved=1,2,3#FI-WG")!;
        var ssh = ProxyUriParser.Parse("ssh://root:secret@1.2.3.4:22#US-SSH")!;
        var http = ProxyUriParser.Parse("https-proxy://u:p@1.2.3.4:8443#UK-HTTP")!;

        Assert.Contains("\"type\": \"anytls\"", SingBoxConfigGenerator.GenerateJson(anytls, [], SingBoxSchemaVersion.Modern112Plus));
        Assert.Contains("\"type\": \"hysteria\"", SingBoxConfigGenerator.GenerateJson(hy1, [], SingBoxSchemaVersion.Modern112Plus));
        var wgJson = SingBoxConfigGenerator.GenerateJson(wg, [], SingBoxSchemaVersion.Modern112Plus);
        Assert.Contains("\"endpoints\"", wgJson);
        Assert.Contains("\"type\": \"wireguard\"", wgJson);
        Assert.Contains("\"type\": \"ssh\"", SingBoxConfigGenerator.GenerateJson(ssh, [], SingBoxSchemaVersion.Modern112Plus));
        Assert.Contains("\"type\": \"http\"", SingBoxConfigGenerator.GenerateJson(http, [], SingBoxSchemaVersion.Modern112Plus));
    }

    [Fact]
    public void MacOsAndWindows_PlatformMetadata_IsDistinct()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"cb_plat_{Guid.NewGuid():N}");
        try
        {
            var win = new WindowsPlatformService(tempDir);
            var mac = new MacOsPlatformService(tempDir);

            Assert.Contains("Job Object", win.Supervisor.MechanismName);
            Assert.DoesNotContain("Win32", mac.Supervisor.MechanismName);
            Assert.Equal("Ctrl", win.ShortcutModifier);
            Assert.Equal("Cmd", mac.ShortcutModifier);

            win.Supervisor.Dispose();
            mac.Supervisor.Dispose();
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true);
        }
    }

    [Fact]
    public void AppMatchModeDetector_SelectsOptimalModeAutomatically()
    {
        var winShell = new WindowsShellLauncher();
        var macShell = new MacOsShellLauncher();

        Assert.Equal(AppMatchMode.Folder, AppMatchModeDetector.Detect("/Applications/Safari.app", macShell));
        Assert.Equal(AppMatchMode.Name, AppMatchModeDetector.Detect(@"C:\Users\User\AppData\Local\Discord\app-1.0.9163\Discord.exe", winShell));
        Assert.Equal(AppMatchMode.Name, AppMatchModeDetector.Detect(@"C:\Program Files\WindowsApps\Vendor.App_1.2.3\app.exe", winShell));
        Assert.Equal(AppMatchMode.Path, AppMatchModeDetector.Detect(@"C:\Windows\System32\curl.exe", winShell));
        Assert.Equal(AppMatchMode.Path, AppMatchModeDetector.Detect("/usr/local/bin/mytool", macShell));
        Assert.Equal(AppMatchMode.Folder, AppMatchModeDetector.Detect(@"C:\Program Files\Google\Chrome\Application\chrome.exe", winShell));
    }

    [Fact]
    public void SingBoxConfigGenerator_SupportsPerAppMultiServerRoutingSimultaneously()
    {
        var defaultNode = ProxyUriParser.Parse("hysteria2://pass1@1.1.1.1:443?sni=nl.example.com#NL-Default")!;
        var deNode = ProxyUriParser.Parse("trojan://pass2@2.2.2.2:443?sni=de.example.com#DE-Server")!;
        var wgNode = ProxyUriParser.Parse("wireguard://PRIVKEY@3.3.3.3:51820?publickey=PUBKEY&address=10.0.0.2/32#US-WG")!;
        var allNodes = new List<ProxyNode> { defaultNode, deNode, wgNode };

        var apps = new List<AppEntry>
        {
            new() { Name = "Chrome", ExePath = @"C:\Program Files\Google\Chrome\Application\chrome.exe", MatchMode = AppMatchMode.Folder, ServerTag = string.Empty },
            new() { Name = "Antigravity", ExePath = @"C:\Apps\Antigravity\Antigravity.exe", MatchMode = AppMatchMode.Folder, ServerTag = "DE-Server" },
            new() { Name = "Firefox", ExePath = @"C:\Program Files\Mozilla Firefox\firefox.exe", MatchMode = AppMatchMode.Folder, ServerTag = "US-WG" }
        };

        var json = SingBoxConfigGenerator.GenerateJson(
            defaultNode, apps, SingBoxSchemaVersion.Modern112Plus, blockOnly: false, allNodes: allNodes, xraySocksPortsByKey: null);

        Assert.Contains("\"tag\": \"proxy\"", json);
        Assert.Contains("\"tag\": \"proxy-1\"", json);
        Assert.Contains("\"tag\": \"proxy-2\"", json);
        Assert.Contains("\"endpoints\"", json);
        Assert.Contains("\"tag\": \"dns-remote\"", json);
        Assert.Contains("\"tag\": \"dns-remote-1\"", json);
        Assert.Contains("\"tag\": \"dns-remote-2\"", json);
        Assert.Contains("\"outbound\": \"proxy-1\"", json);
        Assert.Contains("\"outbound\": \"proxy-2\"", json);

        var hash1 = SingBoxRunner.ComputeConfigHash(defaultNode, apps, SingBoxSchemaVersion.Modern112Plus, allNodes);
        apps[1].ServerTag = "US-WG";
        var hash2 = SingBoxRunner.ComputeConfigHash(defaultNode, apps, SingBoxSchemaVersion.Modern112Plus, allNodes);
        Assert.NotEqual(hash1, hash2);
    }

    [Fact]
    public void WindowsFirewallGuard_NameMode_FindsUpdatedVersionedExecutables()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"cb_fw_{Guid.NewGuid():N}");
        var v1Dir = Path.Combine(tempRoot, "Discord", "app-1.0.9163");
        var v2Dir = Path.Combine(tempRoot, "Discord", "app-1.0.9164");
        Directory.CreateDirectory(v1Dir);
        Directory.CreateDirectory(v2Dir);
        try
        {
            var v1Exe = Path.Combine(v1Dir, "Discord.exe");
            var v2Exe = Path.Combine(v2Dir, "Discord.exe");
            File.WriteAllText(v1Exe, string.Empty);
            File.WriteAllText(v2Exe, string.Empty);

            var apps = new List<AppEntry>
            {
                new() { Name = "Discord", ExePath = v1Exe, MatchMode = AppMatchMode.Name }
            };

            var expanded = WindowsFirewallGuard.ExpandAppExecutables(apps, new WindowsShellLauncher());
            Assert.Contains(v1Exe, expanded, StringComparer.OrdinalIgnoreCase);
            Assert.Contains(v2Exe, expanded, StringComparer.OrdinalIgnoreCase);
        }
        finally
        {
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, true);
        }
    }

    [Fact]
    public void UpdateCheckService_ParsesGitHubReleaseAndComparesVersions()
    {
        const string sampleRelease = """
        {
          "tag_name": "v1.2.0",
          "html_url": "https://github.com/pol1pon/CyberBars/releases/tag/v1.2.0",
          "draft": false,
          "prerelease": false,
          "assets": [
            { "name": "CyberBars-Setup-1.2.0-win-x64.exe", "browser_download_url": "https://example.com/win.exe" },
            { "name": "CyberBars-1.2.0-osx-arm64.tar.gz", "browser_download_url": "https://example.com/mac.tar.gz" }
          ]
        }
        """;

        var winInfo = UpdateCheckService.ParseReleaseJson(sampleRelease, isMacOs: false);
        var macInfo = UpdateCheckService.ParseReleaseJson(sampleRelease, isMacOs: true);

        Assert.NotNull(winInfo);
        Assert.NotNull(macInfo);
        Assert.Equal("v1.2.0", winInfo!.TagName);
        Assert.Equal("https://example.com/win.exe", winInfo.DirectDownloadUrl);
        Assert.Equal("https://example.com/mac.tar.gz", macInfo!.DirectDownloadUrl);

        Assert.True(UpdateCheckService.IsNewerVersion(winInfo.ParsedVersion, new Version(1, 0, 0)));
        Assert.False(UpdateCheckService.IsNewerVersion(winInfo.ParsedVersion, new Version(1, 2, 0)));
        Assert.False(UpdateCheckService.IsNewerVersion(winInfo.ParsedVersion, new Version(2, 0, 0)));
    }

    [Fact]
    public void MacOsShellLauncher_BuildsValidLaunchAgentPlistForAppBundle()
    {
        var plist = MacOsShellLauncher.BuildLaunchAgentPlist("/Applications/CyberBars.app/Contents/MacOS/CyberBars");
        Assert.Contains("com.cyberbars.launcher", plist);
        Assert.Contains("/usr/bin/open", plist);
        Assert.Contains("/Applications/CyberBars.app", plist);
        Assert.Contains("<true/>", plist);
    }

    private sealed class MissingBinaryPathProvider(string dir) : IPathProvider
    {
        public string DataDirectory => dir;
        public string LogsDirectory => Path.Combine(dir, "logs");
        public string ConfigPath => Path.Combine(dir, "config.json");
        public string SingBoxConfigPath => Path.Combine(dir, "sing-box-active.json");
        public string XrayConfigPath => Path.Combine(dir, "xray-active.json");
        public string SingBoxBinaryName => "sing-box.exe";
        public string XrayBinaryName => "xray.exe";
        public string? LocateBinary(string binaryName) => null;
        public void EnsureExecutable(string binaryPath) { }
    }

    private sealed class FakeMissingBinaryPlatform(string dir) : IPlatformService
    {
        public bool IsWindows => true;
        public bool IsMacOs => false;
        public string PlatformDisplayName => "Windows Test";
        public string ShortcutModifier => "Ctrl";
        public string AppExtensionHint => ".exe";
        public string KillSwitchDescription => "Test Kill Switch";
        public IPathProvider Paths { get; } = new MissingBinaryPathProvider(dir);
        public IProcessSupervisor Supervisor { get; } = new WindowsProcessSupervisor();
        public IShellLauncher Shell { get; } = new WindowsShellLauncher();
        public IElevatedCoreBridge CoreBridge { get; } = new WindowsElevatedBridge();
        public IProcessSupervisor CreateCoreSupervisor() => new WindowsProcessSupervisor();
    }
}
