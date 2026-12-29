using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using CyberBars.Core.Models;
using CyberBars.Core.Platform;

namespace CyberBars.Core.Services;

public enum VpnState
{
    Disconnected,
    Connecting,
    Connected,
    Error
}

public sealed partial class SingBoxRunner : IDisposable
{
    private const int XrayLocalSocksPort = 47808;

    private readonly IPlatformService _platform;
    private readonly IProcessSupervisor _coreSupervisor;
    private Process? _directSingBoxProc;
    private List<string> _lastBlockedExePaths = new();
    private bool _stoppingIntentionally;
    private bool _disposed;

    public string? SingBoxExePath { get; private set; }
    public string? XrayExePath { get; private set; }
    public Version? DetectedVersion { get; private set; }
    public SingBoxSchemaVersion SchemaVersion { get; private set; } = SingBoxSchemaVersion.Modern111;
    public VpnState State { get; private set; } = VpnState.Disconnected;
    public string ActiveConfigHash { get; private set; } = string.Empty;
    public string ActiveConfigPath => _platform.Paths.SingBoxConfigPath;
    public string ActiveXrayConfigPath => _platform.Paths.XrayConfigPath;

    public event Action<string>? LogReceived;
    public event Action<VpnState>? StateChanged;
    public event Action<string>? UnexpectedExit;

    public SingBoxRunner(IPlatformService platform)
    {
        _platform = platform;
        _coreSupervisor = platform.CreateCoreSupervisor();
        _platform.CoreBridge.LogReceived += line => LogReceived?.Invoke(StripAnsi(line));
        _platform.CoreBridge.UnexpectedExit += msg =>
        {
            if (!_stoppingIntentionally && !_disposed)
            {
                LogReceived?.Invoke($"[launcher] {msg} Kill Switch: блокировка трафика и закрытие приложений.");
                if (_lastBlockedExePaths.Count > 0)
                    _platform.CoreBridge.ApplyFirewallBlock(_lastBlockedExePaths);
                TerminateLaunchedApps();
                SetState(VpnState.Error);
                UnexpectedExit?.Invoke(msg + " Трафик приложений заблокирован, запущенные экземпляры закрыты.");
            }
        };

        LocateSingBox();
        LocateXray();
    }

    public string? LocateSingBox()
    {
        SingBoxExePath = _platform.Paths.LocateBinary(_platform.Paths.SingBoxBinaryName);
        if (!string.IsNullOrEmpty(SingBoxExePath))
            _platform.Paths.EnsureExecutable(SingBoxExePath);
        return SingBoxExePath;
    }

    public string? LocateXray()
    {
        XrayExePath = _platform.Paths.LocateBinary(_platform.Paths.XrayBinaryName);
        if (!string.IsNullOrEmpty(XrayExePath))
            _platform.Paths.EnsureExecutable(XrayExePath);
        return XrayExePath;
    }

    public async Task DetectVersionAsync()
    {
        LocateSingBox();
        if (string.IsNullOrEmpty(SingBoxExePath))
        {
            DetectedVersion = null;
            SchemaVersion = SingBoxSchemaVersion.Modern111;
            return;
        }

        try
        {
            using var proc = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = SingBoxExePath,
                    Arguments = "version",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                }
            };

            proc.Start();
            var output = await proc.StandardOutput.ReadToEndAsync().ConfigureAwait(false);
            await proc.WaitForExitAsync().ConfigureAwait(false);

            var match = VersionRegex().Match(output);
            if (match.Success && Version.TryParse(match.Groups[1].Value, out var v))
            {
                DetectedVersion = v;
                SchemaVersion = SingBoxConfigGenerator.DetectSchemaVersion(v);
                LogReceived?.Invoke($"[launcher] Обнаружен sing-box v{v} (схема: {SchemaVersion})");
            }
        }
        catch (Exception ex)
        {
            LogReceived?.Invoke($"[launcher] Не удалось определить версию sing-box: {ex.Message}");
        }
    }

    public static string ComputeConfigHash(
        ProxyNode defaultNode,
        IReadOnlyList<AppEntry> apps,
        SingBoxSchemaVersion schema,
        IReadOnlyList<ProxyNode>? allNodes = null)
    {
        var sb = new StringBuilder();
        sb.Append(schema).Append('|').Append(SingBoxConfigGenerator.GetNodeKey(defaultNode)).Append('|');
        foreach (var app in apps.OrderBy(a => a.ExePath, StringComparer.OrdinalIgnoreCase))
        {
            var resolved = SingBoxConfigGenerator.ResolveNodeForApp(app, defaultNode, allNodes);
            sb.Append(app.ExePath)
              .Append(':').Append(app.MatchMode)
              .Append(':').Append(SingBoxConfigGenerator.GetNodeKey(resolved))
              .Append(';');
        }

        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString()));
        return Convert.ToHexString(bytes);
    }

    public Task<bool> StartAsync(ProxyNode node, IReadOnlyList<AppEntry> apps, CancellationToken ct = default)
        => StartAsync(node, apps, null, ct);

    public async Task<bool> StartAsync(
        ProxyNode defaultNode,
        IReadOnlyList<AppEntry> apps,
        IReadOnlyList<ProxyNode>? allNodes,
        CancellationToken ct = default)
    {
        StopSingBoxOnly();

        if (string.IsNullOrEmpty(LocateSingBox()))
        {
            SetState(VpnState.Error);
            var hint = _platform.IsMacOs
                ? $"Поместите исполняемый файл '{_platform.Paths.SingBoxBinaryName}' (chmod +x) в {_platform.Paths.DataDirectory}/bin или рядом с CyberBars.app/Contents/MacOS/."
                : $"Поместите '{_platform.Paths.SingBoxBinaryName}' рядом с CyberBars.exe или в {_platform.Paths.DataDirectory}\\bin.";
            LogReceived?.Invoke($"[launcher] Файл {_platform.Paths.SingBoxBinaryName} не найден. {hint}");
            return false;
        }

        if (DetectedVersion == null)
            await DetectVersionAsync().ConfigureAwait(false);

        var activeNodes = SingBoxConfigGenerator.CollectActiveNodes(defaultNode, apps, allNodes);
        var xrayPortsByKey = new Dictionary<string, int>(StringComparer.Ordinal);
        string? xrayExeForRoute = null;

        _stoppingIntentionally = false;
        SetState(VpnState.Connecting);

        var xrayNodes = activeNodes.Where(x => x.Node.RequiresXrayCore).ToList();
        if (xrayNodes.Count > 0)
        {
            if (string.IsNullOrEmpty(LocateXray()))
            {
                SetState(VpnState.Error);
                var hint = _platform.IsMacOs
                    ? $"Поместите исполняемый файл '{_platform.Paths.XrayBinaryName}' (chmod +x) в {_platform.Paths.DataDirectory}/bin."
                    : $"Поместите '{_platform.Paths.XrayBinaryName}' рядом с CyberBars.exe.";
                LogReceived?.Invoke($"[launcher] Для транспорта xhttp требуется {_platform.Paths.XrayBinaryName}. {hint}");
                return false;
            }

            var nextPort = XrayLocalSocksPort;
            var xrayDir = Path.GetDirectoryName(ActiveXrayConfigPath) ?? _platform.Paths.DataDirectory;

            for (var i = 0; i < xrayNodes.Count; i++)
            {
                var (outboundTag, _, xNode) = xrayNodes[i];
                if (nextPort == SingBoxConfigGenerator.PingMixedPort)
                    nextPort++;
                var port = nextPort++;

                var xrayCfgPath = i == 0
                    ? ActiveXrayConfigPath
                    : Path.Combine(xrayDir, $"xray-active-{i}.json");

                var xrayJson = XrayConfigGenerator.GenerateJson(xNode, port);
                await File.WriteAllTextAsync(xrayCfgPath, xrayJson, ct).ConfigureAwait(false);
                ConfigStore.RestrictFilePermissions(xrayCfgPath);

                var xrayProc = new Process
                {
                    StartInfo = new ProcessStartInfo
                    {
                        FileName = XrayExePath!,
                        Arguments = $"run -c \"{xrayCfgPath}\"",
                        WorkingDirectory = Path.GetDirectoryName(XrayExePath!) ?? _platform.Paths.DataDirectory,
                        UseShellExecute = false,
                        CreateNoWindow = true,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        StandardOutputEncoding = Encoding.UTF8,
                        StandardErrorEncoding = Encoding.UTF8
                    },
                    EnableRaisingEvents = true
                };
                xrayProc.OutputDataReceived += (_, e) => { if (!string.IsNullOrEmpty(e.Data)) LogReceived?.Invoke("[xray] " + StripAnsi(e.Data)); };
                xrayProc.ErrorDataReceived += (_, e) => { if (!string.IsNullOrEmpty(e.Data)) LogReceived?.Invoke("[xray] " + StripAnsi(e.Data)); };
                xrayProc.Exited += (_, _) =>
                {
                    if (!_stoppingIntentionally && !_disposed)
                    {
                        LogReceived?.Invoke("[launcher] xray неожиданно завершился! Kill Switch: закрытие приложений.");
                        if (_lastBlockedExePaths.Count > 0)
                            _platform.CoreBridge.ApplyFirewallBlock(_lastBlockedExePaths);
                        TerminateLaunchedApps();
                        SetState(VpnState.Error);
                        UnexpectedExit?.Invoke("xray неожиданно завершился. Все запущенные через VPN приложения закрыты.");
                    }
                };

                try
                {
                    xrayProc.Start();
                    _coreSupervisor.TrackProcess(xrayProc);
                    xrayProc.BeginOutputReadLine();
                    xrayProc.BeginErrorReadLine();

                    await Task.Delay(350, ct).ConfigureAwait(false);
                    if (xrayProc.HasExited)
                    {
                        LogReceived?.Invoke($"[launcher] xray ({outboundTag}) завершился сразу после запуска.");
                        StopSingBoxOnly();
                        SetState(VpnState.Error);
                        return false;
                    }

                    xrayPortsByKey[SingBoxConfigGenerator.GetNodeKey(xNode)] = port;
                    xrayExeForRoute = XrayExePath;
                    LogReceived?.Invoke($"[launcher] Xray ({outboundTag} → {xNode.Tag}) запущен на 127.0.0.1:{port}");
                }
                catch (Exception ex)
                {
                    LogReceived?.Invoke($"[launcher] Ошибка запуска xray: {ex.Message}");
                    StopSingBoxOnly();
                    SetState(VpnState.Error);
                    return false;
                }
            }
        }

        if (activeNodes.Count > 1)
            LogReceived?.Invoke($"[launcher] Мульти-маршрутизация: активно {activeNodes.Count} VPN-серверов одновременно.");

        var configJson = SingBoxConfigGenerator.GenerateJson(
            defaultNode, apps, SchemaVersion, false, allNodes, xrayPortsByKey, xrayExeForRoute, _platform.IsMacOs);
        await File.WriteAllTextAsync(ActiveConfigPath, configJson, ct).ConfigureAwait(false);
        ConfigStore.RestrictFilePermissions(ActiveConfigPath);
        ActiveConfigHash = ComputeConfigHash(defaultNode, apps, SchemaVersion, allNodes);

        _lastBlockedExePaths = ExpandBlockedPaths(apps);

        if (!_platform.CoreBridge.IsCurrentProcessElevated)
        {
            var ok = await _platform.CoreBridge.StartSingBoxAsync(SingBoxExePath!, ActiveConfigPath, ct).ConfigureAwait(false);
            if (ok)
            {
                // TUN is now up: lift offline firewall block so listed apps route strictly through CyberBarsTUN.
                _platform.CoreBridge.ClearFirewallBlock();
                SetState(VpnState.Connected);
                return true;
            }
            if (_lastBlockedExePaths.Count > 0)
                _platform.CoreBridge.ApplyFirewallBlock(_lastBlockedExePaths);
            StopSingBoxOnly();
            SetState(VpnState.Error);
            return false;
        }

        var startedTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var proc = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = SingBoxExePath!,
                Arguments = $"run -c \"{ActiveConfigPath}\"",
                WorkingDirectory = Path.GetDirectoryName(SingBoxExePath!) ?? _platform.Paths.DataDirectory,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            },
            EnableRaisingEvents = true
        };

        void HandleLine(string? line)
        {
            if (string.IsNullOrEmpty(line)) return;
            var clean = StripAnsi(line);
            LogReceived?.Invoke(clean);
            if (clean.Contains("sing-box started", StringComparison.OrdinalIgnoreCase) ||
                clean.Contains("inbound/tun", StringComparison.OrdinalIgnoreCase))
            {
                startedTcs.TrySetResult(true);
            }
        }

        proc.OutputDataReceived += (_, e) => HandleLine(e.Data);
        proc.ErrorDataReceived += (_, e) => HandleLine(e.Data);
        proc.Exited += (_, _) =>
        {
            startedTcs.TrySetResult(false);
            if (!_stoppingIntentionally && !_disposed)
            {
                LogReceived?.Invoke("[launcher] sing-box неожиданно завершился! Kill Switch: закрытие приложений.");
                TerminateLaunchedApps();
                SetState(VpnState.Error);
                UnexpectedExit?.Invoke("sing-box неожиданно завершился. Все запущенные через VPN приложения закрыты.");
            }
        };

        try
        {
            proc.Start();
            _directSingBoxProc = proc;
            _coreSupervisor.TrackProcess(proc);
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();
        }
        catch (Exception ex)
        {
            LogReceived?.Invoke($"[launcher] Ошибка запуска sing-box: {ex.Message}");
            StopSingBoxOnly();
            SetState(VpnState.Error);
            return false;
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(8));

        try
        {
            var done = await Task.WhenAny(startedTcs.Task, Task.Delay(Timeout.Infinite, timeoutCts.Token)).ConfigureAwait(false);
            var ok = done == startedTcs.Task && await startedTcs.Task.ConfigureAwait(false) && !proc.HasExited;
            if (ok)
            {
                _platform.CoreBridge.ClearFirewallBlock();
                SetState(VpnState.Connected);
                return true;
            }
        }
        catch { }

        StopSingBoxOnly();
        SetState(VpnState.Error);
        return false;
    }

    public Process? LaunchAppThroughVpn(AppEntry app)
    {
        if (State != VpnState.Connected)
            throw new InvalidOperationException("VPN не подключен. Запуск приложения заблокирован.");

        Process? proc;
        if (_platform.IsMacOs && app.ExePath.EndsWith(".app", StringComparison.OrdinalIgnoreCase))
        {
            proc = Platform.MacOs.MacOsProcessSupervisor.LaunchAppBundle(app.ExePath);
            if (proc == null)
                throw new FileNotFoundException($"Не удалось запустить приложение .app: {app.ExePath}", app.ExePath);
        }
        else
        {
            var execPath = _platform.Shell.ResolveAppShortcut(app.ExePath) ?? app.ExePath;
            if (!File.Exists(execPath))
                throw new FileNotFoundException($"Файл не найден: {execPath}", execPath);

            _platform.Paths.EnsureExecutable(execPath);

            var psi = new ProcessStartInfo
            {
                FileName = execPath,
                WorkingDirectory = Path.GetDirectoryName(execPath) ?? string.Empty,
                UseShellExecute = false
            };

            proc = Process.Start(psi);
        }
        if (proc != null)
        {
            _platform.Supervisor.TrackProcess(proc);
            LogReceived?.Invoke($"[launcher] Запущено через VPN: {app.Name} (PID {proc.Id})");
        }

        return proc;
    }

    public IReadOnlyList<(int Pid, string Name)> GetActiveLaunchedApps()
        => _platform.Supervisor.GetActiveProcesses();

    public void TerminateLaunchedApps()
        => _platform.Supervisor.TerminateAll();

    private static readonly HashSet<string> ProtectedSelfProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CyberBars", "CyberBars.Desktop", "sing-box", "xray"
    };

    public bool IsAppRunning(AppEntry app)
    {
        if (string.IsNullOrWhiteSpace(app.ExePath))
            return false;

        if (_platform.IsMacOs)
            return FindMacOsMatchingPids(app).Count > 0;

        var cleanPath = app.ExePath.TrimEnd('/', '\\');
        var resolved = _platform.Shell.ResolveAppShortcut(cleanPath) ?? cleanPath;
        var targetName = Path.GetFileNameWithoutExtension(resolved);
        if (string.IsNullOrWhiteSpace(targetName) || ProtectedSelfProcessNames.Contains(targetName))
            return false;

        var targetFolder = Path.GetDirectoryName(resolved) is { Length: > 0 } d && !_platform.Shell.IsSharedFolder(resolved)
            ? d.TrimEnd('/', '\\') + Path.DirectorySeparatorChar
            : string.Empty;

        var isFolderMatch = app.MatchMode == AppMatchMode.Folder && !string.IsNullOrEmpty(targetFolder);
        var currentPid = Environment.ProcessId;

        Process[] candidates;
        try
        {
            candidates = Process.GetProcessesByName(targetName);
        }
        catch
        {
            return false;
        }

        var found = false;
        foreach (var proc in candidates)
        {
            try
            {
                if (found || proc.Id == currentPid || proc.HasExited) continue;

                if (app.MatchMode == AppMatchMode.Name)
                {
                    found = true;
                    continue;
                }

                string? modPath = null;
                try { modPath = proc.MainModule?.FileName; } catch { }

                if (!string.IsNullOrWhiteSpace(modPath))
                {
                    found = isFolderMatch
                        ? modPath.StartsWith(targetFolder, StringComparison.OrdinalIgnoreCase)
                        : modPath.Equals(resolved, StringComparison.OrdinalIgnoreCase);
                }
                else
                {
                    found = true;
                }
            }
            catch { }
            finally
            {
                proc.Dispose();
            }
        }

        return found;
    }

    public int CloseApp(AppEntry app)
    {
        if (_platform.IsMacOs)
            return CloseMacOsApp(app);

        var matches = FindMatchingProcesses(app);
        var closed = 0;
        var currentPid = Environment.ProcessId;
        foreach (var proc in matches)
        {
            try
            {
                if (proc.Id != currentPid && !proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                    closed++;
                }
            }
            catch { }
            finally
            {
                proc.Dispose();
            }
        }

        if (closed > 0)
            LogReceived?.Invoke($"[launcher] Закрыто приложение: {app.Name} (процессов: {closed})");

        return closed;
    }

    private int CloseMacOsApp(AppEntry app)
    {
        var cleanPath = app.ExePath.TrimEnd('/', '\\');
        var pids = FindMacOsMatchingPids(app);
        if (pids.Count == 0)
            return 0;

        // First ask macOS .app bundle to quit cleanly via AppleScript (never touches CyberBars).
        if (cleanPath.EndsWith(".app", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                var escaped = cleanPath.Replace("\\", "\\\\").Replace("\"", "\\\"");
                using var osa = Process.Start(new ProcessStartInfo
                {
                    FileName = "osascript",
                    ArgumentList = { "-e", $"tell application \"{escaped}\" to quit" },
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                });
                osa?.WaitForExit(1500);
            }
            catch { }
        }

        // Wait briefly for graceful quit, then SIGTERM any remaining matched PIDs (strictly excluding self).
        Thread.Sleep(250);
        var remaining = FindMacOsMatchingPids(app);
        var currentPid = Environment.ProcessId;
        var closed = Math.Max(0, pids.Count - remaining.Count);

        foreach (var pid in remaining)
        {
            if (pid <= 1 || pid == currentPid) continue;
            try
            {
                using var p = Process.Start(new ProcessStartInfo
                {
                    FileName = "kill",
                    ArgumentList = { "-TERM", pid.ToString() },
                    UseShellExecute = false,
                    CreateNoWindow = true
                });
                p?.WaitForExit(1000);
                closed++;
            }
            catch { }
        }

        if (closed > 0)
            LogReceived?.Invoke($"[launcher] Закрыто приложение: {app.Name} (процессов: {closed})");

        return closed;
    }

    private List<int> FindMacOsMatchingPids(AppEntry app)
    {
        var pids = new List<int>();
        if (string.IsNullOrWhiteSpace(app.ExePath))
            return pids;

        var cleanPath = app.ExePath.TrimEnd('/', '\\');
        var resolved = _platform.Shell.ResolveAppShortcut(cleanPath) ?? cleanPath;
        var isAppBundle = cleanPath.EndsWith(".app", StringComparison.OrdinalIgnoreCase);
        var bundlePrefix = isAppBundle ? cleanPath + "/" : string.Empty;
        var targetName = Path.GetFileName(resolved);
        var currentPid = Environment.ProcessId;

        if (!isAppBundle && (string.IsNullOrWhiteSpace(targetName) || ProtectedSelfProcessNames.Contains(Path.GetFileNameWithoutExtension(targetName))))
            return pids;

        try
        {
            using var ps = Process.Start(new ProcessStartInfo
            {
                FileName = "ps",
                ArgumentList = { "-axo", "pid=,comm=" },
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            if (ps == null) return pids;

            var output = ps.StandardOutput.ReadToEnd();
            ps.WaitForExit(2000);

            foreach (var rawLine in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var line = rawLine.Trim();
                var spaceIdx = line.IndexOf(' ');
                if (spaceIdx <= 0) continue;

                if (!int.TryParse(line[..spaceIdx].Trim(), out var pid)) continue;
                if (pid <= 1 || pid == currentPid) continue;

                var comm = line[(spaceIdx + 1)..].Trim();
                if (string.IsNullOrEmpty(comm)) continue;

                // Never match CyberBars itself or VPN cores.
                var commBase = Path.GetFileNameWithoutExtension(comm);
                if (ProtectedSelfProcessNames.Contains(commBase) ||
                    comm.Contains("/CyberBars.app/", StringComparison.OrdinalIgnoreCase))
                    continue;

                var isMatch = isAppBundle
                    ? comm.StartsWith(bundlePrefix, StringComparison.OrdinalIgnoreCase)
                    : (app.MatchMode == AppMatchMode.Name
                        ? Path.GetFileName(comm).Equals(targetName, StringComparison.OrdinalIgnoreCase)
                        : comm.Equals(resolved, StringComparison.OrdinalIgnoreCase));

                if (isMatch)
                    pids.Add(pid);
            }
        }
        catch { }

        return pids;
    }

    private List<Process> FindMatchingProcesses(AppEntry app)
    {
        var matched = new List<Process>();
        if (string.IsNullOrWhiteSpace(app.ExePath))
            return matched;

        var cleanPath = app.ExePath.TrimEnd('/', '\\');
        var resolved = _platform.Shell.ResolveAppShortcut(cleanPath) ?? cleanPath;
        var targetName = Path.GetFileNameWithoutExtension(resolved);
        if (string.IsNullOrWhiteSpace(targetName) || ProtectedSelfProcessNames.Contains(targetName))
            return matched;

        var targetFolder = Path.GetDirectoryName(resolved) is { Length: > 0 } d && !_platform.Shell.IsSharedFolder(resolved)
            ? d.TrimEnd('/', '\\') + Path.DirectorySeparatorChar
            : string.Empty;

        var isFolderMatch = app.MatchMode == AppMatchMode.Folder && !string.IsNullOrEmpty(targetFolder);
        var currentPid = Environment.ProcessId;

        try
        {
            Process[] candidates;
            if (app.MatchMode == AppMatchMode.Name || app.MatchMode == AppMatchMode.Path || !isFolderMatch)
            {
                candidates = Process.GetProcessesByName(targetName);
            }
            else
            {
                candidates = Process.GetProcesses();
            }

            foreach (var proc in candidates)
            {
                var keep = false;
                try
                {
                    if (proc.Id == currentPid || proc.HasExited) { proc.Dispose(); continue; }
                    if (ProtectedSelfProcessNames.Contains(proc.ProcessName)) { proc.Dispose(); continue; }

                    if (app.MatchMode == AppMatchMode.Name)
                    {
                        keep = proc.ProcessName.Equals(targetName, StringComparison.OrdinalIgnoreCase);
                    }
                    else
                    {
                        string? modPath = null;
                        try { modPath = proc.MainModule?.FileName; } catch { }

                        if (!string.IsNullOrWhiteSpace(modPath))
                        {
                            if (isFolderMatch)
                                keep = modPath.StartsWith(targetFolder, StringComparison.OrdinalIgnoreCase);
                            else
                                keep = modPath.Equals(resolved, StringComparison.OrdinalIgnoreCase);
                        }
                        else if (proc.ProcessName.Equals(targetName, StringComparison.OrdinalIgnoreCase))
                        {
                            keep = true;
                        }
                    }
                }
                catch { }

                if (keep) matched.Add(proc);
                else proc.Dispose();
            }
        }
        catch { }

        return matched;
    }

    public void SyncOfflineFirewallBlock(IReadOnlyList<AppEntry> apps)
    {
        _lastBlockedExePaths = ExpandBlockedPaths(apps);
        if (State != VpnState.Connected)
            _platform.CoreBridge.ApplyFirewallBlock(_lastBlockedExePaths);
    }

    private List<string> ExpandBlockedPaths(IReadOnlyList<AppEntry> apps)
        => _platform.IsMacOs
            ? Platform.MacOs.MacOsFirewallGuard.ExpandAppTargets(apps, _platform.Shell)
            : Platform.Windows.WindowsFirewallGuard.ExpandAppExecutables(apps, _platform.Shell);

    public void ClearAllFirewallBlocks()
    {
        _platform.CoreBridge.ClearFirewallBlock();
    }

    public void Stop(bool terminateApps = true)
    {
        // Re-arm Windows Firewall block BEFORE tearing down TUN so zero packets leak to system internet.
        if (_lastBlockedExePaths.Count > 0)
            _platform.CoreBridge.ApplyFirewallBlock(_lastBlockedExePaths);
        if (terminateApps) TerminateLaunchedApps();
        StopSingBoxOnly();
        SetState(VpnState.Disconnected);
    }

    private void StopSingBoxOnly()
    {
        _stoppingIntentionally = true;
        ActiveConfigHash = string.Empty;
        _platform.CoreBridge.StopSingBox();

        var directProc = Interlocked.Exchange(ref _directSingBoxProc, null);
        if (directProc != null)
        {
            try
            {
                if (!directProc.HasExited && OperatingSystem.IsWindows())
                    Platform.Windows.WindowsElevatedBridge.StopProcessGracefully(directProc);
            }
            catch { }
        }

        _coreSupervisor.TerminateAll();

        // Clean up any extra multi-server xray-active-*.json files.
        try
        {
            var xrayDir = Path.GetDirectoryName(ActiveXrayConfigPath);
            if (!string.IsNullOrEmpty(xrayDir) && Directory.Exists(xrayDir))
            {
                foreach (var f in Directory.EnumerateFiles(xrayDir, "xray-active-*.json"))
                    try { File.Delete(f); } catch { }
            }
        }
        catch { }
    }

    private void SetState(VpnState state)
    {
        State = state;
        StateChanged?.Invoke(state);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        if (_lastBlockedExePaths.Count > 0)
            _platform.CoreBridge.ApplyFirewallBlock(_lastBlockedExePaths);
        TerminateLaunchedApps();
        StopSingBoxOnly();
        _platform.CoreBridge.Dispose();
        _coreSupervisor.Dispose();
        _platform.Supervisor.Dispose();
    }

    private static string StripAnsi(string text)
        => string.IsNullOrEmpty(text) ? text : AnsiRegex().Replace(text, string.Empty);

    [GeneratedRegex(@"\x1B\[[0-9;]*[A-Za-z]")]
    private static partial Regex AnsiRegex();

    [GeneratedRegex(@"sing-box\s+version\s+(\d+\.\d+\.\d+)", RegexOptions.IgnoreCase)]
    private static partial Regex VersionRegex();
}
