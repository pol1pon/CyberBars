using System.Diagnostics;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

namespace CyberBars.Core.Platform.MacOs;

/// <summary>
/// macOS elevated core host using Unix Domain Socket + osascript admin prompt.
/// No Linux-only PR_SET_PDEATHSIG; uses parent PID watchdog.
/// </summary>
public sealed class MacOsElevatedBridge : IElevatedCoreBridge
{
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    private readonly object _sync = new();
    private Socket? _serverSocket;
    private Socket? _clientSocket;
    private StreamWriter? _writer;
    private StreamReader? _reader;
    private CancellationTokenSource? _readCts;
    private TaskCompletionSource<bool>? _startTcs;
    private TaskCompletionSource<bool>? _stopTcs;
    private string? _socketPath;
    private bool _disposed;

    [DllImport("libc")]
    private static extern uint geteuid();

    [DllImport("libc")]
    private static extern int kill(int pid, int sig);

    private const int SIGTERM = 15;

    public bool IsCurrentProcessElevated
    {
        get
        {
            if (!OperatingSystem.IsMacOS()) return false;
            try { return geteuid() == 0; } catch { return false; }
        }
    }

    public bool IsConnected => _clientSocket is { Connected: true };

    public event Action<string>? LogReceived;
    public event Action<string>? UnexpectedExit;

    public static void RunHost(int parentPid, string socketPath)
        => RunHostAsync(parentPid, socketPath).GetAwaiter().GetResult();

    private static async Task RunHostAsync(int parentPid, string socketPath)
    {
        Process? singBoxProc = null;
        var stoppingIntentionally = false;
        var procLock = new object();
        var writeLock = new SemaphoreSlim(1, 1);

        void StopSingBox()
        {
            stoppingIntentionally = true;
            Process? p;
            lock (procLock)
            {
                p = singBoxProc;
                singBoxProc = null;
            }
            if (p != null)
            {
                try
                {
                    if (!p.HasExited)
                    {
                        // Send SIGTERM first so sing-box cleanly removes utun routes & restores macOS DNS.
                        try { kill(p.Id, SIGTERM); } catch { }
                        if (!p.WaitForExit(3500) && !p.HasExited)
                        {
                            p.Kill(entireProcessTree: true);
                            p.WaitForExit(1500);
                        }
                    }
                }
                catch { }
                finally { p.Dispose(); }
            }
        }

        _ = Task.Run(async () =>
        {
            while (true)
            {
                try
                {
                    using var parent = Process.GetProcessById(parentPid);
                    if (parent.HasExited) break;
                }
                catch { break; }
                await Task.Delay(1000).ConfigureAwait(false);
            }
            StopSingBox();
            Environment.Exit(0);
        });

        using var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            await socket.ConnectAsync(new UnixDomainSocketEndPoint(socketPath)).ConfigureAwait(false);
        }
        catch
        {
            StopSingBox();
            return;
        }

        await using var stream = new NetworkStream(socket, ownsSocket: false);
        using var writer = new StreamWriter(stream, Utf8NoBom, leaveOpen: true) { AutoFlush = true };
        using var reader = new StreamReader(stream, Utf8NoBom, leaveOpen: true);

        void Send(string line)
        {
            _ = Task.Run(async () =>
            {
                await writeLock.WaitAsync().ConfigureAwait(false);
                try
                {
                    if (socket.Connected)
                        await writer.WriteLineAsync(line).ConfigureAwait(false);
                }
                catch { }
                finally { writeLock.Release(); }
            });
        }

        try
        {
            while (socket.Connected)
            {
                var line = await reader.ReadLineAsync().ConfigureAwait(false);
                if (line == null) break;
                line = line.TrimStart('\uFEFF');

                if (line.StartsWith("START|", StringComparison.Ordinal))
                {
                    var parts = line.Split('|', 3);
                    if (parts.Length < 3) { Send("ERROR|Invalid START command"); continue; }

                    StopSingBox();
                    stoppingIntentionally = false;
                    var startedSent = false;

                    var psi = new ProcessStartInfo
                    {
                        FileName = parts[1],
                        Arguments = $"run -c \"{parts[2]}\"",
                        WorkingDirectory = Path.GetDirectoryName(parts[1]) ?? Path.GetDirectoryName(parts[2]) ?? "/tmp",
                        UseShellExecute = false,
                        CreateNoWindow = true,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        StandardOutputEncoding = Utf8NoBom,
                        StandardErrorEncoding = Utf8NoBom
                    };

                    var proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
                    void ForwardLine(string? data)
                    {
                        if (string.IsNullOrEmpty(data)) return;
                        Send("LOG|" + data);
                        if (!startedSent &&
                            (data.Contains("sing-box started", StringComparison.OrdinalIgnoreCase) ||
                             data.Contains("inbound/tun", StringComparison.OrdinalIgnoreCase)))
                        {
                            startedSent = true;
                            Send("STARTED");
                        }
                    }

                    proc.OutputDataReceived += (_, e) => ForwardLine(e.Data);
                    proc.ErrorDataReceived += (_, e) => ForwardLine(e.Data);
                    proc.Exited += (_, _) =>
                    {
                        if (!stoppingIntentionally)
                            Send("EXITED|sing-box unexpectedly exited.");
                    };

                    try
                    {
                        proc.Start();
                        proc.BeginOutputReadLine();
                        proc.BeginErrorReadLine();
                        lock (procLock) { singBoxProc = proc; }
                    }
                    catch (Exception ex)
                    {
                        Send("EXITED|" + ex.Message);
                    }
                }
                else if (line == "STOP")
                {
                    StopSingBox();
                    Send("STOPPED");
                }
                else if (line.StartsWith("BLOCK|", StringComparison.Ordinal))
                {
                    var paths = line[6..].Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                    MacOsFirewallGuard.ApplyBlockRules(paths);
                    Send("STOPPED");
                }
                else if (line == "UNBLOCK")
                {
                    MacOsFirewallGuard.ClearAllBlockRules();
                    Send("STOPPED");
                }
                else if (line == "EXIT")
                {
                    StopSingBox();
                    try { await writer.WriteLineAsync("STOPPED").ConfigureAwait(false); } catch { }
                    break;
                }
            }
        }
        catch { }
        finally { StopSingBox(); }
    }

    private async Task<bool> EnsureConnectedAsync(CancellationToken ct)
    {
        if (IsConnected) return true;
        DisposeSocketOnly();

        // macOS sockaddr_un.sun_path limit is 104 bytes; /tmp keeps the socket path short (~28 bytes).
        _socketPath = $"/tmp/cb-{Environment.ProcessId}-{Guid.NewGuid().ToString("N")[..8]}.sock";
        if (File.Exists(_socketPath))
            File.Delete(_socketPath);

        var server = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        server.Bind(new UnixDomainSocketEndPoint(_socketPath));
        server.Listen(1);
        _serverSocket = server;

        var exePath = Environment.ProcessPath;
        if (string.IsNullOrEmpty(exePath))
        {
            DisposeSocketOnly();
            LogReceived?.Invoke("[launcher] Не удалось определить путь к приложению CyberBars.");
            return false;
        }

        try
        {
            var sqExe = exePath.Replace("'", "'\\''");
            var sqSock = _socketPath.Replace("'", "'\\''");
            var shellCmd = $"'{sqExe}' --core-host {Environment.ProcessId} '{sqSock}' </dev/null >/dev/null 2>&1 &";
            var escapedForAppleScript = shellCmd.Replace("\\", "\\\\").Replace("\"", "\\\"");
            var appleScript = $"do shell script \"{escapedForAppleScript}\" with administrator privileges";
            var osa = Process.Start(new ProcessStartInfo
            {
                FileName = "osascript",
                ArgumentList = { "-e", appleScript },
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardError = true
            });
            if (osa != null)
            {
                _ = Task.Run(async () =>
                {
                    try
                    {
                        var err = await osa.StandardError.ReadToEndAsync().ConfigureAwait(false);
                        await osa.WaitForExitAsync().ConfigureAwait(false);
                        if (osa.ExitCode != 0 && !string.IsNullOrWhiteSpace(err))
                            LogReceived?.Invoke($"[launcher] osascript: {err.Trim()}");
                    }
                    catch { }
                });
            }
        }
        catch (Exception ex)
        {
            DisposeSocketOnly();
            LogReceived?.Invoke($"[launcher] Не удалось запросить права администратора (osascript): {ex.Message}");
            return false;
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(25));

        Socket client;
        try
        {
            client = await server.AcceptAsync(timeoutCts.Token).ConfigureAwait(false);
        }
        catch
        {
            DisposeSocketOnly();
            LogReceived?.Invoke("[launcher] Таймаут подключения к фоновому процессу sing-box.");
            return false;
        }

        var stream = new NetworkStream(client, ownsSocket: false);
        lock (_sync)
        {
            _clientSocket = client;
            _writer = new StreamWriter(stream, Utf8NoBom, leaveOpen: true) { AutoFlush = true };
            _reader = new StreamReader(stream, Utf8NoBom, leaveOpen: true);
            _readCts = new CancellationTokenSource();
        }

        LogReceived?.Invoke("[launcher] Фоновый процесс sing-box (root) подключён.");
        _ = ReadLoopAsync(_readCts.Token);
        return true;
    }

    private async Task ReadLoopAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested && _reader != null && IsConnected)
            {
                var line = await _reader.ReadLineAsync(ct).ConfigureAwait(false);
                if (line == null) break;
                line = line.TrimStart('\uFEFF');

                if (line.StartsWith("LOG|", StringComparison.Ordinal)) LogReceived?.Invoke(line[4..]);
                else if (line == "STARTED") _startTcs?.TrySetResult(true);
                else if (line == "STOPPED") _stopTcs?.TrySetResult(true);
                else if (line.StartsWith("EXITED|", StringComparison.Ordinal))
                {
                    _startTcs?.TrySetResult(false);
                    UnexpectedExit?.Invoke(line[7..]);
                }
                else if (line.StartsWith("ERROR|", StringComparison.Ordinal))
                {
                    _startTcs?.TrySetResult(false);
                    LogReceived?.Invoke("[launcher] " + line[6..]);
                }
            }
        }
        catch { }
        finally { _startTcs?.TrySetResult(false); }
    }

    public async Task<bool> StartSingBoxAsync(string singBoxPath, string configPath, CancellationToken ct = default)
    {
        if (!await EnsureConnectedAsync(ct).ConfigureAwait(false))
            return false;

        var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        _startTcs = tcs;

        try
        {
            lock (_sync) { _writer?.WriteLine($"START|{singBoxPath}|{configPath}"); }
        }
        catch (Exception ex)
        {
            LogReceived?.Invoke($"[launcher] Ошибка отправки команды START: {ex.Message}");
            return false;
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(10));

        try
        {
            var done = await Task.WhenAny(tcs.Task, Task.Delay(Timeout.Infinite, timeoutCts.Token)).ConfigureAwait(false);
            if (done == tcs.Task)
                return await tcs.Task.ConfigureAwait(false);

            LogReceived?.Invoke("[launcher] Таймаут ожидания запуска sing-box.");
            return false;
        }
        catch (OperationCanceledException)
        {
            LogReceived?.Invoke("[launcher] Подключение отменено.");
            return false;
        }
    }

    public void StopSingBox()
    {
        try
        {
            TaskCompletionSource<bool>? tcs = null;
            lock (_sync)
            {
                if (IsConnected)
                {
                    tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                    _stopTcs = tcs;
                    _writer?.WriteLine("STOP");
                }
            }
            tcs?.Task.Wait(TimeSpan.FromSeconds(4));
        }
        catch { }
    }

    public void ApplyFirewallBlock(IReadOnlyList<string> exePaths)
    {
        if (exePaths.Count == 0)
        {
            ClearFirewallBlock();
            return;
        }

        if (IsCurrentProcessElevated)
        {
            MacOsFirewallGuard.ApplyBlockRules(exePaths);
            return;
        }

        try
        {
            TaskCompletionSource<bool>? tcs = null;
            lock (_sync)
            {
                if (IsConnected)
                {
                    tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                    _stopTcs = tcs;
                    _writer?.WriteLine("BLOCK|" + string.Join(';', exePaths));
                }
            }
            tcs?.Task.Wait(TimeSpan.FromSeconds(6));
        }
        catch { }
    }

    public void ClearFirewallBlock()
    {
        if (IsCurrentProcessElevated)
        {
            MacOsFirewallGuard.ClearAllBlockRules();
            return;
        }

        try
        {
            TaskCompletionSource<bool>? tcs = null;
            lock (_sync)
            {
                if (IsConnected)
                {
                    tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                    _stopTcs = tcs;
                    _writer?.WriteLine("UNBLOCK");
                }
            }
            tcs?.Task.Wait(TimeSpan.FromSeconds(6));
        }
        catch { }
    }

    private void DisposeSocketOnly()
    {
        lock (_sync)
        {
            _readCts?.Cancel();
            _readCts?.Dispose();
            _readCts = null;
            try { _writer?.Dispose(); } catch { }
            try { _reader?.Dispose(); } catch { }
            try { _clientSocket?.Dispose(); } catch { }
            try { _serverSocket?.Dispose(); } catch { }
            _writer = null;
            _reader = null;
            _clientSocket = null;
            _serverSocket = null;
            if (!string.IsNullOrEmpty(_socketPath))
            {
                try { if (File.Exists(_socketPath)) File.Delete(_socketPath); } catch { }
                _socketPath = null;
            }
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try
        {
            TaskCompletionSource<bool>? tcs = null;
            lock (_sync)
            {
                if (IsConnected)
                {
                    tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                    _stopTcs = tcs;
                    _writer?.WriteLine("EXIT");
                }
            }
            tcs?.Task.Wait(TimeSpan.FromSeconds(4));
        }
        catch { }
        DisposeSocketOnly();
    }
}
