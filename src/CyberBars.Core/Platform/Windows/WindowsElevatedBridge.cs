using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text;

namespace CyberBars.Core.Platform.Windows;

public sealed class WindowsElevatedBridge : IElevatedCoreBridge
{
    private static readonly Encoding Utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);

    private readonly object _sync = new();
    private NamedPipeServerStream? _pipe;
    private StreamWriter? _writer;
    private StreamReader? _reader;
    private CancellationTokenSource? _readCts;
    private TaskCompletionSource<bool>? _startTcs;
    private TaskCompletionSource<bool>? _stopTcs;
    private bool _disposed;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AttachConsole(uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FreeConsole();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetConsoleCtrlHandler(ConsoleCtrlDelegate? handlerRoutine, bool add);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GenerateConsoleCtrlEvent(uint dwCtrlEvent, uint dwProcessGroupId);

    private delegate bool ConsoleCtrlDelegate(uint ctrlType);

    internal static void StopProcessGracefully(Process p)
    {
        try
        {
            if (p.HasExited) return;

            // Send CTRL_C_EVENT so sing-box cleanly removes WinTun adapter & Windows routes.
            var sent = false;
            try
            {
                FreeConsole();
                if (AttachConsole((uint)p.Id))
                {
                    SetConsoleCtrlHandler(null, true);
                    sent = GenerateConsoleCtrlEvent(0 /* CTRL_C_EVENT */, 0);
                    FreeConsole();
                    SetConsoleCtrlHandler(null, false);
                }
            }
            catch { }

            if (sent && p.WaitForExit(3500))
                return;

            if (!p.HasExited)
            {
                p.Kill(entireProcessTree: true);
                p.WaitForExit(1500);
            }
        }
        catch { }
    }

    public bool IsCurrentProcessElevated
    {
        get
        {
            if (!OperatingSystem.IsWindows()) return false;
            return CheckWindowsAdmin();
        }
    }

    public bool IsConnected => _pipe is { IsConnected: true };

    public event Action<string>? LogReceived;
    public event Action<string>? UnexpectedExit;

    [SupportedOSPlatform("windows")]
    private static bool CheckWindowsAdmin()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    public static void RunHost(int parentPid, string pipeName)
        => RunHostAsync(parentPid, pipeName).GetAwaiter().GetResult();

    private static async Task RunHostAsync(int parentPid, string pipeName)
    {
        Process? singBoxProc = null;
        WindowsJobObject? singBoxJob = null;
        var stoppingIntentionally = false;
        var procLock = new object();
        var writeLock = new SemaphoreSlim(1, 1);

        void StopSingBox()
        {
            stoppingIntentionally = true;
            Process? p;
            WindowsJobObject? j;
            lock (procLock)
            {
                p = singBoxProc;
                singBoxProc = null;
                j = singBoxJob;
                singBoxJob = null;
            }
            if (p != null)
            {
                try { StopProcessGracefully(p); }
                finally { p.Dispose(); }
            }
            j?.Dispose();
        }

        _ = Task.Run(() =>
        {
            try
            {
                using var parent = Process.GetProcessById(parentPid);
                parent.WaitForExit();
            }
            catch { }
            finally
            {
                StopSingBox();
                Environment.Exit(0);
            }
        });

        using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        try
        {
            await pipe.ConnectAsync(10000).ConfigureAwait(false);
        }
        catch
        {
            StopSingBox();
            return;
        }

        using var writer = new StreamWriter(pipe, Utf8NoBom, leaveOpen: true) { AutoFlush = true };
        using var reader = new StreamReader(pipe, Utf8NoBom, leaveOpen: true);

        void Send(string line)
        {
            _ = Task.Run(async () =>
            {
                await writeLock.WaitAsync().ConfigureAwait(false);
                try
                {
                    if (pipe.IsConnected)
                        await writer.WriteLineAsync(line).ConfigureAwait(false);
                }
                catch { }
                finally
                {
                    writeLock.Release();
                }
            });
        }

        try
        {
            while (pipe.IsConnected)
            {
                var line = await reader.ReadLineAsync().ConfigureAwait(false);
                if (line == null) break;
                line = line.TrimStart('\uFEFF');

                if (line.StartsWith("START|", StringComparison.Ordinal))
                {
                    var parts = line.Split('|', 3);
                    if (parts.Length < 3) { Send("ERROR|Неверный формат команды START"); continue; }

                    StopSingBox();
                    stoppingIntentionally = false;
                    var startedSent = false;

                    var psi = new ProcessStartInfo
                    {
                        FileName = parts[1],
                        Arguments = $"run -c \"{parts[2]}\"",
                        WorkingDirectory = Path.GetDirectoryName(parts[1]) ?? AppContext.BaseDirectory,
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
                            Send("EXITED|sing-box.exe неожиданно завершился.");
                    };

                    try
                    {
                        var job = new WindowsJobObject();
                        proc.Start();
                        job.TryAddProcess(proc);
                        proc.BeginOutputReadLine();
                        proc.BeginErrorReadLine();
                        lock (procLock)
                        {
                            singBoxProc = proc;
                            singBoxJob = job;
                        }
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
                    WindowsFirewallGuard.ApplyBlockRules(paths);
                    Send("STOPPED");
                }
                else if (line == "UNBLOCK")
                {
                    WindowsFirewallGuard.ClearAllBlockRules();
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
        finally
        {
            StopSingBox();
        }
    }

    private async Task<bool> EnsureConnectedAsync(CancellationToken ct)
    {
        if (IsConnected) return true;
        DisposePipeOnly();

        var pipeName = $"CyberBars_Core_{Environment.ProcessId}_{Guid.NewGuid():N}";
        var server = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);

        var exePath = Environment.ProcessPath;
        if (string.IsNullOrEmpty(exePath))
        {
            server.Dispose();
            LogReceived?.Invoke("[launcher] Не удалось определить путь к CyberBars.exe.");
            return false;
        }

        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = exePath,
                Arguments = $"--core-host {Environment.ProcessId} {pipeName}",
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden
            });
        }
        catch (Exception ex)
        {
            server.Dispose();
            LogReceived?.Invoke($"[launcher] Не удалось запросить права администратора: {ex.Message}");
            return false;
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(20));

        try
        {
            await server.WaitForConnectionAsync(timeoutCts.Token).ConfigureAwait(false);
        }
        catch
        {
            server.Dispose();
            LogReceived?.Invoke("[launcher] Таймаут подключения к фоновому процессу sing-box.");
            return false;
        }

        lock (_sync)
        {
            _pipe = server;
            _writer = new StreamWriter(server, Utf8NoBom, leaveOpen: true) { AutoFlush = true };
            _reader = new StreamReader(server, Utf8NoBom, leaveOpen: true);
            _readCts = new CancellationTokenSource();
        }

        LogReceived?.Invoke("[launcher] Фоновый процесс sing-box (Admin) подключён.");
        _ = ReadLoopAsync(_readCts.Token);
        return true;
    }

    private async Task ReadLoopAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested && _reader != null && _pipe is { IsConnected: true })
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
        finally
        {
            _startTcs?.TrySetResult(false);
        }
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
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(8));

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
                if (_pipe is { IsConnected: true })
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
            WindowsFirewallGuard.ApplyBlockRules(exePaths);
            return;
        }

        try
        {
            TaskCompletionSource<bool>? tcs = null;
            lock (_sync)
            {
                if (_pipe is { IsConnected: true })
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
            WindowsFirewallGuard.ClearAllBlockRules();
            return;
        }

        try
        {
            TaskCompletionSource<bool>? tcs = null;
            lock (_sync)
            {
                if (_pipe is { IsConnected: true })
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

    private void DisposePipeOnly()
    {
        lock (_sync)
        {
            _readCts?.Cancel();
            _readCts?.Dispose();
            _readCts = null;
            try { _writer?.Dispose(); } catch { }
            try { _reader?.Dispose(); } catch { }
            try { _pipe?.Dispose(); } catch { }
            _writer = null;
            _reader = null;
            _pipe = null;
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
                if (_pipe is { IsConnected: true })
                {
                    tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                    _stopTcs = tcs;
                    _writer?.WriteLine("EXIT");
                }
            }
            tcs?.Task.Wait(TimeSpan.FromSeconds(4));
        }
        catch { }
        DisposePipeOnly();
    }
}
