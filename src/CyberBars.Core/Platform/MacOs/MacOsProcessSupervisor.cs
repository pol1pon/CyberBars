using System.Diagnostics;
using System.Runtime.InteropServices;

namespace CyberBars.Core.Platform.MacOs;

/// <summary>
/// POSIX process supervisor for macOS.
/// Isolates tracked processes into their own process groups (setpgid),
/// optionally monitors a parent PID with a watchdog, and terminates
/// tracked groups via graceful SIGTERM -> grace period -> SIGKILL.
/// </summary>
public sealed class MacOsProcessSupervisor : IProcessSupervisor
{
    private const int SIGTERM = 15;
    private const int SIGKILL = 9;

    private static readonly TimeSpan DefaultGracePeriod = TimeSpan.FromMilliseconds(1200);

    private readonly object _sync = new();
    private readonly List<Process> _tracked = new();
    private readonly Dictionary<int, int> _processGroups = new();
    private readonly TimeSpan _gracePeriod;
    private readonly CancellationTokenSource? _watchdogCts;
    private bool _disposed;

    public string MechanismName => "POSIX Process Group (SIGTERM → SIGKILL)";

    [DllImport("libc", SetLastError = true)]
    private static extern int kill(int pid, int sig);

    [DllImport("libc", SetLastError = true)]
    private static extern int setpgid(int pid, int pgid);

    public MacOsProcessSupervisor(int? watchedParentPid = null, TimeSpan? gracefulShutdownTimeout = null)
    {
        _gracePeriod = gracefulShutdownTimeout ?? DefaultGracePeriod;

        if (watchedParentPid is > 0)
        {
            _watchdogCts = new CancellationTokenSource();
            StartParentWatchdog(watchedParentPid.Value, _watchdogCts.Token);
        }
    }

    public static bool TryIsolateProcessGroup(Process process)
    {
        if (!OperatingSystem.IsMacOS())
            return false;

        try
        {
            if (process.HasExited)
                return false;

            return setpgid(process.Id, process.Id) == 0;
        }
        catch
        {
            return false;
        }
    }

    public void TrackProcess(Process process)
    {
        lock (_sync)
        {
            if (_disposed) return;

            var pid = -1;
            try
            {
                if (process.HasExited) return;
                pid = process.Id;
                if (TryIsolateProcessGroup(process))
                    _processGroups[pid] = pid;
            }
            catch
            {
                // Keep tracking best-effort even if setpgid isn't permitted (e.g., already exec'd).
            }

            _tracked.Add(process);
        }
    }

    public IReadOnlyList<(int Pid, string Name)> GetActiveProcesses()
    {
        var result = new List<(int Pid, string Name)>();
        lock (_sync)
        {
            for (var i = _tracked.Count - 1; i >= 0; i--)
            {
                var p = _tracked[i];
                try
                {
                    if (p.HasExited)
                    {
                        _processGroups.Remove(SafeGetId(p));
                        p.Dispose();
                        _tracked.RemoveAt(i);
                        continue;
                    }
                    result.Add((p.Id, p.ProcessName));
                }
                catch
                {
                    _tracked.RemoveAt(i);
                }
            }
        }
        return result;
    }

    public void TerminateAll()
    {
        List<(Process Proc, int? Pgid)> snapshot;
        lock (_sync)
        {
            snapshot = new List<(Process, int?)>(_tracked.Count);
            foreach (var proc in _tracked)
            {
                var pid = SafeGetId(proc);
                int? pgid = pid > 0 && _processGroups.TryGetValue(pid, out var g) ? g : null;
                snapshot.Add((proc, pgid));
            }
            _tracked.Clear();
            _processGroups.Clear();
        }

        foreach (var (proc, pgid) in snapshot)
        {
            try
            {
                if (!proc.HasExited)
                {
                    if (OperatingSystem.IsMacOS())
                    {
                        if (pgid is > 0)
                            TryKill(-pgid.Value, SIGTERM);
                        TryKill(proc.Id, SIGTERM);

                        if (!proc.WaitForExit((int)Math.Max(0, _gracePeriod.TotalMilliseconds)))
                        {
                            if (pgid is > 0)
                                TryKill(-pgid.Value, SIGKILL);
                            proc.Kill(entireProcessTree: true);
                        }
                    }
                    else
                    {
                        proc.Kill(entireProcessTree: true);
                    }
                }
            }
            catch { }
            finally
            {
                proc.Dispose();
            }
        }
    }

    public static Process? LaunchAppBundle(
        string appPath,
        string? workingDirectory = null,
        IReadOnlyDictionary<string, string>? environmentVariables = null)
    {
        var cleanPath = appPath.TrimEnd('/', '\\');
        var launcher = new MacOsShellLauncher();
        var resolved = launcher.ResolveAppShortcut(cleanPath);

        if (!string.IsNullOrEmpty(resolved) && File.Exists(resolved))
        {
            var psi = new ProcessStartInfo
            {
                FileName = resolved,
                WorkingDirectory = workingDirectory ?? Path.GetDirectoryName(resolved) ?? string.Empty,
                UseShellExecute = false
            };

            if (environmentVariables != null)
            {
                foreach (var (key, value) in environmentVariables)
                    psi.Environment[key] = value;
            }

            try
            {
                var p = Process.Start(psi);
                if (p != null) return p;
            }
            catch { }
        }

        if (OperatingSystem.IsMacOS() && cleanPath.EndsWith(".app", StringComparison.OrdinalIgnoreCase) && Directory.Exists(cleanPath))
        {
            var openPsi = new ProcessStartInfo
            {
                FileName = "open",
                UseShellExecute = false
            };

            if (environmentVariables != null)
            {
                foreach (var (key, value) in environmentVariables)
                {
                    openPsi.ArgumentList.Add("--env");
                    openPsi.ArgumentList.Add($"{key}={value}");
                }
            }

            openPsi.ArgumentList.Add("-a");
            openPsi.ArgumentList.Add(cleanPath);
            return Process.Start(openPsi);
        }

        return null;
    }

    private void StartParentWatchdog(int parentPid, CancellationToken ct)
    {
        _ = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    using var parent = Process.GetProcessById(parentPid);
                    if (parent.HasExited)
                        break;
                }
                catch
                {
                    break;
                }

                try
                {
                    await Task.Delay(1000, ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
            }

            if (!ct.IsCancellationRequested)
                TerminateAll();
        }, ct);
    }

    private static void TryKill(int target, int signal)
    {
        try { _ = kill(target, signal); } catch { }
    }

    private static int SafeGetId(Process proc)
    {
        try { return proc.Id; } catch { return -1; }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try { _watchdogCts?.Cancel(); } catch { }
        _watchdogCts?.Dispose();
        TerminateAll();
    }
}
