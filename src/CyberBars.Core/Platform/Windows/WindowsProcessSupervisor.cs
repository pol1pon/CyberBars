using System.Diagnostics;

namespace CyberBars.Core.Platform.Windows;

public sealed class WindowsProcessSupervisor : IProcessSupervisor
{
    private readonly object _sync = new();
    private readonly List<Process> _tracked = new();
    private WindowsJobObject _job = new();
    private bool _disposed;

    public string MechanismName => "Win32 Job Object (KILL_ON_JOB_CLOSE)";

    public void TrackProcess(Process process)
    {
        lock (_sync)
        {
            if (_disposed) return;
            _job.TryAddProcess(process);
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
        List<Process> snapshot;
        lock (_sync)
        {
            snapshot = new List<Process>(_tracked);
            _tracked.Clear();
            _job.Dispose();
            if (!_disposed)
                _job = new WindowsJobObject();
        }

        foreach (var proc in snapshot)
        {
            try
            {
                if (!proc.HasExited)
                    proc.Kill(entireProcessTree: true);
            }
            catch { }
            finally
            {
                proc.Dispose();
            }
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        TerminateAll();
        _job.Dispose();
    }
}
