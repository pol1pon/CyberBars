using System.Runtime.InteropServices;

namespace CyberBars.Core.Platform.MacOs;

public sealed class MacOsPathProvider : IPathProvider
{
    public string DataDirectory { get; }
    public string LogsDirectory { get; }
    public string ConfigPath => Path.Combine(DataDirectory, "config.json");
    public string SingBoxConfigPath => Path.Combine(DataDirectory, "sing-box-active.json");
    public string XrayConfigPath => Path.Combine(DataDirectory, "xray-active.json");
    public string SingBoxBinaryName => "sing-box";
    public string XrayBinaryName => "xray";

    public MacOsPathProvider(string? overrideDataDir = null)
    {
        if (!string.IsNullOrWhiteSpace(overrideDataDir))
        {
            DataDirectory = overrideDataDir;
            LogsDirectory = Path.Combine(overrideDataDir, "logs");
        }
        else
        {
            var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            // Never write inside .app/Contents/ — always use standard macOS directories.
            DataDirectory = Path.Combine(home, "Library", "Application Support", "CyberBars");
            LogsDirectory = Path.Combine(home, "Library", "Logs", "CyberBars");
        }

        Directory.CreateDirectory(DataDirectory);
        Directory.CreateDirectory(LogsDirectory);
    }

    public string? LocateBinary(string binaryName)
    {
        var baseDir = AppContext.BaseDirectory;
        var archFolder = RuntimeInformation.ProcessArchitecture == Architecture.Arm64
            ? "osx-arm64"
            : "osx-x64";

        var candidates = new[]
        {
            Path.Combine(baseDir, binaryName),
            Path.Combine(baseDir, "bin", binaryName),
            Path.Combine(baseDir, "bin", archFolder, binaryName),
            Path.Combine(DataDirectory, "bin", binaryName),
            Path.Combine(DataDirectory, binaryName),
            $"/opt/homebrew/bin/{binaryName}",
            $"/usr/local/bin/{binaryName}"
        };

        return candidates.FirstOrDefault(File.Exists);
    }

    public void EnsureExecutable(string binaryPath)
    {
        if (!OperatingSystem.IsMacOS() && !OperatingSystem.IsLinux())
            return;

        try
        {
            if (!File.Exists(binaryPath)) return;
            var mode = File.GetUnixFileMode(binaryPath);
            var execBits = UnixFileMode.UserExecute | UnixFileMode.GroupExecute | UnixFileMode.OtherExecute;
            if ((mode & UnixFileMode.UserExecute) == 0)
                File.SetUnixFileMode(binaryPath, mode | execBits);
        }
        catch { }
    }
}
