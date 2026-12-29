using CyberBars.Core.Platform;

namespace CyberBars.Core.Platform.Windows;

public sealed class WindowsPathProvider : IPathProvider
{
    public string DataDirectory { get; }
    public string LogsDirectory { get; }
    public string ConfigPath => Path.Combine(DataDirectory, "config.json");
    public string SingBoxConfigPath => Path.Combine(DataDirectory, "sing-box-active.json");
    public string XrayConfigPath => Path.Combine(DataDirectory, "xray-active.json");
    public string SingBoxBinaryName => "sing-box.exe";
    public string XrayBinaryName => "xray.exe";

    public WindowsPathProvider(string? overrideDataDir = null)
    {
        if (!string.IsNullOrWhiteSpace(overrideDataDir))
        {
            DataDirectory = overrideDataDir;
        }
        else
        {
            // Keep portable behavior next to executable when writable.
            var baseDir = AppContext.BaseDirectory;
            DataDirectory = IsDirectoryWritable(baseDir)
                ? baseDir
                : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CyberBars");
        }

        LogsDirectory = Path.Combine(DataDirectory, "logs");
        Directory.CreateDirectory(DataDirectory);
    }

    public string? LocateBinary(string binaryName)
    {
        var baseDir = AppContext.BaseDirectory;
        var candidates = new[]
        {
            Path.Combine(baseDir, binaryName),
            Path.Combine(baseDir, "bin", binaryName),
            Path.Combine(baseDir, "bin", "win-x64", binaryName),
            Path.Combine(DataDirectory, binaryName)
        };

        return candidates.FirstOrDefault(File.Exists);
    }

    public void EnsureExecutable(string binaryPath)
    {
        // Windows determines executability by extension (.exe).
    }

    private static bool IsDirectoryWritable(string dir)
    {
        try
        {
            Directory.CreateDirectory(dir);
            var probe = Path.Combine(dir, $".write_test_{Guid.NewGuid():N}");
            File.WriteAllText(probe, string.Empty);
            File.Delete(probe);
            return true;
        }
        catch
        {
            return false;
        }
    }
}
