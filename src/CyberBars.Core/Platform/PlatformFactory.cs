using CyberBars.Core.Platform.MacOs;
using CyberBars.Core.Platform.Windows;

namespace CyberBars.Core.Platform;

public static class PlatformFactory
{
    public static IPlatformService CreateDefault()
    {
        if (OperatingSystem.IsMacOS())
            return new MacOsPlatformService();

        return new WindowsPlatformService();
    }
}
