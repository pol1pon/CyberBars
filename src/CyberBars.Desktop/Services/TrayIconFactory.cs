using System.Buffers.Binary;
using System.IO.Compression;
using Avalonia.Controls;

namespace CyberBars.Desktop.Services;

/// <summary>
/// Generates a crisp programmatic RGBA PNG icon for the Window and TrayIcon / macOS Menu Bar
/// without relying on external image assets or platform-specific drawing libraries.
/// </summary>
public static class TrayIconFactory
{
    public static WindowIcon CreateWindowIcon(int size = 32)
    {
        var pngBytes = CreateIconPngBytes(size);
        using var ms = new MemoryStream(pngBytes);
        return new WindowIcon(ms);
    }

    public static byte[] CreateIconPngBytes(int size = 32)
    {
        var pixels = new byte[size * size * 4];

        // Dark Cyber-Minimalism palette
        const byte bgR = 9, bgG = 12, bgB = 16;         // #090C10
        const byte borderR = 30, borderG = 39, borderB = 50; // #1E2732
        const byte emR = 0, emG = 229, emB = 153;       // #00E599
        const byte emDarkR = 16, emDarkG = 185, emDarkB = 129; // #10B981

        var radius = size * 0.22;
        var half = (size - 1) / 2.0;

        for (var y = 0; y < size; y++)
        {
            for (var x = 0; x < size; x++)
            {
                var idx = (y * size + x) * 4;

                // Rounded rectangle SDF
                var qx = Math.Abs(x - half) - (half - radius);
                var qy = Math.Abs(y - half) - (half - radius);
                var dist = Math.Sqrt(Math.Max(qx, 0) * Math.Max(qx, 0) + Math.Max(qy, 0) * Math.Max(qy, 0))
                           + Math.Min(Math.Max(qx, qy), 0) - radius;

                if (dist > 0.5)
                {
                    pixels[idx + 3] = 0;
                    continue;
                }

                var alpha = (byte)Math.Clamp((0.5 - dist) * 255.0, 0, 255);
                var isBorder = dist > -1.35;

                // Normalized coordinates [-1, 1] for '#' emblem
                var nx = (x - half) / (size * 0.5);
                var ny = (y - half) / (size * 0.5);

                const double barOff = 0.24;
                const double barHalfW = 0.085;
                const double barHalfLen = 0.56;

                var inV1 = Math.Abs(nx + barOff) <= barHalfW && Math.Abs(ny) <= barHalfLen;
                var inV2 = Math.Abs(nx - barOff) <= barHalfW && Math.Abs(ny) <= barHalfLen;
                var inH1 = Math.Abs(ny + barOff) <= barHalfW && Math.Abs(nx) <= barHalfLen;
                var inH2 = Math.Abs(ny - barOff) <= barHalfW && Math.Abs(nx) <= barHalfLen;

                if (inV1 || inV2 || inH1 || inH2)
                {
                    // Subtle vertical gradient across the '#' glyph
                    var t = Math.Clamp((ny + 0.6) / 1.2, 0, 1);
                    pixels[idx + 0] = (byte)(emR + (emDarkR - emR) * t);
                    pixels[idx + 1] = (byte)(emG + (emDarkG - emG) * t);
                    pixels[idx + 2] = (byte)(emB + (emDarkB - emB) * t);
                    pixels[idx + 3] = alpha;
                }
                else if (isBorder)
                {
                    pixels[idx + 0] = borderR;
                    pixels[idx + 1] = borderG;
                    pixels[idx + 2] = borderB;
                    pixels[idx + 3] = alpha;
                }
                else
                {
                    pixels[idx + 0] = bgR;
                    pixels[idx + 1] = bgG;
                    pixels[idx + 2] = bgB;
                    pixels[idx + 3] = alpha;
                }
            }
        }

        return EncodePng(size, size, pixels);
    }

    private static byte[] EncodePng(int width, int height, byte[] rgba)
    {
        using var output = new MemoryStream();
        // PNG signature
        output.Write([137, 80, 78, 71, 13, 10, 26, 10]);

        // IHDR
        Span<byte> ihdr = stackalloc byte[13];
        BinaryPrimitives.WriteInt32BigEndian(ihdr[..4], width);
        BinaryPrimitives.WriteInt32BigEndian(ihdr[4..8], height);
        ihdr[8] = 8; // bit depth
        ihdr[9] = 6; // color type RGBA
        ihdr[10] = 0; // compression
        ihdr[11] = 0; // filter
        ihdr[12] = 0; // interlace
        WriteChunk(output, "IHDR"u8, ihdr);

        // Scanlines with filter byte 0
        var stride = width * 4;
        var raw = new byte[height * (stride + 1)];
        for (var y = 0; y < height; y++)
        {
            raw[y * (stride + 1)] = 0;
            Buffer.BlockCopy(rgba, y * stride, raw, y * (stride + 1) + 1, stride);
        }

        using var idatMs = new MemoryStream();
        using (var zlib = new ZLibStream(idatMs, CompressionLevel.Optimal, leaveOpen: true))
        {
            zlib.Write(raw, 0, raw.Length);
        }
        WriteChunk(output, "IDAT"u8, idatMs.ToArray());

        // IEND
        WriteChunk(output, "IEND"u8, []);
        return output.ToArray();
    }

    private static void WriteChunk(Stream stream, ReadOnlySpan<byte> type, ReadOnlySpan<byte> data)
    {
        Span<byte> lenBuf = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(lenBuf, data.Length);
        stream.Write(lenBuf);
        stream.Write(type);
        stream.Write(data);

        var crc = ComputeCrc32(type, data);
        Span<byte> crcBuf = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(crcBuf, crc);
        stream.Write(crcBuf);
    }

    private static uint ComputeCrc32(ReadOnlySpan<byte> type, ReadOnlySpan<byte> data)
    {
        var crc = 0xFFFFFFFFu;
        crc = UpdateCrc(crc, type);
        crc = UpdateCrc(crc, data);
        return ~crc;
    }

    private static uint UpdateCrc(uint crc, ReadOnlySpan<byte> bytes)
    {
        foreach (var b in bytes)
        {
            crc ^= b;
            for (var k = 0; k < 8; k++)
            {
                crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB88320u : (crc >> 1);
            }
        }
        return crc;
    }
}
