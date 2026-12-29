#!/usr/bin/env python3
"""
Cross-platform macOS .app + .dmg (ISO-9660 + Rock Ridge 1.12) + .tar.gz packager.
Runs on Windows/Linux/macOS without requiring hdiutil.
Preserves POSIX 0755 executable bits on CyberBars/sing-box/xray and creates an /Applications symlink.
"""
import argparse
import io
import os
import shutil
import struct
import sys
import tarfile
import zlib
from pathlib import Path

import pycdlib


def make_cyberbars_png(size: int) -> bytes:
    bg = (11, 15, 20, 255)
    emerald = (0, 229, 153, 255)
    dim = (12, 57, 46, 255)

    r_outer = size * 0.195
    r_inner = size * 0.168
    pad_outer = size * 0.0625
    pad_inner = size * 0.09375

    def in_round_rect(x: float, y: float, x0: float, y0: float, x1: float, y1: float, r: float) -> bool:
        cx = min(max(x, x0 + r), x1 - r)
        cy = min(max(y, y0 + r), y1 - r)
        dx = x - cx
        dy = y - cy
        return dx * dx + dy * dy <= r * r

    gx0 = size * 0.20
    gsize = size * 0.60
    cell = gsize / 9.0
    gap = cell * 0.16

    raw = bytearray()
    for y in range(size):
        raw.append(0)
        for x in range(size):
            if not in_round_rect(x, y, pad_outer, pad_outer, size - pad_outer, size - pad_outer, r_outer):
                raw.extend((0, 0, 0, 0))
            elif not in_round_rect(x, y, pad_inner, pad_inner, size - pad_inner, size - pad_inner, r_inner):
                raw.extend(emerald)
            elif gx0 <= x < gx0 + gsize and gx0 <= y < gx0 + gsize:
                col = int((x - gx0) / cell)
                row = int((y - gx0) / cell)
                lx = (x - gx0) - col * cell
                ly = (y - gx0) - row * cell
                if gap * 0.5 <= lx <= cell - gap * 0.5 and gap * 0.5 <= ly <= cell - gap * 0.5:
                    raw.extend(emerald if (row in (2, 6) or col in (2, 6)) else dim)
                else:
                    raw.extend(bg)
            else:
                raw.extend(bg)

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    png = b"\x89PNG\r\n\x1a\n"
    png += chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(bytes(raw), level=6))
    png += chunk(b"IEND", b"")
    return png


def make_icns(out_path: Path) -> None:
    entries = [
        (b"ic07", 128),
        (b"ic08", 256),
        (b"ic09", 512),
    ]
    body = bytearray()
    for ostype, sz in entries:
        png_bytes = make_cyberbars_png(sz)
        body.extend(ostype)
        body.extend(struct.pack(">I", 8 + len(png_bytes)))
        body.extend(png_bytes)

    header = b"icns" + struct.pack(">I", 8 + len(body))
    out_path.write_bytes(header + bytes(body))


def write_info_plist(out_path: Path, version: str) -> None:
    plist = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>CyberBars</string>
  <key>CFBundleDisplayName</key><string>CyberBars</string>
  <key>CFBundleIdentifier</key><string>dev.cyberbars.launcher</string>
  <key>CFBundleVersion</key><string>{version}</string>
  <key>CFBundleShortVersionString</key><string>{version}</string>
  <key>CFBundleExecutable</key><string>CyberBars</string>
  <key>CFBundleIconFile</key><string>CyberBars</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>LSMinimumSystemVersion</key><string>12.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
"""
    out_path.write_text(plist, encoding="utf-8", newline="\n")


def iso_short_name(idx: int, is_dir: bool) -> str:
    return f"D{idx:05d}" if is_dir else f"F{idx:05d}.BIN;1"


def build_dmg(app_dir: Path, dmg_path: Path, version: str, readme_text: str) -> None:
    iso = pycdlib.PyCdlib()
    iso.new(
        interchange_level=3,
        joliet=3,
        rock_ridge="1.12",
        vol_ident=f"CYBERBARS_{version.replace('.', '_')}"[:32],
    )

    counter = [0]

    def next_iso(is_dir: bool) -> str:
        counter[0] += 1
        return iso_short_name(counter[0], is_dir)

    exec_names = {"CyberBars", "sing-box", "xray"}

    # Add README_MACOS.txt at root
    readme_bytes = readme_text.encode("utf-8")
    iso.add_fp(
        io.BytesIO(readme_bytes),
        len(readme_bytes),
        iso_path="/README.TXT;1",
        joliet_path="/README_MACOS.txt",
        rr_name="README_MACOS.txt",
        file_mode=0o100644,
    )

    # Add /Applications symlink at root for drag-and-drop install
    iso.add_symlink(
        symlink_path="/APPLICAT",
        rr_symlink_name="Applications",
        rr_path="/Applications",
        joliet_path="/Applications",
    )

    # Recursively add CyberBars.app
    root_iso_dir = "/CYBERBAR"
    iso.add_directory(
        iso_path=root_iso_dir,
        joliet_path="/CyberBars.app",
        rr_name="CyberBars.app",
        file_mode=0o040755,
    )

    dir_map: dict[Path, tuple[str, str]] = {app_dir: (root_iso_dir, "/CyberBars.app")}

    for dirpath, dirnames, filenames in os.walk(app_dir):
        cur = Path(dirpath)
        parent_iso, parent_joliet = dir_map[cur]

        dirnames.sort()
        filenames.sort()

        for dname in dirnames:
            child = cur / dname
            iso_seg = next_iso(True)
            child_iso = f"{parent_iso}/{iso_seg}"
            child_joliet = f"{parent_joliet}/{dname}"
            iso.add_directory(
                iso_path=child_iso,
                joliet_path=child_joliet,
                rr_name=dname,
                file_mode=0o040755,
            )
            dir_map[child] = (child_iso, child_joliet)

        for fname in filenames:
            fpath = cur / fname
            iso_seg = next_iso(False)
            child_iso = f"{parent_iso}/{iso_seg}"
            child_joliet = f"{parent_joliet}/{fname}"
            is_exec = (fname in exec_names) or fname.endswith(".dylib")
            mode = 0o100755 if is_exec else 0o100644
            iso.add_file(
                str(fpath),
                iso_path=child_iso,
                joliet_path=child_joliet,
                rr_name=fname,
                file_mode=mode,
            )

    dmg_path.parent.mkdir(parents=True, exist_ok=True)
    if dmg_path.exists():
        dmg_path.unlink()
    iso.write(str(dmg_path))
    iso.close()


def build_tar_gz(app_dir: Path, tar_path: Path) -> None:
    exec_names = {"CyberBars", "sing-box", "xray"}
    with tarfile.open(tar_path, "w:gz") as tf:
        for dirpath, dirnames, filenames in os.walk(app_dir):
            cur = Path(dirpath)
            rel_dir = cur.relative_to(app_dir.parent).as_posix()
            ti_dir = tarfile.TarInfo(name=rel_dir)
            ti_dir.type = tarfile.DIRTYPE
            ti_dir.mode = 0o755
            tf.addfile(ti_dir)

            for fname in sorted(filenames):
                fpath = cur / fname
                rel_file = fpath.relative_to(app_dir.parent).as_posix()
                ti = tf.gettarinfo(str(fpath), arcname=rel_file)
                ti.mode = 0o755 if (fname in exec_names or fname.endswith(".dylib")) else 0o644
                with open(fpath, "rb") as f:
                    tf.addfile(ti, f)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rid", required=True, choices=["osx-arm64", "osx-x64"])
    parser.add_argument("--version", default="1.0.0")
    parser.add_argument("--raw-dir", required=True)
    parser.add_argument("--bins-dir", default="")
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args()

    raw_dir = Path(args.raw_dir)
    out_dir = Path(args.out_dir)
    stage_dir = out_dir / f"_stage_{args.rid}"
    app_dir = stage_dir / "CyberBars.app"
    macos_dir = app_dir / "Contents" / "MacOS"
    res_dir = app_dir / "Contents" / "Resources"

    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    macos_dir.mkdir(parents=True, exist_ok=True)
    res_dir.mkdir(parents=True, exist_ok=True)

    # Copy published .NET files
    for item in raw_dir.iterdir():
        if item.suffix == ".pdb":
            continue
        dst = macos_dir / item.name
        if item.is_dir():
            shutil.copytree(item, dst)
        else:
            shutil.copy2(item, dst)

    # Copy bundled macOS sing-box / xray if provided
    if args.bins_dir:
        bins_path = Path(args.bins_dir)
        for bname in ("sing-box", "xray"):
            src = bins_path / bname
            if src.exists():
                shutil.copy2(src, macos_dir / bname)

    write_info_plist(app_dir / "Contents" / "Info.plist", args.version)
    make_icns(res_dir / "CyberBars.icns")

    readme = (
        "Установка CyberBars на macOS:\n"
        "1. Перетащите CyberBars.app в папку Applications (Программы).\n"
        "2. Так как образ собран без Apple Developer ID (ad-hoc), при первом запуске выполните в Терминале:\n"
        "   xattr -cr /Applications/CyberBars.app\n"
        "   codesign --force --deep --sign - /Applications/CyberBars.app\n"
        "3. Запустите CyberBars из Программ (или через Launchpad).\n"
    )

    tar_path = out_dir / f"CyberBars-{args.version}-{args.rid}.tar.gz"
    build_tar_gz(app_dir, tar_path)

    shutil.rmtree(stage_dir)
    print(f"TAR ready: {tar_path} ({tar_path.stat().st_size / (1024*1024):.1f} MB)")


if __name__ == "__main__":
    main()
