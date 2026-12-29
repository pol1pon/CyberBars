#!/usr/bin/env bash
set -euo pipefail

RID="${1:-osx-arm64}"
VERSION="${2:-1.0.0}"

if [[ "${RID}" != "osx-arm64" && "${RID}" != "osx-x64" ]]; then
  echo "Usage: $0 [osx-arm64|osx-x64] [version]" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${REPO_ROOT}/publish/${RID}"
INSTALLER_DIR="${REPO_ROOT}/publish/installers"
APP_DIR="${OUT_DIR}/CyberBars.app"
ICONSET_DIR="${OUT_DIR}/CyberBars.iconset"
ICNS_PATH="${APP_DIR}/Contents/Resources/CyberBars.icns"

mkdir -p "${OUT_DIR}" "${INSTALLER_DIR}"

dotnet publish "${REPO_ROOT}/src/CyberBars.Desktop/CyberBars.Desktop.csproj" \
  -c Release \
  -r "${RID}" \
  --self-contained true \
  -p:Version="${VERSION}" \
  -o "${OUT_DIR}/raw"

rm -rf "${APP_DIR}" "${ICONSET_DIR}"
mkdir -p "${APP_DIR}/Contents/MacOS" "${APP_DIR}/Contents/Resources"
cp -R "${OUT_DIR}/raw/"* "${APP_DIR}/Contents/MacOS/"

# Bundle optional core binaries if present in repo root or publish/
for bin in sing-box xray; do
  if [[ -f "${REPO_ROOT}/${bin}" && ! -f "${APP_DIR}/Contents/MacOS/${bin}" ]]; then
    cp "${REPO_ROOT}/${bin}" "${APP_DIR}/Contents/MacOS/${bin}"
  elif [[ -f "${REPO_ROOT}/publish/${bin}" && ! -f "${APP_DIR}/Contents/MacOS/${bin}" ]]; then
    cp "${REPO_ROOT}/publish/${bin}" "${APP_DIR}/Contents/MacOS/${bin}"
  fi
  if [[ -f "${APP_DIR}/Contents/MacOS/${bin}" ]]; then
    chmod +x "${APP_DIR}/Contents/MacOS/${bin}"
  fi
done

chmod +x "${APP_DIR}/Contents/MacOS/CyberBars"

# Generate programmatic emerald '#' pixel-grid CyberBars.icns icon using Python stdlib PNG + sips/iconutil on macOS
if command -v python3 >/dev/null 2>&1 && command -v iconutil >/dev/null 2>&1 && command -v sips >/dev/null 2>&1; then
  mkdir -p "${ICONSET_DIR}"
  BASE_PNG="${OUT_DIR}/icon_1024.png"
  python3 - "${BASE_PNG}" <<'PYEOF'
import struct, sys, zlib

out_path = sys.argv[1]
size = 1024
bg = (11, 15, 20, 255)
emerald = (0, 229, 153, 255)
dim = (16, 185, 129, 64)

def in_round_rect(x, y, x0, y0, x1, y1, r):
    cx = min(max(x, x0 + r), x1 - r)
    cy = min(max(y, y0 + r), y1 - r)
    return (x - cx) ** 2 + (y - cy) ** 2 <= r * r

def blend(fg, bg_c):
    a = fg[3] / 255.0
    return (
        int(fg[0] * a + bg_c[0] * (1 - a)),
        int(fg[1] * a + bg_c[1] * (1 - a)),
        int(fg[2] * a + bg_c[2] * (1 - a)),
        255,
    )

dim_blended = blend(dim, bg)

def pixel(x, y):
    if not in_round_rect(x, y, 64, 64, 960, 960, 200):
        return (0, 0, 0, 0)
    if not in_round_rect(x, y, 96, 96, 928, 928, 172):
        return emerald
    # 9x9 pixel-grid '#' glyph
    gx0, gy0, gsize = 204, 204, 616
    if gx0 <= x < gx0 + gsize and gy0 <= y < gy0 + gsize:
        cell = gsize / 9.0
        col = int((x - gx0) / cell)
        row = int((y - gy0) / cell)
        lx = (x - gx0) - col * cell
        ly = (y - gy0) - row * cell
        gap = cell * 0.16
        if gap * 0.5 <= lx <= cell - gap * 0.5 and gap * 0.5 <= ly <= cell - gap * 0.5:
            if row in (2, 6) or col in (2, 6):
                return emerald
            return dim_blended
    return bg

def chunk(tag, data):
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

raw = bytearray()
for y in range(size):
    raw.append(0)
    for x in range(size):
        raw.extend(pixel(x, y))

png = b"\x89PNG\r\n\x1a\n"
png += chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
png += chunk(b"IDAT", zlib.compress(bytes(raw), level=6))
png += chunk(b"IEND", b"")

with open(out_path, "wb") as f:
    f.write(png)
PYEOF

  for s in 16 32 128 256 512; do
    sips -z "${s}" "${s}" "${BASE_PNG}" --out "${ICONSET_DIR}/icon_${s}x${s}.png" >/dev/null
    d=$((s * 2))
    sips -z "${d}" "${d}" "${BASE_PNG}" --out "${ICONSET_DIR}/icon_${s}x${s}@2x.png" >/dev/null
  done
  iconutil -c icns "${ICONSET_DIR}" -o "${ICNS_PATH}"
  rm -rf "${ICONSET_DIR}" "${BASE_PNG}"
  echo "Generated icon: ${ICNS_PATH}"
else
  echo "Note: iconutil/sips/python3 not all available; skipping CyberBars.icns generation."
fi

cat > "${APP_DIR}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>CyberBars</string>
  <key>CFBundleDisplayName</key><string>CyberBars</string>
  <key>CFBundleIdentifier</key><string>dev.cyberbars.launcher</string>
  <key>CFBundleVersion</key><string>${VERSION}</string>
  <key>CFBundleShortVersionString</key><string>${VERSION}</string>
  <key>CFBundleExecutable</key><string>CyberBars</string>
  <key>CFBundleIconFile</key><string>CyberBars</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>LSMinimumSystemVersion</key><string>12.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
EOF

# Ad-hoc sign for local execution on macOS
if command -v codesign >/dev/null 2>&1; then
  codesign --force --deep --sign - "${APP_DIR}"
fi

# 1. Build convenient drag-and-drop DMG with /Applications symlink
if command -v hdiutil >/dev/null 2>&1; then
  DMG_STAGE="${OUT_DIR}/dmg_stage"
  DMG_PATH="${INSTALLER_DIR}/CyberBars-${VERSION}-${RID}.dmg"
  rm -rf "${DMG_STAGE}" "${DMG_PATH}"
  mkdir -p "${DMG_STAGE}"
  cp -R "${APP_DIR}" "${DMG_STAGE}/CyberBars.app"
  ln -s /Applications "${DMG_STAGE}/Applications"
  cat > "${DMG_STAGE}/README_MACOS.txt" <<'TXT'
Установка CyberBars на macOS:
1. Перетащите CyberBars.app в папку Applications (Программы).
2. При первом запуске (если macOS предупреждает о неподписанном приложении):
   xattr -cr /Applications/CyberBars.app
3. Для работы VPN-ядра положите macOS-бинарник sing-box (и xray для xhttp)
   в /Applications/CyberBars.app/Contents/MacOS/ и выдайте права chmod +x.
TXT
  hdiutil create -volname "CyberBars ${VERSION}" -srcfolder "${DMG_STAGE}" -ov -format UDZO "${DMG_PATH}"
  rm -rf "${DMG_STAGE}"
  echo "DMG installer ready: ${DMG_PATH}"
fi

# 2. Build native macOS .pkg installer wizard (installs into /Applications + runs postinstall)
if command -v pkgbuild >/dev/null 2>&1 && command -v productbuild >/dev/null 2>&1; then
  PKG_STAGE="${OUT_DIR}/pkg_stage"
  PKG_SCRIPTS="${PKG_STAGE}/scripts"
  COMPONENT_PKG="${PKG_STAGE}/CyberBars-component.pkg"
  DIST_XML="${PKG_STAGE}/distribution.xml"
  FINAL_PKG="${INSTALLER_DIR}/CyberBars-${VERSION}-${RID}.pkg"

  rm -rf "${PKG_STAGE}" "${FINAL_PKG}"
  mkdir -p "${PKG_SCRIPTS}"
  cp "${REPO_ROOT}/installer/macos/postinstall" "${PKG_SCRIPTS}/postinstall"
  chmod +x "${PKG_SCRIPTS}/postinstall"

  pkgbuild \
    --component "${APP_DIR}" \
    --install-location "/Applications" \
    --scripts "${PKG_SCRIPTS}" \
    --identifier "dev.cyberbars.launcher" \
    --version "${VERSION}" \
    "${COMPONENT_PKG}"

  sed "s/__VERSION__/${VERSION}/g" "${REPO_ROOT}/installer/macos/distribution.xml" > "${DIST_XML}"

  productbuild \
    --distribution "${DIST_XML}" \
    --resources "${REPO_ROOT}/installer/macos" \
    --package-path "${PKG_STAGE}" \
    "${FINAL_PKG}"

  rm -rf "${PKG_STAGE}"
  echo "PKG installer ready: ${FINAL_PKG}"
fi

echo "Done: ${APP_DIR}"
