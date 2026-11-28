#!/usr/bin/env bash
set -euo pipefail

# Builds a portable Linux AppDir & AppImage bundling lindropd, lindrop CLI, and lindrop-gtk.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
APP_DIR="${ROOT_DIR}/target/AppDir"

echo "==> Building release binaries (LTO + stripped)..."
cargo build --manifest-path "${ROOT_DIR}/Cargo.toml" --release \
  -p lindropd -p lindrop-cli -p lindrop-gtk

rm -rf "${APP_DIR}"
mkdir -p "${APP_DIR}/usr/bin" \
         "${APP_DIR}/usr/share/applications" \
         "${APP_DIR}/usr/share/metainfo"

install -Dm755 "${ROOT_DIR}/target/release/lindropd" "${APP_DIR}/usr/bin/lindropd"
install -Dm755 "${ROOT_DIR}/target/release/lindrop" "${APP_DIR}/usr/bin/lindrop"
install -Dm755 "${ROOT_DIR}/target/release/lindrop-gtk" "${APP_DIR}/usr/bin/lindrop-gtk"
install -Dm644 "${ROOT_DIR}/packaging/linux/io.github.indrawan007.LinDrop.desktop" \
  "${APP_DIR}/usr/share/applications/io.github.indrawan007.LinDrop.desktop"
install -Dm644 "${ROOT_DIR}/packaging/linux/io.github.indrawan007.LinDrop.desktop" \
  "${APP_DIR}/io.github.indrawan007.LinDrop.desktop"
install -Dm644 "${ROOT_DIR}/packaging/linux/io.github.indrawan007.LinDrop.metainfo.xml" \
  "${APP_DIR}/usr/share/metainfo/io.github.indrawan007.LinDrop.metainfo.xml"

cat > "${APP_DIR}/AppRun" << 'EOF'
#!/usr/bin/env sh
HERE="$(dirname "$(readlink -f "$0")")"
export PATH="${HERE}/usr/bin:${PATH}"

# Ensure background daemon is running for this user session before opening on-demand GTK4 window
if ! "${HERE}/usr/bin/lindrop" status >/dev/null 2>&1; then
  "${HERE}/usr/bin/lindropd" >/dev/null 2>&1 &
  sleep 0.05
fi

exec "${HERE}/usr/bin/lindrop-gtk" "$@"
EOF
chmod +x "${APP_DIR}/AppRun"

if command -v appimagetool >/dev/null 2>&1; then
  ARCH=x86_64 appimagetool "${APP_DIR}" "${ROOT_DIR}/target/LinDrop-x86_64.AppImage"
  echo "==> Built ${ROOT_DIR}/target/LinDrop-x86_64.AppImage"
else
  echo "==> Prepared AppDir at ${APP_DIR} (install appimagetool to pack final .AppImage)"
fi
