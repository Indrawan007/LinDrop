#!/usr/bin/env bash
set -euo pipefail

# Builds a portable Linux AppDir & AppImage bundling lindropd, lindrop CLI, and lindrop-gtk.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
APP_DIR="${ROOT_DIR}/target/AppDir"
OUT_APPIMAGE="${OUT_APPIMAGE:-${ROOT_DIR}/target/LinDrop-x86_64.AppImage}"

if [[ "${SKIP_CARGO_BUILD:-0}" != "1" ]]; then
  echo "==> Building release binaries (LTO + stripped)..."
  cargo build --manifest-path "${ROOT_DIR}/Cargo.toml" --release \
    -p lindropd -p lindrop-cli -p lindrop-gtk
fi

rm -rf "${APP_DIR}"
mkdir -p "${APP_DIR}/usr/bin" \
         "${APP_DIR}/usr/share/applications" \
         "${APP_DIR}/usr/share/icons/hicolor/scalable/apps" \
         "${APP_DIR}/usr/share/metainfo"

install -Dm755 "${ROOT_DIR}/target/release/lindropd" "${APP_DIR}/usr/bin/lindropd"
install -Dm755 "${ROOT_DIR}/target/release/lindrop" "${APP_DIR}/usr/bin/lindrop"
install -Dm755 "${ROOT_DIR}/target/release/lindrop-gtk" "${APP_DIR}/usr/bin/lindrop-gtk"

install -Dm644 "${ROOT_DIR}/packaging/linux/io.github.indrawan007.LinDrop.desktop" \
  "${APP_DIR}/usr/share/applications/io.github.indrawan007.LinDrop.desktop"
install -Dm644 "${ROOT_DIR}/packaging/linux/io.github.indrawan007.LinDrop.desktop" \
  "${APP_DIR}/io.github.indrawan007.LinDrop.desktop"

install -Dm644 "${ROOT_DIR}/packaging/linux/io.github.indrawan007.LinDrop.svg" \
  "${APP_DIR}/usr/share/icons/hicolor/scalable/apps/io.github.indrawan007.LinDrop.svg"
install -Dm644 "${ROOT_DIR}/packaging/linux/io.github.indrawan007.LinDrop.png" \
  "${APP_DIR}/usr/share/icons/hicolor/256x256/apps/io.github.indrawan007.LinDrop.png"
install -Dm644 "${ROOT_DIR}/packaging/linux/io.github.indrawan007.LinDrop.png" \
  "${APP_DIR}/io.github.indrawan007.LinDrop.png"
install -Dm644 "${ROOT_DIR}/packaging/linux/io.github.indrawan007.LinDrop.png" \
  "${APP_DIR}/.DirIcon"

install -Dm644 "${ROOT_DIR}/packaging/linux/io.github.indrawan007.LinDrop.metainfo.xml" \
  "${APP_DIR}/usr/share/metainfo/io.github.indrawan007.LinDrop.metainfo.xml"

cat > "${APP_DIR}/AppRun" << 'EOF'
#!/usr/bin/env sh
HERE="$(dirname "$(readlink -f "$0")")"
export PATH="${HERE}/usr/bin:${PATH}"

# Allow invoking bundled CLI or daemon directly:
#   ./LinDrop-x86_64.AppImage cli status
#   ./LinDrop-x86_64.AppImage daemon
case "${1:-}" in
  cli)
    shift
    exec "${HERE}/usr/bin/lindrop" "$@"
    ;;
  daemon)
    shift
    exec "${HERE}/usr/bin/lindropd" "$@"
    ;;
esac

# Ensure background daemon is running for this user session before opening on-demand GTK4 window
if ! "${HERE}/usr/bin/lindrop" status >/dev/null 2>&1; then
  "${HERE}/usr/bin/lindropd" >/dev/null 2>&1 &
  sleep 0.05
fi

exec "${HERE}/usr/bin/lindrop-gtk" "$@"
EOF
chmod +x "${APP_DIR}/AppRun"

if command -v appimagetool >/dev/null 2>&1; then
  # APPIMAGE_EXTRACT_AND_RUN=1 enables running appimagetool inside CI containers without /dev/fuse
  APPIMAGE_EXTRACT_AND_RUN=1 ARCH=x86_64 appimagetool --no-appstream "${APP_DIR}" "${OUT_APPIMAGE}"
  chmod +x "${OUT_APPIMAGE}"
  echo "==> Built ${OUT_APPIMAGE}"
else
  echo "==> Prepared AppDir at ${APP_DIR} (install appimagetool to pack final .AppImage)"
fi
