#!/bin/bash
# Build the native macOS app and an archive for the current machine's architecture.
set -euo pipefail

cd "$(dirname "$0")/.."
if [[ "$(uname -s)" != Darwin ]]; then
    echo "Build the Mac release on macOS." >&2
    exit 1
fi

builder="${PYINSTALLER:-.venv/bin/pyinstaller}"
if [[ ! -x "$builder" ]]; then
    builder="$(command -v "${PYINSTALLER:-pyinstaller}")" || {
        echo "Install PyInstaller in the project environment before building." >&2
        exit 1
    }
fi

mkdir -p dist
stage="$(mktemp -d "$PWD/dist/.flashlock-build.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
app="$stage/FlashLock.app"
arch="$(uname -m)"
archive="FlashLock-macOS-$arch.zip"
"$builder" --onedir --windowed --name FlashLock --target-arch "$arch" \
    --osx-bundle-identifier io.github.id-endtity.flashlock \
    --specpath "$stage" --workpath "$stage/work" --distpath "$stage" \
    "$PWD/flashlock_cli.py"
plutil -replace CFBundleShortVersionString -string 2.1.0 "$app/Contents/Info.plist"
plutil -replace CFBundleVersion -string 2.1.0 "$app/Contents/Info.plist"
plutil -lint "$app/Contents/Info.plist"
codesign --force --sign - "$app"
codesign --verify --deep --strict "$app"
ditto -c -k --keepParent "$app" "$stage/$archive"

# Install the verified outputs without disturbing unrelated builds.
rm -rf dist/FlashLock.app
mv "$app" dist/FlashLock.app
mv "$stage/$archive" "dist/$archive"
echo "Built dist/FlashLock.app and dist/$archive"
