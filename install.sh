#!/usr/bin/env bash
# LeakTrap one-command installer for Mac and Linux.
#
#   Open Terminal and paste:
#   curl -fsSL https://raw.githubusercontent.com/wardust007/leaktrap/main/install.sh | bash
#
# What it does:
#   1. Checks for Python 3.10+ (on a Mac with Homebrew, installs it if missing).
#   2. Downloads the latest LeakTrap into ~/LeakTrap.
#   3. Adds a LeakTrap app (Mac: Applications + Desktop; Linux: app menu + Desktop).
#   4. Opens the LeakTrap dashboard in your browser.
# Run the same command again any time to update. Your reports in ~/LeakTrap/results are kept.
set -euo pipefail

say()  { printf '  \033[36m%s\033[0m\n' "$1"; }
good() { printf '  \033[32m%s\033[0m\n' "$1"; }
warn() { printf '  \033[33m%s\033[0m\n' "$1"; }

find_python() {
  for p in python3 python; do
    if command -v "$p" >/dev/null 2>&1; then
      if "$p" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
        "$p" -c 'import sys; print(sys.executable)'
        return 0
      fi
    fi
  done
  return 1
}

echo
printf '  \033[35mLeakTrap installer\033[0m\n'
echo

# 1. Python
PY="$(find_python || true)"
if [ -z "$PY" ] && [ "$(uname)" = "Darwin" ] && command -v brew >/dev/null 2>&1; then
  say "Python 3.10+ not found. Installing it with Homebrew (one time only)..."
  brew install python
  PY="$(find_python || true)"
fi
if [ -z "$PY" ]; then
  warn "Python 3.10 or newer is needed."
  if [ "$(uname)" = "Darwin" ]; then
    warn "Install it from https://www.python.org/downloads/ then paste the same command again."
    open "https://www.python.org/downloads/" || true
  else
    warn "Install it with your package manager (for example: sudo apt install python3), then run this again."
  fi
  exit 1
fi
good "Python found: $PY"

# 2. Download LeakTrap
APP="${LEAKTRAP_HOME:-$HOME/LeakTrap}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
say "Downloading the latest LeakTrap..."
curl -fsSL "https://github.com/wardust007/leaktrap/archive/refs/heads/main.tar.gz" | tar -xz -C "$TMP" --strip-components=1
mkdir -p "$APP"
rm -rf "$APP/leaktrap"
cp -R "$TMP/." "$APP/"
chmod +x "$APP/Start LeakTrap.command" 2>/dev/null || true
good "Installed to $APP"

# 3. App icon
if [ "$(uname)" = "Darwin" ]; then
  BUNDLE="$HOME/Applications/LeakTrap.app"
  mkdir -p "$BUNDLE/Contents/MacOS" "$BUNDLE/Contents/Resources"
  cat > "$BUNDLE/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>LeakTrap</string>
  <key>CFBundleDisplayName</key><string>LeakTrap</string>
  <key>CFBundleIdentifier</key><string>io.github.wardust007.leaktrap</string>
  <key>CFBundleExecutable</key><string>LeakTrap</string>
  <key>CFBundleIconFile</key><string>leaktrap</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleVersion</key><string>1</string>
</dict></plist>
PLIST
  cat > "$BUNDLE/Contents/MacOS/LeakTrap" <<SCRIPT
#!/bin/bash
# Opens LeakTrap in a Terminal window. Close that window to stop LeakTrap.
open -a Terminal "$APP/Start LeakTrap.command"
SCRIPT
  chmod +x "$BUNDLE/Contents/MacOS/LeakTrap"
  cp "$APP/assets/leaktrap.icns" "$BUNDLE/Contents/Resources/leaktrap.icns" 2>/dev/null || true
  touch "$BUNDLE"
  ln -sfn "$BUNDLE" "$HOME/Desktop/LeakTrap" 2>/dev/null || true
  good "Added LeakTrap to your Applications folder and Desktop."
else
  ENTRY="[Desktop Entry]
Type=Application
Name=LeakTrap
Comment=Test AI models for prompt injection
Exec=bash -c 'cd \"$APP\" && \"$PY\" -m leaktrap ui'
Path=$APP
Icon=$APP/assets/leaktrap.png
Terminal=true
Categories=Development;Security;"
  mkdir -p "$HOME/.local/share/applications"
  printf '%s\n' "$ENTRY" > "$HOME/.local/share/applications/leaktrap.desktop"
  if [ -d "$HOME/Desktop" ]; then
    printf '%s\n' "$ENTRY" > "$HOME/Desktop/leaktrap.desktop"
    chmod +x "$HOME/Desktop/leaktrap.desktop"
    command -v gio >/dev/null 2>&1 && gio set "$HOME/Desktop/leaktrap.desktop" metadata::trusted true 2>/dev/null || true
  fi
  good "Added LeakTrap to your app menu and Desktop."
fi

# 4. Launch
echo
printf '  \033[35m%s\033[0m\n' "Opening the LeakTrap dashboard in your browser..."
printf '  \033[35m%s\033[0m\n' "Next time, just open the LeakTrap app. Close this window to stop LeakTrap."
echo
cd "$APP"
exec "$PY" -m leaktrap ui
