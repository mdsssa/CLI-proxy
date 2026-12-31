#!/bin/sh
# Installs proxy-cli and everything it needs (macOS, Linux).
set -eu

DIR=$(cd "$(dirname "$0")" && pwd)

die() { echo "Error: $*" >&2; exit 1; }

[ -f "$DIR/proxy.py" ] || die "proxy.py must be in the same folder as install.sh"
[ "$(id -u)" -ne 0 ] || die "run without sudo"

case $(uname -s) in
Darwin)
    command -v brew >/dev/null || die "Homebrew is required: https://brew.sh"
    command -v python3 >/dev/null || brew install python
    command -v xray >/dev/null || brew install xray
    BIN="$(brew --prefix)/bin"
    ;;
Linux)
    command -v python3 >/dev/null || die "install python3 first"
    if ! command -v xray >/dev/null; then
        command -v curl >/dev/null || die "install curl first"
        TMP=$(mktemp)
        curl -fsSL -o "$TMP" https://github.com/XTLS/Xray-install/raw/main/install-release.sh
        sudo bash "$TMP" install
        rm -f "$TMP"
    fi
    BIN="$HOME/.local/bin"
    ;;
*)
    die "unsupported system"
    ;;
esac

mkdir -p "$BIN"
install -m 755 "$DIR/proxy.py" "$BIN/proxy"

# macOS: at login, remove a dead system proxy left over from a reboot
if [ "$(uname -s)" = Darwin ]; then
    AGENTS="$HOME/Library/LaunchAgents"
    mkdir -p "$AGENTS"
    cat > "$AGENTS/local.proxy.cleanup.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>Label</key><string>local.proxy.cleanup</string>
  <key>ProgramArguments</key>
  <array><string>$BIN/proxy</string><string>status</string></array>
  <key>RunAtLoad</key><true/>
</dict></plist>
EOF
fi

echo "Installed: $("$BIN/proxy" version) -> $BIN/proxy"
case ":$PATH:" in
    *":$BIN:"*) ;;
    *) echo "Add $BIN to your PATH" ;;
esac
echo "Next: proxy add <subscription-url>, then: proxy"
