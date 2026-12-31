# CLI-proxy

A terminal subscription client built on [Xray-core](https://github.com/XTLS/Xray-core): server menu with pings, subscriptions, system proxy.

Supports VLESS (including Reality), VMess, Trojan, Shadowsocks and JSON subscriptions with ready-made Xray configs. Hysteria2, TUIC and encrypted `happ://` links are not supported.

## Install with the script (macOS, Linux)

On macOS, install [Homebrew](https://brew.sh) first.

```bash
git clone https://github.com/<your-username>/CLI-proxy.git
cd CLI-proxy
./install.sh
```

Do not run it with `sudo`.

## Manual installation

Use this if the script fails. Requires Python 3.8+. Run the commands from the repository folder.

### macOS

```bash
brew install xray
install -m 755 proxy.py "$(brew --prefix)/bin/proxy"
```

Optional: remove a dead system proxy automatically at login.

```bash
mkdir -p ~/Library/LaunchAgents
cat > ~/Library/LaunchAgents/local.proxy.cleanup.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>Label</key><string>local.proxy.cleanup</string>
  <key>ProgramArguments</key>
  <array><string>$(which proxy)</string><string>status</string></array>
  <key>RunAtLoad</key><true/>
</dict></plist>
EOF
```

### Linux

```bash
bash -c "$(curl -L https://github.com/XTLS/Xray-install/raw/main/install-release.sh)" @ install
mkdir -p ~/.local/bin
install -m 755 proxy.py ~/.local/bin/proxy
```

Add `~/.local/bin` to your `PATH` if `proxy` is not found.

### Windows

1. Download Xray-core from the [releases page](https://github.com/XTLS/Xray-core/releases) and unzip it into a folder.
2. Copy `proxy.py` into that folder.
3. Create `proxy.cmd` next to it with this line: `@python "%~dp0proxy.py" %*`
4. Add the folder to your `PATH`.

## Usage

```
proxy                      server menu
proxy add <url>            add a subscription or a single link
proxy update               update all subscriptions
proxy subs                 list subscriptions
proxy rm <number>          remove a subscription
proxy list                 list servers with pings
proxy on [number]          connect
proxy off                  disconnect
proxy status               show current state
proxy system on|off        manage the system proxy or not
proxy version              show version
```

Menu keys: `↑` `↓` select, `Enter` connect, `p` TCP ping, `t` test through the proxy, `d` disconnect, `q` quit.

Local ports: SOCKS5 `127.0.0.1:10808`, HTTP `127.0.0.1:10809`.

This is a system proxy, not a TUN VPN: some apps ignore it. On Linux it is set automatically only in GNOME.

## Troubleshooting

**No internet after a reboot or crash**

```bash
proxy off
```

On macOS, check the result with `scutil --proxy`: `HTTPEnable`, `HTTPSEnable` and `SOCKSEnable` should not be `1`.

**Xray fails to start**

Look at `~/.config/proxy-cli/xray.log`. Close other VPN clients that may use the same ports.

**Using with Tailscale**

Tailscale addresses (`100.64.0.0/10`, `*.ts.net`) bypass the proxy. To leave system settings untouched, run `proxy system off` and set the proxy in each app.

## Uninstall

```bash
proxy off
rm "$(which proxy)"
rm -f ~/Library/LaunchAgents/local.proxy.cleanup.plist   # macOS
rm -rf ~/.config/proxy-cli                               # subscriptions and keys
```

Never commit `~/.config/proxy-cli` or your subscription URL: they contain your keys.
