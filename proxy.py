#!/usr/bin/env python3
"""proxy - command-line subscription client built on Xray-core."""
import base64
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse as up
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

VERSION = "1.1"
HOME = Path(os.environ.get("PROXY_HOME") or Path.home() / ".config" / "proxy-cli")
DB = HOME / "db.json"
CONF = HOME / "xray.json"
LOG = HOME / "xray.log"
SOCKS, HTTP = 10808, 10809
UA = "v2rayN/7.0"
TEST_URL = "http://www.gstatic.com/generate_204"
WIN = os.name == "nt"
MAC = sys.platform == "darwin"


class Err(Exception):
    pass


# ---------- storage ----------
def load():
    try:
        return json.loads(DB.read_text("utf-8"))
    except FileNotFoundError:
        return {"subs": [], "hwid": uuid.uuid4().hex, "current": None,
                "pid": None, "sysproxy": True}


def save(db):
    HOME.mkdir(parents=True, exist_ok=True)
    tmp = DB.with_suffix(".tmp")
    tmp.write_text(json.dumps(db, ensure_ascii=False, indent=1), "utf-8")
    if not WIN:
        tmp.chmod(0o600)  # contains keys
    tmp.replace(DB)


# ---------- link parsing ----------
def b64(s):
    s = "".join(s.split()).replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8")


def stream(q, host):
    """Transport and security (shared by vless/vmess/trojan)."""
    net = q.get("type") or "tcp"
    net = {"raw": "tcp", "h2": "xhttp", "splithttp": "xhttp"}.get(net, net)
    sec = q.get("security") or "none"
    s = {"network": net, "security": sec}
    path, hh = q.get("path") or "/", q.get("host") or ""
    if net == "ws":
        s["wsSettings"] = {"path": path, "host": hh}
    elif net == "httpupgrade":
        s["httpupgradeSettings"] = {"path": path, "host": hh}
    elif net == "xhttp":
        x = {"path": path, "host": hh, "mode": q.get("mode") or "auto"}
        if q.get("extra"):
            x["extra"] = json.loads(q["extra"])
        s["xhttpSettings"] = x
    elif net == "grpc":
        s["grpcSettings"] = {"serviceName": q.get("serviceName") or "",
                             "authority": q.get("authority") or "",
                             "multiMode": q.get("mode") == "multi"}
    elif net == "tcp" and q.get("headerType") == "http":
        s["tcpSettings"] = {"header": {"type": "http", "request": {
            "path": [path], "headers": {"Host": [hh] if hh else []}}}}

    sni = q.get("sni") or hh or host
    fp = q.get("fp") or "chrome"
    if sec == "tls":
        t = {"serverName": sni, "fingerprint": fp}
        if q.get("alpn"):
            t["alpn"] = q["alpn"].split(",")
        if q.get("pcs"):
            t["pinnedPeerCertSha256"] = q["pcs"]
        s["tlsSettings"] = t
    elif sec == "reality":
        s["realitySettings"] = {
            "serverName": sni, "fingerprint": fp,
            "publicKey": q.get("pbk", ""), "shortId": q.get("sid", ""),
            "spiderX": q.get("spx", "")}
    return s


def server(name, host, port, outbound):
    outbound["tag"] = "proxy"
    return {"name": name or f"{host}:{port}", "host": host, "port": int(port),
            "outbound": outbound}


def parse_link(link):
    scheme = link.split("://", 1)[0].lower()
    if scheme == "vmess":
        j = json.loads(b64(link[8:]))
        host, port = j["add"], int(j["port"])
        net = j.get("net") or "tcp"
        q = {"type": net, "security": j.get("tls") or "none",
             "host": j.get("host"), "path": j.get("path"), "sni": j.get("sni"),
             "alpn": j.get("alpn"), "fp": j.get("fp"), "headerType": j.get("type")}
        if net == "grpc":
            q["serviceName"], q["mode"] = j.get("path"), j.get("type")
        user = {"id": j["id"], "security": j.get("scy") or "auto"}
        return server(j.get("ps"), host, port, {
            "protocol": "vmess",
            "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]},
            "streamSettings": stream(q, host)})

    u = up.urlsplit(link)
    name = up.unquote(u.fragment)
    q = dict(up.parse_qsl(u.query))

    if scheme == "ss":
        body = link[5:].split("#")[0].split("?")[0].rstrip("/")
        if "@" not in body:
            body = b64(body)
        cred, addr = body.rsplit("@", 1)
        cred = up.unquote(cred)
        if ":" not in cred:
            cred = b64(cred)
        method, pwd = cred.split(":", 1)
        a = up.urlsplit("//" + addr)
        if q.get("plugin"):
            raise Err("ss with a plugin is not supported")
        return server(name, a.hostname, a.port, {
            "protocol": "shadowsocks",
            "settings": {"servers": [{"address": a.hostname, "port": a.port,
                                      "method": method, "password": pwd}]}})

    host, port = u.hostname, u.port
    secret = up.unquote(u.username or "")
    if scheme == "vless":
        user = {"id": secret, "encryption": q.get("encryption") or "none"}
        if q.get("flow"):
            user["flow"] = q["flow"]
        return server(name, host, port, {
            "protocol": "vless",
            "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]},
            "streamSettings": stream(q, host)})
    if scheme == "trojan":
        q.setdefault("security", "tls")
        return server(name, host, port, {
            "protocol": "trojan",
            "settings": {"servers": [{"address": host, "port": port, "password": secret}]},
            "streamSettings": stream(q, host)})
    raise Err(f"protocol {scheme}:// is not supported")


def from_config(cfg):
    """Ready-made Xray config from a JSON subscription (many Happ panels send these)."""
    for o in cfg.get("outbounds", []):
        st = o.get("settings", {})
        nodes = st.get("vnext") or st.get("servers")
        if nodes:
            n = nodes[0]
        elif "address" in st:
            n = st
        else:
            continue
        return {"name": cfg.get("remarks") or n["address"], "host": n["address"],
                "port": int(n["port"]), "config": cfg}
    raise Err("no server in config")


def parse_subscription(text):
    text = text.strip()
    servers, errors = [], []
    if text.startswith(("[", "{")):
        data = json.loads(text)
        items, fn = (data if isinstance(data, list) else [data]), from_config
    else:
        if "://" not in text:
            try:
                text = b64(text)
            except ValueError:
                raise Err("unknown subscription format")
        items = [x.strip() for x in text.splitlines() if "://" in x]
        fn = parse_link
    for item in items:
        try:
            servers.append(fn(item))
        except (Err, ValueError, KeyError, TypeError, AttributeError) as e:
            errors.append(str(e))
    return servers, errors


def fetch(url, hwid, ua):
    req = urllib.request.Request(url, headers={
        "User-Agent": ua, "x-hwid": hwid,
        "x-device-os": "Windows" if WIN else "macOS" if MAC else "Linux"})
    # fetch the subscription directly, bypassing the system proxy
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=20) as r:
        return r.read().decode("utf-8-sig"), r.headers


def refresh(db, sub):
    text, headers = fetch(sub["url"], db["hwid"], sub.get("ua") or UA)
    servers, errors = parse_subscription(text)
    if not servers:
        why = "; ".join(sorted(set(errors))[:3]) or "empty response"
        raise Err(f"no servers found ({why})")
    title = headers.get("profile-title") or next(
        (line.split(":", 1)[1].strip() for line in text.splitlines()
         if line.startswith("#profile-title:")), "")
    if title.startswith("base64:"):
        title = b64(title[7:])
    sub["name"] = title or up.urlsplit(sub["url"]).hostname
    sub["servers"] = servers
    print(f"{sub['name']}: {len(servers)} servers"
          + (f", skipped {len(errors)}" if errors else ""))


def all_servers(db):
    return [s for sub in db["subs"] for s in sub["servers"]]


# ---------- Xray ----------
def xray_bin():
    here = Path(__file__).resolve().parent / ("xray.exe" if WIN else "xray")
    path = os.environ.get("XRAY_BIN") or shutil.which("xray") or (str(here) if here.exists() else None)
    if not path:
        raise Err("xray not found. Install Xray-core or set XRAY_BIN")
    return path


def flatten(out):
    """New Xray rejects vnext/servers: fields must sit directly in settings."""
    st = out.get("settings") or {}
    nodes = st.get("vnext") or st.get("servers")
    if out.get("protocol") not in ("vless", "vmess", "trojan", "shadowsocks") or not nodes:
        return out
    flat = {k: v for k, v in st.items() if k not in ("vnext", "servers")}
    node = dict(nodes[0])
    users = node.pop("users", None)
    flat.update(node)
    if users:
        flat.update(users[0])
    return {**out, "settings": flat}


def build(srv, socks, http):
    inbounds = [
        {"tag": "socks", "listen": "127.0.0.1", "port": socks, "protocol": "socks",
         "settings": {"udp": True},
         "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]}},
        {"tag": "http", "listen": "127.0.0.1", "port": http, "protocol": "http",
         "sniffing": {"enabled": True, "destOverride": ["http", "tls"]}}]
    if "config" in srv:
        cfg = dict(srv["config"])
        cfg.pop("remarks", None)
        cfg.pop("meta", None)
    else:
        cfg = {"outbounds": [srv["outbound"], {"tag": "direct", "protocol": "freedom"}]}
    cfg["outbounds"] = [flatten(o) for o in cfg["outbounds"]]
    # always use our own inbounds: a subscription must not expose ports
    cfg["inbounds"] = inbounds
    cfg["log"] = {"loglevel": "warning"}
    cfg.pop("api", None)
    return cfg


def port_open(port):
    with socket.socket() as s:
        s.settimeout(0.3)
        return s.connect_ex(("127.0.0.1", port)) == 0


def spawn(cfg_path, log):
    kw = {"creationflags": 0x08000000 | 0x00000200} if WIN else {"start_new_session": True}
    return subprocess.Popen([xray_bin(), "run", "-c", str(cfg_path)], stdin=subprocess.DEVNULL,
                            stdout=log, stderr=subprocess.STDOUT, **kw)


def wait_port(proc, port, timeout=5):
    end = time.time() + timeout
    while time.time() < end and proc.poll() is None:
        if port_open(port):
            return True
        time.sleep(0.05)
    return False


def is_our_xray(pid):
    if not pid:
        return False
    if WIN:
        out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}"], capture_output=True, text=True,
                             errors="ignore").stdout
        return "xray" in out.lower()
    out = subprocess.run(["ps", "-p", str(pid), "-o", "command="], capture_output=True, text=True).stdout
    return str(CONF) in out


def running(db):
    return is_our_xray(db.get("pid")) and port_open(SOCKS)


def disable_sysproxy():
    if not set_sysproxy(False):
        print("WARNING: could not turn the system proxy off. Turn it off manually in the network settings.")


def stop(db):
    pid = db.get("pid")
    # forget the pid first, so the watchdog knows this stop is intentional
    db["pid"] = None
    save(db)
    if is_our_xray(pid):
        os.kill(pid, signal.SIGTERM)
        for _ in range(40):
            if not port_open(SOCKS):
                break
            time.sleep(0.05)
    if pid:
        disable_sysproxy()


def start_watchdog(pid):
    """Background helper: if Xray dies on its own, remove the system proxy."""
    kw = {"creationflags": 0x08000000 | 0x00000200} if WIN else {"start_new_session": True}
    subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "_watch", str(pid)],
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, **kw)


def watch(pid):
    def cleanup(*_):
        db = load()
        if db.get("pid") == pid:
            set_sysproxy(False)
            db["pid"] = None
            save(db)
        sys.exit(0)

    signal.signal(signal.SIGTERM, cleanup)  # logout / shutdown
    while load().get("pid") == pid:
        if not is_our_xray(pid):
            cleanup()
        time.sleep(3)


def connect(db, srv):
    xray_bin()
    stop(db)
    for p in (SOCKS, HTTP):
        if port_open(p):
            raise Err(f"port {p} is used by another program (close the other VPN client)")
    HOME.mkdir(parents=True, exist_ok=True)
    CONF.write_text(json.dumps(build(srv, SOCKS, HTTP), ensure_ascii=False, indent=1), "utf-8")
    if not WIN:
        CONF.chmod(0o600)
    with open(LOG, "wb") as log:
        proc = spawn(CONF, log)
    if not wait_port(proc, SOCKS):
        proc.kill()
        tail = LOG.read_text("utf-8", "ignore").strip().splitlines()[-3:]
        raise Err("xray failed to start:\n" + "\n".join(tail))
    db["pid"], db["current"] = proc.pid, srv["name"]
    save(db)
    print(f"Connected: {srv['name']}")
    print(f"SOCKS5 127.0.0.1:{SOCKS}, HTTP 127.0.0.1:{HTTP}")
    if db["sysproxy"]:
        if set_sysproxy(True):
            print("System proxy enabled (Tailscale addresses bypass it)")
            start_watchdog(proc.pid)
        else:
            print("System proxy not fully configured, run: proxy status")


# ---------- system proxy ----------
def run(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout


BYPASS = ["localhost", "127.0.0.1", "*.local", "169.254/16", "100.64.0.0/10", "*.ts.net"]
MAC_KINDS = (("webproxy", HTTP), ("securewebproxy", HTTP), ("socksfirewallproxy", SOCKS))


def mac_services():
    lines = run("networksetup", "-listallnetworkservices").splitlines()[1:]
    return [x.lstrip("*") for x in lines]


def mac_leftovers():
    """True if macOS still has our proxy in effect."""
    st = dict(line.strip().split(" : ", 1) for line in run("scutil", "--proxy").splitlines()
              if " : " in line)
    return any(st.get(f"{k}Enable") == "1" and st.get(f"{k}Proxy") == "127.0.0.1"
               and st.get(f"{k}Port") == str(port)
               for k, port in (("HTTP", HTTP), ("HTTPS", HTTP), ("SOCKS", SOCKS)))


def mac_sysproxy(on):
    ok = True
    for svc in mac_services():
        # a failure on one service (e.g. a VPN) must not stop the others
        try:
            for kind, port in MAC_KINDS:
                if on:
                    run("networksetup", f"-set{kind}", svc, "127.0.0.1", str(port))
                else:
                    cur = run("networksetup", f"-get{kind}", svc).splitlines()
                    if "Server: 127.0.0.1" not in cur or f"Port: {port}" not in cur:
                        continue  # not our proxy, leave it alone
                    # "off" alone can stay cached by macOS, so toggle on and off
                    run("networksetup", f"-set{kind}state", svc, "on")
                run("networksetup", f"-set{kind}state", svc, "on" if on else "off")
            if on:
                old = [x for x in run("networksetup", "-getproxybypassdomains", svc).splitlines()
                       if x and " " not in x]
                run("networksetup", "-setproxybypassdomains", svc,
                    *old, *[x for x in BYPASS if x not in old])
        except (OSError, subprocess.CalledProcessError):
            ok = False
    if not on:
        time.sleep(0.5)
        ok = not mac_leftovers()  # trust the real state, not exit codes
    return ok


def win_sysproxy(on):
    import ctypes
    import winreg
    key = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    access = winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key, 0, access) as k:
        if not on:
            try:
                if winreg.QueryValueEx(k, "ProxyServer")[0] != f"127.0.0.1:{HTTP}":
                    return True
            except FileNotFoundError:
                return True
        winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, int(on))
        if on:
            winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, f"127.0.0.1:{HTTP}")
            winreg.SetValueEx(k, "ProxyOverride", 0, winreg.REG_SZ,
                              "localhost;127.*;10.*;192.168.*;100.*;*.ts.net;<local>")
    for opt in (39, 37):  # apply without reboot
        ctypes.windll.wininet.InternetSetOptionW(0, opt, 0, 0)
    return True


def gnome_sysproxy(on):
    base = "org.gnome.system.proxy"
    if on:
        for kind, port in (("http", HTTP), ("https", HTTP), ("socks", SOCKS)):
            run("gsettings", "set", f"{base}.{kind}", "host", "127.0.0.1")
            run("gsettings", "set", f"{base}.{kind}", "port", str(port))
        run("gsettings", "set", base, "ignore-hosts",
            "['localhost', '127.0.0.0/8', '100.64.0.0/10', '*.ts.net']")
    elif run("gsettings", "get", f"{base}.socks", "port").strip() != str(SOCKS):
        return True
    run("gsettings", "set", base, "mode", "manual" if on else "none")
    return True


def set_sysproxy(on):
    try:
        return (win_sysproxy if WIN else mac_sysproxy if MAC else gnome_sysproxy)(on)
    except FileNotFoundError:
        return not on  # no such tool (non-GNOME Linux): nothing to turn off
    except (OSError, subprocess.CalledProcessError):
        return False


# ---------- pings ----------
def tcp_ping(srv):
    try:
        t = time.perf_counter()
        with socket.create_connection((srv["host"], srv["port"]), timeout=3):
            return int((time.perf_counter() - t) * 1000)
    except OSError:
        return -1


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def real_ping(srv):
    """Request through the proxy itself: shows whether the server really works."""
    socks, http = free_port(), free_port()
    with tempfile.TemporaryDirectory() as d:
        cfg = Path(d) / "c.json"
        cfg.write_text(json.dumps(build(srv, socks, http)), "utf-8")
        proc = spawn(cfg, subprocess.DEVNULL)
        try:
            if not wait_port(proc, http):
                return -1
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{http}"}))
            t = time.perf_counter()
            with opener.open(TEST_URL, timeout=6) as r:
                if r.status != 204:
                    return -1
            return int((time.perf_counter() - t) * 1000)
        except OSError:
            return -1
        except Exception:
            return -1
        finally:
            proc.kill()
            proc.wait()


# ---------- menu ----------
def read_key():
    if WIN:
        import msvcrt
        c = msvcrt.getwch()
        if c in ("\x00", "\xe0"):
            return {"H": "up", "P": "down"}.get(msvcrt.getwch(), "")
        return {"\r": "enter", "\x1b": "q", "\x03": "q"}.get(c, c.lower())
    import select
    import termios
    import tty
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)
        c = os.read(fd, 1)
        if c == b"\x1b":
            if not select.select([fd], [], [], 0.05)[0]:
                return "q"
            seq = os.read(fd, 8)
            return "up" if seq.endswith(b"A") else "down" if seq.endswith(b"B") else ""
        if c in (b"\r", b"\n"):
            return "enter"
        return c.decode("ascii", "ignore").lower()
    except KeyboardInterrupt:
        return "q"
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def fmt(ms):
    if ms is None:
        return "      "
    if ms < 0:
        return "\033[31m  ✗   \033[0m"
    color = 32 if ms < 150 else 33 if ms < 400 else 31
    return f"\033[{color}m{ms:4} ms\033[0m"


def draw(db, servers, pings, pos, note):
    """Redraw over the previous frame without clearing the screen (no flicker)."""
    cols, rows = shutil.get_terminal_size()
    height = min(len(servers), max(1, rows - 7))
    top = max(0, min(pos - height // 2, len(servers) - height))
    on = running(db)
    dim, bold, reset = "\033[2m", "\033[1m", "\033[0m"
    status = (f"\033[32m●{reset} connected: {db['current']}"[:cols + 9] if on
              else f"{dim}○ disconnected{reset}")
    # subscription of the selected server
    names = [sub["name"] for sub in db["subs"] for _ in sub["servers"]]
    title = " ".join(names[pos].split())[:max(8, cols - 12)]
    out = [f" {bold}{title}{reset}  {dim}{pos + 1}/{len(servers)}{reset}", " " + status, ""]
    for i in range(top, top + height):
        s = servers[i]
        name = s["name"][:max(8, cols - 20)]
        cursor = "›" if i == pos else " "
        if i == pos:
            name = f"{bold}\033[36m{name}{reset}"
        mark = f"\033[32m●{reset}" if on and s["name"] == db["current"] else " "
        out.append(f" {cursor} {mark} {fmt(pings.get(i))}  {name}")
    out += ["",
            dim + " ↑↓ select   Enter connect   q quit"[:cols] + reset,
            dim + " p ping   t test   d disconnect"[:cols] + reset,
            " " + " ".join(note.split())[:max(0, cols - 2)]]
    frame = "\n".join(line + "\033[K" for line in out[:rows])
    sys.stdout.write("\033[H" + frame + "\033[J")
    sys.stdout.flush()


def menu(db):
    servers = all_servers(db)
    if not servers:
        print("No servers. Add a subscription: proxy add <url>")
        return
    if not sys.stdin.isatty():
        raise Err("the menu needs a terminal, use proxy list")
    if WIN:
        os.system("")  # enables ANSI
    pings = {}
    pos = next((i for i, s in enumerate(servers) if s["name"] == db["current"]), 0)

    def ping_all():
        draw(db, servers, pings, pos, "Pinging...")
        with ThreadPoolExecutor(32) as ex:
            pings.update(enumerate(ex.map(tcp_ping, servers)))

    def loop():
        nonlocal pos
        note = ""
        while True:
            draw(db, servers, pings, pos, note)
            note = ""
            k = read_key()
            if k in ("up", "k"):
                pos = (pos - 1) % len(servers)
            elif k in ("down", "j"):
                pos = (pos + 1) % len(servers)
            elif k == "p":
                ping_all()
            elif k == "t":
                draw(db, servers, pings, pos, "Testing through proxy...")
                try:
                    pings[pos] = real_ping(servers[pos])
                except Err as e:
                    note = str(e)
            elif k == "d":
                stop(db)
            elif k == "enter":
                return pos
            elif k == "q":
                return None

    def screen(on):
        # alternate screen, no cursor, no line wrap
        sys.stdout.write("\033[?1049h\033[?25l\033[?7l\033[2J" if on
                         else "\033[?7h\033[?25h\033[?1049l")
        sys.stdout.flush()

    screen(True)
    try:
        ping_all()
        chosen = loop()
    except KeyboardInterrupt:
        chosen = None
    finally:
        screen(False)
    if chosen is not None:
        connect(db, servers[chosen])
HELP = """proxy                    server selection menu
proxy add <url> [--ua X] add a subscription or a single link (vless:// etc.)
proxy update             update all subscriptions
proxy subs               list subscriptions
proxy rm <number>        remove a subscription
proxy list               list servers with pings
proxy on [number]        connect (no number: last used server)
proxy off                disconnect
proxy status             show current state
proxy version            show version
proxy system on|off      manage the system proxy or not (default: on)"""


def index(value, items):
    if not value.isdigit() or not 1 <= int(value) <= len(items):
        raise Err(f"expected a number from 1 to {len(items)}")
    return int(value) - 1


def cli(argv):
    cmd, args = (argv[0], argv[1:]) if argv else ("", [])
    if cmd == "_watch" and args:
        return watch(int(args[0]))
    if cmd in ("version", "-v", "--version"):
        return print(f"proxy {VERSION}")
    db = load()
    save(db)
    # leftovers from a reboot or crash: remove the dead proxy
    if db.get("pid") and not running(db):
        stop(db)
    if cmd == "":
        menu(db)
    elif cmd == "add" and args:
        url = args[0]
        ua = args[2] if len(args) > 2 and args[1] == "--ua" else None
        if url.startswith(("http://", "https://")):
            sub = next((s for s in db["subs"] if s["url"] == url), None)
            new = sub is None
            sub = sub or {"url": url}
            if ua:
                sub["ua"] = ua
            refresh(db, sub)
            if new:
                db["subs"].append(sub)
        elif url.startswith("happ://"):
            raise Err("happ:// links are encrypted and only work in Happ; use a regular https URL")
        else:
            db["subs"].append({"url": url, "name": "manual", "servers": [parse_link(url)]})
            print("Server added")
        save(db)
    elif cmd == "update":
        for sub in db["subs"]:
            if sub["url"].startswith("http"):
                try:
                    refresh(db, sub)
                except (Err, OSError, ValueError) as e:
                    print(f"{sub['name']}: error: {e}")
        save(db)
    elif cmd == "subs":
        for i, s in enumerate(db["subs"], 1):
            print(f"{i}. {s['name']} ({len(s['servers'])})")
    elif cmd == "rm" and args:
        gone = db["subs"].pop(index(args[0], db["subs"]))
        save(db)
        print("Removed:", gone["name"])
    elif cmd == "list":
        servers = all_servers(db)
        with ThreadPoolExecutor(32) as ex:
            for i, (s, ms) in enumerate(zip(servers, ex.map(tcp_ping, servers)), 1):
                print(f"{i:3}. {fmt(ms)}  {s['name']}")
    elif cmd == "on":
        servers = all_servers(db)
        if not servers:
            raise Err("no servers: proxy add <url>")
        if args:
            srv = servers[index(args[0], servers)]
        else:
            srv = next((s for s in servers if s["name"] == db["current"]), servers[0])
        connect(db, srv)
    elif cmd == "off":
        stop(db)
        disable_sysproxy()  # even if the client thinks it is already disconnected
        print("Disconnected")
    elif cmd == "status":
        print(f"Connected: {db['current']}" if running(db) else "Disconnected")
        print(f"System proxy management: {'on' if db['sysproxy'] else 'off'}")
        if MAC:
            print(f"Our system proxy active: {'yes' if mac_leftovers() else 'no'}")
    elif cmd == "system" and args and args[0] in ("on", "off"):
        db["sysproxy"] = args[0] == "on"
        if running(db):
            set_sysproxy(db["sysproxy"])
            if db["sysproxy"]:
                start_watchdog(db["pid"])
        elif not db["sysproxy"]:
            disable_sysproxy()
        save(db)
    else:
        print(HELP)


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        cli(sys.argv[1:])
    except (Err, OSError, ValueError) as e:
        sys.exit(f"Error: {e}")
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    main()
