#!/usr/bin/env python3
"""lan-sync 控制台：一个容器同时扮演「接收端」和「发送端」，带 Web UI。

只用标准库，镜像里不需要 pip 装任何东西。
"""
import concurrent.futures
import hashlib
import json
import ipaddress
import os
import re
import secrets
import shlex
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

APP_VERSION = "2.24.0"
CONFIG_DIR = Path(os.environ.get("CONFIG_DIR", "/config"))
DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
SSH_DIR = Path(os.environ.get("SSH_DIR", "/ssh"))
WEB_PORT = int(os.environ.get("WEB_PORT", "18089"))
WEB_ROOT = Path(os.environ.get("WEB_ROOT", "/app/web"))
SSHD_CTL = os.environ.get("SSHD_CTL", "/opt/lansync/sshd-ctl.sh")
SSH_PORT = int(os.environ.get("SSH_PORT", "19722"))
SYNC_USER = os.environ.get("SYNC_USER", "lansync")
CONFIG_FILE = CONFIG_DIR / "config.json"
KEYS_DIR = SSH_DIR / "keys"
KEY_FILE = KEYS_DIR / "id_ed25519"
AUTH_KEYS = SSH_DIR / "authorized_keys"
KNOWN_HOSTS = Path(os.environ.get("KNOWN_HOSTS", "/root/.ssh/known_hosts"))
LOG_DIR = CONFIG_DIR / "logs"
HISTORY_DIR = CONFIG_DIR / "history"
HISTORY_KEEP = 200

cfg_lock = threading.RLock()
cfg = {}
running = {}          # task_id -> bool
task_logs = {}        # task_id -> deque[str]
task_status = {}      # task_id -> dict
running_procs = {}    # task_id -> Popen，用于取消本轮
cancel_requested = set()
retry_state = {}      # task_id -> {"tries": n, "at": ts}  失败后的自动重试
_speed_track = {}     # task_id -> (已传字节, 时间)，用来自己算速度
start_lock = threading.Lock()
pending_start = set()


# ---------------------------------------------------------------- 配置
def default_config():
    return {
        "node_name": socket.gethostname() or "lan-sync",
        "pair_code": "".join(secrets.choice("0123456789") for _ in range(6)),
        "allow_receive": True,
        "ssh_port": SSH_PORT,
        "web_port": WEB_PORT,
        "peers": [],
        "tasks": [],
        "incoming": [],
        "notify": {"enabled": False, "webhook": "", "on": "fail",
                   "channels": [], "offline_enabled": False, "offline_hours": 24,
                   "done_enabled": False, "done_idle_min": 3,
                   "on_start": False, "skip_empty": True, "fail_threshold": 3},
        "auth": {"enabled": False, "user": "admin", "salt": "", "hash": "", "sessions": {}},
        "startup_sync": False,
        "startup_delay": 15,
        "portable_mode": False,
        "ui_browse": True,
        "progress_enabled": True,
        "ui_diag": True,
        # 公网/安全（2.17.0）
        "console_local_only": True,
        "pair_rotate": True,
        "max_parallel": 1,
        "retry_enabled": False,
        "retry_times": 3,
        "retry_delay": 60,
    }


def load_config():
    global cfg
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    if CONFIG_FILE.exists():
        try:
            cfg = json.loads(CONFIG_FILE.read_text("utf-8"))
        except Exception:
            cfg = default_config()
    else:
        cfg = default_config()
    base = default_config()
    for k, v in base.items():
        cfg.setdefault(k, v)
    # 字典型配置（notify / auth）逐键补齐，老配置升级后也能拿到新开关的默认值
    for k in ("notify", "auth"):
        if isinstance(cfg.get(k), dict):
            for kk, vv in base[k].items():
                cfg[k].setdefault(kk, vv)
        else:
            cfg[k] = base[k]
    save_config()


def save_config():
    with cfg_lock:
        tmp = CONFIG_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), "utf-8")
        tmp.replace(CONFIG_FILE)


def new_id(prefix):
    return prefix + secrets.token_hex(4)


# ---------------------------------------------------------------- 公网防护
ALLOW_PUBLIC_CONSOLE = os.environ.get("ALLOW_PUBLIC_CONSOLE") == "1"

# 这几条是机器对机器要用的（配对、版本探测、公钥刷新），即使控制台限制成内网也要能通
PUBLIC_OK_PATHS = {"/api/info", "/api/login_info", "/api/pair_request", "/api/keys/apply"}

_LOCAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
    "169.254.0.0/16",       # 链路本地
    "100.64.0.0/10",        # Tailscale / 运营商 CGNAT，组网工具都在这段
    "::1/128", "fc00::/7", "fe80::/10",
)]


def is_local_source(ip):
    """来源地址是不是内网 / VPN 隧道（不是公网地址）。"""
    ip = (ip or "").strip()
    if ip.startswith("::ffff:"):
        ip = ip[7:]
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _LOCAL_NETS if net.version == addr.version)


_throttle = {}          # ip -> {"fails":[ts], "until":ts}
_throttle_lock = threading.Lock()
THROTTLE_MAX_FAILS = 5
THROTTLE_WINDOW = 600
THROTTLE_LOCK_SEC = 600


def throttle_blocked(ip):
    with _throttle_lock:
        return float((_throttle.get(ip) or {}).get("until") or 0) > time.time()


def throttle_fail(ip, what="配对"):
    """10 分钟内错 5 次，锁 10 分钟。公网上放任爆破 6 位配对码是几小时的事。"""
    now = time.time()
    with _throttle_lock:
        st = _throttle.setdefault(ip, {"fails": [], "until": 0})
        st["fails"] = [t for t in st["fails"] if now - t < THROTTLE_WINDOW] + [now]
        if len(st["fails"]) >= THROTTLE_MAX_FAILS:
            st["until"] = now + THROTTLE_LOCK_SEC
            st["fails"] = []
            locked = True
        else:
            locked = False
    if locked:
        log_line("system", f"{what}失败次数过多（来源 {ip}），锁定 10 分钟")


def throttle_ok(ip):
    with _throttle_lock:
        _throttle.pop(ip, None)


def new_pair_code():
    return "".join(secrets.choice("0123456789") for _ in range(6))


# ---------------------------------------------------------------- 工具
def local_ip():
    try:
        out = subprocess.run(["ip", "route", "get", "1.1.1.1"], capture_output=True, text=True, timeout=5).stdout
        m = re.search(r"src\s+(\S+)", out)
        if m:
            return m.group(1)
    except Exception:
        pass
    try:
        return socket.gethostbyname(socket.gethostname())
    except Exception:
        return "127.0.0.1"


def ssh_prefix(peer, key=KEY_FILE):
    return [
        "ssh", "-p", str(peer.get("port", SSH_PORT)), "-i", str(key),
        "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
        "-o", f"UserKnownHostsFile={KNOWN_HOSTS}", "-o", "ConnectTimeout=5",
        "-o", "ServerAliveInterval=30", "-o", "LogLevel=ERROR",
    ]


def ensure_keypair():
    KEYS_DIR.mkdir(parents=True, exist_ok=True)
    KEY_FILE.chmod(0o600) if KEY_FILE.exists() else None
    if not KEY_FILE.exists():
        subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-C", "lan-sync",
                        "-f", str(KEY_FILE), "-q"], check=True)
        KEY_FILE.chmod(0o600)
        (KEYS_DIR / "id_ed25519.pub").chmod(0o644)


def pubkey():
    p = KEYS_DIR / "id_ed25519.pub"
    return p.read_text("utf-8").strip() if p.exists() else ""


def log_line(task_id, text):
    buf = task_logs.setdefault(task_id, deque(maxlen=800))
    stamp = time.strftime("%m-%d %H:%M:%S")
    for line in str(text).rstrip().splitlines():
        buf.append(f"[{stamp}] {line}")
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        with open(LOG_DIR / f"{task_id}.log", "a", encoding="utf-8") as f:
            f.write("\n".join(f"[{stamp}] {l}" for l in str(text).rstrip().splitlines()) + "\n")
    except Exception:
        pass


# ---------------------------------------------------------------- 任务历史
def history_path(tid):
    return HISTORY_DIR / f"{re.sub(r'[^A-Za-z0-9_.-]', '_', str(tid))}.jsonl"


def history_append(tid, entry):
    """一轮一条，超过 HISTORY_KEEP 条就把最旧的丢掉。"""
    try:
        HISTORY_DIR.mkdir(parents=True, exist_ok=True)
        p = history_path(tid)
        lines = []
        if p.exists():
            lines = p.read_text("utf-8", "ignore").strip().splitlines()
        lines.append(json.dumps(entry, ensure_ascii=False))
        p.write_text("\n".join(lines[-HISTORY_KEEP:]) + "\n", "utf-8")
    except Exception:
        pass


def history_read(tid, limit=60):
    p = history_path(tid)
    if not p.exists():
        return []
    out = []
    try:
        for line in p.read_text("utf-8", "ignore").strip().splitlines()[-max(1, min(200, limit)):]:
            try:
                out.append(json.loads(line))
            except Exception:
                pass
    except Exception:
        return []
    return list(reversed(out))


def history_clear(tid):
    try:
        p = history_path(tid)
        if p.exists():
            p.unlink()
        return True
    except Exception:
        return False


# ---------------------------------------------------------------- 目录浏览
_MOUNT_SKIP_PREFIX = ("/proc", "/sys", "/dev", "/run", "/etc", "/usr", "/lib",
                      "/bin", "/sbin", "/var/run", "/var/lib")


def _mount_roots():
    """容器里 bind mount 进来的目录，从 /proc/self/mounts 里捡出来当浏览根。

    这样 compose 里多加几个 volumes，目录浏览器就自动能看到，不用去改 BROWSE_ROOTS。
    """
    found = []
    skip_exact = {"/", str(CONFIG_DIR), str(SSH_DIR), str(WEB_ROOT), str(LOG_DIR)}
    try:
        for line in Path("/proc/self/mounts").read_text("utf-8", "ignore").splitlines():
            parts = line.split()
            if len(parts) < 3:
                continue
            mp = parts[1].replace("\\040", " ")
            if mp in skip_exact or mp.startswith(_MOUNT_SKIP_PREFIX):
                continue
            p = Path(mp)
            try:
                if not p.is_dir():
                    continue
            except Exception:
                continue
            found.append(p)
    except Exception:
        pass
    return found


def _browse_roots():
    roots = []
    for item in (os.environ.get("BROWSE_ROOTS") or str(DATA_DIR)).split():
        try:
            roots.append(Path(item).resolve())
        except Exception:
            pass
    if os.environ.get("BROWSE_AUTO", "1") != "0":
        roots.extend(_mount_roots())
    # 去掉重复和被上层目录覆盖的（上层能点到，下层就不用单独列）
    out = []
    for r in roots:
        try:
            if not r.is_dir():
                continue
        except Exception:
            continue
        if any(r == o or o in r.parents for o in out):
            continue
        out = [o for o in out if r not in o.parents]
        out.append(r)
    return out[:8] or [Path("/data")]


def peer_by_id(pid):
    for p in cfg.get("peers", []):
        if p.get("id") == pid:
            return p
    raise RuntimeError("对端不存在，先去「设备配对」加一台")


def remote_shell(peer, cmd, timeout=15):
    args = ssh_prefix(peer) + [f"{SYNC_USER}@{peer['host']}", cmd]
    pr = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    return pr.returncode, pr.stdout or "", pr.stderr or ""


def browse_remote(peer, raw, show_hidden=False):
    """在对端容器里列目录：走同步用的那条 SSH 密钥，不依赖对端控制台。"""
    path = (raw or "/").strip() or "/"
    if not path.startswith("/"):
        path = "/" + path
    path = re.sub(r"/{2,}", "/", path)
    if len(path) > 1:
        path = path.rstrip("/") or "/"
    q = shlex.quote(path)
    cmd = (f"ls -1Ap -- {q} 2>&1; echo __W__; test -w {q} && echo y || echo n; "
           f"echo __M__; stat -c %Y -- {q} 2>/dev/null || echo 0")
    code, out, err = remote_shell(peer, cmd)
    if "__W__" not in out:
        raise RuntimeError((err or out).strip().splitlines()[-1][:160] if (err or out).strip() else "连不上对端")
    listing, _, rest = out.partition("__W__")
    tail, _, mtime_s = rest.partition("__M__")
    if code != 0 and not listing.strip():
        msg = (listing or err).strip().splitlines()[-1:] or ["读取目录失败"]
        raise RuntimeError(str(msg[0])[:160])
    try:
        mtime = float((mtime_s or "0").strip().splitlines()[0])
    except Exception:
        mtime = 0
    dirs, n_files = [], 0
    for line in listing.splitlines():
        if not line:
            continue
        if line.endswith("/"):
            name = line[:-1]
            if not name or (name.startswith(".") and not show_hidden):
                continue
            dirs.append({"name": name, "path": (path.rstrip("/") + "/" + name), "items": -1, "mtime": 0})
        elif not line.startswith("."):
            n_files += 1
    hidden_n = sum(1 for l in listing.splitlines() if l.startswith(".") and l.endswith("/"))
    return {"ok": True, "path": path, "root": "/", "roots": ["/"],
            "parent": "" if path == "/" else os.path.dirname(path),
            "writable": "y" == (tail.strip().splitlines() or ["n"])[0],
            "dirs": dirs, "remote": True, "peer": peer.get("name"),
            "stat": {"dirs": len(dirs), "files": n_files, "mtime": mtime},
            "hidden": hidden_n, "show_hidden": show_hidden}


def mkdir_remote(peer, path):
    code, out, err = remote_shell(peer, f"mkdir -p -- {shlex.quote(path)} && echo OK")
    if "OK" not in out:
        raise RuntimeError(((err or out).strip() or "建目录失败")[:160])
    return True


def browse_path(raw):
    roots = _browse_roots()
    target = Path(raw).resolve() if raw else roots[0]
    if not any(target == r or r in target.parents for r in roots):
        raise PermissionError("只能浏览挂载进容器的目录：" + "、".join(str(r) for r in roots))
    if not target.is_dir():
        raise FileNotFoundError(f"目录不存在：{target}")
    return target


def browse_list(raw, show_hidden=False):
    d = browse_path(raw)
    root = next(r for r in _browse_roots() if d == r or r in d.parents)
    dirs, n_files, hidden_n = [], 0, 0
    try:
        for child in sorted(d.iterdir(), key=lambda x: x.name.lower()):
            if child.name.startswith("."):
                if child.is_dir():
                    hidden_n += 1
                if not show_hidden:
                    continue
            if not child.is_dir():
                n_files += 1
                continue
            try:
                n = sum(1 for _ in child.iterdir())
            except Exception:
                n = -1
            try:
                mt = child.stat().st_mtime
            except Exception:
                mt = 0
            dirs.append({"name": child.name, "path": str(child), "items": n, "mtime": mt})
    except PermissionError:
        raise PermissionError("没有权限读取这个目录")
    try:
        own_mtime = d.stat().st_mtime
    except Exception:
        own_mtime = 0
    return {
        "ok": True,
        "path": str(d),
        "root": str(root),
        "roots": [str(r) for r in _browse_roots()],
        "parent": str(d.parent) if d != root else "",
        "writable": os.access(d, os.W_OK),
        "dirs": dirs,
        "stat": {"dirs": len(dirs), "files": n_files, "mtime": own_mtime},
        "hidden": hidden_n,
        "show_hidden": show_hidden,
    }


def browse_mkdir(raw, name):
    name = (name or "").strip().strip("/")
    if not name or name in (".", "..") or "/" in name or "\\" in name:
        raise ValueError("文件夹名不合法")
    base = browse_path(raw)
    new = base / name
    new.mkdir(parents=False, exist_ok=True)
    return {"ok": True, "path": str(new)}


# ---------------------------------------------------------------- 通知
CHANNEL_TYPES = {
    "wecom": {"label": "企业微信群机器人", "hint": "群设置 → 群机器人 → 添加 → 复制 Webhook，取 key= 后面那段",
              "fields": [["key", "机器人 Key", "693a91f6-7xxx-4bc4-97a0-0ec2sifa5aaa"]]},
    "feishu": {"label": "飞书群机器人", "hint": "飞书群 → 设置 → 群机器人 → 添加自定义机器人，复制 Webhook",
               "fields": [["webhook", "Webhook 地址", "https://open.feishu.cn/open-apis/bot/v2/hook/xxxx"]]},
    "dingtalk": {"label": "钉钉群机器人", "hint": "钉钉群 → 群设置 → 智能群助手 → 自定义机器人；加签的话把密钥也填上",
                 "fields": [["webhook", "Webhook 地址", "https://oapi.dingtalk.com/robot/send?access_token=xxx"],
                            ["secret", "加签密钥（可留空）", "SECxxxx"]]},
    "serverchan": {"label": "Server酱（微信推送）", "hint": "sct.ftqq.com 登录后拿 SendKey，消息会推到你的微信服务号",
                   "fields": [["sendkey", "SendKey", "SCTxxxxxx"]]},
    "pushplus": {"label": "PushPlus（微信推送）", "hint": "pushplus.plus 微信扫码登录，复制 token",
                 "fields": [["token", "Token", "xxxxxxxxxxxxxxxx"]]},
    "telegram": {"label": "Telegram Bot", "hint": "找 @BotFather 建机器人拿 token，再找 @userinfobot 拿自己的 chat_id",
                 "fields": [["token", "Bot Token", "123456:ABC-DEF..."], ["chat_id", "Chat ID", "123456789"]]},
    "bark": {"label": "Bark（iOS 推送）", "hint": "Bark App 里复制的那串地址，形如 https://api.day.app/你的key",
             "fields": [["url", "Bark 地址", "https://api.day.app/xxxxxx"]]},
    "ntfy": {"label": "ntfy（自建/公共推送）", "hint": "服务器地址 + 频道名；手机装 ntfy App 订阅同名频道",
             "fields": [["url", "服务器地址", "https://ntfy.sh"], ["topic", "频道名", "lan-sync"]]},
    "gotify": {"label": "Gotify（自建推送）", "hint": "自建 Gotify 的地址和应用 token",
               "fields": [["url", "服务器地址", "https://push.example.com"], ["token", "应用 Token", "A.xxxxxx"]]},
    "generic": {"label": "通用 Webhook（自定义）", "hint": "POST 一段 JSON：{\"text\": \"消息内容\"}，适合接自己的服务",
                "fields": [["url", "地址", "http://192.168.1.10:8080/hook"]]},
}


def _channel_request(ch, text, title="lan-sync"):
    """把一条消息翻译成各平台要的请求。返回 (url, data, headers, method)。"""
    t = ch.get("type")
    p = ch.get("params") or {}
    j = {"Content-Type": "application/json"}

    def body(obj):
        return json.dumps(obj, ensure_ascii=False).encode()

    if t == "wecom":
        key = str(p.get("key", "")).strip()
        return (f"https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key={key}",
                body({"msgtype": "text", "text": {"content": text}}), j, "POST")
    if t == "feishu":
        return (str(p.get("webhook", "")).strip(),
                body({"msg_type": "text", "content": {"text": text}}), j, "POST")
    if t == "dingtalk":
        url = str(p.get("webhook", "")).strip()
        secret = str(p.get("secret", "")).strip()
        if secret:
            import base64
            import hashlib
            import hmac
            ts = str(int(time.time() * 1000))
            sign = base64.b64encode(hmac.new(secret.encode(), f"{ts}\n{secret}".encode(),
                                             hashlib.sha256).digest())
            url += f"&timestamp={ts}&sign={urllib.parse.quote_plus(sign)}"
        return url, body({"msgtype": "text", "text": {"content": text}}), j, "POST"
    if t == "serverchan":
        key = str(p.get("sendkey", "")).strip()
        return (f"https://sctapi.ftqq.com/{key}.send",
                urllib.parse.urlencode({"title": title, "desp": text}).encode(),
                {"Content-Type": "application/x-www-form-urlencoded"}, "POST")
    if t == "pushplus":
        return ("https://www.pushplus.plus/send",
                body({"token": str(p.get("token", "")).strip(), "title": title,
                      "content": text.replace("\n", "<br>"), "template": "html"}), j, "POST")
    if t == "telegram":
        return (f"https://api.telegram.org/bot{str(p.get('token', '')).strip()}/sendMessage",
                body({"chat_id": str(p.get("chat_id", "")).strip(), "text": text}), j, "POST")
    if t == "bark":
        base = str(p.get("url", "")).strip().rstrip("/")
        return (f"{base}/{urllib.parse.quote(title)}/{urllib.parse.quote(text)}", None, {}, "GET")
    if t == "ntfy":
        base = str(p.get("url", "https://ntfy.sh")).strip().rstrip("/")
        topic = str(p.get("topic", "")).strip()
        return (f"{base}/{topic}", text.encode(),
                {"Title": title.encode("utf-8").decode("latin-1", "ignore"),
                 "Content-Type": "text/plain; charset=utf-8"}, "POST")
    if t == "gotify":
        base = str(p.get("url", "")).strip().rstrip("/")
        return (f"{base}/message?token={str(p.get('token', '')).strip()}",
                body({"title": title, "message": text, "priority": 5}), j, "POST")
    return (str(p.get("url", "")).strip(), body({"text": text}), j, "POST")


def send_to_channel(ch, text, title="lan-sync"):
    url, data, headers, method = _channel_request(ch, text, title)
    if not url:
        return False, "地址没填"
    try:
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=10) as r:
            raw = r.read().decode("utf-8", "ignore")
        try:
            resp = json.loads(raw)
            if isinstance(resp, dict):
                code = resp.get("errcode", resp.get("code", resp.get("status", 0)))
                if str(code) not in ("0", "200", "None") and resp.get("ok") is not True:
                    return False, f"平台返回 {code}：{raw[:120]}"
        except Exception:
            pass
        return True, ""
    except Exception as e:
        return False, str(e)[:160]


def notify_channels():
    n = cfg.get("notify") or {}
    chans = [c for c in (n.get("channels") or []) if c.get("enabled", True)]
    if not chans and str(n.get("webhook", "")).strip():
        old = str(n["webhook"]).strip()
        chans = [{"id": "legacy", "type": "feishu" if "feishu" in old or "larksuite" in old else "generic",
                  "name": "默认", "enabled": True, "params": {"webhook": old} if "hook/=" in old or "feishu" in old else {"url": old}}]
    return chans


def send_notify(text, title="lan-sync"):
    n = cfg.get("notify") or {}
    if not n.get("enabled"):
        return False
    chans = notify_channels()
    if not chans:
        return False
    ok_any = False
    for ch in chans:
        ok, err = send_to_channel(ch, text, title)
        name = ch.get("name") or CHANNEL_TYPES.get(ch.get("type"), {}).get("label", ch.get("type"))
        if ok:
            ok_any = True
            log_line("system", f"通知已发送：{name}")
        else:
            log_line("system", f"通知发送失败（{name}）：{err}")
    if ok_any:
        try:
            with cfg_lock:
                cfg.setdefault("notify", {})["last_sent"] = time.time()
                cfg["notify"]["last_sent_text"] = text.splitlines()[0][:60]
                save_config()
        except Exception:
            pass
    return ok_any


# ---------------------------------------------------------------- 登录鉴权
AUTH_COOKIE = "lansync_sid"
AUTH_DAYS = 30
AUTH_DISABLED = os.environ.get("DISABLE_AUTH", "").strip() in ("1", "true", "yes", "on")


def _pw_hash(password: str, salt: str = "") -> tuple:
    salt = salt or secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 120000).hex()
    return salt, h


def auth_on() -> bool:
    return (not AUTH_DISABLED) and bool((cfg.get("auth") or {}).get("enabled"))


def _sessions() -> dict:
    a = cfg.setdefault("auth", {})
    return a.setdefault("sessions", {})


def new_session(days: int = AUTH_DAYS) -> str:
    tok = secrets.token_urlsafe(32)
    with cfg_lock:
        ses = _sessions()
        now = time.time()
        for k in [k for k, v in ses.items() if v < now]:
            ses.pop(k, None)
        ses[tok] = now + days * 86400
        save_config()
    return tok


def drop_session(tok: str):
    if not tok:
        return
    with cfg_lock:
        _sessions().pop(tok, None)
        save_config()


def check_password(user: str, password: str) -> bool:
    a = cfg.get("auth") or {}
    if not a.get("hash"):
        return False
    if user and a.get("user") and user != a["user"]:
        return False
    _, h = _pw_hash(password, a.get("salt", ""))
    return secrets.compare_digest(h, a["hash"])


# ---------------------------------------------------------------- 同步
ARCHIVE_NAME = ".lan-sync-archive"

# 下载器写盘中的半截文件后缀。同步时默认跳过：否则一边还在下载，另一边已经把
# 半截文件搬走并当成"完整文件"用，而且下一轮还会反复重传。
TEMP_PATTERNS = [
    "*.!qB", "*.!qB.*", "*.!ut", "*.!ut.*",      # qBittorrent / uTorrent
    "*.part", "*.part.*",                         # Transmission / Deluge / 各类 .part
    "*.partial", "*.aria2", "*.crdownload",       # aria2 / 浏览器
    "*.downloading", "*.dl_tmp",                  # 群晖 Download Station / 迅雷
    "*.tmp", "*.temp",
]
DEFAULT_SKIP_TEMP = True
# 已经压过的类型，开压缩时跳过（rsync 默认列表里没有 mkv 这些）
SKIP_COMPRESS_EXTS = [
    "mkv", "mp4", "m4v", "avi", "mov", "wmv", "flv", "ts", "m2ts", "rmvb",
    "iso", "zip", "rar", "7z", "gz", "bz2", "xz", "zst",
    "jpg", "jpeg", "png", "gif", "webp", "heic",
    "mp3", "flac", "aac", "m4a", "ogg", "opus",
]
ARCHIVE_KEEP_DAYS = int(os.environ.get("ARCHIVE_KEEP_DAYS", "7"))
DIRECTIONS = ("push", "pull", "both")


def _opts(task):
    o = ["rsync", "-a", "--numeric-ids", "--human-readable", "--stats", "--modify-window=2",
         "--exclude=.rsync-partial", f"--exclude={ARCHIVE_NAME}"]
    # 历史明细：让 rsync 报出每个变更项（>f 传输 / *deleting 删除），只影响输出不影响行为
    if task.get("hist_files"):
        o += ["--itemize-changes", "--out-format=%i|%n"]
    # 断点续传：--partial 只在"整次运行被打断"时保留半截文件，且留在目标目录里跟正常文件混着；
    # --partial-dir 把半截文件放进独立的 .rsync-partial 目录，下一轮能精确接着上次的字节继续传。
    # 局域网里差别不大，跨公网/易断链路才有意义，所以默认关。
    if task.get("resume"):
        o += ["--partial-dir=.rsync-partial"]
    else:
        o.append("--partial")
    # 进度条：任务级三态（空 = 跟随全局）
    pv = task.get("progress") or ""
    use_progress = (pv == "on") or (pv != "off" and cfg.get("progress_enabled", True))
    if use_progress:
        # flist2 让"数文件"这一步也吐进度。公网上目录树大时，这一步光靠延迟就能磨几分钟，
        # 没有它界面就是干等着 0%。
        o += ["--info=progress2,flist2", "--no-inc-recursive"]
    # 传输压缩：公网上行是瓶颈时有用；视频这类已经压过的靠 skip-compress 跳过，免得白烧 CPU
    comp = task.get("compress") or ""
    if comp == "on":
        o.append("--compress")
    elif comp == "smart":
        o += ["--compress", "--skip-compress=" + ",".join(SKIP_COMPRESS_EXTS)]
    if task.get("bwlimit"):
        o.append(f"--bwlimit={int(task['bwlimit'])}")
    if task.get("skip_temp", DEFAULT_SKIP_TEMP):
        for pat in TEMP_PATTERNS:
            o.append(f"--exclude={pat}")
        for pat in str(task.get("temp_patterns", "")).replace(",", " ").split():
            o.append(f"--exclude={pat}" if any(c in pat for c in "*?") else f"--exclude=*{pat}")
    for pat in str(task.get("excludes", "")).split():
        o.append(f"--exclude={pat}")
    o += str(task.get("extra", "")).split()
    return o


def build_commands(task, peer):
    """按任务的方向生成一到两条 rsync 命令。

    push —— 本机推到对方，可选 --delete（对方严格镜像本机）
    pull —— 从对方拉回本机，可选 --delete（本机严格镜像对方）
    both —— 双向合并：强制关掉 --delete，加 --update（新版本优先），
            被覆盖的一方自动留档到 .lan-sync-archive/<时间戳>/
    """
    src = task["src"].rstrip("/")
    dst = (task.get("dst") or task["src"]).rstrip("/")
    direction = task.get("direction", "push")
    ssh_cmd = " ".join(ssh_prefix(peer))
    stamp = time.strftime("%Y-%m-%d_%H%M%S")
    cmds = []

    if direction in ("push", "both"):
        o = _opts(task)
        if direction == "push" and task.get("delete"):
            o.append("--delete")
        if direction == "both":
            o += ["--update", "--backup", f"--backup-dir={ARCHIVE_NAME}/{stamp}"]
        elif task.get("keep_versions"):
            o += ["--backup", f"--backup-dir={ARCHIVE_NAME}/{stamp}"]
        cmds.append((f"推送 {src} → {peer['name']}:{dst}",
                     o + ["-e", ssh_cmd, f"{src}/", f"{SYNC_USER}@{peer['host']}:{dst}/"]))

    if direction in ("pull", "both"):
        o = _opts(task)
        if direction == "pull" and task.get("delete"):
            o.append("--delete")
        if direction == "both":
            o += ["--update", "--backup", f"--backup-dir={src}/{ARCHIVE_NAME}/{stamp}"]
        elif task.get("keep_versions"):
            o += ["--backup", f"--backup-dir={src}/{ARCHIVE_NAME}/{stamp}"]
        cmds.append((f"拉取 {peer['name']}:{dst} → {src}",
                     o + ["-e", ssh_cmd, f"{SYNC_USER}@{peer['host']}:{dst}/", f"{src}/"]))

    return cmds


def prune_archive(path, keep_days=ARCHIVE_KEEP_DAYS):
    root = Path(path) / ARCHIVE_NAME
    if not root.is_dir():
        return
    cutoff = time.time() - keep_days * 86400
    for d in root.iterdir():
        try:
            if d.is_dir() and d.stat().st_mtime < cutoff:
                import shutil
                shutil.rmtree(d, ignore_errors=True)
        except Exception:
            pass


def prune_remote(peer, dst, keep_days=ARCHIVE_KEEP_DAYS):
    """顺手清掉对方那边过期的冲突留档。失败不影响主流程。"""
    root = f"{dst.rstrip('/')}/{ARCHIVE_NAME}"
    try:
        subprocess.run(ssh_prefix(peer) + [
            f"{SYNC_USER}@{peer['host']}",
            f'find "{root}" -mindepth 1 -maxdepth 1 -type d -mtime +{keep_days} -exec rm -rf {{}} + 2>/dev/null; true'
        ], capture_output=True, timeout=30)
    except Exception:
        pass


PROGRESS_RE = re.compile(r"^\s*([\d,\.]+\s*[KMGT]?i?B?)?\s*(\d{1,3})%\s+([\d\.]+\s*[KMGT]?i?B/s)?", re.I)


def parse_progress(text):
    """把 rsync --info=progress2 / flist2 的一行解析成结构化进度。"""
    info = {}
    m = re.match(r"^([\d,]+) files? to consider$", text.strip())
    if m:
        info["considered"] = int(m.group(1).replace(",", ""))
        return info
    m = re.match(r"^([\d,]+) files?\.*\.*$", text.strip())
    if m:
        info["scanned"] = int(m.group(1).replace(",", ""))
        return info
    # 进度行的第一列是已传字节数（human-readable 打开时也常是 13,139,968 这种）
    m = re.match(r"^\s*([\d,]+)\s", text)
    if m:
        try:
            info["bytes"] = int(m.group(1).replace(",", ""))
        except Exception:
            pass
    m = re.search(r"(\d{1,3})%", text)
    if m:
        info["pct"] = min(100, int(m.group(1)))
    m = re.search(r"to-chk=(\d+)/(\d+)", text)
    if m:
        left, total = int(m.group(1)), int(m.group(2))
        info["files_total"] = total
        info["files_done"] = max(0, total - left)
    m = re.search(r"([\d\.]+\s*[KMGT]?i?B/s)", text)
    if m:
        info["speed"] = m.group(1).replace(" ", "")
    m = re.search(r"(\d+:\d{2}:\d{2})", text)
    if m:
        info["eta"] = m.group(1)
    return info


def run_streaming(args, on_line=None, on_progress=None, timeout=86400, key=None):
    """跑 rsync 并逐段读取输出；进度用 \r 刷新，必须自己切。"""
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if key:
        running_procs[key] = proc
    fd = proc.stdout.fileno()
    buf = b""
    lines = []
    deadline = time.time() + timeout
    while True:
        if time.time() > deadline:
            proc.kill()
            raise subprocess.TimeoutExpired(args, timeout)
        chunk = os.read(fd, 16384)
        if not chunk:
            break
        buf += chunk
        while True:
            i_cr, i_nl = buf.find(b"\r"), buf.find(b"\n")
            cand = [i for i in (i_cr, i_nl) if i >= 0]
            if not cand:
                break
            i = min(cand)
            seg, buf = buf[:i], buf[i + 1:]
            text = seg.decode("utf-8", "ignore").strip()
            if not text:
                continue
            if re.match(r"^[\d,]+ files?(\.*\.*| to consider)$", text) or \
                    ("%" in text and ("xfr" in text or "to-chk" in text or "B/s" in text)):
                if on_progress:
                    on_progress(parse_progress(text))
            else:
                lines.append(text)
                if on_line:
                    on_line(text)
    rc = proc.wait()
    if key:
        running_procs.pop(key, None)
    return rc, "\n".join(lines)


def parse_stats(out):
    files = re.search(r"Number of regular files transferred:\s*([\d,]+)", out)
    size = re.search(r"Total transferred file size:\s*([\d,\.]+\s*\w*)\s*bytes", out)
    return (int(files.group(1).replace(",", "")) if files else 0,
            size.group(1).strip() if size else "0")


def mark_failed(task, result, msg):
    """失败也要记一次时间，否则调度器会每 3 秒重试一遍，把日志刷满。"""
    try:
        with cfg_lock:
            task["last_run"] = time.time()
            task["last_result"] = result
            task["last_error"] = msg[:200]
            save_config()
    except Exception:
        pass


def _size_bytes(s):
    """把 rsync 的 "0"/"0 bytes"/"1.20M"/"3,110" 都换算成字节数；认不出来返回 -1。"""
    m = re.match(r"^\s*([\d,]+(?:\.\d+)?)\s*([KMGTkmgt]?)", str(s or ""))
    if not m:
        return -1
    try:
        v = float(m.group(1).replace(",", ""))
    except Exception:
        return -1
    unit = (m.group(2) or "").upper()
    return v * {"": 1, "K": 1024, "M": 1024 ** 2, "G": 1024 ** 3, "T": 1024 ** 4}[unit]


def fmt_bytes_rate(bps):
    """把 字节/秒 变成 1.2MB/s 这种。慢链路上 kB/s 也该显示出来。"""
    bps = max(0.0, float(bps))
    for unit, size in (("GB/s", 1 << 30), ("MB/s", 1 << 20), ("kB/s", 1 << 10)):
        if bps >= size:
            return f"{bps / size:.1f}{unit}"
    return f"{bps:.0f}B/s"


def _classify_ssh_error(text):
    """把 ssh 的报错翻译成能直接照着做的提示。"""
    t = (text or "").lower()
    if "host key verification failed" in t or "identification has changed" in t:
        return ("hostkey", "对方的 SSH 主机指纹变了（通常是那台机器重装过容器或没挂载 /ssh 卷）。"
                           "在本机控制台点「重置对方指纹」再同步一次即可。")
    if "permission denied" in t:
        return ("auth", "密码/密钥被拒：对方没把本机公钥装进去，或者装进去了但没生效。"
                       "先让对方重启一次容器（旧版本要重启才生效）；重启后还不行，就在「设备配对」里重新配一次。")
    if "connection refused" in t:
        return ("refused", "端口能到但没人接。对方容器里的 sshd 没起来，或接收端被关掉了——"
                          "去对方控制台的「设置」确认接收端开着，或重启对方容器。")
    if "connection timed out" in t or "no route to host" in t or "unreachable" in t:
        return ("net", "网络层不通。两台机器不在同一局域网、对方关机或休眠了、或者对方 IP 变了。")
    if "connection closed" in t or "reset by peer" in t:
        return ("closed", "连接被断开，通常是对方 sshd 异常退出或端口被其它程序占用。")
    return ("other", "未知错误，看上面的原始报错。")


def diagnose_task(task_id):
    with cfg_lock:
        task = next((t for t in cfg.get("tasks", []) if t["id"] == task_id), None)
        peer = next((p for p in cfg.get("peers", []) if p["id"] == task.get("peer_id")), None) if task else None
    if not task or not peer:
        return {"ok": False, "error": "任务或对端不存在", "steps": []}

    steps = []
    need_repair = {"v": False}
    http_unreachable = False

    def add(name, ok, detail="", fix=""):
        steps.append({"name": name, "ok": bool(ok), "detail": str(detail)[:400], "fix": str(fix)[:300]})
        return ok

    src = task["src"].rstrip("/")
    dst = (task.get("dst") or task["src"]).rstrip("/")
    direction = task.get("direction", "push")
    add("本机目录存在", Path(src).is_dir(), src)

    host, port = peer["host"], int(peer.get("port", SSH_PORT))
    wp = int(peer.get("web_port") or WEB_PORT)
    base = f"http://{host}:{wp}"
    try:
        st = http_json(base + "/api/state", timeout=5)
        add("对端控制台可访问", True, f"版本 {st.get('version','?')} · {st.get('node_name','')}")
        names = [i.get("name") for i in (st.get("incoming") or [])]
        got = cfg.get("node_name") in names
        add("对端配对名单里有本机", got,
            "对端的「允许推数据到本机的设备」里有本机" if got
            else f"名单里没有这个名字（现有：{'、'.join(names) if names else '空'}）"
                 "——设备名会随容器重建而变，以公钥指纹为准")
        my_fp = key_fingerprint(pubkey())
        try:
            pf = http_json(base + "/api/keys/fps", {}, timeout=6)
            peer_fps = [k.get("fp") for k in (pf.get("keys") or [])]
            same = my_fp in peer_fps
            if not same:
                need_repair["v"] = True
            add("对端公钥与本机一致", same,
                f"本机 {my_fp}，对端 {len(peer_fps)} 个公钥" + ("" if same else "，没有匹配的"),
                "" if same else "点下面「重新推送公钥」；如果本机最近点过「重新生成密钥对」，也要重推")
        except Exception:
            pass
        try:
            sc = http_json(base + "/api/selfcheck", {}, timeout=8)
            bad = [x["name"] for x in (sc.get("items") or []) if not x["ok"]]
            add("对端目录已挂到宿主机", not bad, "正常" if not bad else "未通过：" + "；".join(bad),
                "" if not bad else "对端 compose 里补上 /config、/ssh 的 volumes 映射")
        except Exception:
            pass
    except Exception as e:
        if getattr(e, "code", None) == 403:
            add("对端控制台可访问", True, "对端只允许内网访问控制台，这项跳过（不影响同步）")
        else:
            http_unreachable = True
            add("对端控制台可访问", False, f"{base} 打不开（{e}）")

    try:
        socket.setdefaulttimeout(5)
        with socket.create_connection((host, port), timeout=5):
            pass
        add("对端端口可连接", True, f"{host}:{port}")
    except Exception as e:
        add("对端端口可连接", False, f"{host}:{port} —— {e}")
        return {"ok": False, "steps": steps,
                "hint": "连不上对方的 SSH 端口。先确认对方设备开机、和本机在同一局域网，"
                        "再确认对方容器在运行、接收端开着。"}

    p = subprocess.run(ssh_prefix(peer) + [f"{SYNC_USER}@{host}", "echo LAN_SYNC_OK"],
                       capture_output=True, text=True, timeout=30)
    raw = (p.stderr or "").strip()
    authed = p.returncode == 0 and "LAN_SYNC_OK" in (p.stdout or "")
    if authed and http_unreachable:
        # 公网上通常只映射 SSH，控制台根本不对外，这一项不该算失败
        for it in steps:
            if it.get("name") == "对端控制台可访问":
                it["ok"] = True
                it["detail"] = "对端控制台端口没开（只映射了 SSH 时会这样），不影响同步"
                it["hint"] = ""
                it["optional"] = True
    add("SSH 免密钥登录", authed, raw.splitlines()[-1] if raw else f"退出码 {p.returncode}")
    if not authed:
        kind, hint = _classify_ssh_error(raw)
        can_fix = False
        if kind == "auth":
            try:
                h = http_json(base + "/api/ssh_health", {}, timeout=10)
                for it in (h.get("items") or []):
                    add(it.get("name", ""), it.get("ok"), it.get("detail", ""), it.get("fix", ""))
                can_fix = not h.get("ok")
                log = h.get("log") or []
                mine = local_ip()
                hits = [l for l in log if mine in l or f"{SYNC_USER}@" in l and "publickey" in l.lower()]
                add("对端 sshd 记录了本次连接", bool(hits),
                    (hits[-1][:200] if hits else
                     f"对端 sshd 日志里没有本次连接的任何记录 —— 说明 {host}:{port} 上应答的不是这个容器里的 sshd"
                     "（旧容器没删干净，或者用了宿主机自带的 SSH）"),
                    "" if hits else "把两台机器的 SSH_PORT 一起改成别的端口（例如 19723）后再试")
            except Exception:
                pass
        return {"ok": False, "steps": steps, "hint": hint, "kind": kind,
                "need_repair": True if kind == "auth" else need_repair["v"],
                "can_fix": can_fix}

    remote_dir = dst if direction in ("push", "both") else src
    q = subprocess.run(ssh_prefix(peer) + [
        f"{SYNC_USER}@{host}",
        f"test -d {shlex.quote(remote_dir)} && echo YES || echo NO; "
        f"test -w {shlex.quote(remote_dir)} && echo W || echo RO"
    ], capture_output=True, text=True, timeout=30)
    out = (q.stdout or "")
    exists = "YES" in out
    add("对端目录存在", exists, remote_dir if exists else f"{remote_dir}（不存在，推送时会自动建，但父目录必须在）")
    if exists:
        add("对端目录可写", "W" in out, "可写" if "W" in out else "只读，检查 PUID/PGID 与宿主机权限")
    return {"ok": all(x["ok"] for x in steps), "steps": steps, "need_repair": need_repair["v"]}


def _mount_points():
    pts = {}
    try:
        for line in open("/proc/self/mountinfo", encoding="utf-8", errors="ignore"):
            parts = line.split()
            if len(parts) > 4:
                pts[parts[4]] = parts[3]
    except Exception:
        pass
    return pts


def selfcheck():
    mp = _mount_points()
    items = []

    def add(name, ok, detail, fix=""):
        items.append({"name": name, "ok": bool(ok), "detail": str(detail), "fix": fix})

    for path, why in (
        (CONFIG_DIR, "任务、配对记录、设置都存在这里，没挂载的话容器一重启就全没了"),
        (SSH_DIR, "密钥和主机指纹存在这里，没挂载的话每次重启对方都要重新信任本机"),
        (DATA_DIR, "同步数据目录"),
    ):
        mounted = str(path) in mp
        add(f"{path} 已挂载到宿主机", mounted,
            f"宿主路径 {mp.get(str(path))}" if mounted else "容器内部路径，重启后数据会丢",
            "在 compose 的 volumes 里补上映射后 docker compose up -d")

    try:
        n = len([l for l in AUTH_KEYS.read_text("utf-8").splitlines() if l.strip()]) if AUTH_KEYS.exists() else 0
        home_n = len([l for l in (SSH_HOME / "authorized_keys").read_text("utf-8").splitlines() if l.strip()]) \
            if (SSH_HOME / "authorized_keys").exists() else 0
        add("已配对进来的设备数", True, f"{n} 台可以推数据到本机")
        add("公钥已即时生效", n == home_n, f"配置里 {n} 个 / 运行中 sshd 读到 {home_n} 个",
            "点「刷新已配对公钥」")
    except Exception as e:
        add("公钥状态", False, str(e))

    add("接收端（sshd）运行中", sshd_running(), "对方可以直接连进来" if sshd_running() else "接收端没起来",
        "看容器日志，或执行 docker compose restart")
    return {"ok": all(x["ok"] for x in items), "items": items, "version": APP_VERSION,
            "node_name": cfg.get("node_name", "")}


def repair_peer(peer_id, code):
    """重推公钥 + 让对端立刻生效 + 复测登录，专治 Permission denied。"""
    with cfg_lock:
        peer = next((p for p in cfg.get("peers", []) if p["id"] == peer_id), None)
    if not peer:
        return {"ok": False, "error": "对端不存在"}
    base = f"http://{peer['host']}:{int(peer.get('web_port') or WEB_PORT)}"
    try:
        resp = http_json(base + "/api/pair_request",
                         {"code": str(code).strip(), "pubkey": pubkey(),
                          "from_name": cfg["node_name"]}, timeout=10)
    except Exception as e:
        return {"ok": False, "error": f"连不上对端控制台：{e}"}
    if not resp.get("ok"):
        return {"ok": False, "error": resp.get("error") or "对端拒绝了配对（配对码对不对？）"}
    try:
        http_json(base + "/api/keys/apply", {}, timeout=8)
    except Exception:
        pass
    ok = peer_online(peer)
    with cfg_lock:
        peer["online"] = ok
        save_config()
    log_line("system", f"重新推送公钥到 {peer['name']}：{'成功' if ok else '公钥已送达但登录仍被拒'}")
    return {"ok": ok, "online": ok,
            "error": "" if ok else "公钥已送到对端，但对端 sshd 仍不认。对端可能拿的是旧版本（需重启）"}


def _stat(path):
    import grp
    import pwd
    import stat as _st
    try:
        st = os.stat(path)
        try:
            owner = pwd.getpwuid(st.st_uid).pw_name
        except Exception:
            owner = str(st.st_uid)
        try:
            grpname = grp.getgrgid(st.st_gid).gr_name
        except Exception:
            grpname = str(st.st_gid)
        return _st.filemode(st.st_mode), f"{owner}:{grpname}"
    except Exception as e:
        return "", f"读不到（{e}）"


def ssh_health():
    """对端 sshd 到底认不认这把钥匙——把能查的事实全摊出来。"""
    items = []
    home = SSH_HOME.parent
    ak = SSH_HOME / "authorized_keys"

    def add(name, ok, detail, fix=""):
        items.append({"name": name, "ok": bool(ok), "detail": str(detail)[:400], "fix": str(fix)[:300]})

    mode, owner = _stat(home)
    ok = owner.split(":")[0] == SYNC_USER and not (mode and mode[5:8].count("w"))
    add("家目录属主与权限", ok, f"{home} {mode} {owner}", "点「自动修复对端」")

    mode, owner = _stat(SSH_HOME)
    ok = owner.split(":")[0] == SYNC_USER and not (mode and mode[5:8].count("w"))
    add(".ssh 目录属主与权限", ok, f"{SSH_HOME} {mode} {owner}", "点「自动修复对端」")

    mode, owner = _stat(ak)
    ok = owner.split(":")[0] == SYNC_USER and mode.endswith("-------")
    add("authorized_keys 属主与权限", ok, f"{ak} {mode} {owner}", "点「自动修复对端」")

    try:
        pw = [l for l in open("/etc/passwd", encoding="utf-8").read().splitlines()
              if l.startswith(SYNC_USER + ":")]
        fields = pw[0].split(":") if pw else []
        home_field = fields[5] if len(fields) > 5 else ""
        pwd_field = fields[1] if len(fields) > 1 else ""
        shell = fields[6] if len(fields) > 6 else ""
        locked = pwd_field.startswith("!") or pwd_field.startswith("*")
        ok = home_field == str(home) and not locked and shell in ("/bin/sh", "/bin/bash")
        detail = (f"{SYNC_USER} 家目录 = {home_field or '没找到账号'} · shell = {shell or '?'}"
                  + (" · 账号被锁定" if locked else ""))
        add("同步账号可用于登录", ok, detail, "点「自动修复对端」")
    except Exception as e:
        add("同步账号可用于登录", False, str(e))

    try:
        ps = subprocess.run(["pgrep", "-af", "sshd"], capture_output=True, text=True, timeout=8).stdout
        ours = [l for l in ps.splitlines() if "sshd_config.lansync" in l]
        add("sshd 用的是本程序的配置", bool(ours), (ours[0] if ours else ps.strip()[:200]) or "没找到 sshd 进程",
            "点「自动修复对端」")
    except Exception as e:
        add("sshd 进程", False, str(e))

    try:
        ss = subprocess.run(["ss", "-ltnp"], capture_output=True, text=True, timeout=8).stdout
        line = [l for l in ss.splitlines() if f":{SSH_PORT} " in l]
        add(f"{SSH_PORT} 端口由本机 sshd 监听", bool(line) and "sshd" in (line[0] if line else ""),
            (line[0].strip()[:200] if line else "没有进程监听这个端口"), "点「自动修复对端」")
    except Exception:
        pass

    tail = []
    try:
        log = Path("/var/log/lansync-sshd.log")
        if log.exists():
            tail = [x.strip() for x in log.read_text("utf-8", "ignore").splitlines()[-40:] if x.strip()]
            add("sshd 最近日志", True, " / ".join(x[:90] for x in tail[-3:]) or "（空）")
        else:
            add("sshd 日志文件", False, f"没有 {log}", "点「自动修复对端」")
    except Exception:
        pass
    return {"ok": all(x["ok"] for x in items), "items": items, "log": tail}


def ssh_health_fix():
    """权限/属主不对就掰回来，账号被占用或锁定也一并修，再重启 sshd。"""
    home = SSH_HOME.parent
    ensure_sync_account()
    try:
        import shutil as _sh
        for path in (home, SSH_HOME, SSH_HOME / "authorized_keys"):
            try:
                _sh.chown(path, user=SYNC_USER)
            except Exception:
                pass
        os.chmod(home, 0o755)
    except Exception:
        pass
    try:
        os.chmod(SSH_HOME, 0o700)
        if (SSH_HOME / "authorized_keys").exists():
            os.chmod(SSH_HOME / "authorized_keys", 0o600)
    except Exception:
        pass
    apply_authorized_keys()
    sshd_ctl("stop")
    time.sleep(1)
    sshd_ctl("start")
    time.sleep(1)
    return ssh_health()


def fix_remote_sshd(peer_id):
    with cfg_lock:
        peer = next((p for p in cfg.get("peers", []) if p["id"] == peer_id), None)
    if not peer:
        return {"ok": False, "error": "对端不存在"}
    base = f"http://{peer['host']}:{int(peer.get('web_port') or WEB_PORT)}"
    try:
        h = http_json(base + "/api/ssh_health_fix", {}, timeout=30)
    except Exception as e:
        return {"ok": False, "error": f"对端没响应：{e}"}
    ok = peer_online(peer)
    with cfg_lock:
        peer["online"] = ok
        save_config()
    log_line("system", f"修复对端 sshd（{peer['name']}）：{'已通' if ok else '仍有问题'}")
    return {"ok": ok, "peer_items": h.get("items", []),
            "error": "" if ok else "对端配置改好了但登录仍被拒，把诊断结果发我"}


def forget_host(peer_id):
    with cfg_lock:
        peer = next((p for p in cfg.get("peers", []) if p["id"] == peer_id), None)
    if not peer:
        return {"ok": False, "error": "对端不存在"}
    try:
        subprocess.run(["ssh-keygen", "-R", str(peer["host"]), "-f", str(KNOWN_HOSTS)],
                       capture_output=True, text=True, timeout=20)
        log_line("system", f"已清除 {peer['name']} 的主机指纹，下次连接会重新记录")
        return {"ok": True}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def run_task(task_id, manual=False):
    with cfg_lock:
        task = next((t for t in cfg["tasks"] if t["id"] == task_id), None)
        peer = next((p for p in cfg["peers"] if p["id"] == task["peer_id"]), None) if task else None
    if not task or not peer:
        return {"ok": False, "error": "任务或目标节点不存在"}
    if running.get(task_id):
        return {"ok": False, "error": "这一轮还没跑完"}

    running[task_id] = True
    # 一开跑就上发条：done_loop 靠轮询会漏掉跑得很快的任务
    if not done_state["armed"]:
        done_state["armed"] = True
        done_state["since"] = time.time()
    done_state["last_running"] = time.time()
    status = task_status.setdefault(task_id, {})
    status.update({"state": "running", "started": time.time()})
    _n = cfg.get("notify") or {}
    _start_state = {"sent": False}

    def notify_start():
        """开始通知改成"真的开始传文件"时才发：0 个文件的一轮不再白响一次。"""
        if _start_state["sent"]:
            return
        _start_state["sent"] = True
        if not _n.get("on_start"):
            return
        if not _n.get("enabled"):
            log_line(task_id, "开始通知没发：设置里的「开启通知」总开关还没打开")
            return
        if not notify_channels():
            log_line(task_id, "开始通知没发：还没有配置任何通知渠道")
            return
        send_notify(f"🔄 开始同步\n设备：{cfg['node_name']}\n任务：{task.get('name')}\n"
                    f"路径：{task['src']} ↔ {peer['name']}:{task.get('dst') or task['src']}\n"
                    f"时间：{time.strftime('%Y-%m-%d %H:%M')}")

    # 关了进度条就没有回调可以挂钩，只能在开跑时先发（这类任务无法区分空轮）
    _pv = task.get("progress") or ""
    _use_progress = (_pv == "on") or (_pv != "off" and cfg.get("progress_enabled", True))
    if not _use_progress:
        notify_start()
    try:
        direction = task.get("direction", "push")
        if not Path(task["src"]).is_dir():
            raise RuntimeError(f"本机目录不存在：{task['src']}")
        cmds = build_commands(task, peer)
        if not cmds:
            raise RuntimeError(f"方向配置不合法：{direction}")

        total_files, total_size, last_code, ok, err = 0, "0", 0, True, ""
        deleted_total = 0
        stats_seen = False
        hist_items = []
        hist_total = 0
        for step_no, (label, args) in enumerate(cmds, 1):
            log_line(task_id, f"开始：{label}")
            status.update({"state": "running", "step": label, "step_no": step_no,
                           "step_total": len(cmds), "phase": "正在对比文件",
                           "pct": 0, "speed": "", "eta": "", "updated": time.time()})

            def on_progress(info, _sid=task_id):
                cur = task_status.setdefault(_sid, {})
                now = time.time()
                if "scanned" in info:
                    cur.update({"phase": f"正在对比文件（已数到 {info['scanned']} 个）",
                                "scanned": info["scanned"], "updated": now,
                                "elapsed": int(now - float(cur.get("started") or now))})
                    return
                if "considered" in info:
                    cur.update({"phase": f"对比完成：{info['considered']} 个文件",
                                "scanned": info["considered"], "updated": now,
                                "elapsed": int(now - float(cur.get("started") or now))})
                    return
                # 速度兜底：rsync 在慢链路上头几秒常报 0.00kB/s，用字节增量自己算
                b = info.pop("bytes", None)
                # 只看真的搬了字节/有百分比：空轮的进度行是 0 字节 0%，
                # 但 to-chk 也会给出"已检查 3 个"，不能拿它当"动起来了"
                if (b or 0) > 0 or (info.get("pct") or 0) > 0:
                    notify_start()
                if b is not None:
                    prev, prev_at = _speed_track.get(_sid, (None, now))
                    if prev is not None and b > prev and now - prev_at > 0.4:
                        sp = (b - prev) / (now - prev_at)
                        if not info.get("speed") or info["speed"].startswith("0.00"):
                            info["speed"] = fmt_bytes_rate(sp)
                    _speed_track[_sid] = (b, now)
                cur.update(info)
                cur["phase"] = "传输中"
                cur["updated"] = now
                cur["elapsed"] = int(now - float(cur.get("started") or now))
                if info.get("pct", 0) >= 100:
                    cur["phase"] = "收尾中"

            code, out = run_streaming(args, on_progress=on_progress,
                                      timeout=int(task.get("timeout", 86400)), key=task_id)
            if task_id in cancel_requested:
                cancel_requested.discard(task_id)
                log_line(task_id, "本轮已被手动停止")
                with cfg_lock:
                    task["last_run"] = time.time()
                    task["last_result"] = "cancelled"
                    task["last_error"] = "已手动停止这一轮"
                    save_config()
                status.update({"state": "cancelled", "finished": time.time(),
                               "pct": status.get("pct", 0), "phase": "", "speed": "", "eta": ""})
                return {"ok": False, "cancelled": True}
            f1, s1 = parse_stats(out)
            if task.get("hist_files"):
                for line in out.splitlines():
                    if "|" not in line:
                        continue
                    flag, _, name = line.partition("|")
                    flag = flag.strip()
                    name = name.strip()
                    if not name or ("/" in flag):
                        continue
                    if flag.startswith("*deleting"):
                        op = "删除"
                    elif flag.startswith(">f"):
                        op = "新增" if flag.endswith("+++++++++") else "更新"
                    elif flag.startswith("cd") or flag.startswith(".d"):
                        op = "目录"
                    else:
                        continue
                    if len(hist_items) < 800:
                        hist_items.append({"op": op, "path": name})
                    hist_total += 1
            if re.search(r"Number of regular files transferred:", out):
                stats_seen = True
            total_files += f1
            try:
                _m = re.search(r"Number of deleted files:\s*([\d,]+)", out)
                deleted_total += int(_m.group(1).replace(",", "")) if _m else 0
            except Exception:
                pass
            last_code = code
            keep = [l for l in out.splitlines() if re.search(
                r"transferred file size|regular files transferred|error|denied|failed|No space|Broken pipe", l, re.I)]
            if keep:
                log_line(task_id, "\n".join(keep))
            if not (code == 0 or code == 24):
                ok = False
                tail = ""
                for line in out.splitlines():
                    line = line.strip()
                    if line.startswith("rsync:"):
                        tail = line
                    elif line and not tail:
                        tail = line
                if code == 255:
                    kind, hint = _classify_ssh_error(out)
                    err = f"连接对端失败（255）：{tail[:120] if tail else hint}"
                    if not cfg.get("portable_mode"):
                        log_line(task_id, f"  诊断：{hint}")
                else:
                    err = f"rsync 退出码 {code}" + (f"：{tail[:120]}" if tail else "")
                if not (cfg.get("portable_mode") and code == 255):
                    log_line(task_id, f"  这一步失败，退出码 {code}，后续步骤跳过")
                break
            if f1:
                total_size = s1 if total_size in ("0",) else total_size

        portable = bool(cfg.get("portable_mode"))
        if not ok and portable and last_code == 255:
            ok = True
            err = ""
            portable_wait = True
            log_line(task_id, "对端不在线，本轮先跳过（便携模式：等它上线自动补）")
        else:
            portable_wait = False
        with cfg_lock:
            task["last_run"] = time.time()
            task["last_result"] = ("waiting" if portable_wait else ("ok" if ok else "error"))
            task["last_files"] = total_files
            task["last_size"] = total_size
            task["last_code"] = last_code
            task["last_error"] = "" if ok else (err or "同步失败")
            save_config()
        status.update({"state": "waiting" if portable_wait else ("ok" if ok else "error"),
                       "finished": time.time(),
                       "files": total_files, "size": total_size, "code": last_code,
                       "pct": 100 if ok else status.get("pct", 0),
                       "phase": "" if ok else status.get("phase", ""),
                       "speed": "", "eta": ""})
        log_line(task_id, f"结束：{'等对端上线' if portable_wait else ('成功' if ok else '失败')}，本次传输 {total_files} 个文件 / {total_size}（退出码 {last_code}）")

        # 留档清理（双向模式或勾了历史版本）
        if direction == "both" or task.get("keep_versions"):
            keep = int(task.get("keep_days") or ARCHIVE_KEEP_DAYS)
            prune_archive(task["src"], keep)
            if direction in ("push", "both"):
                prune_remote(peer, task.get("dst") or task["src"], keep)

        # 通知：失败按「连续失败几次才通知」；成功按设置（all = 成功也发）
        n = cfg.get("notify") or {}
        # 空轮判定：文件数 0 且字节数确实为 0；只有删除动作的轮次不算"没变化"
        # 只有确实拿到了 rsync 的统计、且文件数/字节数都是 0、也没删东西，才算空轮；
        # 拿不到统计就不敢当空轮，宁可多发一条也别把该报的吞掉。
        empty_round = (stats_seen and total_files == 0 and _size_bytes(total_size) <= 0
                       and deleted_total == 0)
        try:
            threshold = max(1, min(50, int(n.get("fail_threshold") or 3)))
        except Exception:
            threshold = 3
        if ok:
            streak = 0
            if task.get("fail_streak"):
                with cfg_lock:
                    task["fail_streak"] = 0
        else:
            streak = int(task.get("fail_streak") or 0) + 1
            with cfg_lock:
                task["fail_streak"] = streak
            save_config()
        fail_notify = (not ok) and (streak % threshold == 0)
        if not ok and not fail_notify:
            log_line(task_id, f"连续失败第 {streak} 次，按设置攒到 {threshold} 次再通知")
        if empty_round and n.get("skip_empty", True) and ok:
            log_line(task_id, "本轮没有文件变化，按设置不发通知"
                             + ("（开始通知也没发）" if n.get("on_start") else ""))
        elif n.get("enabled") and ((ok and n.get("on") == "all") or (not ok and fail_notify)):
            head = "✅ 同步成功" if ok else "❌ 同步失败"
            body = (f"{head}\n设备：{cfg['node_name']}\n任务：{task.get('name')}\n"
                    f"路径：{task['src']} ↔ {peer['name']}:{task.get('dst') or task['src']}\n"
                    f"结果：{total_files} 个文件 / {total_size}\n时间：{time.strftime('%Y-%m-%d %H:%M')}")
            if not ok and task.get("last_error"):
                body += f"\n错误：{task['last_error']}"
            send_notify(body)

        if ok:
            retry_state.pop(task_id, None)
        else:
            schedule_retry(task, task_id)
        try:
            t0 = float(status.get("started") or time.time())
            history_append(task_id, {
                "t0": t0, "t1": time.time(), "dur": int(time.time() - t0),
                "ok": bool(ok), "code": last_code,
                "files": total_files, "size": str(total_size), "deleted": deleted_total,
                "empty": bool(empty_round), "portable_wait": bool(portable_wait),
                "error": (err or "")[:300],
                "items": hist_items if task.get("hist_files") else [],
                "items_total": hist_total,
            })
        except Exception:
            pass
        return {"ok": ok, "files": total_files, "size": total_size, "code": last_code}
    except subprocess.TimeoutExpired:
        log_line(task_id, "超时，已中断")
        status.update({"state": "error", "finished": time.time()})
        mark_failed(task, "error", "超时")
        schedule_retry(task, task_id)
        return {"ok": False, "error": "超时"}
    except Exception as e:
        log_line(task_id, f"异常：{e}")
        status.update({"state": "error", "finished": time.time()})
        mark_failed(task, "error", str(e))
        schedule_retry(task, task_id)
        return {"ok": False, "error": str(e)}
    finally:
        running[task_id] = False


def running_count():
    return sum(1 for v in running.values() if v)


def max_parallel():
    try:
        return max(1, min(10, int(cfg.get("max_parallel") or 1)))
    except Exception:
        return 1


def retry_cfg():
    try:
        times = max(1, min(10, int(cfg.get("retry_times") or 3)))
    except Exception:
        times = 3
    try:
        base = max(5, min(3600, int(cfg.get("retry_delay") or 60)))
    except Exception:
        base = 60
    return times, base


def schedule_retry(task, tid):
    """失败后隔一会儿自己再试，不用干等下一个同步间隔（公网瞬断很常见）。"""
    if not cfg.get("retry_enabled"):
        return
    times, base = retry_cfg()
    st = retry_state.setdefault(tid, {"tries": 0, "at": 0})
    if st["tries"] >= times:
        log_line(tid, f"  自动重试已用完（{times} 次），等下一个同步间隔")
        retry_state.pop(tid, None)
        return
    st["tries"] += 1
    delay = min(base * (2 ** (st["tries"] - 1)), 3600)
    st["at"] = time.time() + delay
    log_line(tid, f"  将在 {delay} 秒后自动重试（第 {st['tries']} 次，最多 {times} 次）")


def start_task_async(task_id, manual=False):
    with start_lock:
        if running.get(task_id) or task_id in pending_start:
            return False
        if running_count() >= max_parallel():
            return False
        pending_start.add(task_id)

    def go():
        with start_lock:
            pending_start.discard(task_id)
        try:
            run_task(task_id, manual)
        finally:
            with start_lock:
                pending_start.discard(task_id)

    threading.Thread(target=go, daemon=True).start()
    return True


def scheduler_loop():
    while True:
        try:
            now = time.time()
            for t in list(cfg.get("tasks", [])):
                if not t.get("enabled") or t.get("paused") or running.get(t["id"]):
                    continue
                tid = t["id"]
                rs = retry_state.get(tid) or {}
                due = float(rs.get("at") or 0)
                if due:
                    if now < due or running_count() >= max_parallel():
                        continue
                    retry_state[tid] = {"tries": rs.get("tries", 0), "at": 0}
                    start_task_async(tid)
                    continue
                if now - float(t.get("last_run") or 0) >= int(t.get("interval", 300)):
                    if running_count() >= max_parallel():
                        continue
                    start_task_async(tid)
        except Exception as e:
            print("scheduler error:", e, flush=True)
        time.sleep(3)


def peer_port_open(peer, timeout=3):
    """只看端口通不通，比 SSH 登录快得多，用来判断"对端回没回来"。"""
    try:
        with socket.create_connection((str(peer["host"]), int(peer.get("port") or SSH_PORT)),
                                      timeout=timeout):
            return True
    except Exception:
        return False


startup_state = {"phase": "idle", "last_try": 0, "waited": 0}


def startup_kick():
    """开机即同步：等对端上线后立刻把所有任务先跑一轮，然后交回正常调度。"""
    if not cfg.get("startup_sync"):
        startup_state["phase"] = "off"
        return
    try:
        delay = max(0, min(600, int(cfg.get("startup_delay") or 15)))
    except Exception:
        delay = 15
    startup_state.update({"phase": "waiting", "waited": 0})
    time.sleep(delay)
    backoff = [10, 20, 30, 60]
    round_no = 0
    while True:
        peers = list(cfg.get("peers", []))
        if not peers:
            startup_state["phase"] = "waiting"
            time.sleep(60)
            continue
        up = [p for p in peers if peer_port_open(p)]
        if up:
            ups = {p["id"] for p in up}
            startup_state["phase"] = "kicked"
            log_line("system", f"对端已上线（{up[0].get('name')}），开始第一轮同步")
            for t in list(cfg.get("tasks", [])):
                if t.get("enabled") and not t.get("paused") and t.get("peer_id") in ups:
                    start_task_async(t["id"])
            return
        round_no += 1
        startup_state.update({"phase": "waiting", "last_try": time.time(), "waited": round_no})
        if round_no in (1, 3) or round_no % 10 == 0:
            log_line("system", "还没发现对端，等待上线中…")
        time.sleep(backoff.pop(0) if backoff else 300)


done_state = {"armed": False, "since": 0, "last_running": 0}


def done_loop():
    """所有任务都停下、且安静了 N 分钟，发一条"可以关机了"。"""
    while True:
        try:
            n = cfg.get("notify") or {}
            now = time.time()
            any_running = any(running.values())
            if any_running:
                if not done_state["armed"]:
                    done_state["armed"] = True
                    done_state["since"] = now
                done_state["last_running"] = now
            elif done_state["armed"] and n.get("done_enabled"):
                try:
                    idle_min = max(1, min(240, int(n.get("done_idle_min") or 3)))
                except Exception:
                    idle_min = 3
                if now - float(done_state["last_running"] or now) >= idle_min * 60:
                    tasks = [t for t in cfg.get("tasks", [])
                             if (t.get("last_run") or 0) >= float(done_state["since"]) - 1]
                    if tasks and (cfg.get("notify") or {}).get("enabled"):
                        files = sum(int(t.get("last_files") or 0) for t in tasks)
                        bad = [t for t in tasks if t.get("last_result") == "error"]
                        if files == 0 and not bad and n.get("skip_empty", True):
                            log_line("system", "本轮没有文件变化，不发「可以关机」提醒")
                            done_state["armed"] = False
                            time.sleep(10)
                            continue
                        lines = [f"{'⚠️ 有任务失败，先看一眼' if bad else '✅ 同步完成，可以关机带走了'}",
                                 f"设备：{cfg['node_name']}",
                                 f"{len(tasks)} 个任务 · 共 {files} 个文件"]
                        for t in tasks:
                            lines.append(f"· {t.get('name')}：{t.get('last_files', 0)} 个 / "
                                         f"{t.get('last_size', '0')}" + ("（失败）" if t.get("last_result") == "error" else ""))
                        lines.append(f"时间：{time.strftime('%Y-%m-%d %H:%M')}")
                        text = "\n".join(lines)
                        chans = notify_channels()
                        for ch in chans:
                            send_to_channel(ch, text, "lan-sync")
                        log_line("system", "已发送「同步完成」提醒")
                    done_state["armed"] = False
        except Exception as e:
            print("done_loop error:", e, flush=True)
        time.sleep(10)


def peer_online(peer):
    try:
        r = subprocess.run(ssh_prefix(peer) + [f"{SYNC_USER}@{peer['host']}", "echo LAN_SYNC_OK"],
                           capture_output=True, text=True, timeout=10)
        return "LAN_SYNC_OK" in (r.stdout or "")
    except Exception:
        return False


def monitor_loop():
    while True:
        n = cfg.get("notify") or {}
        try:
            hours = float(n.get("offline_hours") or 0)
        except Exception:
            hours = 0
        for p in list(cfg.get("peers", [])):
            try:
                online = peer_online(p)
            except Exception:
                online = False
            p["online"] = online
            p["checked"] = time.time()
            if online:
                p.pop("offline_since", None)
                p["offline_alerted"] = False
                continue
            if not p.get("offline_since"):
                p["offline_since"] = time.time()
            offline_for = time.time() - p["offline_since"]
            if (n.get("enabled") and n.get("offline_enabled") and hours > 0
                    and not p.get("offline_alerted") and offline_for >= hours * 3600):
                p["offline_alerted"] = True
                send_notify(
                    f"⚠️ 对端离线提醒\n设备：{cfg['node_name']}\n对端：{p.get('name')}（{p.get('host')}）\n"
                    f"已连续 {max(1, int(offline_for // 3600))} 小时无法连接，同步已停\n"
                    f"时间：{time.strftime('%Y-%m-%d %H:%M')}")
                save_config()
        time.sleep(20)


# ---------------------------------------------------------------- 配对 / 发现
def http_json(url, payload=None, timeout=4):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode() or "{}")


def discover(port=WEB_PORT):
    my_ip = local_ip()
    net = my_ip.rsplit(".", 1)[0]
    found = []

    def probe(i):
        ip = f"{net}.{i}"
        if ip == my_ip:
            return None
        try:
            info = http_json(f"http://{ip}:{port}/api/info", timeout=1.2)
            info["ip"] = ip
            info["web_port"] = port
            return info
        except Exception:
            return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        for r in ex.map(probe, range(1, 255)):
            if r:
                found.append(r)
    known = {p["host"] for p in cfg.get("peers", [])}
    for f in found:
        f["paired"] = f["ip"] in known
    return found


def pair_with(host, code, web_port=WEB_PORT):
    """主动向对端发起配对：把本机公钥交给对端，对端校验配对码后加入 authorized_keys。"""
    info = http_json(f"http://{host}:{web_port}/api/info", timeout=4)
    resp = http_json(f"http://{host}:{web_port}/api/pair_request", {
        "code": str(code).strip(),
        "pubkey": pubkey(),
        "from_name": cfg["node_name"],
    }, timeout=6)
    if not resp.get("ok"):
        raise RuntimeError(resp.get("error") or "对端拒绝了配对")
    peer = {
        "id": new_id("p"),
        "name": resp.get("node_name") or info.get("node_name") or host,
        "host": host,
        "port": int(resp.get("ssh_port") or SSH_PORT),
        "web_port": web_port,
        "online": True,
        "checked": time.time(),
    }
    with cfg_lock:
        cfg["peers"] = [p for p in cfg["peers"] if p["host"] != host]
        cfg["peers"].append(peer)
        save_config()
    peer["online"] = peer_online(peer)
    log_line("system", f"已与 {peer['name']}（{host}）配对"
                       + ("，连接正常" if peer["online"] else
                          "，但登录还被拒：对方需要重启容器或刷新已配对公钥（对方是 2.6.0 及更早版本时会出现）"))
    with cfg_lock:
        save_config()
    return peer


SSH_HOME = Path(os.environ.get("SSH_HOME", f"/home/{SYNC_USER}/.ssh"))


def ensure_sync_account():
    """同步账号必须是"能用密钥登录"的普通账号。

    基础镜像里自带一个 sync 系统账号（家目录 /sbin、密码锁定），
    sshd 会直接判定 "account is locked" / "invalid user" 拒绝登录，
    所以这里把被占用的同名账号改造成正常账号。
    """
    import pwd
    actions = []
    want_home = str(SSH_HOME.parent)
    try:
        rec = pwd.getpwnam(SYNC_USER)
    except KeyError:
        return actions
    path = Path(os.environ.get("PASSWD_FILE", "/etc/passwd"))
    try:
        lines = path.read_text("utf-8").splitlines()
    except Exception:
        return actions
    changed = False
    for i, line in enumerate(lines):
        f = line.split(":")
        if not f or f[0] != SYNC_USER or len(f) < 7:
            continue
        if f[5] != want_home:
            actions.append(f"家目录 {f[5]} → {want_home}")
            f[5] = want_home
            changed = True
        if f[6] not in ("/bin/sh", "/bin/bash"):
            actions.append(f"登录 shell {f[6]} → /bin/sh")
            f[6] = "/bin/sh"
            changed = True
        if f[1].startswith("!") or f[1].startswith("*"):
            actions.append("解锁账号（原密码字段被标记为锁定）")
            f[1] = "x"
            changed = True
        if changed:
            lines[i] = ":".join(f)
        break
    if changed:
        try:
            tmp = path.with_suffix(".lansync")
            tmp.write_text("\n".join(lines) + "\n", "utf-8")
            tmp.replace(path)
        except Exception as e:
            log_line("system", f"改写 /etc/passwd 失败：{e}")
            return actions
    # /etc/shadow 里如果也被标成锁定，一并解开（密码登录本来就关着，不影响安全）
    spath = Path(os.environ.get("SHADOW_FILE", "/etc/shadow"))
    try:
        if spath.exists():
            slines = spath.read_text("utf-8", "ignore").splitlines()
            s_changed = False
            for i, line in enumerate(slines):
                f = line.split(":")
                if f and f[0] == SYNC_USER and len(f) > 1 and (f[1].startswith("!") or f[1] == "*"):
                    f[1] = "x"
                    slines[i] = ":".join(f)
                    s_changed = True
                    actions.append("解锁 /etc/shadow 里的账号")
                    break
            if s_changed:
                spath.write_text("\n".join(slines) + "\n", "utf-8")
    except Exception:
        pass
    try:
        SSH_HOME.parent.mkdir(parents=True, exist_ok=True)
        import shutil as _sh
        _sh.chown(SSH_HOME.parent, user=SYNC_USER)
        os.chmod(SSH_HOME.parent, 0o755)
    except Exception:
        pass
    if actions:
        log_line("system", f"已修正同步账号 {SYNC_USER}：" + "；".join(actions))
    return actions


def key_fingerprint(line):
    """把一行公钥算成 SHA256:xxxx（和 ssh-keygen -lf 一致），不泄露公钥本身。"""
    import base64
    import hashlib
    try:
        parts = line.strip().split()
        if len(parts) < 2:
            return ""
        blob = base64.b64decode(parts[1] + "==")
        return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    except Exception:
        return ""


def authorized_fingerprints():
    try:
        lines = [l for l in AUTH_KEYS.read_text("utf-8").splitlines() if l.strip().startswith("ssh-")]
    except Exception:
        return []
    return [{"fp": key_fingerprint(l), "comment": " ".join(l.split()[2:])[:60]} for l in lines]


def apply_authorized_keys():
    """把 /ssh 里的公钥同步到 sshd 真正读取的位置。

    配对是运行中发生的，而 sshd 只认 ~/.ssh/authorized_keys；
    只在容器启动时拷一次的话，新配对的机器要等重启才能登进来。
    """
    if not AUTH_KEYS.exists():
        return False
    try:
        SSH_HOME.mkdir(parents=True, exist_ok=True)
        target = SSH_HOME / "authorized_keys"
        target.write_text(AUTH_KEYS.read_text("utf-8"), "utf-8")
        target.chmod(0o600)
        try:
            SSH_HOME.chmod(0o700)
        except Exception:
            pass
        try:
            import shutil as _sh
            _sh.chown(SSH_HOME, user=SYNC_USER)
            _sh.chown(target, user=SYNC_USER)
        except Exception:
            pass
        return True
    except Exception as e:
        log_line("system", f"公钥落位失败：{e}")
        return False


def add_authorized_key(key):
    AUTH_KEYS.parent.mkdir(parents=True, exist_ok=True)
    key = key.strip()
    if not key.startswith("ssh-"):
        raise ValueError("公钥格式不对")
    existing = AUTH_KEYS.read_text("utf-8").splitlines() if AUTH_KEYS.exists() else []
    if key not in existing:
        existing.append(key)
        AUTH_KEYS.write_text("\n".join(existing) + "\n", "utf-8")
        AUTH_KEYS.chmod(0o600)
        apply_authorized_keys()


def remove_authorized_key(key):
    """把某个公钥从 authorized_keys 里摘掉（解除配对时用），返回是否真的删了东西。"""
    key = (key or "").strip()
    if not key.startswith("ssh-"):
        return False
    core = " ".join(key.split()[:2])
    try:
        lines = AUTH_KEYS.read_text("utf-8").splitlines()
    except Exception:
        return False
    keep = [l for l in lines if " ".join(l.split()[:2]) != core]
    if len(keep) == len(lines):
        return False
    AUTH_KEYS.write_text("\n".join(keep) + ("\n" if keep else ""), "utf-8")
    AUTH_KEYS.chmod(0o600)
    apply_authorized_keys()
    return True


def sshd_ctl(action):
    try:
        subprocess.run(["bash", SSHD_CTL, action], capture_output=True, timeout=20)
    except Exception:
        pass


def sshd_running():
    try:
        r = subprocess.run(["bash", SSHD_CTL, "status"], capture_output=True, text=True, timeout=10)
        return "running" in (r.stdout or "")
    except Exception:
        return False


# ---------------------------------------------------------------- HTTP
def snapshot():
    state = {}
    for t in cfg.get("tasks", []):
        st = dict(task_status.get(t["id"], {}))
        st["running"] = bool(running.get(t["id"]))
        state[t["id"]] = st
    return {
        "version": APP_VERSION,
        "now": time.time(),
        "node_name": cfg["node_name"],
        "pair_code": cfg["pair_code"],
        "ip": local_ip(),
        "web_port": cfg["web_port"],
        "ssh_port": cfg["ssh_port"],
        "allow_receive": cfg["allow_receive"],
        "sshd_running": sshd_running(),
        "pubkey": pubkey(),
        "peers": cfg["peers"],
        "tasks": cfg["tasks"],
        "incoming": cfg.get("incoming", []),
        "status": state,
        "notify": cfg.get("notify", {}),
        "channel_types": CHANNEL_TYPES,
        "ui_browse": bool(cfg.get("ui_browse", True)),
        "auth": {"enabled": bool((cfg.get("auth") or {}).get("enabled")),
                 "user": (cfg.get("auth") or {}).get("user", "admin"),
                 "forced_off": AUTH_DISABLED},
        "startup_sync": bool(cfg.get("startup_sync")),
        "startup_delay": int(cfg.get("startup_delay") or 15),
        "portable_mode": bool(cfg.get("portable_mode")),
        "startup_state": startup_state.get("phase", "idle"),
        "progress_enabled": bool(cfg.get("progress_enabled", True)),
        "ui_diag": bool(cfg.get("ui_diag", True)),
        "console_local_only": bool(cfg.get("console_local_only", True)),
        "public_console_allowed": ALLOW_PUBLIC_CONSOLE,
        "pair_rotate": bool(cfg.get("pair_rotate", True)),
        "max_parallel": max_parallel(),
        "retry_enabled": bool(cfg.get("retry_enabled")),
        "retry_times": retry_cfg()[0],
        "retry_delay": retry_cfg()[1],
        "data_dir": str(DATA_DIR),
        "browse_roots": [str(r) for r in _browse_roots()],
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "lan-sync/" + APP_VERSION
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    # -- helpers
    def send_json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_file(self, path: Path, ctype="text/html; charset=utf-8"):
        if not path.exists():
            return self.send_json({"ok": False, "error": "not found"}, 404)
        body = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def cookie_token(self):
        raw = self.headers.get("Cookie") or ""
        for part in raw.split(";"):
            k, _, v = part.strip().partition("=")
            if k == AUTH_COOKIE:
                return v
        return ""

    def logged_in(self):
        if not auth_on():
            return True
        tok = self.cookie_token()
        exp = _sessions().get(tok)
        return bool(exp and exp > time.time())

    def console_blocked(self, p):
        """公网防护：默认只让内网/VPN 来源打开控制台。"""
        if not cfg.get("console_local_only", True) or ALLOW_PUBLIC_CONSOLE:
            return False
        if p in PUBLIC_OK_PATHS:
            return False
        return not is_local_source(self.client_address[0])

    def deny_public(self, p):
        if p.startswith("/api/"):
            return self.send_json({"ok": False,
                                   "error": "控制台只允许内网或 VPN 访问（公网上会明文传密码）"}, 403)
        body = ("""<!doctype html><html lang=zh><meta charset=utf-8><title>lan-sync</title>"""
                """<style>body{font-family:-apple-system,"PingFang SC",system-ui,sans-serif;background:#f6f7f9;"""
                """margin:0;height:100vh;display:flex;align-items:center;justify-content:center;color:#25303f}"""
                """div{background:#fff;padding:34px 38px;border-radius:14px;box-shadow:0 8px 30px rgba(20,30,50,.08);"""
                """max-width:460px;line-height:1.75}h3{margin:0 0 12px;font-size:17px}p{margin:0 0 10px;color:#5b6b80;"""
                """font-size:14px}code{background:#f2f4f7;padding:1px 5px;border-radius:4px}</style>"""
                """<div><h3>控制台只对内网开放</h3>"""
                """<p>这个访问来自公网地址。为了避免密码和登录状态在公网上明文传输，默认拒绝打开控制台。</p>"""
                """<p>请改用局域网 IP，或者先连上 Tailscale / WireGuard 之类的隧道再访问。</p>"""
                """<p>确实要开在公网，去设置里关掉「只允许内网访问控制台」，或给容器加环境变量 """
                """<code>ALLOW_PUBLIC_CONSOLE=1</code>。</p></div></html>""")
        raw = body.encode()
        self.send_response(403)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def guard(self, p):
        """未登录时拦下除登录接口和静态页以外的所有请求。返回 True 表示已拦截。"""
        if self.logged_in():
            return False
        if p in ("/", "/index.html", "/api/login", "/api/login_info"):
            return False
        self.send_json({"ok": False, "error": "请先登录", "auth_required": True,
                        "node_name": cfg["node_name"]}, 401)
        return True

    def set_cookie(self, tok, days=AUTH_DAYS):
        self.send_header("Set-Cookie",
                         f"{AUTH_COOKIE}={tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age={int(days*86400)}")

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b"{}"
        try:
            return json.loads(raw.decode() or "{}")
        except Exception:
            return {}

    # -- routes
    def do_GET(self):
        p = self.path.split("?")[0]
        if self.console_blocked(p):
            return self.deny_public(p)
        if self.guard(p):
            return
        if p == "/api/login_info":
            return self.send_json({"auth": auth_on(), "user": (cfg.get("auth") or {}).get("user", "admin"),
                                   "node_name": cfg["node_name"], "version": APP_VERSION})
        if p in ("/", "/index.html"):
            return self.send_file(WEB_ROOT / "index.html")
        if p == "/api/info":
            return self.send_json({
                "node_name": cfg["node_name"], "ssh_port": cfg["ssh_port"],
                "web_port": cfg["web_port"], "version": APP_VERSION,
            })
        if p == "/api/state":
            return self.send_json(snapshot())
        if p == "/api/browse":
            qs = self.path.split("?", 1)[1] if "?" in self.path else ""
            m = re.search(r"path=([^&]*)", qs)
            raw = urllib.parse.unquote(m.group(1)) if m else ""
            pm = re.search(r"peer=([^&]+)", qs)
            pid = urllib.parse.unquote(pm.group(1)) if pm else ""
            hidden = bool(re.search(r"hidden=1", qs))
            try:
                if pid:
                    return self.send_json(browse_remote(peer_by_id(pid), raw, hidden))
                return self.send_json(browse_list(raw, hidden))
            except Exception as e:
                return self.send_json({"ok": False, "error": str(e)})

        if p == "/api/history":
            qs = self.path.split("?", 1)[1] if "?" in self.path else ""
            tid = re.search(r"task=([^&]+)", qs)
            tid = urllib.parse.unquote(tid.group(1)) if tid else ""
            lm = re.search(r"limit=(\d+)", qs)
            lim = int(lm.group(1)) if lm else 60
            task = next((t for t in cfg.get("tasks", []) if t.get("id") == tid), None)
            return self.send_json({"ok": True, "task": tid, "name": (task or {}).get("name", ""),
                                   "hist_files": bool((task or {}).get("hist_files")),
                                   "entries": history_read(tid, lim)})

        if p == "/api/history/export":
            qs = self.path.split("?", 1)[1] if "?" in self.path else ""
            tid = re.search(r"task=([^&]+)", qs)
            tid = urllib.parse.unquote(tid.group(1)) if tid else ""
            task = next((t for t in cfg.get("tasks", []) if t.get("id") == tid), None)
            lines = [f"# lan-sync 任务历史 · {cfg.get('node_name')} · {time.strftime('%Y-%m-%d %H:%M')}",
                     f"# 任务：{(task or {}).get('name', tid) or tid}"]
            for e in history_read(tid, 200):
                lines.append("")
                lines.append(f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(e.get('t0') or 0))} "
                             f"{'成功' if e.get('ok') else '失败'} · {e.get('files', 0)} 个文件 / {e.get('size', '0')}"
                             f" · 用时 {e.get('dur', 0)}s" + (f" · 退出码 {e.get('code')}" if e.get('code') else ""))
                if e.get("error"):
                    lines.append(f"  错误：{e['error']}")
                for it in (e.get("items") or []):
                    lines.append(f"  {it.get('op', '')}  {it.get('path', '')}")
                if e.get("items_total", 0) > len(e.get("items") or []):
                    lines.append(f"  …另有 {e['items_total'] - len(e.get('items') or [])} 个未列出")
            body = ("\n".join(lines) + "\n").encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Disposition",
                             f'attachment; filename="lan-sync-history-{re.sub(r"[^A-Za-z0-9_.-]", "_", tid)}.txt"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if p == "/api/diagnose":
            qs = self.path.split("?", 1)[1] if "?" in self.path else ""
            m = re.search(r"task=([^&]+)", qs)
            try:
                return self.send_json(diagnose_task(urllib.parse.unquote(m.group(1)) if m else ""))
            except Exception as e:
                return self.send_json({"ok": False, "error": str(e), "steps": []})

        if p == "/api/logs":
            qs = self.path.split("?", 1)[1] if "?" in self.path else ""
            m = re.search(r"task=([^&]+)", qs)
            tid = urllib.parse.unquote(m.group(1)) if m else "system"
            ml = re.search(r"limit=(\d+)", qs)
            limit = max(50, min(4000, int(ml.group(1)))) if ml else 800
            if tid == "__all__":
                merged = []
                for k, buf in task_logs.items():
                    merged.extend(list(buf))
                # 每行自带 [MM-DD HH:MM:SS] 前缀，直接按时间串排序就是时间序
                merged.sort(key=lambda x: x[:15])
                return self.send_json({"task": tid, "lines": merged[-limit:]})
            return self.send_json({"task": tid, "lines": list(task_logs.get(tid, []))[-limit:]})

        if p == "/api/logs/export":
            qs = self.path.split("?", 1)[1] if "?" in self.path else ""
            m = re.search(r"task=([^&]+)", qs)
            tid = urllib.parse.unquote(m.group(1)) if m else "system"
            if tid == "__all__":
                merged = []
                for k, buf in task_logs.items():
                    merged.extend(list(buf))
                merged.sort(key=lambda x: x[:15])
                text = "\n".join(merged)
            else:
                path = LOG_DIR / f"{re.sub(r'[^A-Za-z0-9_.-]', '_', str(tid))}.log"
                text = path.read_text("utf-8", "ignore") if path.exists() else "\n".join(task_logs.get(tid, []))
            body = (text or "暂无日志").encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Disposition",
                             f'attachment; filename="lan-sync-log-{re.sub(r"[^A-Za-z0-9_.-]", "_", tid)}.txt"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        return self.send_json({"ok": False, "error": "not found"}, 404)

    def do_POST(self):
        p = self.path.split("?")[0]
        d = self.body()
        if self.console_blocked(p):
            return self.deny_public(p)
        if self.guard(p):
            return

        if p == "/api/login":
            ip = self.client_address[0]
            if throttle_blocked(ip):
                return self.send_json({"ok": False, "error": "尝试次数太多，请 10 分钟后再试"})
            time.sleep(0.4)  # 拖慢暴力尝试
            if not auth_on():
                return self.send_json({"ok": True})
            if not check_password(str(d.get("user", "")).strip(), str(d.get("password", ""))):
                throttle_fail(ip, "登录")
                log_line("system", f"登录失败：来自 {ip}")
                return self.send_json({"ok": False, "error": "用户名或密码不对"})
            throttle_ok(ip)
            tok = new_session(30 if d.get("remember", True) else 1)
            log_line("system", f"登录成功：来自 {self.client_address[0]}")
            body = json.dumps({"ok": True}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.set_cookie(tok, 30 if d.get("remember", True) else 1)
            self.end_headers()
            self.wfile.write(body)
            return

        if p == "/api/logout":
            drop_session(self.cookie_token())
            body = json.dumps({"ok": True}, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Set-Cookie", f"{AUTH_COOKIE}=; Path=/; Max-Age=0")
            self.end_headers()
            self.wfile.write(body)
            return

        if p == "/api/auth/save":
            pw = str(d.get("password") or "")
            want = bool(d.get("enabled"))
            with cfg_lock:
                a = cfg.setdefault("auth", {})
                if d.get("user"):
                    a["user"] = str(d["user"]).strip() or "admin"
                if pw:
                    if len(pw) < 4:
                        return self.send_json({"ok": False, "error": "密码太短，至少 4 位"})
                    a["salt"], a["hash"] = _pw_hash(pw)
                    a["sessions"] = {}   # 改密码后旧登录全部失效
                if want and not a.get("hash"):
                    return self.send_json({"ok": False, "error": "先填一个密码再打开登录保护"})
                a["enabled"] = want
                save_config()
            log_line("system", "登录保护已" + ("开启" if want else "关闭"))
            if want and pw:
                tok = new_session()
                body = json.dumps({"ok": True}, ensure_ascii=False).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.set_cookie(tok)
                self.end_headers()
                self.wfile.write(body)
                return
            return self.send_json({"ok": True})

        if p == "/api/pair_request":
            ip = self.client_address[0]
            if throttle_blocked(ip):
                return self.send_json({"ok": False, "error": "配对尝试太频繁，请 10 分钟后再试"})
            if str(d.get("code", "")).strip() != cfg["pair_code"]:
                throttle_fail(ip, "配对")
                return self.send_json({"ok": False, "error": "配对码不正确"})
            throttle_ok(ip)
            newkey = str(d.get("pubkey", "")).strip()
            try:
                add_authorized_key(newkey)
            except Exception as e:
                return self.send_json({"ok": False, "error": str(e)})
            name = d.get("from_name") or "未命名设备"
            with cfg_lock:
                prev = next((i for i in cfg.get("incoming", []) if i.get("name") == name), None)
                if prev and prev.get("key") and prev["key"] != newkey:
                    try:
                        remove_authorized_key(prev["key"])
                    except Exception:
                        pass
                cfg["incoming"] = [i for i in cfg.get("incoming", []) if i.get("name") != name]
                cfg["incoming"].append({"name": name, "at": time.time(), "key": newkey})
                rotated = False
                if cfg.get("pair_rotate", True):
                    cfg["pair_code"] = new_pair_code()
                    rotated = True
                save_config()
            log_line("system", f"{name} 已配对进来，现在可以把数据推给本机了")
            if rotated:
                log_line("system", f"配对码已自动换成新的（概览页可看），旧码立即失效")
            return self.send_json({"ok": True, "node_name": cfg["node_name"], "ssh_port": cfg["ssh_port"]})

        if p == "/api/pair":
            try:
                peer = pair_with(d.get("host", "").strip(), d.get("code", ""), int(d.get("web_port") or WEB_PORT))
                return self.send_json({"ok": True, "peer": peer})
            except Exception as e:
                return self.send_json({"ok": False, "error": str(e)})

        if p == "/api/discover":
            try:
                return self.send_json({"ok": True, "nodes": discover(int(d.get("web_port") or WEB_PORT))})
            except Exception as e:
                return self.send_json({"ok": False, "error": str(e)})

        if p == "/api/diagnose":
            qs = self.path.split("?", 1)[1] if "?" in self.path else ""
            m = re.search(r"task=([^&]+)", qs)
            try:
                return self.send_json(diagnose_task(urllib.parse.unquote(m.group(1)) if m else ""))
            except Exception as e:
                return self.send_json({"ok": False, "error": str(e), "steps": []})

        if p == "/api/ssh_health":
            return self.send_json(ssh_health())

        if p == "/api/ssh_health_fix":
            return self.send_json(ssh_health_fix())

        if p == "/api/keys/fps":
            fps = authorized_fingerprints()
            return self.send_json({"ok": True, "keys": fps, "count": len(fps)})

        if p == "/api/selfcheck":
            try:
                return self.send_json(selfcheck())
            except Exception as e:
                return self.send_json({"ok": False, "items": [], "error": str(e)})

        if p == "/api/keys/apply":
            ok = apply_authorized_keys()
            return self.send_json({"ok": ok, "error": "" if ok else "没有可用的公钥文件"})

        if p == "/api/peers/fix_remote":
            try:
                return self.send_json(fix_remote_sshd(d.get("id", "")))
            except Exception as e:
                return self.send_json({"ok": False, "error": str(e)})

        if p == "/api/peers/repair":
            try:
                return self.send_json(repair_peer(d.get("id", ""), d.get("code", "")))
            except Exception as e:
                return self.send_json({"ok": False, "error": str(e)})

        if p == "/api/peers/forget_host":
            return self.send_json(forget_host(d.get("id", "")))

        if p == "/api/peers/add_manual":
            host = str(d.get("host") or "").strip()
            if not host:
                return self.send_json({"ok": False, "error": "对端地址必须填"})
            try:
                port = int(d.get("port") or SSH_PORT)
            except Exception:
                port = SSH_PORT
            name = str(d.get("name") or "").strip()[:40] or host
            peer = {"id": new_id("p"), "name": name, "host": host, "port": port,
                    "web_port": int(d.get("web_port") or WEB_PORT),
                    "online": False, "checked": 0, "manual": True}
            with cfg_lock:
                cfg["peers"] = [x for x in cfg["peers"] if x.get("host") != host]
                cfg["peers"].append(peer)
                save_config()
            log_line("system", f"手动添加设备 {name}（{host}:{port}），没有联系对端")
            return self.send_json({"ok": True, "peer": peer})

        if p == "/api/keys/trust":
            key = str(d.get("key") or "").strip()
            try:
                add_authorized_key(key)
            except Exception as e:
                return self.send_json({"ok": False, "error": str(e)})
            fp = key_fingerprint(key)
            name = str(d.get("name") or "").strip()[:40] or f"手动信任 {fp[:16]}"
            with cfg_lock:
                cfg["incoming"] = [i for i in cfg.get("incoming", []) if i.get("name") != name]
                cfg["incoming"].append({"name": name, "at": time.time(), "key": key, "manual": True})
                save_config()
            log_line("system", f"手动信任了一个公钥（{name}）：{fp}")
            return self.send_json({"ok": True, "fp": fp})

        if p == "/api/peers/delete":
            with cfg_lock:
                gone = next((x for x in cfg["peers"] if x["id"] == d.get("id")), None)
                cfg["peers"] = [x for x in cfg["peers"] if x["id"] != d.get("id")]
                cfg["tasks"] = [t for t in cfg["tasks"] if t["peer_id"] != d.get("id")]
                save_config()
            removed = remove_authorized_key((gone or {}).get("pubkey", "")) if gone else False
            if gone:
                log_line("system", f"已解除与 {gone.get('name')} 的配对"
                                    + ("，并摘掉了它的公钥" if removed else ""))
            return self.send_json({"ok": True, "key_removed": removed})

        if p == "/api/incoming/delete":
            name = str(d.get("name") or "").strip()
            with cfg_lock:
                ent = next((i for i in cfg.get("incoming", []) if i.get("name") == name), None)
                cfg["incoming"] = [i for i in cfg.get("incoming", []) if i.get("name") != name]
                save_config()
            removed = remove_authorized_key((ent or {}).get("key", "")) if ent else False
            if ent:
                log_line("system", f"已移除允许推送的设备 {name}"
                                    + ("，它的公钥也一并删掉了" if removed else "（没找到对应公钥，可能已经不是最新）"))
            return self.send_json({"ok": bool(ent), "key_removed": removed,
                                   "error": "" if ent else "没有这台设备"})

        if p == "/api/tasks/save":
            t = d.get("task") or {}
            if not t.get("src") or not t.get("peer_id"):
                return self.send_json({"ok": False, "error": "同步目录和目标节点都必须填"})
            with cfg_lock:
                if t.get("id"):
                    old = next((x for x in cfg["tasks"] if x["id"] == t["id"]), None)
                    if not old:
                        return self.send_json({"ok": False, "error": "任务不存在"})
                    old.update({k: t[k] for k in ("name", "src", "dst", "peer_id", "direction", "interval",
                                                  "excludes", "delete", "enabled", "bwlimit", "extra",
                                                  "keep_versions", "keep_days", "skip_temp", "temp_patterns", "resume",
                                                  "compress", "progress")
                                if k in t})
                    if old.get("direction") not in DIRECTIONS:
                        old["direction"] = "push"
                    if old["direction"] == "both":
                        old["delete"] = False
                    task = old
                else:
                    task = {
                        "id": new_id("t"), "name": t.get("name") or "未命名任务",
                        "src": t["src"], "dst": t.get("dst") or t["src"], "peer_id": t["peer_id"],
                        "direction": t.get("direction") if t.get("direction") in DIRECTIONS else "push",
                        "interval": int(t.get("interval") or 300), "excludes": t.get("excludes", ""),
                        "delete": bool(t.get("delete")), "enabled": bool(t.get("enabled", True)),
                        "keep_versions": bool(t.get("keep_versions")),
                        "skip_temp": bool(t.get("skip_temp", DEFAULT_SKIP_TEMP)),
                        "resume": bool(t.get("resume")),
                        "compress": t.get("compress") if t.get("compress") in ("on", "smart") else "",
                        "progress": t.get("progress") if t.get("progress") in ("on", "off") else "",
                        "temp_patterns": t.get("temp_patterns", ""),
                        "keep_days": int(t.get("keep_days") or ARCHIVE_KEEP_DAYS),
                        "bwlimit": t.get("bwlimit", ""), "extra": t.get("extra", ""),
                        "last_run": 0, "last_result": "", "last_files": 0, "last_size": "0",
                    }
                    if task["direction"] == "both":
                        task["delete"] = False
                    cfg["tasks"].append(task)
                save_config()
            return self.send_json({"ok": True, "task": task})

        if p == "/api/tasks/pause":
            with cfg_lock:
                t = next((x for x in cfg["tasks"] if x["id"] == d.get("id")), None)
                if not t:
                    return self.send_json({"ok": False, "error": "任务不存在"})
                t["paused"] = bool(d.get("paused"))
                if d.get("paused"):
                    retry_state.pop(d.get("id"), None)   # 手动暂停就别偷偷重试了
                save_config()
            log_line(d.get("id"), "已暂停调度" if d.get("paused") else "已恢复调度")
            return self.send_json({"ok": True, "paused": t["paused"]})

        if p == "/api/tasks/cancel":
            tid = d.get("id", "")
            proc = running_procs.get(tid)
            if not proc:
                return self.send_json({"ok": False, "error": "这个任务当前没在跑"})
            cancel_requested.add(tid)
            retry_state.pop(tid, None)
            try:
                proc.kill()
            except Exception as e:
                return self.send_json({"ok": False, "error": str(e)})
            log_line(tid, "收到停止指令，正在中断本轮")
            return self.send_json({"ok": True})

        if p == "/api/tasks/delete":
            with cfg_lock:
                cfg["tasks"] = [t for t in cfg["tasks"] if t["id"] != d.get("id")]
                save_config()
            return self.send_json({"ok": True})

        if p == "/api/tasks/run":
            tid = d.get("id")
            if running.get(tid):
                return self.send_json({"ok": False, "error": "这一轮还没跑完"})
            if not start_task_async(tid, manual=True):
                return self.send_json({"ok": False,
                                       "error": f"同时最多跑 {max_parallel()} 个任务，先等手上的跑完（去设置里能调高）"})
            return self.send_json({"ok": True})

        if p == "/api/settings":
            with cfg_lock:
                if d.get("node_name"):
                    cfg["node_name"] = str(d["node_name"])[:40]
                if "allow_receive" in d:
                    want = bool(d["allow_receive"])
                    if want != cfg["allow_receive"]:
                        cfg["allow_receive"] = want
                        sshd_ctl("start" if want else "stop")
                if d.get("pair_code"):
                    cfg["pair_code"] = re.sub(r"\D", "", str(d["pair_code"]))[:8] or cfg["pair_code"]
                if isinstance(d.get("notify"), dict):
                    n = cfg.setdefault("notify", {})
                    nn = d["notify"]
                    if "enabled" in nn:
                        n["enabled"] = bool(nn["enabled"])
                    if "webhook" in nn:
                        n["webhook"] = str(nn["webhook"]).strip()[:500]
                    if nn.get("on") in ("fail", "all"):
                        n["on"] = nn["on"]
                    if "offline_enabled" in nn:
                        n["offline_enabled"] = bool(nn["offline_enabled"])
                    if "on_start" in nn:
                        n["on_start"] = bool(nn["on_start"])
                    if "skip_empty" in nn:
                        n["skip_empty"] = bool(nn["skip_empty"])
                    if "fail_threshold" in nn:
                        try:
                            n["fail_threshold"] = max(1, min(50, int(nn["fail_threshold"] or 3)))
                        except Exception:
                            pass
                    if "done_enabled" in nn:
                        n["done_enabled"] = bool(nn["done_enabled"])
                    if "done_idle_min" in nn:
                        try:
                            n["done_idle_min"] = max(1, min(240, int(nn["done_idle_min"] or 3)))
                        except Exception:
                            pass
                    if "offline_hours" in nn:
                        try:
                            n["offline_hours"] = max(1, min(720, int(nn["offline_hours"] or 24)))
                        except Exception:
                            pass
                if "startup_sync" in d:
                    cfg["startup_sync"] = bool(d["startup_sync"])
                if "startup_delay" in d:
                    try:
                        cfg["startup_delay"] = max(0, min(600, int(d["startup_delay"] or 15)))
                    except Exception:
                        pass
                if "portable_mode" in d:
                    cfg["portable_mode"] = bool(d["portable_mode"])
                if "ui_browse" in d:
                    cfg["ui_browse"] = bool(d["ui_browse"])
                if "ui_diag" in d:
                    cfg["ui_diag"] = bool(d["ui_diag"])
                if "progress_enabled" in d:
                    cfg["progress_enabled"] = bool(d["progress_enabled"])
                if "console_local_only" in d:
                    cfg["console_local_only"] = bool(d["console_local_only"])
                if "pair_rotate" in d:
                    cfg["pair_rotate"] = bool(d["pair_rotate"])
                if "retry_enabled" in d:
                    cfg["retry_enabled"] = bool(d["retry_enabled"])
                if "retry_times" in d:
                    try:
                        cfg["retry_times"] = max(1, min(10, int(d["retry_times"] or 3)))
                    except Exception:
                        pass
                if "retry_delay" in d:
                    try:
                        cfg["retry_delay"] = max(5, min(3600, int(d["retry_delay"] or 60)))
                    except Exception:
                        pass
                if "max_parallel" in d:
                    try:
                        cfg["max_parallel"] = max(1, min(10, int(d["max_parallel"] or 1)))
                    except Exception:
                        pass
                if d.get("new_pair_code"):
                    cfg["pair_code"] = "".join(secrets.choice("0123456789") for _ in range(6))
                save_config()
            return self.send_json({"ok": True, "state": snapshot()})

        if p == "/api/browse/mkdir":
            try:
                if d.get("peer"):
                    p_ = Path(d.get("path", "") or "/") / str(d.get("name", "")).strip()
                    mkdir_remote(peer_by_id(d["peer"]), str(p_))
                    return self.send_json({"ok": True, "path": str(p_)})
                return self.send_json(browse_mkdir(d.get("path", ""), d.get("name", "")))
            except Exception as e:
                return self.send_json({"ok": False, "error": str(e)})

        if p == "/api/history/clear":
            return self.send_json({"ok": history_clear(d.get("task", ""))})

        if p == "/api/logs/clear":
            tid = str(d.get("task") or "system")
            if tid == "__all__":
                task_logs.clear()
                try:
                    for f in LOG_DIR.glob("*.log"):
                        f.unlink()
                except Exception:
                    pass
                return self.send_json({"ok": True})
            task_logs.pop(tid, None)
            try:
                f = LOG_DIR / f"{re.sub(r'[^A-Za-z0-9_.-]', '_', tid)}.log"
                if f.exists():
                    f.unlink()
            except Exception:
                pass
            return self.send_json({"ok": True})

        if p == "/api/notify/channel/save":
            ch = d.get("channel") or {}
            ch["type"] = ch.get("type") if ch.get("type") in CHANNEL_TYPES else "generic"
            ch["params"] = ch.get("params") or {}
            with cfg_lock:
                n = cfg.setdefault("notify", {})
                chans = [x for x in (n.get("channels") or []) if x.get("id") != ch.get("id")]
                ch.setdefault("id", new_id("ch"))
                ch.setdefault("name", CHANNEL_TYPES[ch["type"]]["label"])
                ch.setdefault("enabled", True)
                chans.append(ch)
                n["channels"] = chans
                n.pop("webhook", None)
                save_config()
            log_line("system", f"通知渠道已保存：{ch.get('name')}")
            return self.send_json({"ok": True, "channel": ch})

        if p == "/api/notify/channel/delete":
            with cfg_lock:
                n = cfg.setdefault("notify", {})
                n["channels"] = [x for x in (n.get("channels") or []) if x.get("id") != d.get("id")]
                save_config()
            return self.send_json({"ok": True})

        if p == "/api/notify/channel/test":
            ch = d.get("channel") or {}
            if ch.get("id"):
                ch = next((x for x in (cfg.get("notify", {}).get("channels") or [])
                           if x.get("id") == ch["id"]), ch)
            try:
                ok, err = send_to_channel(ch, "这是一条 lan-sync 测试消息，收到就说明这条通道通了。", "lan-sync 测试")
            except Exception as e:
                return self.send_json({"ok": False, "error": str(e)})
            return self.send_json({"ok": ok, "error": err})

        if p == "/api/notify/test":
            text = f"🔔 lan-sync 测试消息\n设备：{cfg['node_name']}\n收到说明这条通道可用。"
            chans = notify_channels()
            if not chans:
                return self.send_json({"ok": False, "error": "还没有配置任何渠道"})
            results = []
            for ch in chans:
                ok, err = send_to_channel(ch, text, "lan-sync 测试")
                results.append({"name": ch.get("name") or ch.get("type"), "ok": ok, "error": err})
            return self.send_json({"ok": all(r["ok"] for r in results), "results": results,
                                   "error": "" if all(r["ok"] for r in results) else "有渠道没发出去"})

        if p == "/api/keys/regenerate":
            try:
                for f in (KEY_FILE, KEYS_DIR / "id_ed25519.pub"):
                    if f.exists():
                        f.unlink()
                ensure_keypair()
                return self.send_json({"ok": True, "pubkey": pubkey()})
            except Exception as e:
                return self.send_json({"ok": False, "error": str(e)})

        return self.send_json({"ok": False, "error": "not found"}, 404)


def main():
    load_config()
    ensure_keypair()
    KNOWN_HOSTS.parent.mkdir(parents=True, exist_ok=True)
    KNOWN_HOSTS.touch()
    ensure_sync_account()
    apply_authorized_keys()
    threading.Thread(target=scheduler_loop, daemon=True).start()
    threading.Thread(target=monitor_loop, daemon=True).start()
    threading.Thread(target=startup_kick, daemon=True).start()
    threading.Thread(target=done_loop, daemon=True).start()
    print(f"lan-sync {APP_VERSION} 启动：http://{local_ip()}:{WEB_PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", WEB_PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()