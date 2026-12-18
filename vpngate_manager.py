#!/usr/bin/env python3
from __future__ import annotations

import base64
import contextlib
import csv
import hashlib
import json
import os
import queue
import re
import secrets
import select
import shlex
import signal
import socket
import subprocess
import threading
import time
import urllib.parse
import urllib.request
from collections import deque
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
import concurrent.futures
import sys
import uuid

class DualStackHTTPServer(ThreadingHTTPServer):
    def __init__(self, server_address, RequestHandlerClass, bind_and_activate=True):
        host, port = server_address
        if ":" in host or host == "":
            self.address_family = socket.AF_INET6
        else:
            self.address_family = socket.AF_INET
        
        try:
            super().__init__(server_address, RequestHandlerClass, bind_and_activate)
        except OSError as e:
            if self.address_family == socket.AF_INET6:
                fallback_host = "0.0.0.0" if host in ("::", "") else "127.0.0.1"
                print(f"[警告] 绑定 Web 管理后台 IPv6 {host}:{port} 失败 ({e})，正在尝试回退至 IPv4 {fallback_host} ...", flush=True)
                # 关闭第一次失败时可能已创建的 socket
                try:
                    self.socket.close()
                except Exception:
                    pass
                self.address_family = socket.AF_INET
                super().__init__((fallback_host, port), RequestHandlerClass, bind_and_activate)
            else:
                raise e

    def server_bind(self):
        if self.address_family == socket.AF_INET6:
            try:
                self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            except OSError:
                pass
        super().server_bind()

import vpn_utils
import proxy_server
import exits_engine  # V2 多出口子系统
import snapshot_utils

def env_int(name: str, default: int, min_value: int | None = None, max_value: int | None = None) -> int:
    raw = os.environ.get(name)
    try:
        value = int(raw) if raw not in (None, "") else default
    except (TypeError, ValueError):
        print(f"[配置警告] 环境变量 {name}={raw!r} 不是有效整数，使用默认值 {default}", flush=True)
        value = default
    if min_value is not None and value < min_value:
        print(f"[配置警告] 环境变量 {name}={value} 小于允许值 {min_value}，使用默认值 {default}", flush=True)
        return default
    if max_value is not None and value > max_value:
        print(f"[配置警告] 环境变量 {name}={value} 大于允许值 {max_value}，使用默认值 {default}", flush=True)
        return default
    return value

def bounded_int(value: Any, default: int, min_value: int | None = None, max_value: int | None = None) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    if min_value is not None and parsed < min_value:
        return default
    if max_value is not None and parsed > max_value:
        return default
    return parsed

def ports_conflict(web_port: Any, proxy_port: Any) -> bool:
    try:
        return int(web_port) == int(proxy_port)
    except (TypeError, ValueError):
        return False

API_HTTPS_URL = os.environ.get("VPNGATE_API_HTTPS_URL", "https://www.vpngate.net/api/iphone/").strip()
API_HTTP_URL = os.environ.get("VPNGATE_API_HTTP_URL", "http://www.vpngate.net/api/iphone/").strip()
MIRROR_HTTPS_URL = os.environ.get(
    "VPNGATE_MIRROR_HTTPS_URL",
    "https://baoweise-bot.github.io/aimili-vpngate/vpngate.csv",
).strip()
MIRROR_HTTP_URL = os.environ.get(
    "VPNGATE_MIRROR_HTTP_URL",
    "http://baoweise-bot.github.io/aimili-vpngate/vpngate.csv",
).strip()
MIRROR_META_URL = os.environ.get(
    "VPNGATE_MIRROR_META_URL",
    "https://baoweise-bot.github.io/aimili-vpngate/vpngate.meta.json",
).strip()
# Kept as the primary URL for diagnostics and backwards-compatible state output.
API_URL = API_HTTPS_URL
FETCH_INTERVAL_SECONDS = env_int("FETCH_INTERVAL_SECONDS", 1260, 1)
CHECK_INTERVAL_SECONDS = env_int("CHECK_INTERVAL_SECONDS", 1260, 1)
TARGET_VALID_NODES = env_int("TARGET_VALID_NODES", 3, 1)
MAX_SCAN_ROWS = env_int("MAX_SCAN_ROWS", 300, 1)
API_FETCH_TIMEOUT_SECONDS = env_int("API_FETCH_TIMEOUT_SECONDS", 10, 1, 60)
API_SOURCE_DEADLINE_SECONDS = env_int("API_SOURCE_DEADLINE_SECONDS", 6, 2, 30)
OPENVPN_TEST_TIMEOUT_SECONDS = env_int("OPENVPN_TEST_TIMEOUT_SECONDS", 35, 1)
MANUAL_TEST_NODE_LIMIT = env_int("MANUAL_TEST_NODE_LIMIT", 5, 1, 20)
INITIAL_CONNECT_TEST_LIMIT = env_int("INITIAL_CONNECT_TEST_LIMIT", 10, 1, 50)
NODE_PROBE_WORKERS = env_int("NODE_PROBE_WORKERS", 5, 1, 20)
PROXY_FAILURE_THRESHOLD = env_int("PROXY_FAILURE_THRESHOLD", 3, 1, 10)
SWITCH_PREFLIGHT_MAX_AGE_SECONDS = env_int("SWITCH_PREFLIGHT_MAX_AGE_SECONDS", 180, 0, 3600)
OPENVPN_CMD = os.environ.get("OPENVPN_CMD", "openvpn")
OPENVPN_AUTH_USER = os.environ.get("OPENVPN_AUTH_USER", "vpn")
OPENVPN_AUTH_PASS = os.environ.get("OPENVPN_AUTH_PASS", "vpn")
LOCAL_PROXY_HOST = os.environ.get("LOCAL_PROXY_HOST", "127.0.0.1")
LOCAL_PROXY_PORT = env_int("LOCAL_PROXY_PORT", 7928, 1, 65535)
UI_HOST = os.environ.get("UI_HOST", "::")
UI_PORT = env_int("UI_PORT", 8787, 1, 65535)
INVALID_BACKOFF_SECONDS = env_int("INVALID_BACKOFF_SECONDS", 30 * 60, 1)
DEPLOYMENT_MODE = os.environ.get("DEPLOYMENT_MODE", "source").strip().lower()
if DEPLOYMENT_MODE not in {"source", "docker"}:
    DEPLOYMENT_MODE = "source"
DEPLOYMENT_MODE_LABEL = "Docker 容器" if DEPLOYMENT_MODE == "docker" else "Python 源码"
UPDATE_COMMAND = (
    "docker compose pull && docker compose up -d"
    if DEPLOYMENT_MODE == "docker"
    else "jdy update"
)

ROOT_DIR = Path(sys.executable).resolve().parent if globals().get("__compiled__") else Path(__file__).resolve().parent
DEFAULT_APP_VERSION = "2.0.0"
try:
    _version_text = (ROOT_DIR / "VERSION").read_text(encoding="utf-8").strip()
except OSError:
    _version_text = DEFAULT_APP_VERSION
APP_VERSION = _version_text if re.fullmatch(r"\d+\.\d+(?:\.\d+)?", _version_text) else DEFAULT_APP_VERSION
APP_VERSION_LABEL = f"V{APP_VERSION} 筋斗云版"
GITHUB_REPOSITORY = "cncabc-sketch/jindouyun"
GITHUB_REPOSITORY_URL = f"https://github.com/{GITHUB_REPOSITORY}"
GITHUB_MAIN_BRANCH_URL = f"{GITHUB_REPOSITORY_URL}/tree/main"
GITHUB_LATEST_RELEASE_API = f"https://api.github.com/repos/{GITHUB_REPOSITORY}/releases/latest"
DATA_DIR = Path(os.environ["VPNGATE_DATA_DIR"]).resolve() if os.environ.get("VPNGATE_DATA_DIR") else ROOT_DIR / "vpngate_data"
CONFIG_DIR = DATA_DIR / "configs"
NODES_FILE = DATA_DIR / "nodes.json"
STATE_FILE = DATA_DIR / "state.json"
AUTH_FILE = DATA_DIR / "vpngate_auth.txt"
UPSTREAM_PROXY_AUTH_FILE = DATA_DIR / "upstream_proxy_auth.txt"
BLACKLIST_FILE = DATA_DIR / "blacklist.json"
API_CACHE_FILE = DATA_DIR / "api_snapshot.csv"
API_CACHE_META_FILE = DATA_DIR / "api_snapshot.meta.json"
BUNDLED_SNAPSHOT_FILE = ROOT_DIR / "mirror" / "vpngate.csv"
WEB_LOG_MAX_ENTRIES = 500

lock = threading.RLock()
maintenance_lock = threading.Lock()
connection_attempt_lock = threading.Lock()
background_refill_lock = threading.Lock()
background_refill_cancel_event = threading.Event()
background_refill_thread: threading.Thread | None = None
active_sessions: dict[str, float] = {}
active_openvpn_process: subprocess.Popen[str] | None = None
pending_openvpn_process: subprocess.Popen[str] | None = None
active_connection_cancel_event: threading.Event | None = None
connection_epoch = 0
active_openvpn_node_id = ""
is_connecting = False
last_active_ping_time = 0.0
last_active_latency = 0
consecutive_proxy_failures = 0
last_proxy_failure_node_id = ""

last_collector_heartbeat = 0.0
last_checker_heartbeat = 0.0
last_pinger_heartbeat = 0.0
server_start_time = time.time()
ip_enrichment_wakeup = threading.Event()

IP_ENRICHMENT_FIELDS = (
    "owner",
    "asn",
    "as_name",
    "location",
    "ip_type",
    "quality",
    "is_proxy",
    "is_hosting",
    "is_mobile",
    "ip_type_reason",
    "ip_type_confidence",
    "ip_type_sources",
    "geo_country_short",
)

class ConnectionCancelled(RuntimeError):
    pass

class SourceDeadlineExceeded(TimeoutError):
    pass

def purge_expired_sessions(now: float | None = None) -> int:
    current_time = time.time() if now is None else now
    with lock:
        expired_tokens = [
            token for token, expires_at in active_sessions.items()
            if expires_at <= current_time
        ]
        for token in expired_tokens:
            active_sessions.pop(token, None)
    return len(expired_tokens)

def ensure_dirs() -> None:
    DATA_DIR.mkdir(exist_ok=True, parents=True)
    CONFIG_DIR.mkdir(exist_ok=True, parents=True)
    if not AUTH_FILE.exists():
        AUTH_FILE.write_text(f"{OPENVPN_AUTH_USER}\n{OPENVPN_AUTH_PASS}\n", encoding="utf-8")
        try:
            AUTH_FILE.chmod(0o600)
        except OSError:
            pass

def upstream_proxy_auth_file() -> str | None:
    username, password = vpn_utils.get_upstream_proxy_auth()
    if username is None:
        return None
    try:
        DATA_DIR.mkdir(exist_ok=True, parents=True)
        UPSTREAM_PROXY_AUTH_FILE.write_text(f"{username}\n{password or ''}\n", encoding="utf-8")
        try:
            UPSTREAM_PROXY_AUTH_FILE.chmod(0o600)
        except OSError:
            pass
        return str(UPSTREAM_PROXY_AUTH_FILE)
    except Exception as exc:
        print(f"[上游代理认证] 写入认证文件失败: {exc}", flush=True)
        return None

def write_json(path: Path, data: Any) -> None:
    with lock:
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        if path.name in ("ui_auth.json", "scamalytics_config.json"):
            try:
                tmp.chmod(0o600)
            except OSError:
                pass
        tmp.replace(path)
        if path.name in ("ui_auth.json", "scamalytics_config.json"):
            try:
                path.chmod(0o600)
            except OSError:
                pass

def read_json(path: Path, default: Any) -> Any:
    with lock:
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return default

import hashlib

def generate_random_password() -> str:
    import string
    chars = string.ascii_letters + string.digits
    while True:
        pwd = "".join(secrets.choice(chars) for _ in range(12))
        # Ensure it contains at least one lowercase, one uppercase, and one digit
        has_lower = any(c.islower() for c in pwd)
        has_upper = any(c.isupper() for c in pwd)
        has_digit = any(c.isdigit() for c in pwd)
        if has_lower and has_upper and has_digit:
            return pwd

def generate_random_username() -> str:
    import string
    chars = string.ascii_letters + string.digits
    while True:
        uname = "".join(secrets.choice(chars) for _ in range(12))
        # Ensure it starts with a letter and contains at least one lowercase, one uppercase, and one digit
        if uname[0].isalpha():
            has_lower = any(c.islower() for c in uname)
            has_upper = any(c.isupper() for c in uname)
            has_digit = any(c.isdigit() for c in uname)
            if has_lower and has_upper and has_digit:
                return uname

def normalize_discovery_countries(value: Any) -> list[str]:
    if not isinstance(value, (list, tuple, set)):
        return []
    normalized: list[str] = []
    seen: set[str] = set()
    for item in value:
        code = str(item or "").strip().upper()
        if not re.fullmatch(r"[A-Z]{2}", code) or code in seen:
            continue
        normalized.append(code)
        seen.add(code)
        if len(normalized) >= 250:
            break
    return normalized

def normalize_proxy_mode(value) -> str:
    mode = str(value or "both").strip().lower()
    return mode if mode in ("both", "http", "socks5") else "both"


class PurityQuotaError(Exception):
    """A purity data source's free quota is exhausted."""


PURITY_CACHE_FILE = DATA_DIR / "purity_cache.json"
PURITY_CACHE_TTL_SECONDS = 7 * 24 * 3600
PURITY_BATCH_LIMIT = 20

# Scamalytics (optional, fraud-score based purity source). Credentials
# come from the welcome email; users can paste them in the panel
# (网关设置与自检 → IP 纯净度数据源), which stores them in
# DATA_DIR/scamalytics_config.json, or set the SCAMALYTICS_API_USER /
# SCAMALYTICS_API_KEY / SCAMALYTICS_API_HOST environment variables for
# headless deployments. The free plan allows 5,000 credits/month; the
# local daily cap keeps a margin.
SCAMALYTICS_API_USER = os.environ.get("SCAMALYTICS_API_USER", "").strip()
SCAMALYTICS_API_KEY = os.environ.get("SCAMALYTICS_API_KEY", "").strip()
SCAMALYTICS_API_HOST = os.environ.get("SCAMALYTICS_API_HOST", "api.scamalytics.com").strip() or "api.scamalytics.com"
SCAMALYTICS_DAILY_LIMIT = 150
PURITY_QUOTA_FILE = DATA_DIR / "purity_quota.json"
SCAMALYTICS_CONFIG_FILE = DATA_DIR / "scamalytics_config.json"


def scamalytics_settings() -> dict:
    """Effective Scamalytics settings; the panel-saved config wins.

    Each field falls back independently, so a panel config that only
    overrides the host still uses the env user/key.
    """
    user = SCAMALYTICS_API_USER
    key = SCAMALYTICS_API_KEY
    host = SCAMALYTICS_API_HOST
    source = "env" if (user and key) else "none"
    saved = read_json(SCAMALYTICS_CONFIG_FILE, {})
    if isinstance(saved, dict) and saved:
        panel_creds = bool(str(saved.get("user") or "").strip() or str(saved.get("key") or "").strip())
        user = str(saved.get("user") or user).strip()
        key = str(saved.get("key") or key).strip()
        host = str(saved.get("host") or host).strip() or host
        if panel_creds and user and key:
            source = "panel"
    return {"user": user, "key": key, "host": host, "source": source}


def scamalytics_configured() -> bool:
    settings = scamalytics_settings()
    return bool(settings["user"] and settings["key"])


def mask_secret(value: str) -> str:
    """Display-safe mask for a secret: bullet run plus the last 4 chars."""
    if not value:
        return ""
    return "••••" + value[-4:] if len(value) > 4 else "••••"


def scamalytics_quota_used_today() -> int:
    today = time.strftime("%Y-%m-%d")
    data = read_json(PURITY_QUOTA_FILE, {})
    if isinstance(data, dict) and data.get("date") == today:
        try:
            return int(data.get("scamalytics") or 0)
        except (TypeError, ValueError):
            return 0
    return 0


def purity_entry_fresh(entry: Any, now_ts: int) -> bool:
    """Whether a cached purity entry can still be trusted.

    Fresh means inside the 7-day TTL. When a Scamalytics key is
    configured, entries scored by another source count as stale so the
    panel re-scores them with the fraud-score source instead of keeping
    the old proxycheck.io scores (whose proxy flag capped most VPNGate
    nodes at 30).
    """
    if not isinstance(entry, dict):
        return False
    if now_ts - int(entry.get("checked_at") or 0) >= PURITY_CACHE_TTL_SECONDS:
        return False
    if scamalytics_configured() and entry.get("source") != "scamalytics":
        return False
    return True


def _scamalytics_quota_take() -> bool:
    """Consume one slot of today's local Scamalytics budget."""
    today = time.strftime("%Y-%m-%d")
    count = 0
    try:
        if PURITY_QUOTA_FILE.exists():
            data = json.loads(PURITY_QUOTA_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("date") == today:
                count = int(data.get("scamalytics") or 0)
    except Exception:
        count = 0
    if count >= SCAMALYTICS_DAILY_LIMIT:
        return False
    try:
        DATA_DIR.mkdir(exist_ok=True, parents=True)
        PURITY_QUOTA_FILE.write_text(
            json.dumps({"date": today, "scamalytics": count + 1}), encoding="utf-8"
        )
    except Exception:
        pass
    return True


def purity_label(score: int) -> str:
    if score >= 90:
        return "纯净"
    if score >= 70:
        return "良好"
    if score >= 50:
        return "一般"
    return "高风险"


def load_purity_cache() -> dict:
    try:
        if PURITY_CACHE_FILE.exists():
            data = json.loads(PURITY_CACHE_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {}


def save_purity_cache(cache: dict) -> None:
    try:
        DATA_DIR.mkdir(exist_ok=True, parents=True)
        PURITY_CACHE_FILE.write_text(json.dumps(cache, ensure_ascii=False), encoding="utf-8")
    except Exception as exc:
        print(f"[纯净度] 缓存写入失败: {exc}", flush=True)


def _purity_http_get_json(url: str, timeout: int = 12) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "aimilivpn-purity/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def check_ip_purity_scamalytics(ip: str) -> dict:
    """Scamalytics v3 fraud score: purity = 100 - fraud score.

    The fraud score measures abuse history, which discriminates well
    between VPNGate nodes; proxycheck.io's "seen running a proxy" flag
    does not (nearly every volunteer node has been seen, so they all
    capped at 30). The API key travels in the query string, so HTTP
    errors are re-raised sanitised: the request URL must never leak
    into a message the panel can display.
    """
    if not _scamalytics_quota_take():
        raise PurityQuotaError("Scamalytics 今日检测额度已用完")
    settings = scamalytics_settings()
    url = (
        f"https://{settings['host']}/v3/{settings['user']}/"
        f"?key={settings['key']}&ip={ip}"
    )
    try:
        data = _purity_http_get_json(url)
    except Exception:
        raise RuntimeError("Scamalytics 查询失败") from None
    body = data.get("scamalytics") if isinstance(data, dict) else None
    if not isinstance(body, dict) or body.get("status") != "ok":
        raise RuntimeError("Scamalytics 返回异常")
    fraud = body.get("scamalytics_score")
    fraud = int(fraud) if isinstance(fraud, (int, float)) else 0
    fraud = max(0, min(100, fraud))
    score = 100 - fraud
    proxy_info = body.get("scamalytics_proxy") or {}
    is_datacenter = bool(proxy_info.get("is_datacenter"))
    is_vpn = bool(proxy_info.get("is_vpn"))
    is_resproxy = bool(proxy_info.get("is_resproxy"))
    if is_datacenter:
        type_cn = "机房/企业"
    elif is_vpn:
        type_cn = "VPN"
    else:
        type_cn = "住宅IP"
    return {
        "score": score,
        "label": purity_label(score),
        "type": type_cn,
        "risk": fraud,
        "proxy": is_datacenter or is_vpn or is_resproxy,
        "source": "scamalytics",
        "checked_at": int(time.time()),
    }


def check_ip_purity_proxycheck(ip: str) -> dict:
    """proxycheck.io v2, no key. 100 queries/day per source IP.

    Fallback source. The seen/port parameters are deliberately not
    used: asking "was this IP seen running a proxy recently" flags
    nearly every VPNGate node and floods the panel with capped scores.
    """
    data = _purity_http_get_json(
        f"https://proxycheck.io/v2/{ip}?vpn=1&asn=1&risk=1"
    )
    if data.get("status") == "denied":
        raise PurityQuotaError(str(data.get("message") or "proxycheck.io 今日免费额度用完"))
    if data.get("status") != "ok":
        raise RuntimeError(f"proxycheck.io 返回异常: {data.get('status')}")
    entry = data.get(ip) or {}
    risk = entry.get("risk")
    risk = int(risk) if isinstance(risk, (int, float)) else 0
    risk = max(0, min(100, risk))
    proxy = str(entry.get("proxy") or "no").strip().lower() == "yes"
    score = 100 - risk
    if proxy:
        score = min(score, 30)
    raw_type = str(entry.get("type") or "")
    type_cn = {
        "Residential": "住宅IP",
        "Business": "机房/企业",
        "VPN": "VPN",
        "TOR": "Tor",
        "Compromised Server": "被控服务器",
        "Attacker": "攻击源",
    }.get(raw_type, raw_type or "未知")
    return {
        "score": score,
        "label": purity_label(score),
        "type": type_cn,
        "risk": risk,
        "proxy": proxy,
        "source": "proxycheck.io",
        "checked_at": int(time.time()),
    }


def check_ip_purity_ipapi(ip: str) -> dict:
    """ip-api.com fallback (no key). Only proxy/hosting booleans."""
    data = _purity_http_get_json(
        f"http://ip-api.com/json/{ip}?fields=status,proxy,hosting,mobile"
    )
    if data.get("status") != "success":
        raise RuntimeError(f"ip-api.com 返回异常: {data.get('status')}")
    proxy = bool(data.get("proxy"))
    hosting = bool(data.get("hosting"))
    if proxy:
        score, label, type_cn = 20, "高风险", "代理"
    elif hosting:
        score, label, type_cn = 50, "一般", "机房"
    else:
        score, label, type_cn = 100, "纯净", "住宅/普通"
    return {
        "score": score,
        "label": label,
        "type": type_cn,
        "risk": 100 - score,
        "proxy": proxy,
        "source": "ip-api.com",
        "checked_at": int(time.time()),
    }


def check_ip_purity(ip: str) -> dict:
    """Scamalytics first when a key is configured (fraud-score based);
    proxycheck.io next (has a real risk score); ip-api.com last resort.
    A Scamalytics failure or exhausted local budget falls through to
    proxycheck.io silently; proxycheck.io's own quota error still
    propagates so callers stop hammering for the day."""
    if scamalytics_configured():
        try:
            return check_ip_purity_scamalytics(ip)
        except Exception:
            pass
    try:
        return check_ip_purity_proxycheck(ip)
    except PurityQuotaError:
        raise
    except Exception:
        return check_ip_purity_ipapi(ip)


def write_proxy_env_file(username: str, password: str, mode: str = "both") -> None:
    """Persist proxy auth + public bind into /etc/default/aimilivpn (read by systemd EnvironmentFile)."""
    env_path = Path("/etc/default/aimilivpn")
    env_path.parent.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []
    if env_path.exists():
        lines = env_path.read_text(encoding="utf-8").splitlines()
    values = {"LOCAL_PROXY_HOST": "0.0.0.0", "LOCAL_PROXY_USER": username, "LOCAL_PROXY_PASS": password, "LOCAL_PROXY_MODE": normalize_proxy_mode(mode)}
    seen: set[str] = set()
    out: list[str] = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            out.append(line)
            continue
        key = stripped.split("=", 1)[0].strip()
        if key in values:
            out.append(f"{key}={values[key]}")
            seen.add(key)
        else:
            out.append(line)
    for key, val in values.items():
        if key not in seen:
            out.append(f"{key}={val}")
    env_path.write_text("\n".join(out) + "\n", encoding="utf-8")
    try:
        env_path.chmod(0o600)
    except OSError:
        pass

def load_ui_config() -> dict[str, Any]:
    with lock:
        auth_file = DATA_DIR / "ui_auth.json"
        config = {
            "username": "",
            "secret_path": "",
            "password": "",
            "host": UI_HOST,
            "port": UI_PORT,
            "proxy_port": LOCAL_PROXY_PORT,
            "routing_mode": "auto",
            "force_country": "",
            "routing_ip_type": "all",
            "probe_concurrency": 3,
            "connection_enabled": False,
            "fixed_node_id": "",
            "favorite_node_ids": [],
            "fav_fail_fallback": False,
            "discovery_countries": [],
            "proxy_user": "",
            "proxy_pass": "",
            "proxy_mode": "both",
        }
        updated = False
        if auth_file.exists():
            try:
                auth_file.chmod(0o600)
            except OSError:
                pass
            try:
                data = json.loads(auth_file.read_text(encoding="utf-8"))
                for key, val in data.items():
                    config[key] = val
                for key in ["host", "port", "proxy_port", "routing_mode", "force_country", "routing_ip_type", "probe_concurrency", "connection_enabled", "fixed_node_id", "favorite_node_ids", "fav_fail_fallback", "discovery_countries"]:
                    if key not in data:
                        updated = True
            except Exception:
                pass
        
        if not config.get("username"):
            config["username"] = generate_random_username()
            updated = True
            
        if not config.get("password"):
            config["password"] = generate_random_password()
            updated = True
        # 安全后缀：为空或仍是上游公开默认值时，轮换为随机值（V2 安全修复；默认值只存哈希比对，不留明文）
        _sp = config.get("secret_path") or ""
        if not _sp or hashlib.sha256(_sp.encode("utf-8")).hexdigest() == "09187294ac0617a7664dd141e508ba4203b2a892caa3ec5f9e18ba30793d2d03":
            config["secret_path"] = generate_random_password()
            updated = True

        normalized_port = bounded_int(config.get("port"), UI_PORT, 1, 65535)
        if normalized_port != config.get("port"):
            config["port"] = normalized_port
            updated = True

        normalized_proxy_port = bounded_int(config.get("proxy_port"), LOCAL_PROXY_PORT, 1024, 65535)
        if normalized_proxy_port == normalized_port:
            fallback_proxy_port = LOCAL_PROXY_PORT if LOCAL_PROXY_PORT != normalized_port else 7928
            if fallback_proxy_port == normalized_port:
                fallback_proxy_port = 7929
            normalized_proxy_port = fallback_proxy_port
        if normalized_proxy_port != config.get("proxy_port"):
            config["proxy_port"] = normalized_proxy_port
            updated = True

        normalized_probe_concurrency = bounded_int(config.get("probe_concurrency"), 3, 1, 10)
        if normalized_probe_concurrency != config.get("probe_concurrency"):
            config["probe_concurrency"] = normalized_probe_concurrency
            updated = True

        normalized_discovery_countries = normalize_discovery_countries(config.get("discovery_countries"))
        if normalized_discovery_countries != config.get("discovery_countries"):
            config["discovery_countries"] = normalized_discovery_countries
            updated = True
            
        if not auth_file.exists() or updated:
            try:
                DATA_DIR.mkdir(exist_ok=True, parents=True)
                write_json(auth_file, config)
            except Exception:
                pass
                
        return config

def persist_discovery_countries(value: Any) -> list[str]:
    if not isinstance(value, list):
        raise ValueError("国家筛选范围必须是国家代码列表")
    countries = normalize_discovery_countries(value)
    ui_cfg = load_ui_config()
    ui_cfg["discovery_countries"] = countries
    auth_file = DATA_DIR / "ui_auth.json"
    with lock:
        DATA_DIR.mkdir(exist_ok=True, parents=True)
        write_json(auth_file, ui_cfg)
    return countries

# 初始化时优先从 ui_auth.json 加载保存的代理出站端口和网页端口配置以覆盖环境变量
try:
    _init_cfg = load_ui_config()
    if "proxy_port" in _init_cfg:
        LOCAL_PROXY_PORT = bounded_int(_init_cfg["proxy_port"], LOCAL_PROXY_PORT, 1024, 65535)
    if "port" in _init_cfg:
        UI_PORT = bounded_int(_init_cfg["port"], UI_PORT, 1, 65535)
    if "host" in _init_cfg:
        UI_HOST = _init_cfg["host"]
    if _init_cfg.get("proxy_user") and _init_cfg.get("proxy_pass"):
        os.environ.setdefault("LOCAL_PROXY_USER", str(_init_cfg["proxy_user"]))
        os.environ.setdefault("LOCAL_PROXY_PASS", str(_init_cfg["proxy_pass"]))
    if _init_cfg.get("proxy_mode"):
        os.environ.setdefault("LOCAL_PROXY_MODE", normalize_proxy_mode(_init_cfg["proxy_mode"]))
except Exception:
    pass

def get_session_token(password: str, username: str = "admin") -> str:
    salt = "aimilivpn_secure_salt_2026"
    return hashlib.sha256((username + ":" + password + salt).encode("utf-8")).hexdigest()

_last_cleanup_time = 0.0

def cleanup_old_logs(logs_dir: Path) -> None:
    global _last_cleanup_time
    now = time.time()
    with lock:
        if now - _last_cleanup_time < 3600:
            return
        _last_cleanup_time = now
    try:
        three_days_sec = 3 * 24 * 60 * 60
        for path in logs_dir.glob("*.json"):
            match = re.match(r"^(\d{4}-\d{2}-\d{2})\.json$", path.name)
            if match:
                date_str = match.group(1)
                try:
                    file_time = time.mktime(time.strptime(date_str, "%Y-%m-%d"))
                    today_str = time.strftime("%Y-%m-%d", time.localtime())
                    today_time = time.mktime(time.strptime(today_str, "%Y-%m-%d"))
                    if today_time - file_time >= three_days_sec:
                        with lock:
                            path.unlink()
                        print(f"[清理] 已删除3天前的旧日志文件: {path.name}", flush=True)
                except Exception:
                    if now - path.stat().st_mtime > three_days_sec:
                        with lock:
                            path.unlink()
    except Exception as e:
        print(f"[清理错误] 清理旧日志失败: {e}", flush=True)

def read_recent_log_entries(log_file: Path, limit: int = WEB_LOG_MAX_ENTRIES) -> list[dict[str, Any]]:
    if limit <= 0 or not log_file.exists():
        return []
    entries: deque[dict[str, Any]] = deque(maxlen=limit)
    with open(log_file, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except (TypeError, ValueError):
                continue
            if isinstance(entry, dict):
                entries.append(entry)
    return list(entries)

def log_to_json(level: str, module: str, message: str) -> None:
    try:
        logs_dir = DATA_DIR / "logs"
        logs_dir.mkdir(exist_ok=True, parents=True)
        date_str = time.strftime("%Y-%m-%d", time.localtime())
        log_file = logs_dir / f"{date_str}.json"
        entry = {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
            "level": level,
            "module": module,
            "message": message
        }
        with lock:
            with open(log_file, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        cleanup_old_logs(logs_dir)
    except Exception as e:
        print(f"[Log Error] Failed to write JSON log: {e}", flush=True)

def set_state(**updates: Any) -> None:
    # Keep the read-modify-write transaction atomic across background threads.
    with lock:
        state = get_state()
        state.update(updates)
        write_json(STATE_FILE, state)

def read_nodes() -> list[dict[str, Any]]:
    raw = read_json(NODES_FILE, [])
    if not isinstance(raw, list):
        return []
    return [item for item in raw if isinstance(item, dict)]

def get_state() -> dict[str, Any]:
    global active_openvpn_node_id, is_connecting
    state = read_json(STATE_FILE, {})
    state.pop("password", None)
    state["active_openvpn_node_id"] = active_openvpn_node_id
    state["is_connecting"] = is_connecting
    state["maintenance_running"] = maintenance_lock.locked()
    state.setdefault("api_url", API_URL)
    state.setdefault("mirror_url", MIRROR_HTTPS_URL)
    state.setdefault("last_fetch_source", "")
    state.setdefault("target_valid_nodes", TARGET_VALID_NODES)
    state.setdefault("fetch_interval_seconds", FETCH_INTERVAL_SECONDS)
    state.setdefault("check_interval_seconds", CHECK_INTERVAL_SECONDS)
    _proxy_display = f"[{LOCAL_PROXY_HOST}]" if ":" in LOCAL_PROXY_HOST else LOCAL_PROXY_HOST
    state["local_proxy"] = f"http://{_proxy_display}:{LOCAL_PROXY_PORT}"
    _proxy_user, _proxy_pass = proxy_server.get_proxy_credentials()
    state["proxy_auth_enabled"] = bool(_proxy_user is not None and _proxy_pass is not None)
    state["proxy_user"] = _proxy_user or ""
    state["proxy_host"] = LOCAL_PROXY_HOST
    state["proxy_mode"] = normalize_proxy_mode(load_ui_config().get("proxy_mode"))
    state.setdefault("last_fetch_status", "not_started")
    state.setdefault("last_check_message", "")
    state.setdefault("pending_node_id", "")
    state.setdefault("tunnel_ready", False)
    state.setdefault("proxy_ready", bool(state.get("proxy_ok", False)))
    state.setdefault("blacklisted_nodes", 0)
    state["app_version"] = APP_VERSION
    state["app_version_label"] = APP_VERSION_LABEL
    state["deployment_mode"] = DEPLOYMENT_MODE
    state["deployment_mode_label"] = DEPLOYMENT_MODE_LABEL
    
    # Pre-populate settings inputs in UI
    ui_cfg = load_ui_config()
    state["username"] = ui_cfg.get("username", "admin")
    state["port"] = ui_cfg.get("port", 8787)
    state["secret_path"] = ui_cfg.get("secret_path", "")
    state["password_set"] = bool(ui_cfg.get("password"))
    state["proxy_port"] = ui_cfg.get("proxy_port", 7928)
    state["routing_mode"] = ui_cfg.get("routing_mode", "auto")
    state["force_country"] = ui_cfg.get("force_country", "")
    state["routing_ip_type"] = ui_cfg.get("routing_ip_type", "all")
    state["probe_concurrency"] = ui_cfg.get("probe_concurrency", 3)
    state["connection_enabled"] = ui_cfg.get("connection_enabled", True)
    state["fixed_node_id"] = ui_cfg.get("fixed_node_id", "")
    state["favorite_node_ids"] = ui_cfg.get("favorite_node_ids", [])
    state["discovery_countries"] = normalize_discovery_countries(ui_cfg.get("discovery_countries"))
    state["fav_fail_fallback"] = False
    
    return state

def safe_name(value: str) -> str:
    value = re.sub(r"[^A-Za-z0-9_.-]+", "_", value.strip())
    return value.strip("._") or "node"

def clear_active_connection_state(message: str) -> None:
    stop_active_openvpn()
    with lock:
        nodes = read_nodes()
        for item in nodes:
            item["active"] = False
        write_json(NODES_FILE, nodes)
    set_state(
        active_openvpn_node_id="",
        is_connecting=False,
        pending_node_id="",
        active_node_latency="无活动连接",
        proxy_ok=False,
        tunnel_ready=False,
        proxy_ready=False,
        proxy_ip="-",
        proxy_latency_ms=0,
        proxy_error=message,
        last_check_message=message,
    )

def parse_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0

def proxy_basic_auth_header(username: str, password: str) -> str:
    token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    return f"Proxy-Authorization: Basic {token}\r\n"

def recv_exact_from_socket(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise RuntimeError("Unexpected EOF while reading proxy response")
        data += chunk
    return data

def read_http_response_head(sock: socket.socket, limit: int = 65536) -> bytes:
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
        if len(data) > limit:
            raise RuntimeError("Proxy response header too large")
    if b"\r\n\r\n" not in data:
        raise RuntimeError("Incomplete HTTP proxy response header")
    return data

def socks5_address_bytes(host: str) -> tuple[int, bytes]:
    try:
        return 1, socket.inet_aton(host)
    except OSError:
        pass
    try:
        return 4, socket.inet_pton(socket.AF_INET6, host)
    except OSError:
        pass
    host_bytes = host.encode("idna")
    if len(host_bytes) > 255:
        raise RuntimeError("SOCKS5 target host name is too long")
    return 3, bytes([len(host_bytes)]) + host_bytes

def read_socks5_connect_reply(sock: socket.socket) -> None:
    header = recv_exact_from_socket(sock, 4)
    if header[0] != 5:
        raise RuntimeError("Invalid SOCKS5 reply version")
    atyp = header[3]
    if atyp == 1:
        recv_exact_from_socket(sock, 4)
    elif atyp == 3:
        domain_len = recv_exact_from_socket(sock, 1)[0]
        recv_exact_from_socket(sock, domain_len)
    elif atyp == 4:
        recv_exact_from_socket(sock, 16)
    else:
        raise RuntimeError(f"Invalid SOCKS5 reply address type: {atyp}")
    recv_exact_from_socket(sock, 2)
    if header[1] != 0:
        raise RuntimeError(f"SOCKS5 connection request rejected, code={header[1]}")

def format_host_port(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host and not host.startswith("[") else f"{host}:{port}"

def fetch_api_text_via_proxy(url: str, ptype: str, phost: str, pport: int, use_ssl_verify: bool = True) -> str:
    import socket
    import ssl
    import urllib.parse

    parsed = urllib.parse.urlsplit(url)
    domain = parsed.hostname or "www.vpngate.net"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    is_https = parsed.scheme == "https"
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    is_ipv6 = ":" in phost
    af = socket.AF_INET6 if is_ipv6 else socket.AF_INET
    s = None
    try:
        s = socket.socket(af, socket.SOCK_STREAM)
        s.settimeout(API_FETCH_TIMEOUT_SECONDS)
        s.connect((phost, pport))
        proxy_user, proxy_pass = vpn_utils.get_upstream_proxy_auth()
        if ptype == "socks":
            # SOCKS5 Handshake
            if proxy_user is not None:
                s.sendall(b"\x05\x02\x00\x02")
            else:
                s.sendall(b"\x05\x01\x00")
            resp = recv_exact_from_socket(s, 2)
            if len(resp) < 2 or resp[0] != 5:
                raise RuntimeError("SOCKS5 authentication failed or unsupported")
            if resp[1] == 2:
                if proxy_user is None:
                    raise RuntimeError("SOCKS5 proxy requires username/password authentication")
                user_bytes = proxy_user.encode("utf-8")
                pass_bytes = (proxy_pass or "").encode("utf-8")
                if len(user_bytes) > 255 or len(pass_bytes) > 255:
                    raise RuntimeError("SOCKS5 proxy credentials are too long")
                s.sendall(b"\x01" + bytes([len(user_bytes)]) + user_bytes + bytes([len(pass_bytes)]) + pass_bytes)
                auth_resp = recv_exact_from_socket(s, 2)
                if len(auth_resp) < 2 or auth_resp[1] != 0:
                    raise RuntimeError("SOCKS5 username/password authentication failed")
            elif resp[1] != 0:
                raise RuntimeError("SOCKS5 authentication method unsupported")
            # SOCKS5 Connect
            atyp, addr_bytes = socks5_address_bytes(domain)
            req = b"\x05\x01\x00" + bytes([atyp]) + addr_bytes + port.to_bytes(2, 'big')
            s.sendall(req)
            read_socks5_connect_reply(s)
            # If HTTPS, wrap socket with SSL
            if is_https:
                ctx = ssl.create_default_context() if use_ssl_verify else ssl._create_unverified_context()
                s = ctx.wrap_socket(s, server_hostname=domain)
        else: # http proxy
            if is_https:
                # HTTP CONNECT tunnel
                authority = format_host_port(domain, port)
                auth_header = proxy_basic_auth_header(proxy_user, proxy_pass or "") if proxy_user is not None else ""
                req_str = f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: Mozilla/5.0 vpngate-openvpn-manager/2.0\r\n{auth_header}Proxy-Connection: Keep-Alive\r\n\r\n"
                s.sendall(req_str.encode('ascii'))
                resp = read_http_response_head(s)
                status_line = resp.split(b"\r\n", 1)[0].decode("utf-8", errors="replace")
                status_parts = status_line.split()
                status_code = int(status_parts[1]) if len(status_parts) >= 2 and status_parts[1].isdigit() else 0
                if status_code != 200:
                    raise RuntimeError(f"HTTP CONNECT tunnel failed: {status_line}")
                # Wrap socket with SSL
                ctx = ssl.create_default_context() if use_ssl_verify else ssl._create_unverified_context()
                s = ctx.wrap_socket(s, server_hostname=domain)
            else:
                # Direct HTTP request through proxy: request URI must be absolute
                pass

        # Send HTTP GET request
        if ptype == "http" and not is_https:
            request_uri = url
        else:
            request_uri = path
            
        req_headers = (
            f"GET {request_uri} HTTP/1.1\r\n"
            f"Host: {domain}\r\n"
            f"User-Agent: Mozilla/5.0 vpngate-openvpn-manager/2.0\r\n"
            f"Accept: text/plain,*/*\r\n"
            f"{proxy_basic_auth_header(proxy_user, proxy_pass or '') if ptype == 'http' and not is_https and proxy_user is not None else ''}"
            f"Connection: close\r\n\r\n"
        )
        s.sendall(req_headers.encode('utf-8'))

        # Read response
        response_data = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            response_data += chunk
            if len(response_data) > snapshot_utils.MAX_SNAPSHOT_BYTES + 65536:
                raise RuntimeError("API response exceeds the maximum allowed size")
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass

    # Parse HTTP response
    header_end = response_data.find(b"\r\n\r\n")
    if header_end == -1:
        raise RuntimeError("Invalid HTTP response format")
    
    headers_part = response_data[:header_end].decode('utf-8', errors='replace')
    body_part = response_data[header_end+4:]

    # Check for HTTP status code
    lines = headers_part.splitlines()
    if not lines:
        raise RuntimeError("Empty response headers")
    status_line = lines[0]
    status_parts = status_line.split()
    if len(status_parts) >= 2:
        try:
            status_code = int(status_parts[1])
            if status_code != 200:
                raise RuntimeError(f"HTTP Server returned status {status_code}: {status_line}")
        except ValueError:
            pass

    # Handle chunked transfer encoding
    is_chunked = False
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            if k.strip().lower() == "transfer-encoding" and "chunked" in v.lower():
                is_chunked = True
                break

    if is_chunked:
        decoded = b""
        idx = 0
        while idx < len(body_part):
            c_end = body_part.find(b"\r\n", idx)
            if c_end == -1:
                break
            chunk_size_str = body_part[idx:c_end].split(b";")[0].strip()
            try:
                chunk_size = int(chunk_size_str, 16)
            except ValueError:
                break
            if chunk_size == 0:
                break
            idx = c_end + 2
            decoded += body_part[idx : idx + chunk_size]
            idx += chunk_size + 2
        body_part = decoded

    return body_part.decode('utf-8', errors='replace')

def fetch_api_text(url: str | None = None, use_ssl_verify: bool = True) -> str:
    if url is None:
        url = API_URL
    
    ptype, phost, pport = vpn_utils.get_upstream_proxy()
    if ptype and phost and pport:
        try:
            print(f"[fetch_api_text] 监测到上游代理 ({ptype}://{phost}:{pport})，尝试通过代理获取 API...", flush=True)
            return fetch_api_text_via_proxy(url, ptype, phost, pport, use_ssl_verify)
        except Exception as e:
            print(f"[fetch_api_text] 通过代理获取 API 失败: {e}，尝试使用直连/默认系统代理...", flush=True)
            log_to_json("WARNING", "Main", f"使用代理 {ptype}://{phost}:{pport} 获取 API 失败: {e}")

    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": f"Mozilla/5.0 JindouYun/{APP_VERSION}",
            "Accept": "text/plain,*/*",
        },
    )
    def read_limited(response: Any) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = response.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > snapshot_utils.MAX_SNAPSHOT_BYTES:
                raise RuntimeError("API response exceeds the maximum allowed size")
            chunks.append(chunk)
        return b"".join(chunks)

    if url.startswith("https://") and not use_ssl_verify:
        import ssl
        ctx = ssl._create_unverified_context()
        with urllib.request.urlopen(request, timeout=API_FETCH_TIMEOUT_SECONDS, context=ctx) as response:
            return read_limited(response).decode("utf-8", errors="replace")
    else:
        with urllib.request.urlopen(request, timeout=API_FETCH_TIMEOUT_SECONDS) as response:
            return read_limited(response).decode("utf-8", errors="replace")

def fetch_api_text_with_deadline(
    url: str,
    use_ssl_verify: bool = True,
    deadline_seconds: int | None = None,
) -> str:
    deadline = deadline_seconds or API_SOURCE_DEADLINE_SECONDS
    result_queue: queue.Queue[tuple[bool, Any]] = queue.Queue(maxsize=1)

    def worker() -> None:
        try:
            result_queue.put((True, fetch_api_text(url, use_ssl_verify)))
        except BaseException as exc:
            result_queue.put((False, exc))

    threading.Thread(target=worker, daemon=True).start()
    try:
        ok, value = result_queue.get(timeout=deadline)
    except queue.Empty as exc:
        raise SourceDeadlineExceeded(f"节点源超过 {deadline} 秒总时限") from exc
    if ok:
        return str(value)
    raise value

def parse_release_version(value: Any) -> tuple[int, int, int]:
    match = re.search(r"(?i)(?:^|[^a-z0-9])v?(\d+)(?:\.(\d+))?(?:\.(\d+))?", str(value or "").strip())
    if not match:
        raise ValueError("GitHub Release 版本号格式无效")
    return tuple(int(part or 0) for part in match.groups())

def check_latest_release() -> dict[str, Any]:
    payload = json.loads(fetch_api_text(GITHUB_LATEST_RELEASE_API, True))
    if not isinstance(payload, dict):
        raise ValueError("GitHub Release API 返回格式无效")
    if payload.get("draft") or payload.get("prerelease"):
        raise ValueError("GitHub 最新版本不是正式版")

    latest_tag = str(payload.get("tag_name") or "").strip()
    latest_version = parse_release_version(latest_tag)
    current_version = parse_release_version(APP_VERSION)
    release_url = f"{GITHUB_REPOSITORY_URL}/releases/tag/{urllib.parse.quote(latest_tag, safe='')}"

    return {
        "ok": True,
        "current_version": APP_VERSION,
        "current_version_label": APP_VERSION_LABEL,
        "latest_version": ".".join(str(part) for part in latest_version),
        "latest_tag": latest_tag,
        "latest_name": str(payload.get("name") or latest_tag),
        "published_at": str(payload.get("published_at") or ""),
        "update_available": latest_version > current_version,
        "release_url": release_url,
        "main_branch_url": GITHUB_MAIN_BRANCH_URL,
        "deployment_mode": DEPLOYMENT_MODE,
        "deployment_mode_label": DEPLOYMENT_MODE_LABEL,
        "update_command": UPDATE_COMMAND,
    }

def is_certificate_verification_error(exc: BaseException) -> bool:
    import ssl

    current: BaseException | None = exc
    seen: set[int] = set()
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, ssl.SSLCertVerificationError):
            return True
        reason = getattr(current, "reason", None)
        cause = getattr(current, "__cause__", None)
        current = reason if isinstance(reason, BaseException) else cause
    return False

def parse_vpngate_rows(text: str) -> list[dict[str, str]]:
    return snapshot_utils.parse_and_validate_snapshot(text, max_rows=MAX_SCAN_ROWS)

def decode_config(encoded: str) -> str:
    return snapshot_utils.decode_config(encoded)

def load_blacklist() -> dict[str, dict[str, Any]]:
    now = time.time()
    raw = read_json(BLACKLIST_FILE, {})
    if not isinstance(raw, dict):
        return {}
    cleaned: dict[str, dict[str, Any]] = {}
    changed = False
    for key, entry in raw.items():
        if not isinstance(entry, dict):
            changed = True
            continue
        until = float(entry.get("until", 0) or 0)
        if until and until > now:
            cleaned[str(key)] = entry
        else:
            changed = True
    if changed:
        write_json(BLACKLIST_FILE, cleaned)
    return cleaned

def mark_blacklisted(node: dict[str, Any], message: str) -> None:
    node_id = str(node.get("id") or "").strip()
    if not node_id:
        return
    blacklist = load_blacklist()
    now = time.time()
    blacklist[node_id] = {
        "id": node_id,
        "ip": node.get("ip") or node.get("remote_host") or "",
        "country": node.get("country", ""),
        "reason": message,
        "marked_at": now,
        "until": now + INVALID_BACKOFF_SECONDS,
    }
    write_json(BLACKLIST_FILE, blacklist)

def row_to_node(row: dict[str, str], config_text: str) -> dict[str, Any]:
    ip = row.get("IP", "")
    country_short = row.get("CountryShort", "")
    remote_host, remote_port, proto = vpn_utils.parse_remote(config_text, ip)
    node_id = safe_name("_".join([country_short or "XX", ip or remote_host, str(remote_port), proto]))
    config_path = CONFIG_DIR / f"{node_id}.ovpn"
    
    country_long = row.get("CountryLong", "")
    country_zh = vpn_utils.COUNTRY_TRANSLATIONS.get(country_long, vpn_utils.COUNTRY_TRANSLATIONS.get(country_long.strip(), country_long))
    return {
        "id": node_id,
        "country": country_zh,
        "country_short": country_short,
        "host_name": row.get("HostName", ""),
        "ip": ip,
        "score": parse_int(row.get("Score")),
        "ping": parse_int(row.get("Ping")),
        "speed": parse_int(row.get("Speed")),
        "sessions": parse_int(row.get("NumVpnSessions")),
        # VPNGate-reported continuous uptime of the volunteer server (ms).
        # Longer-lived nodes are far less likely to vanish mid-session, so
        # this feeds both the panel's 存活 column and node selection order.
        "uptime_ms": parse_int(row.get("Uptime")),
        "owner": "",
        "asn": "",
        "as_name": "",
        "location": "",
        "ip_type": "",
        "quality": "",
        "latency_ms": 0,
        "config_file": str(config_path),
        "config_text": config_text,
        "proto": proto,
        "remote_host": remote_host,
        "remote_port": remote_port,
        "fetched_at": time.time(),
        "probe_status": "not_checked",
        "probe_message": "",
        "probed_at": 0,
    }

def api_network_sources() -> list[tuple[str, str]]:
    configured = [
        ("official_https", API_HTTPS_URL),
        ("official_http", API_HTTP_URL),
        ("github_pages_https", MIRROR_HTTPS_URL),
        ("github_pages_http_redirect_https", MIRROR_HTTP_URL),
    ]
    sources: list[tuple[str, str]] = []
    seen: set[str] = set()
    for label, url in configured:
        normalized = str(url or "").strip()
        if not normalized or normalized in seen:
            continue
        if not normalized.startswith(("https://", "http://")):
            print(f"[配置警告] 忽略不支持的节点源 URL: {normalized}", flush=True)
            continue
        seen.add(normalized)
        sources.append((label, normalized))
    return sources

def read_snapshot_file(path: Path) -> str:
    size = path.stat().st_size
    if size <= 0 or size > snapshot_utils.MAX_SNAPSHOT_BYTES:
        raise ValueError(f"本地快照大小无效: {size}")
    return path.read_bytes().decode("utf-8", errors="strict")

def cache_api_snapshot(text: str, source: str) -> None:
    validated_rows = snapshot_utils.parse_and_validate_snapshot(text, max_rows=MAX_SCAN_ROWS)
    encoded = text.encode("utf-8")
    with lock:
        DATA_DIR.mkdir(exist_ok=True, parents=True)
        tmp = API_CACHE_FILE.with_suffix(API_CACHE_FILE.suffix + ".tmp")
        tmp.write_bytes(encoded)
        tmp.replace(API_CACHE_FILE)
        write_json(
            API_CACHE_META_FILE,
            {
                "source": source,
                "cached_at": time.time(),
                "row_count": len(validated_rows),
                "byte_count": len(encoded),
                "sha256": hashlib.sha256(encoded).hexdigest(),
            },
        )

def read_mirror_freshness() -> tuple[float, str]:
    if not MIRROR_META_URL:
        return 0.0, ""
    try:
        raw = fetch_api_text_with_deadline(MIRROR_META_URL, True, deadline_seconds=2)
        meta = json.loads(raw)
        generated_at = float(meta.get("generated_at", 0) or 0)
        if generated_at <= 0:
            return 0.0, ""
        age_seconds = max(0, int(time.time() - generated_at))
        if age_seconds < 3600:
            age_text = f"{max(1, age_seconds // 60)} 分钟"
        else:
            age_text = f"{age_seconds / 3600:.1f} 小时"
        return generated_at, f"镜像生成于 {age_text}前"
    except Exception as exc:
        print(f"[镜像元数据] 读取失败: {exc}", flush=True)
        return 0.0, "镜像生成时间未知"

def rows_to_candidates(
    rows: list[dict[str, str]],
    blacklist: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    seen_ips: set[str] = set()
    for row in rows[:MAX_SCAN_ROWS]:
        ip = row.get("IP", "")
        if not ip or ip in seen_ips:
            continue
        try:
            config_text = decode_config(row.get("OpenVPN_ConfigData_Base64", ""))
            snapshot_utils.validate_openvpn_config(config_text)
            node = row_to_node(row, config_text)
        except Exception as row_exc:
            print(f"[fetch_candidates] 跳过损坏或不安全的节点配置记录: {row_exc}", flush=True)
            log_to_json("WARNING", "Main", f"跳过损坏或不安全的节点配置记录: {row_exc}")
            continue
        entry = blacklist.get(node["id"])
        if entry and float(entry.get("until", 0) or 0) > time.time():
            continue
        candidates.append(node)
        seen_ips.add(ip)
    return candidates

def filter_candidates_by_discovery_countries(
    candidates: list[dict[str, Any]],
    country_codes: Any,
) -> list[dict[str, Any]]:
    selected = set(normalize_discovery_countries(country_codes))
    if not selected:
        return candidates
    return [
        candidate
        for candidate in candidates
        if str(candidate.get("country_short") or "").strip().upper() in selected
    ]

def summarize_available_countries(
    candidates: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Countries present in the UNFILTERED candidate list.

    The country dropdown must be built from this, not from the filtered node
    list: otherwise a discovery filter locks itself in, because only the
    already-filtered countries remain choosable.
    """
    grouped: dict[str, dict[str, Any]] = {}
    for node in candidates or []:
        code = str(node.get("country_short") or "").strip().upper()
        if not re.fullmatch(r"[A-Z]{2}", code):
            continue
        name = str(node.get("country") or code).strip() or code
        entry = grouped.setdefault(code, {"code": code, "name": name, "count": 0})
        entry["count"] += 1
    return [grouped[k] for k in sorted(grouped, key=lambda c: (grouped[c]["name"], c))]


def fetch_candidates() -> list[dict[str, Any]]:
    blacklist = load_blacklist()
    discovery_countries = normalize_discovery_countries(
        load_ui_config().get("discovery_countries")
    )
    last_err: Exception | None = None
    log_to_json("INFO", "Main", "开始按官方、GitHub Pages、本地缓存顺序拉取节点列表...")

    for source_name, url in api_network_sources():
        try:
            msg = f"尝试节点源 {source_name}: {url}"
            print(f"[fetch_candidates] {msg}", flush=True)
            log_to_json("INFO", "Main", msg)
            api_text = fetch_api_text_with_deadline(url, True)
            rows = parse_vpngate_rows(api_text)
            candidates = rows_to_candidates(rows, blacklist)
            if not candidates:
                raise ValueError("节点源通过格式校验，但没有未被屏蔽的候选节点")

            # Plain HTTP remains available for older machines, but never replaces
            # the last snapshot obtained through an authenticated HTTPS channel.
            if url.startswith("https://"):
                cache_api_snapshot(api_text, source_name)

            filtered_candidates = filter_candidates_by_discovery_countries(
                candidates,
                discovery_countries,
            )
            scope_message = (
                f"按国家范围 {', '.join(discovery_countries)} 筛选后保留 {len(filtered_candidates)} 个"
                if discovery_countries
                else f"保留全部 {len(filtered_candidates)} 个"
            )
            mirror_generated_at = 0.0
            mirror_freshness = ""
            if source_name.startswith("github_pages"):
                mirror_generated_at, mirror_freshness = read_mirror_freshness()
            source_note = f"，{mirror_freshness}" if mirror_freshness else ""

            set_state(
                last_fetch_at=time.time(),
                last_fetch_status="ok",
                last_fetch_source=source_name,
                last_fetch_message=(
                    f"从 {source_name} 成功获取 {len(candidates)} 个候选节点，{scope_message}{source_note}。"
                ),
                mirror_generated_at=mirror_generated_at,
                mirror_freshness=mirror_freshness,
                blacklisted_nodes=len(blacklist),
                available_countries=summarize_available_countries(candidates),
            )
            log_to_json(
                "INFO",
                "Main",
                f"节点源 {source_name} 获取成功，共 {len(candidates)} 个候选节点，{scope_message}",
            )
            return filtered_candidates
        except Exception as e:
            last_err = e
            print(f"[fetch_candidates] 节点源 {source_name} 失败: {e}", flush=True)
            log_to_json("WARNING", "Main", f"节点源 {source_name} 失败: {e}")

    local_sources = [("local_cache", API_CACHE_FILE)]
    if BUNDLED_SNAPSHOT_FILE != API_CACHE_FILE:
        local_sources.append(("bundled_initial", BUNDLED_SNAPSHOT_FILE))
    for source_name, path in local_sources:
        try:
            if not path.exists():
                continue
            api_text = read_snapshot_file(path)
            rows = parse_vpngate_rows(api_text)
            candidates = rows_to_candidates(rows, blacklist)
            if not candidates:
                raise ValueError("本地快照没有未被屏蔽的候选节点")
            if source_name == "bundled_initial" and not API_CACHE_FILE.exists():
                cache_api_snapshot(api_text, source_name)
            filtered_candidates = filter_candidates_by_discovery_countries(
                candidates,
                discovery_countries,
            )
            scope_message = (
                f"按国家范围 {', '.join(discovery_countries)} 筛选后保留 {len(filtered_candidates)} 个"
                if discovery_countries
                else f"保留全部 {len(filtered_candidates)} 个"
            )
            set_state(
                last_fetch_at=time.time(),
                last_fetch_status="cached",
                last_fetch_source=source_name,
                last_fetch_message=(
                    f"网络节点源不可用，已载入 {source_name} 的 {len(candidates)} 个候选节点，"
                    f"{scope_message}。"
                ),
                blacklisted_nodes=len(blacklist),
                available_countries=summarize_available_countries(candidates),
            )
            log_to_json(
                "WARNING",
                "Main",
                f"网络节点源不可用，使用 {source_name}，共 {len(candidates)} 个候选节点，{scope_message}",
            )
            return filtered_candidates
        except Exception as e:
            last_err = e
            print(f"[fetch_candidates] 本地节点源 {source_name} 失败: {e}", flush=True)
            log_to_json("WARNING", "Main", f"本地节点源 {source_name} 失败: {e}")

    err_code, diag_msg = vpn_utils.diagnose_api_failure(API_URL)
    full_err_msg = f"所有节点源和本地缓存均失败: {last_err} | 诊断结果: {diag_msg}"
    print(f"[错误代码 {err_code}] {full_err_msg}", flush=True)
    log_to_json("ERROR", "Main", f"[错误代码 {err_code}] {full_err_msg}")
    set_state(
        last_fetch_status="error",
        last_fetch_error_code=err_code,
        last_fetch_source="",
        last_fetch_message=diag_msg,
    )
    if last_err:
        raise RuntimeError(diag_msg) from last_err
    raise RuntimeError(diag_msg)

def cached_nodes() -> list[dict[str, Any]]:
    return read_nodes()

_openvpn_version = None

def split_openvpn_command() -> list[str]:
    try:
        return shlex.split(OPENVPN_CMD, posix=(os.name != "nt")) or ["openvpn"]
    except ValueError as exc:
        raise RuntimeError(f"OPENVPN_CMD 配置无法解析: {exc}") from exc

def get_openvpn_version() -> float:
    global _openvpn_version
    if _openvpn_version is not None:
        return _openvpn_version
    try:
        cmd = split_openvpn_command()
        res = subprocess.run(cmd + ["--version"], capture_output=True, text=True, timeout=2)
        match = re.search(r"OpenVPN\s+(\d+\.\d+)", res.stdout or res.stderr)
        if match:
            _openvpn_version = float(match.group(1))
            return _openvpn_version
    except Exception:
        pass
    _openvpn_version = 2.4
    return _openvpn_version

def openvpn_command(config_file: str, route_nopull: bool, dev: str = "tun0") -> list[str]:
    command = split_openvpn_command()
    command.extend(
        [
            "--config",
            config_file,
            "--dev",
            dev,
            "--dev-type",
            "tun",
            "--pull-filter",
            "ignore",
            "route-ipv6",
            "--pull-filter",
            "ignore",
            "ifconfig-ipv6",
            "--route-delay",
            "2",
            "--connect-retry-max",
            "1",
            "--connect-timeout",
            "15",
            "--auth-user-pass",
            str(AUTH_FILE),
            "--auth-nocache",
            "--remote-cert-tls",
            "server",
        ]
    )
    
    version = get_openvpn_version()
    if version >= 2.5:
        command.extend(["--data-ciphers", "AES-128-CBC:AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305"])
    else:
        command.extend(["--ncp-ciphers", "AES-128-CBC:AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305"])

    command.extend(["--verb", "3"])
    
    if os.path.exists("/etc/ssl/certs"):
        command.extend(["--capath", "/etc/ssl/certs"])
    
    try:
        content = Path(config_file).read_text(encoding="utf-8", errors="replace")
        if vpn_utils.is_config_tcp(content):
            ptype, host, port = vpn_utils.get_upstream_proxy()
            auth_file = upstream_proxy_auth_file()
            if ptype == "socks" and host and port:
                command.extend(["--socks-proxy", host, str(port)])
                if auth_file:
                    command.append(auth_file)
            elif ptype == "http" and host and port:
                command.extend(["--http-proxy", host, str(port)])
                if auth_file:
                    command.append(auth_file)
    except Exception:
        pass
        
    if route_nopull:
        command.append("--route-nopull")
    return command

def stop_process(process: subprocess.Popen[str] | None) -> None:
    if process is None or process.poll() is not None:
        return
    try:
        process.terminate()
    except OSError:
        return
    try:
        process.wait(timeout=8)
    except subprocess.TimeoutExpired:
        try:
            process.kill()
        except OSError:
            pass

def begin_connection_attempt() -> tuple[int, threading.Event]:
    global connection_epoch, active_connection_cancel_event, is_connecting
    if not connection_attempt_lock.acquire(blocking=False):
        raise RuntimeError("当前已有连接切换任务正在运行，请稍后再试")

    cancel_event = threading.Event()
    with lock:
        if is_connecting:
            connection_attempt_lock.release()
            raise RuntimeError("当前已有连接或节点检测任务正在运行，请稍后再试")
        connection_epoch += 1
        token = connection_epoch
        active_connection_cancel_event = cancel_event
        is_connecting = True
    return token, cancel_event

def connection_attempt_is_current(token: int, cancel_event: threading.Event) -> bool:
    with lock:
        return token == connection_epoch and not cancel_event.is_set()

def finish_connection_attempt(token: int, cancel_event: threading.Event) -> None:
    global active_connection_cancel_event, is_connecting
    with lock:
        if active_connection_cancel_event is cancel_event:
            active_connection_cancel_event = None
        if token == connection_epoch:
            is_connecting = False
    connection_attempt_lock.release()

def cancel_pending_connection_attempt() -> None:
    global connection_epoch, pending_openvpn_process, is_connecting
    pending = None
    with lock:
        if active_connection_cancel_event is None:
            return
        connection_epoch += 1
        active_connection_cancel_event.set()
        pending = pending_openvpn_process
        pending_openvpn_process = None
        is_connecting = False
    stop_process(pending)

def kill_existing_openvpn_processes() -> None:
    if not sys.platform.startswith("linux"):
        return
    try:
        own_markers = [
            str(DATA_DIR),
            str(CONFIG_DIR),
            str(AUTH_FILE),
            str(UPSTREAM_PROXY_AUTH_FILE),
        ]
        killed_pids: list[int] = []
        proc_root = Path("/proc")
        if not proc_root.exists():
            return
        for proc_dir in proc_root.iterdir():
            if not proc_dir.name.isdigit():
                continue
            pid = int(proc_dir.name)
            if pid == os.getpid():
                continue
            try:
                raw = (proc_dir / "cmdline").read_bytes()
            except OSError:
                continue
            if not raw:
                continue
            args = [part.decode("utf-8", errors="replace") for part in raw.split(b"\0") if part]
            if not args:
                continue
            cmdline = " ".join(args)
            executable = Path(args[0]).name.lower()
            if "openvpn" not in executable and "openvpn" not in cmdline.lower():
                continue
            if any(marker and marker in cmdline for marker in own_markers):
                try:
                    os.kill(pid, signal.SIGTERM)
                    killed_pids.append(pid)
                except ProcessLookupError:
                    pass
                except PermissionError:
                    print(f"[Cleanup] No permission to terminate OpenVPN PID {pid}", flush=True)
        if killed_pids:
            time.sleep(0.5)
            for pid in killed_pids:
                try:
                    raw = (proc_root / str(pid) / "cmdline").read_bytes()
                    cmdline = " ".join(part.decode("utf-8", errors="replace") for part in raw.split(b"\0") if part)
                    if any(marker and marker in cmdline for marker in own_markers):
                        os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except (OSError, PermissionError):
                    pass
            print(f"[Cleanup] Terminated JindouYun OpenVPN processes: {killed_pids}", flush=True)
    except Exception as e:
        print(f"[Cleanup Error] Failed to kill existing OpenVPN processes: {e}", flush=True)

def update_handshake_status(line_lower: str) -> None:
    status_map = {
        "resolving": ("解析域名", "正在解析服务器域名与 IP 地址..."),
        "udp link local": ("物理连接", "已创建本地套接字，开始尝试发送数据包..."),
        "tcp link local": ("物理连接", "已创建本地套接字，开始尝试发送数据包..."),
        "tls: initial packet": ("证书握手", "已成功发送首包，正在与远程服务器建立 TLS 安全通道..."),
        "verify ok": ("证书校验", "服务器证书校验成功，正在进行身份验证..."),
        "peer connection initiated": ("协商加密", "控制通道已建立，已初始化与服务器的加密对等连接..."),
        "push_request": ("请求配置", "正在向服务器发送 PUSH_REQUEST 请求配置参数与 IP 分配..."),
        "push_reply": ("应用配置", "已接收服务器 PUSH_REPLY，获取到 IP 分配，正在准备配置网卡..."),
        "tun/tap device": ("创建网卡", "正在创建虚拟通道并打开 TUN 虚拟网卡设备..."),
        "do_ifconfig": ("网卡配置", "正在为虚拟网卡配置 IP 地址及相关网络属性..."),
    }
    for key, (short_status, detailed_desc) in status_map.items():
        if key in line_lower:
            set_state(active_node_latency=short_status, last_check_message=detailed_desc)
            break

def run_openvpn_until_ready(
    config_file: str,
    keep_alive: bool,
    route_nopull: bool,
    timeout: int | None = None,
    dev: str = "tun0",
    cancel_event: threading.Event | None = None,
    track_pending: bool = False,
) -> tuple[bool, str, subprocess.Popen[str] | None]:
    global pending_openvpn_process
    limit = timeout if timeout is not None else OPENVPN_TEST_TIMEOUT_SECONDS
    try:
        process = subprocess.Popen(
            openvpn_command(config_file, route_nopull, dev),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            cwd=str(ROOT_DIR),
        )
    except FileNotFoundError:
        return False, "[错误代码 2001] [ERR_OVPN_CMD_NOT_FOUND] 未找到 openvpn 命令。原因: 系统未安装 openvpn，或 PATH 环境变量不正确。", None
    except OSError as exc:
        return False, f"[错误代码 2002] [ERR_OVPN_START_FAILED] openvpn 启动失败: {exc}。原因: 系统权限不足或配置冲突。", None

    if track_pending:
        with lock:
            if cancel_event is not None and cancel_event.is_set():
                stop_process(process)
                return False, "连接操作已取消", None
            pending_openvpn_process = process

    lines: queue.Queue[str | None] = queue.Queue()
    startup_done = [False]
    openvpn_logs: list[str] = []

    def reader() -> None:
        assert process.stdout is not None
        for line in process.stdout:
            line_str = line.rstrip()
            if not startup_done[0]:
                openvpn_logs.append(line_str)
                lines.put(line_str)
            else:
                if keep_alive:
                    print(f"[OpenVPN] {line_str}", flush=True)
                    level = "INFO"
                    line_lower = line_str.lower()
                    if "error" in line_lower or "failed" in line_lower or "cannot" in line_lower or "fatal" in line_lower or "permission denied" in line_lower:
                        level = "ERROR"
                    elif "warning" in line_lower or "warn" in line_lower or "deprecated" in line_lower:
                        level = "WARNING"
                    log_to_json(level, "VPN", f"[OpenVPN] {line_str}")
        if not startup_done[0]:
            lines.put(None)

    threading.Thread(target=reader, daemon=True).start()
    started = time.time()
    tail: list[str] = []
    ok = False
    cancelled = False
    message = "OpenVPN did not complete initialization."
    while time.time() - started < limit:
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            message = "连接操作已取消"
            break
        try:
            line = lines.get(timeout=0.5)
        except queue.Empty:
            if process.poll() is not None:
                break
            continue
        if line is None:
            break
        if line:
            tail.append(line)
            tail = tail[-50:]
            if keep_alive:
                print(f"[OpenVPN] {line}", flush=True)
        lower = line.lower()
        if keep_alive:
            update_handshake_status(lower)
        if "initialization sequence completed" in lower:
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                message = "连接操作已取消"
            else:
                ok = True
                message = f"OpenVPN connected in {int((time.time() - started) * 1000)} ms."
            break
        if "auth_failed" in lower or "authentication failed" in lower:
            message = "AUTH_FAILED"
            break
        if "cannot ioctl" in lower or "fatal error" in lower:
            message = line[-220:]
            break
    else:
        message = f"OpenVPN timeout after {limit}s."

    # Bulk write accumulated startup logs
    for line_str in openvpn_logs:
        level = "INFO"
        line_lower = line_str.lower()
        if "error" in line_lower or "failed" in line_lower or "cannot" in line_lower or "fatal" in line_lower or "permission denied" in line_lower:
            level = "ERROR"
        elif "warning" in line_lower or "warn" in line_lower or "deprecated" in line_lower:
            level = "WARNING"
        log_to_json(level, "VPN", f"[OpenVPN] {line_str}")

    if not ok and not cancelled:
        err_code, diag_msg = vpn_utils.diagnose_openvpn_failure(tail)
        message = f"[错误代码 {err_code}] {diag_msg} (原始日志尾部: {tail[-1][-100:] if tail else '无'})"
    startup_done[0] = True
    if not keep_alive or not ok:
        stop_process(process)
        process = None
    if track_pending:
        with lock:
            if pending_openvpn_process is process or pending_openvpn_process is not None and pending_openvpn_process.poll() is not None:
                pending_openvpn_process = None
    return ok, message, process


def setup_policy_routing(interface: str = "tun0") -> bool:
    try:
        subprocess.run(["ip", "rule", "del", "table", "100"], capture_output=True, timeout=2)
    except Exception:
        pass
    try:
        subprocess.run(["ip", "route", "flush", "table", "100"], capture_output=True, timeout=2)
    except Exception:
        pass
    
    success = False
    for attempt in range(1, 4):
        try:
            subprocess.run(["ip", "route", "add", "default", "dev", interface, "table", "100"], check=True, timeout=2)
            subprocess.run(["ip", "rule", "add", "oif", interface, "table", "100"], check=True, timeout=2)
            # 配置反向路径过滤 rp_filter 为 loose 模式 (2)，防止回包被内核静默丢弃
            for proc_path in ["all", "default", interface]:
                try:
                    subprocess.run(["sysctl", "-w", f"net.ipv4.conf.{proc_path}.rp_filter=2"], capture_output=True, timeout=2)
                except Exception:
                    pass
            print(f"[policy_routing] Enabled policy routing for interface {interface} (attempt {attempt} success)", flush=True)
            success = True
            break
        except Exception as e:
            print(f"[policy_routing] Attempt {attempt} failed to enable policy routing: {e}", flush=True)
            time.sleep(1)
            
    if not success:
        print("[路由配置失败] [错误代码 3003] [ERR_ROUTE_TABLE_ADD_FAILED] 策略路由配置失败。原因: 无法向路由表 100 添加默认路由，这可能会导致通过 VPN 接口的出站路由无法正常解析。请检查系统是否支持策略路由、iproute2 工具是否完整，以及是否具有 root 权限。", flush=True)
        log_to_json("ERROR", "Routing", "[错误代码 3003] [ERR_ROUTE_TABLE_ADD_FAILED] 策略路由配置失败。原因: 无法向路由表 100 添加默认路由")
    return success

def cleanup_policy_routing() -> None:
    try:
        subprocess.run(["ip", "rule", "del", "table", "100"], capture_output=True, timeout=2)
        subprocess.run(["ip", "route", "flush", "table", "100"], capture_output=True, timeout=2)
        print("[policy_routing] Cleared policy routing table 100", flush=True)
    except Exception:
        pass

def stop_active_openvpn() -> None:
    global active_openvpn_process, active_openvpn_node_id
    with lock:
        cleanup_policy_routing()
        config_to_delete = None
        if active_openvpn_node_id:
            nodes = read_nodes()
            node = next((item for item in nodes if item.get("id") == active_openvpn_node_id), None)
            if node:
                config_to_delete = node.get("config_file")
                
        stop_process(active_openvpn_process)
        active_openvpn_process = None
        active_openvpn_node_id = ""
        
        if config_to_delete:
            try:
                path = Path(config_to_delete)
                if path.exists():
                    path.unlink()
            except Exception:
                pass

def active_openvpn_running() -> bool:
    return active_openvpn_process is not None and active_openvpn_process.poll() is None

def connection_ready_for_ui(state: dict[str, Any] | None = None) -> bool:
    current = get_state() if state is None else state
    return bool(
        active_openvpn_node_id
        and active_openvpn_running()
        and current.get("tunnel_ready")
        and current.get("proxy_ready")
        and current.get("proxy_ok")
        and not current.get("is_connecting")
    )

def sort_all_nodes(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    available_nodes = sorted(
        [n for n in nodes if n.get("probe_status") == "available" or n.get("active")],
        key=lambda n: (
            0 if n.get("ip_type") in ("residential", "mobile") else 1,
            parse_int(n.get("latency_ms")) or 999999,
            -parse_int(n.get("score"))
        )
    )
    untested_nodes = sorted(
        [n for n in nodes if n.get("probe_status") in ("not_checked", "testing") and not n.get("active")],
        key=lambda n: (-parse_int(n.get("score")), parse_int(n.get("ping")))
    )
    unavailable_nodes = sorted(
        [n for n in nodes if n.get("probe_status") == "unavailable" and not n.get("active")],
        key=lambda n: (-parse_int(n.get("score")), -float(n.get("probed_at", 0)))
    )
    return available_nodes + untested_nodes + unavailable_nodes

def enrich_stored_nodes() -> int:
    """Enrich every listed IP, then merge only metadata into the latest state."""
    with lock:
        snapshot = read_nodes()
    if not snapshot:
        return 0

    vpn_utils.enrich_ip_info(snapshot)
    enriched_by_id = {
        str(node.get("id") or ""): node
        for node in snapshot
        if node.get("id") and node.get("ip_type")
    }
    if not enriched_by_id:
        return 0

    changed = 0
    with lock:
        current_nodes = read_nodes()
        for current in current_nodes:
            enriched = enriched_by_id.get(str(current.get("id") or ""))
            if not enriched:
                continue
            for field in IP_ENRICHMENT_FIELDS:
                new_value = enriched.get(field, "")
                if current.get(field, "") != new_value:
                    current[field] = new_value
                    changed += 1
        if changed:
            write_json(NODES_FILE, sort_all_nodes(current_nodes))
    return changed

def ip_enrichment_loop() -> None:
    while True:
        nodes_exist = bool(read_nodes())
        if nodes_exist:
            try:
                enrich_stored_nodes()
            except Exception as exc:
                print(f"[IP 类型] 后台批量识别失败: {exc}", flush=True)
                log_to_json("WARNING", "Main", f"后台批量识别 IP 类型失败: {exc}")
        ip_enrichment_wakeup.wait(300 if nodes_exist else 5)
        ip_enrichment_wakeup.clear()

def apply_routing_filters(
    nodes: list[dict[str, Any]],
    ui_cfg: dict[str, Any],
    include_unknown_ip_type: bool = False,
) -> list[dict[str, Any]]:
    candidates = list(nodes)
    routing_mode = ui_cfg.get("routing_mode", "auto")
    target_country = ui_cfg.get("force_country", "")

    if routing_mode == "fixed_region" and target_country:
        candidates = [
            n for n in candidates
            if country_matches(n.get("country"), target_country, n.get("country_short"))
        ]
    elif routing_mode == "favorites":
        fav_ids = set(ui_cfg.get("favorite_node_ids", []))
        candidates = [n for n in candidates if n.get("id") in fav_ids]

    routing_ip_type = ui_cfg.get("routing_ip_type", "all")
    if routing_ip_type == "residential":
        candidates = [
            n for n in candidates
            if (
                n.get("ip_type") in ("residential", "mobile")
                and n.get("ip_type_confidence") in ("medium", "high")
            )
            or (include_unknown_ip_type and not n.get("ip_type"))
        ]
    elif routing_ip_type == "hosting":
        candidates = [
            n for n in candidates
            if n.get("ip_type") == "hosting"
            or (include_unknown_ip_type and not n.get("ip_type"))
        ]

    return candidates

def normalized_country_name(country: Any) -> str:
    value = str(country or "").strip()
    return vpn_utils.COUNTRY_TRANSLATIONS.get(value, value)

def normalize_routing_country(value: Any, nodes: list[dict[str, Any]] | None = None) -> str:
    target = str(value or "").strip()
    if not target:
        return ""
    upper = target.upper()
    if re.fullmatch(r"[A-Z]{2}", upper):
        return upper
    normalized_target = normalized_country_name(target).casefold()
    for node in nodes if nodes is not None else read_nodes():
        code = str(node.get("country_short") or "").strip().upper()
        if not re.fullmatch(r"[A-Z]{2}", code):
            continue
        if normalized_country_name(node.get("country")).casefold() == normalized_target:
            return code
    return target

def country_matches(
    node_country: Any,
    target_country: Any,
    node_country_short: Any = "",
) -> bool:
    target = str(target_country or "").strip()
    if not target:
        return False
    target_upper = target.upper()
    if re.fullmatch(r"[A-Z]{2}", target_upper):
        return str(node_country_short or "").strip().upper() == target_upper
    return normalized_country_name(node_country).casefold() == normalized_country_name(target).casefold()

def probe_priority_key(node: dict[str, Any]) -> tuple[int, int, int, int]:
    ping = parse_int(node.get("ping")) or 999999
    return (
        ping,
        -parse_int(node.get("score")),
        -parse_int(node.get("speed")),
        parse_int(node.get("sessions")),
    )

def current_fixed_node_id(ui_cfg: dict[str, Any]) -> str:
    if active_openvpn_node_id:
        return active_openvpn_node_id
    nodes = read_nodes()
    active_node = next((n for n in nodes if n.get("active") and n.get("id")), None)
    if active_node:
        return str(active_node.get("id") or "")
    return str(ui_cfg.get("fixed_node_id") or "").strip()

def validate_node_allowed_by_routing(node: dict[str, Any], ui_cfg: dict[str, Any]) -> None:
    routing_mode = ui_cfg.get("routing_mode", "auto")
    node_id = str(node.get("id") or "")

    if routing_mode == "fixed_region":
        target_country = ui_cfg.get("force_country", "")
        if target_country and not country_matches(node.get("country"), target_country, node.get("country_short")):
            raise RuntimeError(f"当前已锁定国家【{target_country}】，不能连接其他国家节点")
    elif routing_mode == "favorites":
        fav_ids = set(ui_cfg.get("favorite_node_ids", []))
        if node_id not in fav_ids:
            raise RuntimeError("当前处于仅用收藏模式，不能连接未收藏节点")

    routing_ip_type = ui_cfg.get("routing_ip_type", "all")
    node_ip_type = node.get("ip_type")
    if routing_ip_type == "residential" and node_ip_type not in ("residential", "mobile"):
        raise RuntimeError("当前已锁定住宅 IP 出站，不能连接非住宅节点")
    if routing_ip_type == "hosting" and node_ip_type != "hosting":
        raise RuntimeError("当前已锁定机房 IP 出站，不能连接非机房节点")

def enforce_active_node_allowed_by_routing(ui_cfg: dict[str, Any], reason: str = "路由规则已更新") -> str | None:
    active_id = active_openvpn_node_id
    if not active_id:
        return None

    nodes = read_nodes()
    active_node = next((item for item in nodes if item.get("id") == active_id), None)
    if not active_node:
        clear_active_connection_state(f"{reason}，当前活动节点已不在节点列表中，已断开连接")
        return "当前活动节点已不在节点列表中，已断开连接"

    try:
        validate_node_allowed_by_routing(active_node, ui_cfg)
        return None
    except Exception as exc:
        msg = f"{reason}，当前活动节点 {active_id} 不符合新规则，已断开连接: {exc}"
        print(f"[路由规则] {msg}", flush=True)
        log_to_json("WARNING", "Routing", msg)
        stop_active_openvpn()
        with lock:
            nodes = read_nodes()
            for item in nodes:
                item["active"] = False
            write_json(NODES_FILE, nodes)
        set_state(
            active_openvpn_node_id="",
            active_node_latency="无活动连接",
            proxy_ok=False,
            proxy_ip="-",
            proxy_latency_ms=0,
            proxy_error=msg,
            last_check_message=msg,
        )

        if ui_cfg.get("connection_enabled", True) and ui_cfg.get("routing_mode") != "fixed_ip":
            threading.Thread(target=auto_switch_node, daemon=True).start()
        return msg

def reconnect_fixed_node_if_needed(ui_cfg: dict[str, Any]) -> bool:
    global is_connecting
    if ui_cfg.get("routing_mode") != "fixed_ip" or active_openvpn_running():
        return False
    target_id = current_fixed_node_id(ui_cfg)
    if not target_id:
        return False
    nodes = read_nodes()
    if not any(n.get("id") == target_id for n in nodes):
        return False

    print(f"[维护线程] 固定 IP 模式下 OpenVPN 未运行，正在重新拉起同一节点: {target_id}", flush=True)
    previous_connecting = is_connecting
    is_connecting = False
    try:
        connect_node(target_id)
        return active_openvpn_running()
    except Exception as e:
        print(f"[维护线程] 重新拉起固定节点 {target_id} 失败: {e}", flush=True)
        return False
    finally:
        is_connecting = previous_connecting

def probe_concurrency_limit() -> int:
    """Effective background-probe budget (connect_budget).

    Reads the panel setting ``probe_concurrency`` from ui_auth.json on
    every call so a settings change takes effect immediately, including
    for probes that are already queued.  Defaults to 3; values outside
    1..10 fall back to the default (``bounded_int`` semantics).
    """
    try:
        value = load_ui_config().get("probe_concurrency")
    except Exception:
        value = None
    return bounded_int(value, 3, 1, 10)


class ProbeBudget:
    """Shared concurrency budget for probe dials (connect_budget).

    At most ``probe_concurrency_limit()`` probe dials may run at the
    same time across every probing path (node-pool scans, manual node
    tests, purity sweeps); extra probes queue instead of piling
    OpenVPN processes onto small VPS hosts until they stall.  The
    formal connection preflight acquires with priority and is served
    before queued background probes; the keep-alive connection dial
    itself never waits on this budget.
    """

    def __init__(self) -> None:
        self._cond = threading.Condition()
        self._in_use = 0
        self._priority_waiters = 0

    @contextlib.contextmanager
    def acquire(self, priority: bool = False):
        with self._cond:
            if priority:
                self._priority_waiters += 1
            try:
                while self._in_use >= probe_concurrency_limit() or (
                    not priority and self._priority_waiters > 0
                ):
                    self._cond.wait(timeout=1.0)
                self._in_use += 1
            finally:
                if priority:
                    self._priority_waiters -= 1
        try:
            yield
        finally:
            with self._cond:
                self._in_use = max(0, self._in_use - 1)
                self._cond.notify_all()

    def in_use(self) -> int:
        with self._cond:
            return self._in_use


probe_budget = ProbeBudget()

active_test_indexes = set()
test_indexes_lock = threading.Lock()

def get_free_test_index() -> int:
    with test_indexes_lock:
        for idx in range(2, 100):
            if idx not in active_test_indexes:
                active_test_indexes.add(idx)
                return idx
        raise RuntimeError("没有可用的 OpenVPN 测试网卡编号，请稍后重试")

def release_test_index(idx: int) -> None:
    with test_indexes_lock:
        active_test_indexes.discard(idx)

def test_config_path(node_id: str) -> Path:
    safe_id = safe_name(node_id)
    return CONFIG_DIR / f".test_{safe_id}_{uuid.uuid4().hex}.ovpn"

def test_node_by_id(node_id: str) -> dict[str, Any]:
    with lock:
        nodes = read_nodes()
        node = next((item for item in nodes if item.get("id") == node_id), None)
        if not node:
            raise ValueError(f"Node not found: {node_id}")
        config_text = node.get("config_text") or ""
        h = str(node.get("remote_host") or node.get("ip"))
        p = parse_int(node.get("remote_port"))
        fallback_ping = parse_int(node.get("ping"))

    temp_path = test_config_path(node_id)
    try:
        CONFIG_DIR.mkdir(exist_ok=True, parents=True)
        temp_path.write_text(config_text, encoding="utf-8")
    except Exception as e:
        raise RuntimeError(f"Failed to write temp config file: {e}")

    with probe_budget.acquire():
        latency = vpn_utils.ping_latency_ms(h, p, fallback_ping)

        idx = None
        try:
            idx = get_free_test_index()
            ok, message, _ = run_openvpn_until_ready(str(temp_path), keep_alive=False, route_nopull=True, timeout=12, dev=f"tun{idx}")
        finally:
            if idx is not None:
                release_test_index(idx)
            try:
                if temp_path.exists():
                    temp_path.unlink()
            except Exception:
                pass

    temp_node = {
        "id": node_id,
        "ip": h,
        "remote_host": h,
        "remote_port": p,
        "owner": "",
        "asn": "",
        "as_name": "",
        "location": "",
        "ip_type": "",
        "quality": "",
    }
    if ok:
        vpn_utils.enrich_ip_info([temp_node])

    with lock:
        nodes = read_nodes()
        node = next((item for item in nodes if item.get("id") == node_id), None)
        if node:
            node["latency_ms"] = latency
            node["probe_status"] = "available" if ok else "unavailable"
            node["probe_message"] = message
            node["probed_at"] = time.time()
            if ok:
                for field in IP_ENRICHMENT_FIELDS:
                    value = temp_node.get(field)
                    if value not in (None, ""):
                        node[field] = value
            
            sorted_nodes = sort_all_nodes(nodes)
            write_json(NODES_FILE, sorted_nodes)
            res = next((item for item in sorted_nodes if item.get("id") == node_id), node)
            return res
        else:
            return {}

def is_systemic_probe_failure(message: Any) -> bool:
    normalized = str(message or "").lower()
    return any(
        token in normalized
        for token in (
            "err_ovpn_cmd_not_found",
            "err_ovpn_permission_denied",
            "err_ovpn_tun_not_available",
            "no such file or directory",
            "cannot open tun/tap dev",
            "cannot allocate tun",
        )
    )

def test_multiple_nodes(node_ids: list[str], target_available: int | None = None) -> list[dict[str, Any]]:
    with lock:
        nodes = read_nodes()
        to_test = [n for n in nodes if n.get("id") in node_ids]
        
    def test_worker(args: tuple[int, dict[str, Any]]) -> dict[str, Any]:
        idx, n_info = args
        node_id = n_info["id"]
        config_text = n_info.get("config_text") or ""
        h = str(n_info.get("remote_host") or n_info.get("ip"))
        p = parse_int(n_info.get("remote_port"))
        fallback_ping = parse_int(n_info.get("ping"))
        
        temp_path = test_config_path(node_id)
        try:
            CONFIG_DIR.mkdir(exist_ok=True, parents=True)
            temp_path.write_text(config_text, encoding="utf-8")
        except Exception as e:
            return {
                "id": node_id,
                "latency_ms": 0,
                "probe_status": "unavailable",
                "probe_message": f"Failed to write configuration: {e}",
                "probed_at": time.time(),
            }
            
        with probe_budget.acquire():
            latency = vpn_utils.ping_latency_ms(h, p, fallback_ping)
            tun_idx = None
            try:
                tun_idx = get_free_test_index()
                dev_name = f"tun{tun_idx}"
                ok, message, _ = run_openvpn_until_ready(str(temp_path), keep_alive=False, route_nopull=True, timeout=12, dev=dev_name)
            finally:
                if tun_idx is not None:
                    release_test_index(tun_idx)
                try:
                    if temp_path.exists():
                        temp_path.unlink()
                except Exception:
                    pass
            
        temp_node = {
            "id": node_id,
            "ip": n_info.get("ip") or h,
            "remote_host": h,
            "remote_port": p,
            "latency_ms": latency,
            "probe_status": "available" if ok else "unavailable",
            "probe_message": message,
            "probed_at": time.time(),
        }
        return temp_node

    updated_nodes_map: dict[str, dict[str, Any]] = {}
    available_count = 0
    systemic_failure = ""
    max_workers = min(NODE_PROBE_WORKERS, max(1, len(to_test)))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        for batch_start in range(0, len(to_test), max_workers):
            if systemic_failure or (target_available is not None and available_count >= target_available):
                break

            batch = to_test[batch_start : batch_start + max_workers]
            batch_ids = {str(n.get("id") or "") for n in batch}
            with lock:
                current_nodes = read_nodes()
                now = time.time()
                for current in current_nodes:
                    if current.get("id") in batch_ids and not current.get("active"):
                        current["probe_status"] = "testing"
                        current["probe_message"] = "正在检测节点连通性..."
                        current["probed_at"] = now
                write_json(NODES_FILE, sort_all_nodes(current_nodes))

            futures = {
                executor.submit(test_worker, (batch_start + idx, node)): node["id"]
                for idx, node in enumerate(batch)
            }
            for future in concurrent.futures.as_completed(futures):
                nid = futures[future]
                try:
                    result = future.result()
                except Exception as exc:
                    result = {
                        "id": nid,
                        "probe_status": "unavailable",
                        "probe_message": f"Test exception: {exc}",
                        "latency_ms": 0,
                    }
                updated_nodes_map[nid] = result
                if result.get("probe_status") == "available":
                    available_count += 1
                if is_systemic_probe_failure(result.get("probe_message")):
                    systemic_failure = str(result.get("probe_message") or "")
                with lock:
                    current_nodes = read_nodes()
                    for current in current_nodes:
                        if current.get("id") == nid:
                            current.update(result)
                            break
                    write_json(NODES_FILE, sort_all_nodes(current_nodes))

            if systemic_failure:
                message = f"检测到系统级 OpenVPN 故障，已停止剩余节点探测: {systemic_failure}"
                print(f"[节点检测] {message}", flush=True)
                log_to_json("ERROR", "VPN", message)
                set_state(last_check_message=message)
                break
                
    # 批量查询并丰富可用节点的地理及 ISP 信息，防止并发时被定位 API 接口限流
    successful_nodes = [res for res in updated_nodes_map.values() if res.get("probe_status") == "available"]
    if successful_nodes:
        try:
            vpn_utils.enrich_ip_info(successful_nodes)
        except Exception as ee:
            print(f"[test_multiple_nodes] 批量富化 IP 失败: {ee}", flush=True)

    with lock:
        current_nodes = read_nodes()
        for n in current_nodes:
            nid = n.get("id")
            if nid in updated_nodes_map:
                n.update(updated_nodes_map[nid])
        sorted_nodes = sort_all_nodes(current_nodes)
        write_json(NODES_FILE, sorted_nodes)
        
    return list(updated_nodes_map.values())

def cancel_background_refill() -> None:
    background_refill_cancel_event.set()

def schedule_background_refill() -> bool:
    global background_refill_thread
    with background_refill_lock:
        if background_refill_thread is not None and background_refill_thread.is_alive():
            return False
        background_refill_cancel_event.clear()

        def refill_worker() -> None:
            global background_refill_thread
            try:
                for delay in (60, 120, 300):
                    if background_refill_cancel_event.wait(delay):
                        return
                    ui_cfg = load_ui_config()
                    if not ui_cfg.get("connection_enabled", True):
                        return
                    try:
                        maintain_valid_nodes(force=False)
                    except Exception as exc:
                        log_to_json("WARNING", "Main", f"后台节点补齐失败: {exc}")
                    if active_openvpn_running():
                        return
            finally:
                with background_refill_lock:
                    if background_refill_thread is threading.current_thread():
                        background_refill_thread = None

        background_refill_thread = threading.Thread(
            target=refill_worker,
            name="vpngate-node-refill",
            daemon=True,
        )
        background_refill_thread.start()
        return True

PURITY_SWITCH_LIVE_CHECK_LIMIT = 5


def uptime_bucket(node: dict[str, Any]) -> int:
    """Stability tier from VPNGate-reported uptime: 0 best, 3 unknown.

    Buckets (not raw milliseconds) so a few extra hours never outweigh a
    large latency gap, while a node alive for a week-plus still beats one
    that appeared an hour ago at equal purity.
    """
    uptime_ms = parse_int(node.get("uptime_ms"))
    if uptime_ms >= 7 * 24 * 3600 * 1000:
        return 0
    if uptime_ms >= 24 * 3600 * 1000:
        return 1
    if uptime_ms > 0:
        return 2
    return 3


def sort_candidates_purity_first(candidates: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Order failover candidates: purity first, then uptime tier, then latency.

    Purity scores come from the 7-day purity cache (keyed by IP). Up to
    PURITY_SWITCH_LIVE_CHECK_LIMIT candidates without a fresh cached score
    (chosen by lowest latency) are checked live so a failover is not decided
    blind; results are written back to the cache. Candidates whose purity is
    still unknown sort after every scored candidate, ordered by uptime tier
    then latency. Within equal purity, longer-lived nodes win: a node that
    has stayed up for days is far less likely to drop and force an IP change
    mid-session than one that just appeared.
    """
    if not candidates:
        return candidates
    cache = load_purity_cache()
    now_ts = int(time.time())

    def cached_score(node: dict[str, Any]) -> int | None:
        entry = cache.get(str(node.get("ip") or ""))
        if purity_entry_fresh(entry, now_ts):
            score = entry.get("score")
            if isinstance(score, (int, float)):
                return int(score)
        return None

    missing = [n for n in candidates if cached_score(n) is None]
    missing.sort(key=lambda n: parse_int(n.get("latency_ms")) or 999999)
    checked = 0
    dirty = False
    for node in missing:
        if checked >= PURITY_SWITCH_LIVE_CHECK_LIMIT:
            break
        ip = str(node.get("ip") or "")
        if not ip:
            continue
        checked += 1
        try:
            result = check_ip_purity(ip)
        except PurityQuotaError:
            break
        except Exception:
            continue
        cache[ip] = result
        dirty = True
    if dirty:
        save_purity_cache(cache)

    def sort_key(node: dict[str, Any]) -> tuple[int, int, int, int, int]:
        score = cached_score(node)
        latency = parse_int(node.get("latency_ms")) or 999999
        bucket = uptime_bucket(node)
        if score is None:
            return (1, 0, bucket, latency, 0)
        return (0, -score, bucket, latency, -parse_int(node.get("score")))

    return sorted(candidates, key=sort_key)


PURITY_AUTO_CHECK_LIMIT = 8


def auto_check_purity(nodes: list[dict[str, Any]]) -> int:
    """Background purity sweep, run at the end of each maintenance cycle.

    Live-checks available nodes that have no fresh cached purity score,
    lowest latency first, at most PURITY_AUTO_CHECK_LIMIT per cycle so
    the data sources' free quotas are spent gradually
    and never on nodes that failed their connectivity probe. Results go
    into the same 7-day cache the panel and the failover sorter read.
    Returns how many nodes were newly checked.
    """
    cache = load_purity_cache()
    now_ts = int(time.time())

    def has_fresh_score(node: dict[str, Any]) -> bool:
        entry = cache.get(str(node.get("ip") or ""))
        if purity_entry_fresh(entry, now_ts):
            return isinstance(entry.get("score"), (int, float))
        return False

    pending = [
        n for n in nodes
        if not n.get("active")
        and n.get("probe_status") == "available"
        and str(n.get("ip") or "")
        and not has_fresh_score(n)
    ]
    pending.sort(key=lambda n: parse_int(n.get("latency_ms")) or 999999)

    newly = 0
    dirty = False
    attempts = 0
    for node in pending:
        if attempts >= PURITY_AUTO_CHECK_LIMIT:
            break
        ip = str(node.get("ip") or "")
        attempts += 1
        try:
            with probe_budget.acquire():
                result = check_ip_purity(ip)
        except PurityQuotaError:
            print("[纯净度] 纯净度检测额度已用完，后台自动检测本轮停止", flush=True)
            log_to_json("WARNING", "Purity", "纯净度检测额度已用完，后台自动检测本轮停止")
            break
        except Exception:
            continue
        cache[ip] = result
        dirty = True
        newly += 1
    if dirty:
        save_purity_cache(cache)
    if newly:
        msg = f"后台纯净度自动检测：本轮新检测 {newly} 个可用节点"
        print(f"[纯净度] {msg}", flush=True)
        log_to_json("INFO", "Purity", msg)
    return newly


def auto_switch_node(attempt: int = 0) -> None:
    if attempt >= 3:
        print("[自动切换] 连续切换失败已达 3 次，停止切换以防止主线程死锁，将在后台重新加载节点...", flush=True)
        if schedule_background_refill():
            log_to_json("INFO", "Main", "连续自动切换失败，已启动唯一后台节点补齐任务")
        return
        
    ui_cfg = load_ui_config()
    connection_enabled = ui_cfg.get("connection_enabled", True)
    if not connection_enabled:
        print("[自动切换] 连接已禁用，不进行自动切换。", flush=True)
        return

    routing_mode = ui_cfg.get("routing_mode", "auto")
    target_country = ui_cfg.get("force_country", "")

    if routing_mode == "fixed_ip":
        print("[自动切换] 当前处于固定 IP 模式，不进行自动连接或切换。", flush=True)
        return

    # Find the next best available node
    with lock:
        nodes = read_nodes()
        candidates = [
            n for n in nodes 
            if n.get("probe_status") == "available" 
            and not n.get("active")
        ]
        candidates = apply_routing_filters(candidates, ui_cfg)

        candidates = sort_candidates_purity_first(candidates)
        if candidates:
            top_entry = load_purity_cache().get(str(candidates[0].get("ip") or ""))
            top_score = top_entry.get("score") if isinstance(top_entry, dict) else None
            print(f"[自动切换] 纯净度优先排序：候选 {len(candidates)} 个，首选 {candidates[0].get('id')}（纯净度 {top_score if top_score is not None else '未知'}，延迟 {candidates[0].get('latency_ms')} ms）", flush=True)
        
    if candidates:
        next_node = candidates[0]
        msg = f"当前连接已失效或代理连通性检测失败，正在自动切换至最佳备用节点: {next_node['id']}"
        print(f"[自动切换] {msg}", flush=True)
        log_to_json("INFO", "VPN", msg)
        try:
            connect_node(next_node["id"])
        except Exception as e:
            err_msg = f"切换到备用节点 {next_node['id']} 失败: {e}，将尝试下一个..."
            print(f"[自动切换] {err_msg}", flush=True)
            log_to_json("WARNING", "VPN", err_msg)
            auto_switch_node(attempt + 1)
    else:
        msg = "没有可用的备选节点，将自动断开并清理当前连接状态，同时在后台异步获取新节点..."
        if routing_mode == "fixed_region" and target_country:
            msg = f"没有可用的【{target_country}】备选节点，已断开连接，将在后台持续尝试获取新节点..."
        print(f"[自动切换] {msg}", flush=True)
        log_to_json("WARNING", "VPN", msg)
        stop_active_openvpn()
        with lock:
            nodes = read_nodes()
            for item in nodes:
                item["active"] = False
            write_json(NODES_FILE, nodes)
        set_state(active_openvpn_node_id="", last_check_message=msg)
        if schedule_background_refill():
            log_to_json("INFO", "Main", "已启动唯一后台节点补齐任务")

def recover_after_manual_connect_failure(previous_node_id: str) -> None:
    if active_openvpn_running():
        return

    if previous_node_id:
        try:
            log_to_json("WARNING", "VPN", f"手动切换失败，正在恢复原节点: {previous_node_id}")
            connect_node(previous_node_id)
            return
        except Exception as exc:
            log_to_json("ERROR", "VPN", f"恢复原节点 {previous_node_id} 失败: {exc}")

    ui_cfg = load_ui_config()
    if ui_cfg.get("connection_enabled", True) and ui_cfg.get("routing_mode") != "fixed_ip":
        auto_switch_node()

def connect_node(node_id: str) -> str:
    global active_openvpn_process, active_openvpn_node_id
    global last_active_ping_time, last_active_latency
    global consecutive_proxy_failures, last_proxy_failure_node_id
    node_id = str(node_id or "").strip()
    if not node_id:
        raise ValueError("Node id is required")

    token, cancel_event = begin_connection_attempt()
    stopped_existing = False
    previous_node_id = ""
    try:
        set_state(
            is_connecting=True,
            pending_node_id=node_id,
            tunnel_ready=False,
            proxy_ready=False,
            proxy_ok=False,
            active_node_latency="正在连接",
            last_check_message=f"正在初始化连接配置: {node_id}",
        )
        log_to_json("INFO", "VPN", f"开始连接节点: {node_id}")

        nodes = read_nodes()
        node = next((item for item in nodes if item.get("id") == node_id), None)
        if not node:
            raise ValueError(f"Node not found: {node_id}")

        with lock:
            if active_openvpn_running():
                previous_node_id = active_openvpn_node_id
        
        ui_cfg = load_ui_config()
        validate_node_allowed_by_routing(node, ui_cfg)
        ui_cfg["connection_enabled"] = True
        auth_file = DATA_DIR / "ui_auth.json"
        with lock:
            DATA_DIR.mkdir(exist_ok=True, parents=True)
            write_json(auth_file, ui_cfg)

        set_state(active_node_latency="写入配置", last_check_message="正在写入 OpenVPN 节点配置文件...")
        config_path = Path(node["config_file"])
        try:
            CONFIG_DIR.mkdir(exist_ok=True, parents=True)
            config_path.write_text(node.get("config_text") or "", encoding="utf-8")
        except Exception as e:
            raise RuntimeError(f"Failed to write configuration: {e}")

        probed_at = float(node.get("probed_at", 0) or 0)
        should_preflight = (
            SWITCH_PREFLIGHT_MAX_AGE_SECONDS > 0
            and bool(previous_node_id)
            and previous_node_id != node_id
            and time.time() - probed_at > SWITCH_PREFLIGHT_MAX_AGE_SECONDS
        )
        if should_preflight:
            set_state(active_node_latency="切换预检", last_check_message="正在保持当前连接并预检目标节点...")
            test_index = None
            try:
                with probe_budget.acquire(priority=True):
                    test_index = get_free_test_index()
                    preflight_ok, preflight_message, _ = run_openvpn_until_ready(
                        str(config_path),
                        keep_alive=False,
                        route_nopull=True,
                        timeout=12,
                        dev=f"tun{test_index}",
                        cancel_event=cancel_event,
                        track_pending=True,
                    )
            finally:
                if test_index is not None:
                    release_test_index(test_index)
            if not connection_attempt_is_current(token, cancel_event):
                raise ConnectionCancelled("连接操作已取消")
            if not preflight_ok:
                with lock:
                    current_nodes = read_nodes()
                    failed_node = next((item for item in current_nodes if item.get("id") == node_id), None)
                    if failed_node:
                        failed_node["probe_status"] = "unavailable"
                        failed_node["probe_message"] = preflight_message
                        failed_node["probed_at"] = time.time()
                        write_json(NODES_FILE, sort_all_nodes(current_nodes))
                raise RuntimeError(f"目标节点预检失败，已保留当前连接: {preflight_message}")

        if not connection_attempt_is_current(token, cancel_event):
            raise ConnectionCancelled("连接操作已取消")
        set_state(active_node_latency="清理连接", last_check_message="目标节点可用，正在关闭旧的 VPN 连接及网卡...")
        stop_active_openvpn()
        stopped_existing = True

        set_state(active_node_latency="启动核心", last_check_message="正在启动 OpenVPN Core 核心服务并建立连接...")
        ok, message, process = run_openvpn_until_ready(
            str(config_path),
            keep_alive=True,
            route_nopull=True,
            cancel_event=cancel_event,
            track_pending=True,
        )
        if not connection_attempt_is_current(token, cancel_event):
            stop_process(process)
            raise ConnectionCancelled("连接操作已取消")
        if not ok or process is None:
            try:
                if config_path.exists():
                    config_path.unlink()
            except Exception:
                pass
            node["probe_status"] = "unavailable"
            node["probe_message"] = message
            for item in nodes:
                item["active"] = False
            write_json(NODES_FILE, sort_all_nodes(nodes))
            log_to_json("ERROR", "VPN", f"连接节点 {node_id} 失败: {message}")
            print(f"[连接核心失败] 无法与 VPN 节点 {node_id} 建立隧道连接！详情: {message}", flush=True)
            raise RuntimeError(message)
            
        with lock:
            if not connection_attempt_is_current(token, cancel_event):
                stop_process(process)
                raise ConnectionCancelled("连接操作已取消")
            active_openvpn_process = process
            active_openvpn_node_id = node_id
        set_state(tunnel_ready=True, proxy_ready=False)
        
        set_state(active_node_latency="配置路由", last_check_message="正在配置策略路由规则与流量转发...")
        routing_ready = setup_policy_routing("tun0")
        if not connection_attempt_is_current(token, cancel_event):
            raise ConnectionCancelled("连接操作已取消")
        
        last_active_ping_time = time.time()
        last_active_latency = 0
        
        set_state(active_node_latency="测试延迟", last_check_message="正在直连测试代理出口延迟与可用性...")
        try:
            ip = node.get("ip") or node.get("remote_host")
            port = parse_int(node.get("remote_port"))
            fallback = parse_int(node.get("ping"))
            latency = vpn_utils.ping_latency_ms(ip, port, fallback)
            if latency > 0:
                last_active_latency = latency
        except Exception:
            pass
        
        set_state(last_check_message="正在测试本地代理出站联通性与出口 IP...")
        res = check_proxy_health()
        if not connection_attempt_is_current(token, cancel_event):
            raise ConnectionCancelled("连接操作已取消")
        if not res["ok"]:
            route_note = "；策略路由配置失败" if not routing_ready else ""
            raise RuntimeError(f"VPN 隧道已建立但代理出口不可用{route_note}: {res.get('error', '未知错误')}")

        latest_ui_cfg = load_ui_config()
        validate_node_allowed_by_routing(node, latest_ui_cfg)
        latest_ui_cfg["connection_enabled"] = True
        if latest_ui_cfg.get("routing_mode") == "fixed_ip":
            latest_ui_cfg["fixed_node_id"] = node_id

        latency_str = f"{last_active_latency} ms" if last_active_latency > 0 else "检测超时"
        with lock:
            if not connection_attempt_is_current(token, cancel_event):
                raise ConnectionCancelled("连接操作已取消")
            current_nodes = read_nodes()
            for item in current_nodes:
                item["active"] = item.get("id") == node_id
                if item["active"]:
                    item["probe_status"] = "available"
                    item["probed_at"] = time.time()
                    _ph = f"[{LOCAL_PROXY_HOST}]" if ":" in LOCAL_PROXY_HOST else LOCAL_PROXY_HOST
                    item["probe_message"] = f"Active node. HTTP proxy: http://{_ph}:{LOCAL_PROXY_PORT}"
            write_json(NODES_FILE, sort_all_nodes(current_nodes))
            write_json(auth_file, latest_ui_cfg)
            consecutive_proxy_failures = 0
            last_proxy_failure_node_id = node_id
            set_state(
                active_openvpn_node_id=node_id,
                is_connecting=False,
                pending_node_id="",
                last_check_message=f"Connected {node_id}",
                active_node_latency=latency_str,
                proxy_ok=True,
                tunnel_ready=True,
                proxy_ready=True,
                proxy_ip=res["ip"],
                proxy_latency_ms=res["latency_ms"],
                proxy_error="",
            )
        log_to_json("INFO", "VPN", f"节点 {node_id} 连接成功，出口网卡 tun0 已启用")
        cancel_background_refill()
        return f"Connected {node_id}"
    except ConnectionCancelled:
        if stopped_existing:
            stop_active_openvpn()
        raise
    except Exception as exc:
        if stopped_existing or (active_openvpn_node_id == node_id and not active_openvpn_running()):
            with lock:
                current_nodes = read_nodes()
                failed_node = next((item for item in current_nodes if item.get("id") == node_id), None)
                if failed_node:
                    failed_node["probe_status"] = "unavailable"
                    failed_node["probe_message"] = str(exc)
                    failed_node["probed_at"] = time.time()
                    write_json(NODES_FILE, sort_all_nodes(current_nodes))
            clear_active_connection_state(f"连接失败: {exc}")
        else:
            set_state(is_connecting=False, pending_node_id="", last_check_message=f"连接失败: {exc}")
        raise
    finally:
        finish_connection_attempt(token, cancel_event)
        set_state(pending_node_id="")

def maintain_valid_nodes(force: bool = False) -> str:
    global active_openvpn_process, active_openvpn_node_id, is_connecting
    ensure_dirs()
    if not maintenance_lock.acquire(blocking=False):
        msg = "节点维护任务正在运行，请稍后再试"
        set_state(last_check_message=msg)
        return msg
    with lock:
        if is_connecting:
            maintenance_lock.release()
            msg = "当前已有连接或节点测试任务正在运行，请稍后再试"
            set_state(last_check_message=msg)
            return msg
        is_connecting = True
    try:
        # A forced refresh must not tear down a healthy tunnel. It only forces
        # the node-pool maintenance path below.
        if not active_openvpn_running():
            ui_cfg = load_ui_config()
            routing_mode = ui_cfg.get("routing_mode", "auto")
            connection_enabled = ui_cfg.get("connection_enabled", True)
            if connection_enabled:
                if routing_mode == "fixed_ip":
                    reconnect_fixed_node_if_needed(ui_cfg)
                else:
                    has_active_id = False
                    with lock:
                        if active_openvpn_node_id:
                            has_active_id = True
                            stop_active_openvpn()
                    if has_active_id:
                        print("[维护线程] 检测到当前 OpenVPN 进程已意外退出，准备自动切换节点", flush=True)
                        is_connecting = False
                        auto_switch_node()
                        is_connecting = True

        try:
            set_state(is_connecting=True, last_check_message="正在拉取最新的免费 VPN 节点列表...")
            candidates = fetch_candidates()
        except Exception as exc:
            vpn_utils.check_and_fix_dns()
            diag_msg = str(exc)
            if not any(token in diag_msg for token in ["[ERR_", "错误代码"]):
                err_code, raw_diag = vpn_utils.diagnose_api_failure(API_URL)
                diag_msg = f"[错误代码 {err_code}] 获取节点失败: {exc} | 诊断结果: {raw_diag}"
            set_state(last_fetch_at=time.time(), last_fetch_status="error", last_fetch_message=diag_msg)
            candidates = []

        if not candidates:
            return "没有拉取到新节点"

        with lock:
            current_nodes = read_nodes()
            current_by_id = {
                str(n.get("id")): n
                for n in current_nodes
                if n.get("id")
            }
            active_node = None
            if active_openvpn_node_id:
                active_node = next((n for n in current_nodes if n.get("id") == active_openvpn_node_id), None)
                
            merged: list[dict[str, Any]] = []
            seen_ids: set[str] = set()
            
            if active_node:
                merged.append(active_node)
                seen_ids.add(active_node["id"])
                
            for cand in candidates:
                if cand["id"] not in seen_ids:
                    previous = current_by_id.get(str(cand["id"]))
                    if previous:
                        for key in [
                            "probe_status",
                            "probe_message",
                            "latency_ms",
                            "probed_at",
                            "owner",
                            "asn",
                            "as_name",
                            "location",
                            "ip_type",
                            "quality",
                            "is_proxy",
                            "is_hosting",
                            "is_mobile",
                            "ip_type_reason",
                        ]:
                            if previous.get(key) not in (None, ""):
                                cand[key] = previous.get(key)
                    merged.append(cand)
                    seen_ids.add(cand["id"])
                    
            if len(merged) > 1000:
                merged = merged[:1000]
                
            for n in merged:
                config_path = Path(n["config_file"])
                if not config_path.exists():
                    try:
                        config_path.write_text(n["config_text"], encoding="utf-8")
                    except Exception:
                        pass
                        
            write_json(NODES_FILE, merged)
            ip_enrichment_wakeup.set()

        initial_tested_ids: set[str] = set()
        fast_results: list[dict[str, Any]] = []
        systemic_probe_failure = ""
        ui_cfg = load_ui_config()
        should_fast_connect = (
            ui_cfg.get("connection_enabled", True)
            and ui_cfg.get("routing_mode", "auto") != "fixed_ip"
            and not active_openvpn_running()
        )
        if should_fast_connect:
            with lock:
                current_nodes = read_nodes()
                fast_candidates = [
                    n for n in current_nodes
                    if not n.get("active") and n.get("probe_status") != "unavailable"
                ]
                fast_candidates = apply_routing_filters(fast_candidates, ui_cfg, include_unknown_ip_type=True)
                fast_candidates.sort(key=probe_priority_key)
                fast_test_ids = [
                    n["id"] for n in fast_candidates
                    if n.get("id")
                ][:INITIAL_CONNECT_TEST_LIMIT]

            if fast_test_ids:
                msg = f"首次快速连接模式：优先测试 {len(fast_test_ids)} 个高优先级节点，发现可用节点后立即连接"
                print(f"[快速首连] {msg}", flush=True)
                log_to_json("INFO", "Main", msg)
                set_state(is_connecting=True, last_check_message=msg)
                fast_results = test_multiple_nodes(fast_test_ids, target_available=TARGET_VALID_NODES)
                systemic_probe_failure = next(
                    (
                        str(result.get("probe_message") or "")
                        for result in fast_results
                        if is_systemic_probe_failure(result.get("probe_message"))
                    ),
                    "",
                )
                initial_tested_ids = {
                    str(result.get("id") or "")
                    for result in fast_results
                    if result.get("id")
                }

                with lock:
                    fast_nodes = read_nodes()
                    available_candidates = [
                        n for n in fast_nodes
                        if n.get("probe_status") == "available" and not n.get("active")
                    ]
                    available_candidates = apply_routing_filters(available_candidates, ui_cfg)

                if available_candidates:
                    is_connecting = False
                    set_state(is_connecting=False, last_check_message="快速首连已找到可用节点，正在建立连接...")
                    auto_switch_node()
                    if active_openvpn_running():
                        valid_nodes_count = len([n for n in read_nodes() if n.get("probe_status") == "available"])
                        message = f"Fetched {len(candidates)} nodes. Fast-tested {len(fast_results)} nodes and connected."
                        set_state(
                            last_check_at=time.time(),
                            last_check_message=message,
                            active_openvpn_node_id=active_openvpn_node_id,
                            valid_nodes=valid_nodes_count,
                        )
                        return message
                    is_connecting = True

        tested_results: list[dict[str, Any]] = []
        if systemic_probe_failure:
            msg = f"已跳过本轮剩余节点检测，系统级故障需要先处理: {systemic_probe_failure}"
            print(f"[周期检测] {msg}", flush=True)
            log_to_json("ERROR", "VPN", msg)
            set_state(last_check_message=msg)
        else:
            # Test remaining non-active nodes from the list
            with lock:
                current_nodes = read_nodes()
                to_test = [
                    n for n in current_nodes
                    if not n.get("active") and n.get("id") not in initial_tested_ids
                ]
                to_test = apply_routing_filters(to_test, ui_cfg, include_unknown_ip_type=True)
                to_test.sort(key=probe_priority_key)
                to_test_ids = [n["id"] for n in to_test]

            msg = f"开始对列表中所有候选节点进行周期连通性与延迟测试，待检测节点共 {len(to_test_ids)} 个"
            print(f"[周期检测] {msg}", flush=True)
            log_to_json("INFO", "Main", msg)

            set_state(is_connecting=True, last_check_message="正在并发检测所有节点可用性...")
            tested_results = test_multiple_nodes(to_test_ids, target_available=TARGET_VALID_NODES)
        is_connecting = False
        
        with lock:
            merged = read_nodes()
            
            # Identify available, unavailable, and active nodes
            available_nodes = [n["id"] for n in merged if n.get("probe_status") == "available"]
            unavailable_nodes = [n["id"] for n in merged if n.get("probe_status") == "unavailable"]
            active_node = next((n["id"] for n in merged if n.get("active")), "无")
            
            status_report = (
                f"周期节点检测完成。实时同步状态: 获取到候选节点共 {len(merged)} 个。 "
                f"其中【可用节点】{len(available_nodes)} 个: {available_nodes[:15]}...; "
                f"【不可用节点】{len(unavailable_nodes)} 个; "
                f"当前【正在正常运行的活动连接节点】为: {active_node}。"
            )
            print(f"[周期检测] {status_report}", flush=True)
            log_to_json("INFO", "Main", status_report)
            
            if active_node != "无" and not active_openvpn_running():
                warn_msg = f"[诊断警告] 活动节点 {active_node} 被标记为活动状态，但 OpenVPN 进程实际并未正常运行！"
                print(warn_msg, flush=True)
                log_to_json("WARNING", "Main", warn_msg)
            
            if not active_openvpn_running():
                ui_cfg = load_ui_config()
                connection_enabled = ui_cfg.get("connection_enabled", True)
                if connection_enabled:
                    routing_mode = ui_cfg.get("routing_mode", "auto")
                    
                    if routing_mode != "fixed_ip":
                        available_candidates = [n for n in merged if n.get("probe_status") == "available"]
                        available_candidates = apply_routing_filters(available_candidates, ui_cfg)
                        
                        if available_candidates:
                            auto_switch_node()

        # Background purity sweep: warm up scores for available nodes so
        # the panel shows them and purity-first failover never has to
        # wait on switch-time checks. Never let it break the cycle.
        try:
            auto_check_purity(merged)
        except Exception as exc:
            print(f"[纯净度] 后台自动检测异常，已跳过: {exc}", flush=True)

        valid_nodes_count = len([n for n in merged if n.get("probe_status") == "available"])
        total_tested = len(fast_results) + len(tested_results)
        message = f"Fetched {len(candidates)} nodes. Tested {total_tested} prioritized non-active nodes."
        set_state(
            last_check_at=time.time(),
            last_check_message=message,
            active_openvpn_node_id=active_openvpn_node_id,
            valid_nodes=valid_nodes_count,
        )
        return message
    except Exception as e:
        raise e
    finally:
        is_connecting = False
        maintenance_lock.release()


def collector_loop() -> None:
    global last_collector_heartbeat
    while True:
        last_collector_heartbeat = time.time()
        success = False
        try:
            print("[守护线程] 开始执行节点拉取与可用性检测周期任务...", flush=True)
            log_to_json("INFO", "Main", "开始执行节点拉取与可用性检测周期任务...")
            res = maintain_valid_nodes(force=False)
            if "没有拉取到新节点" not in res:
                success = True
            log_to_json("INFO", "Main", f"周期同步与检测任务完成，结果: {res}")
        except Exception as exc:
            err_msg = f"周期节点同步任务执行异常: {exc}"
            print(f"[错误] {err_msg}", flush=True)
            log_to_json("ERROR", "Main", err_msg)
            set_state(last_check_at=time.time(), last_check_message=f"check error: {exc}")
            
        if not active_openvpn_running() and not success:
            sleep_time = 30
        else:
            sleep_time = CHECK_INTERVAL_SECONDS
            
        time.sleep(sleep_time)

LOGIN_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>筋斗云 JindouYun - 安全登录</title>
  <style>
    :root {
      --bg-dark: #090d16;
      --bg-surface: rgba(15, 23, 42, 0.96);
      --border-color: rgba(255, 255, 255, 0.08);
      --text-primary: #f8fafc;
      --text-secondary: #94a3b8;
      --primary: #6366f1;
      --primary-gradient: linear-gradient(135deg, #6366f1 0%, #4f46e5 100%);
      --primary-hover: linear-gradient(135deg, #4f46e5 0%, #3730a3 100%);
      --success: #10b981;
      --danger: #f43f5e;
    }

    body {
      margin: 0;
      padding: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
      background-color: var(--bg-dark);
      background-image: 
        radial-gradient(at 0% 0%, rgba(99, 102, 241, 0.15) 0px, transparent 50%),
        radial-gradient(at 100% 0%, rgba(16, 185, 129, 0.08) 0px, transparent 50%);
      height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      overflow: hidden;
    }

    .login-container {
      width: 100%;
      max-width: 400px;
      padding: 24px;
      box-sizing: border-box;
    }

    .login-card {
      background: var(--bg-surface);
      border: 1px solid var(--border-color);
      border-radius: 20px;
      padding: 40px 32px;
      box-shadow: 0 20px 40px rgba(0, 0, 0, 0.3);
      text-align: center;
      transition: all 0.3s cubic-bezier(0.4, 0, 0.2, 1);
    }

    .brand-logo {
      width: 64px;
      height: 64px;
      background: rgba(99, 102, 241, 0.1);
      border: 1px solid rgba(99, 102, 241, 0.25);
      border-radius: 16px;
      display: flex;
      align-items: center;
      justify-content: center;
      margin: 0 auto 24px auto;
      color: var(--primary);
      position: relative;
    }

    .brand-logo::after {
      content: '';
      position: absolute;
      width: 100%;
      height: 100%;
      border-radius: 16px;
      border: 1px solid var(--success);
      opacity: 0.5;
      animation: ripple 2s infinite ease-out;
    }

    @keyframes ripple {
      0% { transform: scale(1); opacity: 0.5; }
      100% { transform: scale(1.3); opacity: 0; }
    }

    .login-title {
      font-size: 24px;
      font-weight: 700;
      color: var(--text-primary);
      margin: 0 0 8px 0;
      letter-spacing: 0.5px;
    }

    .login-subtitle {
      font-size: 14px;
      color: var(--text-secondary);
      margin: 0 0 32px 0;
    }

    .form-group {
      margin-bottom: 20px;
      text-align: left;
    }

    .form-label {
      display: block;
      font-size: 13px;
      font-weight: 500;
      color: var(--text-secondary);
      margin-bottom: 8px;
      margin-left: 4px;
    }

    .input-wrapper {
      position: relative;
    }

    .input-field {
      width: 100%;
      height: 48px;
      background: rgba(255, 255, 255, 0.03);
      border: 1px solid var(--border-color);
      border-radius: 10px;
      padding: 0 16px;
      box-sizing: border-box;
      color: var(--text-primary);
      font-family: inherit;
      font-size: 15px;
      outline: none;
      transition: all 0.2s ease;
    }

    .input-field:focus {
      border-color: var(--primary);
      box-shadow: 0 0 0 3px rgba(99, 102, 241, 0.2);
      background: rgba(15, 23, 42, 0.6);
    }

    .error-message {
      color: var(--danger);
      font-size: 13px;
      margin-top: 8px;
      min-height: 18px;
      text-align: left;
      margin-left: 4px;
      display: none;
    }

    .login-btn {
      width: 100%;
      height: 48px;
      background: var(--primary-gradient);
      border: none;
      border-radius: 10px;
      color: white;
      font-family: inherit;
      font-size: 15px;
      font-weight: 600;
      cursor: pointer;
      transition: all 0.2s ease;
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 8px;
      box-shadow: 0 4px 12px rgba(99, 102, 241, 0.25);
    }

    .login-btn:hover {
      background: var(--primary-hover);
      transform: translateY(-1px);
      box-shadow: 0 6px 16px rgba(99, 102, 241, 0.35);
    }

    .login-btn:active {
      transform: translateY(1px);
    }

    .login-btn:disabled {
      opacity: 0.6;
      cursor: not-allowed;
      transform: none !important;
    }

    @media (prefers-reduced-motion: reduce) {
      *, *::before, *::after {
        animation-duration: 0.01ms !important;
        animation-iteration-count: 1 !important;
        transition-duration: 0.01ms !important;
      }
    }
  </style>
</head>
<body>
  <div class="login-container">
    <div class="login-card">
      <div class="brand-logo">
        <svg xmlns="http://www.w3.org/2000/svg" width="28" height="28" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2">
          <path stroke-linecap="round" stroke-linejoin="round" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
        </svg>
      </div>
      <h2 class="login-title">筋斗云 JindouYun</h2>
      <p class="login-subtitle">请输入您的管理账号和安全密码以继续</p>
      
      <form id="login_form" onsubmit="handleLogin(event)">
        <div class="form-group">
          <label class="form-label" for="username">管理账号</label>
          <div class="input-wrapper">
            <input type="text" id="username" name="username" class="input-field" placeholder="请输入管理账号" required autocomplete="username">
          </div>
        </div>
        <div class="form-group" style="margin-top: 16px;">
          <label class="form-label" for="password">安全密码</label>
          <div class="input-wrapper">
            <input type="password" id="password" name="password" class="input-field" placeholder="请输入安全密码" required autocomplete="current-password">
          </div>
          <div id="error_text" class="error-message"></div>
        </div>
        
        <button type="submit" id="submit_btn" class="login-btn">
          <span>登录</span>
        </button>
      </form>
    </div>
  </div>

  <script>
    function fetchWithTimeout(resource, options = {}, timeoutMs = 20000) {
      if (typeof AbortController === "undefined") return fetch(resource, options);
      const controller = new AbortController();
      const timeoutId = window.setTimeout(() => controller.abort(), timeoutMs);
      return fetch(resource, Object.assign({}, options, { signal: controller.signal }))
        .then(
          response => { window.clearTimeout(timeoutId); return response; },
          error => { window.clearTimeout(timeoutId); throw error; }
        );
    }

    async function handleLogin(e) {
      e.preventDefault();
      const uname = document.getElementById("username").value.trim();
      const pwd = document.getElementById("password").value;
      const errorText = document.getElementById("error_text");
      const submitBtn = document.getElementById("submit_btn");
      
      errorText.style.display = "none";
      submitBtn.disabled = true;
      submitBtn.querySelector("span").textContent = "正在验证...";
      
      try {
        const response = await fetchWithTimeout("./api/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username: uname, password: pwd })
        }, 20000);
        
        const data = await response.json();
        if (response.ok && data.ok) {
          window.location.reload();
        } else {
          errorText.textContent = data.error || "账号或密码不正确，请重新输入";
          errorText.style.display = "block";
          submitBtn.disabled = false;
          submitBtn.querySelector("span").textContent = "登录";
        }
      } catch (err) {
        errorText.textContent = err && err.name === "AbortError"
          ? "登录请求超时，请检查网络后重试"
          : "连接服务器失败，请稍后重试";
        errorText.style.display = "block";
        submitBtn.disabled = false;
        submitBtn.querySelector("span").textContent = "登录";
      }
    }
  </script>
</body>
</html>
"""

INDEX_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>筋斗云 JindouYun V2</title>
<style>
:root{
  --bg:#0b0e17; --bg2:#101527; --card:#151b31; --card2:#1a2140;
  --line:#26305a; --text:#eef1ff; --muted:#97a3c7; --gold:#f5b942; --gold2:#ff8a3d;
  --green:#34d399; --amber:#fbbf24; --red:#fb7185; --cyan:#38bdf8; --violet:#a78bfa;
  --radius:18px;
}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:"PingFang SC","Microsoft YaHei",system-ui,sans-serif;background:
  radial-gradient(900px 500px at 85% -10%,rgba(245,185,66,.14),transparent 60%),
  radial-gradient(800px 600px at -10% 110%,rgba(56,189,248,.10),transparent 60%),var(--bg);
  color:var(--text);min-height:100vh}
a{color:var(--gold)}
.app{display:flex;min-height:100vh}
.side{width:228px;flex:0 0 228px;padding:26px 18px;border-right:1px solid var(--line);
  background:linear-gradient(180deg,rgba(21,27,49,.85),rgba(11,14,23,.6));position:sticky;top:0;height:100vh}
.logo{display:flex;align-items:center;gap:12px;margin-bottom:6px}
.logo .cloud{width:44px;height:44px;border-radius:14px;display:grid;place-items:center;font-size:24px;
  background:linear-gradient(135deg,var(--gold),var(--gold2));box-shadow:0 8px 24px rgba(245,185,66,.35)}
.logo h1{font-size:21px;letter-spacing:2px}
.logo small{display:block;color:var(--muted);letter-spacing:3px;font-size:10px;margin-top:2px}
.ver{display:inline-block;margin:10px 0 22px;padding:3px 10px;border-radius:99px;font-size:11px;
  color:#1a1206;background:linear-gradient(90deg,var(--gold),var(--gold2));font-weight:700}
.nav{display:flex;flex-direction:column;gap:6px}
.nav button,.nav a{display:flex;align-items:center;gap:11px;padding:12px 14px;border:0;border-radius:12px;
  background:transparent;color:var(--muted);font-size:15px;cursor:pointer;text-align:left;transition:.18s;text-decoration:none}
.nav button:hover,.nav a:hover{color:var(--text);background:rgba(255,255,255,.05)}
.nav button.on{color:#fff;background:linear-gradient(90deg,rgba(245,185,66,.22),rgba(255,138,61,.10));
  box-shadow:inset 0 0 0 1px rgba(245,185,66,.45)}
.side .foot{position:absolute;bottom:22px;left:18px;right:18px;color:var(--muted);font-size:12px;line-height:1.7}
.dot{width:8px;height:8px;border-radius:50%;background:var(--green);display:inline-block;box-shadow:0 0 10px var(--green)}
.dot.bad{background:var(--red);box-shadow:0 0 10px var(--red)}
.main{flex:1;padding:30px 34px 60px;max-width:1280px;margin:0 auto;width:100%;min-width:0}
.top{display:flex;flex-wrap:wrap;align-items:flex-end;gap:14px;margin-bottom:22px}
.top h2{font-size:28px;letter-spacing:1px}
.top p{color:var(--muted);margin-top:6px;font-size:14px}
.top .sp{flex:1}
.btn{border:0;cursor:pointer;border-radius:12px;padding:11px 18px;font-size:14px;font-weight:600;transition:.18s;color:var(--text)}
.btn.gold{background:linear-gradient(90deg,var(--gold),var(--gold2));color:#1a1206;box-shadow:0 8px 22px rgba(245,185,66,.3)}
.btn.gold:hover{transform:translateY(-1px)}
.btn.ghost{background:rgba(255,255,255,.05);box-shadow:inset 0 0 0 1px var(--line)}
.btn.ghost:hover{background:rgba(255,255,255,.1)}
.btn.danger{background:rgba(251,113,133,.14);color:var(--red);box-shadow:inset 0 0 0 1px rgba(251,113,133,.45)}
.btn.sm{padding:8px 13px;font-size:13px;border-radius:10px}
.btn:disabled{opacity:.45;cursor:not-allowed;transform:none}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin-bottom:22px}
.stat{background:linear-gradient(160deg,var(--card2),var(--card));border:1px solid var(--line);
  border-radius:var(--radius);padding:18px 20px}
.stat .k{color:var(--muted);font-size:13px}
.stat .v{font-size:30px;font-weight:800;margin-top:6px}
.stat .v small{font-size:14px;color:var(--muted);font-weight:500}
.stat .d{font-size:12px;margin-top:5px;color:var(--muted);line-height:1.5}
.loadbar{display:flex;flex-wrap:wrap;gap:10px 28px;align-items:center;
  background:linear-gradient(160deg,var(--card2),var(--card));border:1px solid var(--line);
  border-radius:var(--radius);padding:14px 20px;margin-bottom:22px}
.loadbar .lt{font-weight:700;color:var(--gold);font-size:13.5px;flex:0 0 auto}
.loadbar .li{font-size:13px;color:var(--muted);line-height:1.5;min-width:0}
.loadbar .li b{color:var(--text);font-size:15px;font-weight:700}
.loadbar .bar{display:inline-block;vertical-align:middle;width:72px;height:6px;border-radius:99px;
  background:rgba(255,255,255,.12);margin-left:8px;overflow:hidden}
.loadbar .bar i{display:block;height:100%;border-radius:99px;
  background:linear-gradient(90deg,var(--gold),var(--gold2))}
.loadbar .bar i.hot{background:linear-gradient(90deg,#fb7185,#f43f5e)}
.grid{display:grid;grid-template-columns:repeat(2,1fr);gap:18px}
.exit{background:linear-gradient(160deg,var(--card2),var(--card));border:1px solid var(--line);
  border-radius:22px;padding:22px;position:relative;overflow:hidden;transition:.2s}
.exit:hover{border-color:rgba(245,185,66,.55)}
.exit::before{content:"";position:absolute;inset:0 0 auto 0;height:3px;
  background:linear-gradient(90deg,var(--gold),transparent 70%)}
.exit .head{display:flex;align-items:center;gap:12px}
.flag{font-size:15px;font-weight:800;letter-spacing:1px;padding:9px 11px;border-radius:12px;flex:0 0 auto;
  background:linear-gradient(135deg,rgba(245,185,66,.28),rgba(255,138,61,.16));border:1px solid rgba(245,185,66,.5);color:#ffd98a}
.exit .name{font-size:18px;font-weight:700}
.exit .sub{color:var(--muted);font-size:12.5px;margin-top:2px;line-height:1.55}
.badge{margin-left:auto;padding:4px 11px;border-radius:99px;font-size:12px;font-weight:700;flex:0 0 auto}
.badge.ok{color:#06281c;background:var(--green)}
.badge.warn{color:#2b1d02;background:var(--amber)}
.badge.err{color:#3d0a14;background:var(--red)}
.badge.off{color:var(--muted);background:rgba(255,255,255,.1)}
.ip{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:23px;font-weight:700;margin:16px 0 4px;letter-spacing:.5px;word-break:break-all}
.isp{color:var(--muted);font-size:13px;line-height:1.6;word-break:break-all}
.fail{color:var(--red);font-size:13px;line-height:1.6;margin-top:6px;word-break:break-all}
.pnote{color:var(--amber);font-size:12.5px;line-height:1.6;margin-top:4px;word-break:break-all}
.meters{display:grid;grid-template-columns:1fr 1fr 1fr;gap:12px;margin:18px 0}
.meter{background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.06);border-radius:14px;padding:12px}
.meter .k{color:var(--muted);font-size:12px;display:flex;justify-content:space-between;gap:6px}
.meter .v{font-size:21px;font-weight:800;margin-top:4px}
.bar{height:6px;border-radius:99px;background:rgba(255,255,255,.1);margin-top:9px;overflow:hidden}
.bar i{display:block;height:100%;border-radius:99px}
.risk{font-size:12px;font-weight:700;padding:2px 8px;border-radius:99px;white-space:nowrap}
.risk.low{color:var(--green);background:rgba(52,211,153,.14)}
.risk.mid{color:var(--amber);background:rgba(251,191,36,.14)}
.risk.high{color:var(--red);background:rgba(251,113,133,.14)}
.risk.unknown{color:var(--muted);background:rgba(255,255,255,.08)}
.actions{display:flex;gap:9px;margin-top:16px;flex-wrap:wrap}
.proxy{margin-top:14px;display:flex;align-items:center;gap:10px;background:rgba(0,0,0,.28);
  border:1px dashed var(--line);border-radius:12px;padding:10px 13px;
  font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px;color:#cdd7ff;word-break:break-all}
.proxy span{flex:1;min-width:0}
.proxy button{flex:0 0 auto}
.modeRow{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-top:14px}
.modeRow label{color:var(--muted);font-size:13px;display:flex;align-items:center;gap:7px}
.panel{background:linear-gradient(160deg,var(--card2),var(--card));border:1px solid var(--line);
  border-radius:22px;padding:22px;margin-top:22px}
.panel h3{font-size:18px;margin-bottom:4px}
.panel .hint{color:var(--muted);font-size:13px;margin-bottom:16px;line-height:1.7}
.filters{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:16px}
select,input[type=search],input[type=text],input[type=password],input[type=number]{
  background:rgba(255,255,255,.05);border:1px solid var(--line);color:var(--text);
  border-radius:11px;padding:10px 13px;font-size:14px;outline:none;max-width:100%}
select option{background:#151b31;color:var(--text)}
select:focus,input:focus{border-color:var(--gold)}
table{width:100%;border-collapse:collapse;font-size:14px}
th{color:var(--muted);font-weight:600;text-align:left;padding:10px;border-bottom:1px solid var(--line);font-size:12.5px;white-space:nowrap}
td{padding:12px 10px;border-bottom:1px solid rgba(255,255,255,.05);vertical-align:middle}
tr:hover td{background:rgba(255,255,255,.025)}
.mono{font-family:ui-monospace,Menlo,Consolas,monospace}
.pill{padding:3px 9px;border-radius:99px;font-size:12px;font-weight:700;white-space:nowrap}
.pill.home{color:var(--cyan);background:rgba(56,189,248,.14)}
.pill.dc{color:var(--violet);background:rgba(167,139,250,.15)}
.pill.unk{color:var(--muted);background:rgba(255,255,255,.08)}
.pill.alive{color:var(--green);background:rgba(52,211,153,.14)}
.pill.dead{color:var(--red);background:rgba(251,113,133,.14)}
.pill.wait{color:var(--amber);background:rgba(251,191,36,.14)}
.score{font-weight:800}
.score.g{color:var(--green)} .score.a{color:var(--amber)} .score.r{color:var(--red)} .score.u{color:var(--muted)}
.star{background:none;border:0;cursor:pointer;font-size:18px;color:var(--muted);padding:4px 6px;line-height:1}
.star.on{color:var(--gold)}
.star:disabled{opacity:.4;cursor:not-allowed}
.two{display:grid;grid-template-columns:1fr 1fr;gap:18px;margin-top:22px}
.kv{display:flex;justify-content:space-between;align-items:center;gap:14px;padding:11px 0;
  border-bottom:1px solid rgba(255,255,255,.06);font-size:14px}
.kv>span:first-child{color:var(--muted);flex:0 0 auto}
.kv>span:last-child{text-align:right;word-break:break-all}
.form{display:flex;flex-direction:column;gap:12px}
.form label{color:var(--muted);font-size:13px;display:flex;flex-direction:column;gap:6px}
.form .row2{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.mask{position:fixed;inset:0;background:rgba(4,6,12,.72);display:none;place-items:center;z-index:50;padding:18px}
.mask.show{display:grid}
.modal{width:min(520px,100%);max-height:92vh;overflow-y:auto;background:linear-gradient(165deg,#1c2450,#121830);
  border:1px solid var(--line);border-radius:22px;padding:26px;box-shadow:0 30px 80px rgba(0,0,0,.55)}
.modal h3{font-size:20px;margin-bottom:6px}
.modal p{color:var(--muted);font-size:14px;line-height:1.7;margin-bottom:18px}
.countries{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-bottom:18px}
.countries button{padding:14px 6px;border-radius:14px;border:1px solid var(--line);cursor:pointer;
  background:rgba(255,255,255,.04);color:var(--text);font-size:15px;transition:.15s}
.countries button:hover{border-color:var(--gold)}
.countries button.sel{background:linear-gradient(135deg,rgba(245,185,66,.3),rgba(255,138,61,.18));border-color:var(--gold);font-weight:700}
.countries small{display:block;color:var(--muted);font-size:11px;margin-top:4px}
.modal .row{display:flex;gap:10px;justify-content:flex-end;flex-wrap:wrap;margin-top:6px}
.pickItem{display:flex;align-items:center;gap:13px;padding:13px 15px;border-radius:14px;cursor:pointer;
  border:1px solid var(--line);background:rgba(255,255,255,.03)}
.pickItem.sel{border-color:var(--gold);background:rgba(245,185,66,.13)}
#toast{position:fixed;left:50%;bottom:34px;transform:translate(-50%,20px);opacity:0;pointer-events:none;
  background:#1c2450;border:1px solid rgba(245,185,66,.6);color:#fff;padding:13px 22px;border-radius:14px;
  font-size:14.5px;transition:.25s;z-index:80;box-shadow:0 18px 50px rgba(0,0,0,.5);max-width:min(92vw,640px);text-align:center;line-height:1.55}
#toast.show{opacity:1;transform:translate(-50%,0)}
.page{display:none}.page.on{display:block;animation:fade .3s}
@keyframes fade{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
.note{margin-top:30px;color:var(--muted);font-size:12.5px;text-align:center;line-height:1.9}
.logs{background:rgba(0,0,0,.35);border:1px solid var(--line);border-radius:14px;padding:16px;
  font-size:13px;line-height:1.95;color:#b9c6f2;overflow:auto;max-height:420px;white-space:pre-wrap;word-break:break-all}
.empty{color:var(--muted);text-align:center;padding:38px 16px;line-height:1.8}
.tabbar{display:none}
@media(max-width:900px){
  .side{display:none}
  .main{padding:20px 16px 96px}
  .stats{grid-template-columns:repeat(2,1fr)}
  .grid,.two{grid-template-columns:1fr}
  .meters{grid-template-columns:1fr 1fr 1fr;gap:8px}
  .meter .v{font-size:17px}
  table{font-size:13px} .hide-m{display:none}
  .countries{grid-template-columns:repeat(2,1fr)}
  .form .row2{grid-template-columns:1fr}
  .tabbar{display:flex;position:fixed;left:0;right:0;bottom:0;z-index:60;
    background:rgba(13,17,32,.96);border-top:1px solid var(--line);}
  .tabbar button{flex:1;background:none;border:0;color:var(--muted);font-size:13px;padding:11px 2px 13px;cursor:pointer}
  .tabbar button.on{color:var(--gold);font-weight:700}
  #toast{bottom:84px}
}
@media (prefers-reduced-motion: reduce){*{animation:none!important;transition:none!important}}
</style>
</head>
<body>
<div class="app">
  <aside class="side">
    <div class="logo"><div class="cloud">☁️</div>
      <div><h1>筋斗云</h1><small>JINDOUYUN</small></div>
    </div>
    <span class="ver" id="verBadge">V2 · 多出口版</span>
    <nav class="nav" id="nav">
      <button class="on" data-page="home">🏠 总览</button>
      <button data-page="pool">🌐 节点池</button>
      <button data-page="api">🤖 驱动 API</button>
      <button data-page="set">⚙️ 设置</button>
      <a href="https://t.me/bajiewankeji" target="_blank" rel="noopener">💬 反馈信息</a>
      <a href="https://www.youtube.com/@bajiegekeji" target="_blank" rel="noopener">▶️ 视频教程</a>
      <button id="btnNavCheckUpdate">🔄 更新检查</button>
      <a href="https://bandwagonhost.com/aff.php?aff=86437" target="_blank" rel="noopener">🚀 高速 VPS</a>
    </nav>
    <div class="foot"><span class="dot" id="engineDot"></span> <span id="engineText">正在连接引擎…</span><br>
      节点池自动刷新 · 掉线自动换节点<br><span id="sideMeta"></span></div>
  </aside>

  <main class="main">
    <!-- 总览 -->
    <section class="page on" id="page-home">
      <div class="top">
        <div><h2>出口总览</h2><p id="homeSub">每个出口各自钉一个节点，一号一 IP，互不干扰。</p></div>
        <div class="sp"></div>
        <label style="color:var(--muted);font-size:13.5px">出口数量
          <select id="exitCountSel" style="padding:9px 11px"></select></label>
        <button class="btn ghost" id="btnRefreshPool">↻ 刷新节点池</button>
        <button class="btn ghost" id="btnCheckAll">⟳ 全部检测</button>
        <button class="btn gold" id="btnCopyAll">⧉ 复制全部代理</button>
      </div>

      <div class="stats">
        <div class="stat"><div class="k">在线出口</div><div class="v" id="statOnline">–</div><div class="d" id="statOnlineD">加载中…</div></div>
        <div class="stat"><div class="k">平均纯净度</div><div class="v" id="statPurity">–</div><div class="d" id="statPurityD">加载中…</div></div>
        <div class="stat"><div class="k">节点池存活</div><div class="v" id="statPool">–</div><div class="d" id="statPoolD">加载中…</div></div>
        <div class="stat"><div class="k">探测状态</div><div class="v" id="statProbe">–</div><div class="d" id="statProbeD">加载中…</div></div>
      </div>

      <div class="loadbar" id="loadBar">
        <span class="lt">服务器负载</span>
        <span class="li" id="loadCpu">CPU 加载中…</span>
        <span class="li" id="loadMem">内存 加载中…</span>
        <span class="li" id="loadDisk">磁盘 加载中…</span>
        <span class="li" id="loadUp">运行时长 加载中…</span>
      </div>

      <div class="grid" id="exitGrid"><div class="empty">正在加载出口…</div></div>

      <div class="panel">
        <h3>为什么纯净度和共享要分开看？</h3>
        <p class="hint" style="margin:8px 0 0">
          纯净度看的是 IP 本身干不干净（欺诈分），共享风险看的是这个出口同时有多少人在用。
          公开志愿池里纯净度 98 的出口也可能很多人共用——注册养号怕的是共享，看视频怕的是不干净。
          筋斗云把两个指标分开标，你按用途选口，不再被一个分数忽悠。
          共享风险为按纯净度与代理标记推算的<b>估算</b>值，不是实测人数，仅供参考。</p>
      </div>
    </section>

    <!-- 节点池 -->
    <section class="page" id="page-pool">
      <div class="top">
        <div><h2>节点池</h2><p>看中哪个 IP，点行尾「切到出口」选口直接切换，开几个出口菜单就列几个。</p></div>
        <div class="sp"></div>
        <button class="btn ghost" id="btnPoolRefresh">↻ 刷新节点池</button>
        <button class="btn gold" id="btnFireEye">🔥 火眼金睛 · 批量验纯净度</button>
      </div>
      <div class="panel" style="margin-top:0">
        <div class="filters">
          <select id="fCountry"><option value="">全部国家</option></select>
          <select id="fType">
            <option value="">全部类型</option><option value="residential">住宅</option>
            <option value="datacenter">机房</option><option value="unknown">类型未知</option>
          </select>
          <select id="fStatus">
            <option value="">全部状态</option><option value="alive">可用</option>
            <option value="wait">待检测</option><option value="dead">失效</option>
            <option value="fav">我的收藏</option>
          </select>
          <select id="fSort">
            <option value="score">按纯净度排序</option><option value="lat">按延迟排序</option>
            <option value="live">按存活时长</option>
          </select>
          <input type="search" id="fQ" placeholder="搜索 IP / 运营商 / 节点 ID…">
        </div>
        <div style="overflow-x:auto"><table>
          <thead><tr><th>节点</th><th>类型</th><th>纯净度</th><th>共享风险（估算）</th><th>延迟</th>
            <th class="hide-m">存活</th><th class="hide-m">运营商</th><th>状态</th><th></th></tr></thead>
          <tbody id="nodeBody"><tr><td colspan="9" class="empty">正在加载节点池…</td></tr></tbody>
        </table></div>
        <div style="display:flex;gap:8px;align-items:center;margin-top:16px;flex-wrap:wrap">
          <button class="btn ghost sm" id="pgFirst">⏮ 首页</button>
          <button class="btn ghost sm" id="pgPrev">‹ 上一页</button>
          <span style="color:var(--muted);font-size:13px" id="pgInfo">第 – 页</span>
          <button class="btn ghost sm" id="pgNext">下一页 ›</button>
          <button class="btn ghost sm" id="pgLast">尾页 ⏭</button>
          <span style="flex:1"></span>
          <button class="btn ghost sm" id="btnTestPage">⚡ 批量检测本页</button>
          <button class="btn ghost sm" id="btnClearPurity">清除纯净度缓存</button>
        </div>
      </div>
    </section>

    <!-- 驱动 API -->
    <section class="page" id="page-api">
      <div class="top"><div><h2>驱动 API</h2><p>让脚本和 AI 助手直接驱动筋斗云：查出口、切节点、列节点池。</p></div></div>
      <div class="two" style="margin-top:0">
        <div class="panel" style="margin-top:0">
          <h3>🔌 出口直连用法</h3><p class="hint">不用套 3x-ui，每个出口就是现成的代理口（HTTP + SOCKS5 同口）。</p>
          <div class="kv"><span>指纹浏览器</span><span>每环境填一个出口，一号一 IP</span></div>
          <div class="kv"><span>电脑软件 / 插件</span><span>填 socks5 或 http 代理地址</span></div>
          <div class="kv"><span>Clash</span><span>把出口当 socks5 节点加入</span></div>
          <div class="kv"><span>手机抗封</span><span>配盘丝洞出 HY2/Reality，落地借筋斗云住宅 IP</span></div>
          <div class="kv"><span>当前出口</span><span id="apiExitList">加载中…</span></div>
        </div>
        <div class="panel" style="margin-top:0">
          <h3>🤖 接口清单</h3><p class="hint">面板接口走登录会话（同源 cookie）；驱动接口走令牌，仅本机 / 白名单可访问。</p>
          <div class="kv"><span class="mono">GET ./api/exits</span><span>查全部出口状态</span></div>
          <div class="kv"><span class="mono">POST ./api/exits/switch</span><span>{exit, node_id} 指定出口切节点</span></div>
          <div class="kv"><span class="mono">POST ./api/exits/set_policy</span><span>{exit, country, ip_type} 选线策略</span></div>
          <div class="kv"><span class="mono">POST ./api/exits/set_mode</span><span>{exit, mode: auto|fixed} 选线模式</span></div>
          <div class="kv"><span class="mono">POST ./api/exits/check</span><span>{exit} 检测出口真实 IP</span></div>
          <div class="kv"><span class="mono">GET ./api/nodes</span><span>列节点池与面板状态</span></div>
          <div class="kv"><span class="mono">GET /api/v1/exits · /api/v1/nodes</span><span>驱动接口（Bearer 令牌）</span></div>
        </div>
      </div>
      <div class="panel">
        <h3>🔑 API 令牌</h3>
        <p class="hint" style="margin-bottom:0">驱动 API 的令牌保存在服务器的 <span class="mono">engine/api_token</span> 文件里，
          面板不显示明文，也不在这里提供复制——请登录服务器查看该文件后，在请求头带
          <span class="mono">Authorization: Bearer &lt;令牌&gt;</span> 调用。令牌等同于控制权，不要外泄；
          怀疑泄漏时删掉该文件重启引擎即可换新令牌。</p>
      </div>
    </section>

    <!-- 设置 -->
    <section class="page" id="page-set">
      <div class="top"><div><h2>设置</h2><p>小机器友好：探测并发可调，正式连接永远优先。</p></div></div>
      <div class="two" style="margin-top:0">
        <div class="panel" style="margin-top:0">
          <h3>🧭 选线与探测</h3><p class="hint">全局默认选线（单连接口）；多出口各自的策略在总览出口卡上调。</p>
          <form class="form" id="settingsForm">
            <div class="row2">
              <label>默认路由模式
                <select id="sRoutingMode">
                  <option value="auto">自动选线</option>
                  <option value="fixed_region">固定地区</option>
                  <option value="fixed_ip">固定 IP</option>
                  <option value="favorites">仅用收藏</option>
                </select></label>
              <label>强制国家（固定地区时必填）
                <select id="sForceCountry"><option value="">不限</option></select></label>
            </div>
            <div class="row2">
              <label>IP 类型偏好
                <select id="sRoutingIpType">
                  <option value="all">不限</option>
                  <option value="residential">住宅优先</option>
                  <option value="hosting">机房</option>
                </select></label>
              <label>探测并发预算（1–10）
                <input type="number" id="sProbeConc" min="1" max="10" step="1"></label>
            </div>
            <div class="row2">
              <label>代理出站端口
                <input type="number" id="sProxyPort" min="1024" max="65535" step="1"></label>
              <label>代理协议
                <select id="sProxyMode">
                  <option value="both">HTTP + SOCKS5 同口</option>
                  <option value="socks5">仅 SOCKS5</option>
                  <option value="http">仅 HTTP</option>
                </select></label>
            </div>
            <div class="kv"><span>发现国家范围（只读）</span><span id="sDiscovery">–</span></div>
            <div class="kv"><span>最近检测</span><span id="sLastCheck">–</span></div>
            <div><button class="btn gold" type="submit" id="btnSaveSettings">保存设置</button></div>
          </form>
        </div>

        <div style="display:flex;flex-direction:column;gap:18px">
          <div class="panel" style="margin-top:0">
            <h3>🔐 共用代理账号</h3><p class="hint">全部出口共用的代理账号；单口可在出口卡「账号」里单独设置。当前共用账号：<b id="sharedUser">–</b></p>
            <form class="form" id="sharedAuthForm">
              <div class="row2">
                <label>账号<input type="text" id="sharedAuthUser" autocomplete="off" placeholder="3–32 位字母/数字/_/-"></label>
                <label>密码<input type="password" id="sharedAuthPass" autocomplete="new-password" placeholder="8–64 位，无空格"></label>
              </div>
              <div><button class="btn gold sm" type="submit" id="btnSaveSharedAuth">修改共用账号</button></div>
            </form>
          </div>

          <div class="panel" style="margin-top:0">
            <h3>🛡️ 面板账号</h3><p class="hint">改账号/密码后需重新登录；改端口或安全后缀会重启面板并跳转新地址。密码留空表示不改。</p>
            <form class="form" id="credForm">
              <div class="row2">
                <label>面板账号<input type="text" id="cUsername" autocomplete="off"></label>
                <label>新密码（留空不改）<input type="password" id="cPassword" autocomplete="new-password"></label>
              </div>
              <div class="row2">
                <label>网页管理端口<input type="number" id="cPort" min="1" max="65535" step="1"></label>
                <label>登录安全后缀<input type="text" id="cSecret" autocomplete="off" placeholder="仅字母和数字"></label>
              </div>
              <div><button class="btn gold sm" type="submit" id="btnSaveCred">保存面板账号</button></div>
            </form>
          </div>
        </div>
      </div>

      <div class="two">
        <div class="panel" style="margin-top:0">
          <h3>🎯 Scamalytics 纯净度数据源</h3>
          <p class="hint" id="scamStatus">正在读取配置…</p>
          <form class="form" id="scamForm">
            <div class="row2">
              <label>API 用户名（user）<input type="text" id="scamUser" autocomplete="off"></label>
              <label>API 密钥（key，留空不改）<input type="password" id="scamKey" autocomplete="new-password"></label>
            </div>
            <label>接口域名（host，可留空用默认）<input type="text" id="scamHost" autocomplete="off" placeholder="如 api11.scamalytics.com"></label>
            <div style="display:flex;gap:10px;flex-wrap:wrap">
              <button class="btn gold sm" type="submit" id="btnSaveScam">保存 Scamalytics 配置</button>
              <button class="btn danger sm" type="button" id="btnClearScam">清除配置</button>
            </div>
          </form>
        </div>

        <div class="panel" style="margin-top:0">
          <h3>ℹ️ 版本与账号</h3><p class="hint">检查更新只查询，不自动升级。</p>
          <div class="kv"><span>当前版本</span><span id="appVersion">–</span></div>
          <div class="kv"><span>更新检查</span><span id="updateStatus">未检查</span></div>
          <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:16px">
            <button class="btn ghost sm" id="btnCheckUpdate">检查更新</button>
            <button class="btn danger sm" id="btnLogout">退出登录</button>
          </div>
        </div>
      </div>

      <div class="panel">
        <h3>📜 运行日志</h3><p class="hint">按类型筛选，排查问题不用 SSH。</p>
        <div class="filters">
          <select id="logFilter">
            <option value="">全部日志</option><option value="conn">连接</option>
            <option value="switch">切换</option><option value="probe">探测</option>
            <option value="error">错误</option>
          </select>
          <button class="btn ghost sm" id="btnRefreshLogs">⟳ 刷新日志</button>
          <span style="color:var(--muted);font-size:13px;align-self:center" id="logCount"></span>
        </div>
        <div class="logs mono" id="logBox">切换到设置页后自动加载日志…</div>
      </div>
    </section>

    <p class="note">筋斗云 V2 · 基于 AimiliVPN 二次开发（GPL-3.0）·
      <a href="https://t.me/bajiewankeji" target="_blank" rel="noopener">TG 交流群</a> ·
      <a href="https://www.youtube.com/@bajiegekeji" target="_blank" rel="noopener">YouTube · 八戒哥科技</a> ·
      <a href="https://github.com/cncabc-sketch/jindouyun" target="_blank" rel="noopener">GitHub 项目</a></p>
  </main>
</div>

<nav class="tabbar" id="tabbar">
  <button class="on" data-page="home">🏠 总览</button>
  <button data-page="pool">🌐 节点池</button>
  <button data-page="api">🤖 API</button>
  <button data-page="set">⚙️ 设置</button>
</nav>

<!-- 换国家弹窗 -->
<div class="mask" id="countryMask">
  <div class="modal">
    <h3 id="countryTitle">换国家</h3>
    <p>选好国家，该出口切到「固定地区」：管家在该国节点里按纯净度和存活自动挑最优接上，出口 IP 随之变化，当前连接会短暂中断几秒。括号内为池内候选节点数。</p>
    <div class="countries" id="countryGrid"></div>
    <div class="row">
      <button class="btn ghost" data-close="countryMask">取消</button>
      <button class="btn gold" id="btnConfirmCountry">就换这个</button>
    </div>
  </div>
</div>

<!-- 挑 IP 弹窗 -->
<div class="mask" id="pickerMask">
  <div class="modal" style="width:min(760px,100%)">
    <h3 id="pickerTitle">挑 IP</h3>
    <p>从节点池里亲手挑一个 IP 钉到这个出口。确认后先切换到该节点，再把该出口设为「固定 IP」模式。共享风险为估算值。</p>
    <div class="filters">
      <select id="pCountry"><option value="">全部国家</option></select>
      <select id="pType">
        <option value="">全部类型</option><option value="residential">住宅</option>
        <option value="datacenter">机房</option><option value="unknown">类型未知</option>
      </select>
      <select id="pSort">
        <option value="score">纯净度优先</option><option value="lat">延迟优先</option>
      </select>
      <input type="search" id="pQ" placeholder="搜索 IP / 节点 ID…">
      <button class="btn gold sm" id="btnPickerPurity" type="button">🔥 测纯净度</button>
    </div>
    <div id="pickerList" style="max-height:46vh;overflow-y:auto;display:flex;flex-direction:column;gap:9px;margin-bottom:18px"></div>
    <div class="row">
      <button class="btn ghost" data-close="pickerMask">取消</button>
      <button class="btn gold" id="btnConfirmPicker">钉到这个出口</button>
    </div>
  </div>
</div>

<!-- 单口代理账号弹窗 -->
<div class="mask" id="authMask">
  <div class="modal">
    <h3 id="authTitle">出口代理账号</h3>
    <p id="authHint">给这个出口单独设账号密码；不设则用共用账号。改完立即生效，已连接的客户端需换新账号重连。</p>
    <form class="form" id="authForm">
      <label>账号<input type="text" id="authUser" autocomplete="off" placeholder="3–32 位字母/数字/_/-"></label>
      <label>密码<input type="password" id="authPass" autocomplete="new-password" placeholder="8–64 位，无空格"></label>
      <div class="row">
        <button class="btn danger" type="button" id="btnClearAuth" style="margin-right:auto">恢复共用账号</button>
        <button class="btn ghost" type="button" data-close="authMask">取消</button>
        <button class="btn gold" type="submit" id="btnSaveAuth">保存</button>
      </div>
    </form>
  </div>
</div>

<div id="exitMenu" style="position:fixed;z-index:70;display:none;width:320px;max-width:94vw;max-height:60vh;overflow-y:auto;
  background:linear-gradient(165deg,#1e2752,#121830);border:1px solid rgba(245,185,66,.55);border-radius:16px;
  box-shadow:0 24px 60px rgba(0,0,0,.6);padding:8px"></div>
<div id="toast"></div>

<script>
"use strict";
/* ============ 基础工具 ============ */
const $ = id => document.getElementById(id);
function esc(v){
  return String(v == null ? "" : v).replace(/[&<>"']/g, c =>
    ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
let toastTimer = null;
function toast(msg){
  const t = $("toast"); t.textContent = msg; t.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove("show"), 3600);
}
async function api(path, opts){
  opts = opts || {};
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), opts.timeout || 30000);
  let res;
  try{
    res = await fetch(path, {
      method: opts.method || (opts.body ? "POST" : "GET"),
      credentials: "same-origin",
      cache: "no-store",
      headers: opts.body ? {"Content-Type":"application/json"} : undefined,
      body: opts.body ? JSON.stringify(opts.body) : undefined,
      signal: ctrl.signal
    });
  }catch(e){
    throw new Error(e && e.name === "AbortError" ? "请求超时，请稍后重试" : "连接服务器失败，请检查网络");
  }finally{ clearTimeout(timer); }
  let data = null;
  try{ data = await res.json(); }catch(e){ /* 非 JSON 响应 */ }
  if(!res.ok || (data && data.ok === false)){
    const msg = (data && (data.error || data.message)) || ("请求失败（HTTP " + res.status + "）");
    const err = new Error(msg); err.data = data; err.status = res.status;
    throw err;
  }
  return data || {};
}
/* 按钮防重复：执行期间禁用并改文案 */
async function busy(btn, label, fn){
  if(btn && btn.disabled) return;
  const old = btn ? btn.textContent : "";
  if(btn){ btn.disabled = true; if(label) btn.textContent = label; }
  try{ return await fn(); }
  finally{ if(btn){ btn.disabled = false; btn.textContent = old; } }
}
function copyText(s, okMsg){
  const done = () => toast(okMsg || "已复制 ✅");
  if(navigator.clipboard && navigator.clipboard.writeText){
    navigator.clipboard.writeText(s).then(done).catch(() => fallbackCopy(s, done));
  }else fallbackCopy(s, done);
}
function fallbackCopy(s, done){
  const ta = document.createElement("textarea");
  ta.value = s; ta.style.position = "fixed"; ta.style.opacity = "0";
  document.body.appendChild(ta); ta.select();
  try{ document.execCommand("copy"); done(); }
  catch(e){ toast("复制失败，请手动选中复制"); }
  ta.remove();
}
function fmtTime(v){
  if(v == null || v === "") return "";
  let d;
  if(typeof v === "number") d = new Date(v > 1e12 ? v : v * 1000);
  else d = new Date(String(v).replace(" ", "T"));
  if(isNaN(d.getTime())) return String(v);
  const p = n => String(n).padStart(2, "0");
  return d.getFullYear() + "-" + p(d.getMonth()+1) + "-" + p(d.getDate()) + " " +
         p(d.getHours()) + ":" + p(d.getMinutes()) + ":" + p(d.getSeconds());
}
function fmtDur(sec){
  if(sec == null || !isFinite(sec) || sec < 0) return "—";
  if(sec < 3600) return Math.max(1, Math.round(sec/60)) + " 分钟";
  if(sec < 86400) return (sec/3600).toFixed(1).replace(/\.0$/,"") + " 小时";
  return (sec/86400).toFixed(1).replace(/\.0$/,"") + " 天";
}
const CC = {JP:"日本",KR:"韩国",US:"美国",TH:"泰国",VN:"越南",SG:"新加坡",TW:"台湾",HK:"香港",
  GB:"英国",DE:"德国",AU:"澳大利亚",CA:"加拿大",FR:"法国",RU:"俄罗斯",ID:"印尼",PH:"菲律宾",
  MY:"马来西亚",KH:"柬埔寨",IN:"印度",NL:"荷兰",ES:"西班牙",IT:"意大利",PL:"波兰",SE:"瑞典",
  CH:"瑞士",AT:"奥地利",BE:"比利时",NO:"挪威",FI:"芬兰",DK:"丹麦",IE:"爱尔兰",PT:"葡萄牙",
  CZ:"捷克",RO:"罗马尼亚",UA:"乌克兰",TR:"土耳其",BR:"巴西",MX:"墨西哥",AR:"阿根廷",CL:"智利",
  ZA:"南非",EG:"埃及",AE:"阿联酋",IL:"以色列",NZ:"新西兰",MM:"缅甸",LA:"老挝",BN:"文莱",
  NP:"尼泊尔",BD:"孟加拉",LK:"斯里兰卡",PK:"巴基斯坦",KZ:"哈萨克斯坦",UZ:"乌兹别克斯坦",
  GE:"格鲁吉亚",AM:"亚美尼亚",AZ:"阿塞拜疆",MD:"摩尔多瓦",BG:"保加利亚",HR:"克罗地亚",
  SK:"斯洛伐克",SI:"斯洛文尼亚",LT:"立陶宛",LV:"拉脱维亚",EE:"爱沙尼亚",HU:"匈牙利",
  GR:"希腊",IS:"冰岛",LU:"卢森堡",MT:"马耳他",CY:"塞浦路斯",AL:"阿尔巴尼亚",RS:"塞尔维亚",
  BA:"波黑",ME:"黑山",MK:"北马其顿",BY:"白俄罗斯",MN:"蒙古",BT:"不丹",MV:"马尔代夫",
  PE:"秘鲁",CO:"哥伦比亚",VE:"委内瑞拉",EC:"厄瓜多尔",UY:"乌拉圭",PY:"巴拉圭",BO:"玻利维亚",
  CR:"哥斯达黎加",PA:"巴拿马",GT:"危地马拉",DO:"多米尼加",PR:"波多黎各",JM:"牙买加",
  NG:"尼日利亚",KE:"肯尼亚",GH:"加纳",MA:"摩洛哥",DZ:"阿尔及利亚",TN:"突尼斯",QA:"卡塔尔",
  SA:"沙特",KW:"科威特",OM:"阿曼",JO:"约旦",LB:"黎巴嫩",IQ:"伊拉克",IR:"伊朗",AF:"阿富汗",
  CN:"中国",MO:"澳门",KP:"朝鲜",FJ:"斐济",PG:"巴布亚新几内亚"};
function ccName(cc){ return CC[cc] || cc || "未知"; }
const RISK = {low:["共享低","low"],mid:["共享中","mid"],high:["共享高","high"],unknown:["共享未知","unknown"]};
function riskBadge(r){
  const m = RISK[r] || RISK.unknown;
  return '<span class="risk ' + m[1] + '">' + m[0] + '</span>';
}
function scoreClass(s){ return s >= 90 ? "g" : s >= 70 ? "a" : s >= 0 ? "r" : "u"; }
function scoreColor(s){ return s >= 90 ? "var(--green)" : s >= 70 ? "var(--amber)" : "var(--red)"; }
function typeLabel(t){
  if(t === "residential" || t === "mobile") return ["住宅","home"];
  if(t === "datacenter" || t === "hosting") return ["机房","dc"];
  return ["类型未知","unk"];
}
function normType(t){
  if(t === "residential" || t === "mobile") return "residential";
  if(t === "datacenter" || t === "hosting") return "datacenter";
  return "unknown";
}
/* 由纯净度推算共享风险（与后端 shared_risk_of 同口径，估算） */
function estRisk(purity){
  if(!purity || typeof purity !== "object") return "unknown";
  const s = typeof purity.score === "number" ? purity.score : -1;
  if(s < 0) return "unknown";
  if(purity.proxy) return s < 70 ? "high" : "mid";
  if(s >= 95) return "low";
  if(s >= 80) return "mid";
  return "high";
}

/* ============ 全局状态 ============ */
let EXITS = [];          // ./api/exits 的 exits
let POOL = [];           // ./api/exits 的 nodes（精简池：id/score/country/ip/proto/shared_risk/type）
let PROBE = null;        // ./api/exits 的 probe
let EXIT_COUNT = 0, MAX_EXITS = 8, SHARED_USER = "";
let NODES = [];          // ./api/nodes 的 nodes（全量）
let STATE = {};          // ./api/nodes 的 state
let FAVS = new Set();
let curPage = "home";
let poolPage = 1;
const PAGE_SIZE = 20;
let exitsLoading = false, nodesLoading = false, logsLoaded = false, scamLoaded = false;

/* ============ 节点字段防御式取值 ============ */
function nIp(n){ return n.ip || n.remote_host || ""; }
function nCC(n){
  let cc = String(n.country_short || n.geo_country_short || "").trim().toUpperCase();
  if(!cc && n.country && /^[A-Za-z]{2}$/.test(String(n.country).trim()))
    cc = String(n.country).trim().toUpperCase();
  if(!cc && n.id){
    const pre = String(n.id).split("_")[0].toUpperCase();
    if(/^[A-Z]{2}$/.test(pre)) cc = pre;
  }
  return cc;
}
function nScore(n){
  if(n.purity && typeof n.purity.score === "number") return n.purity.score;
  return -1;
}
function nType(n){
  return normType(n.ip_type || (n.purity && n.purity.type) || n.type || "");
}
function nLat(n){
  const v = (typeof n.latency_ms === "number" && n.latency_ms > 0) ? n.latency_ms
          : (typeof n.ping === "number" && n.ping > 0) ? n.ping : null;
  return v;
}
function nOwner(n){ return n.owner || n.as_name || n.asn || ""; }
function nStatus(n){  // alive | wait | dead
  const s = String(n.probe_status || "").toLowerCase();
  if(s === "alive" || s === "available" || n.active) return "alive";
  if(s === "unavailable" || s === "dead" || s === "failed") return "dead";
  return "wait";
}
function nUptimeSec(n){
  if(typeof n.uptime_ms === "number" && n.uptime_ms > 0) return n.uptime_ms / 1000;
  const t = n.first_seen_at || n.fetched_at || n.first_seen || null;
  if(t){
    const ts = typeof t === "number" ? (t > 1e12 ? t/1000 : t) : Date.parse(t)/1000;
    if(isFinite(ts) && ts > 0) return Math.max(0, Date.now()/1000 - ts);
  }
  return null;
}
function poolById(id){ return POOL.find(x => x.id === id) || null; }
function nodeLatById(id){
  const n = NODES.find(x => x.id === id);
  return n ? nLat(n) : null;
}
function boundNodeIds(exceptExit){
  return new Set(EXITS.filter(e => e.id !== exceptExit && e.node_id).map(e => e.node_id));
}

/* ============ 数据加载 ============ */
let exitsReloadPending = false;
async function loadExits(silent){
  if(exitsLoading){ exitsReloadPending = true; return; }
  exitsLoading = true;
  try{
    const d = await api("./api/exits", {timeout: 60000});
    EXITS = Array.isArray(d.exits) ? d.exits : [];
    POOL = Array.isArray(d.nodes) ? d.nodes : [];
    PROBE = d.probe || null;
    EXIT_COUNT = typeof d.exit_count === "number" ? d.exit_count : EXITS.length;
    MAX_EXITS = typeof d.max_exits === "number" && d.max_exits > 0 ? d.max_exits : 8;
    SHARED_USER = d.shared_user || SHARED_USER;
    $("engineDot").classList.remove("bad");
    $("engineText").textContent = "引擎运行中";
    renderStats(); renderServer(d.server); renderExits(); renderCountSel();
    $("sharedUser").textContent = SHARED_USER || "–";
    $("apiExitList").textContent = EXITS.length
      ? EXITS.map(e => "出口" + e.id + " :" + e.port).join(" · ") : "暂无出口";
  }catch(e){
    $("engineDot").classList.add("bad");
    $("engineText").textContent = "引擎连接异常";
    if(!silent) toast("加载出口失败：" + e.message);
    if(!EXITS.length)
      $("exitGrid").innerHTML = '<div class="empty">出口加载失败：' + esc(e.message) +
        '<br><button class="btn ghost sm" style="margin-top:12px" onclick="loadExits()">重试</button></div>';
  }finally{
    exitsLoading = false;
    if(exitsReloadPending){ exitsReloadPending = false; loadExits(true); }
  }
}
function patchExitAuth(exitId, fields){
  const e = findExit(exitId);
  if(e && fields) Object.assign(e, fields);
}
async function loadNodes(silent){
  if(nodesLoading) return;
  nodesLoading = true;
  try{
    const d = await api("./api/nodes", {timeout: 25000});
    NODES = Array.isArray(d.nodes) ? d.nodes : [];
    STATE = d.state || {};
    FAVS = new Set(Array.isArray(STATE.favorite_node_ids) ? STATE.favorite_node_ids : []);
    renderCountryOptions(); renderPool(); fillSettings();
    const ver = STATE.app_version_label || STATE.app_version || "";
    if(ver){ $("verBadge").textContent = "V2 · 多出口版 · " + ver; $("appVersion").textContent = ver; }
    $("sideMeta").textContent = STATE.last_check_message || "";
  }catch(e){
    if(!silent) toast("加载节点池失败：" + e.message);
    if(!NODES.length)
      $("nodeBody").innerHTML = '<tr><td colspan="9" class="empty">节点池加载失败：' + esc(e.message) + '</td></tr>';
  }finally{ nodesLoading = false; }
}
async function loadAll(silent){ await Promise.all([loadExits(silent), loadNodes(silent)]); }

/* ============ 总览：统计卡 ============ */
function renderStats(){
  const online = EXITS.filter(e => e.status === "online").length;
  $("statOnline").innerHTML = online + "<small> / " + EXITS.length + "</small>";
  $("statOnlineD").textContent = !EXITS.length ? "暂无出口"
    : online === EXITS.length ? "▲ 全部健康" : "有 " + (EXITS.length - online) + " 个出口未在线，看卡片上的原因";
  const scores = EXITS.map(e => e.purity).filter(s => typeof s === "number" && s >= 0);
  if(scores.length){
    const avg = Math.round(scores.reduce((a,b) => a+b, 0) / scores.length);
    $("statPurity").innerHTML = avg + "<small> 分</small>";
    $("statPurityD").textContent = avg >= 90 ? "▲ 高纯净区间" : avg >= 70 ? "中等，养号口建议换更纯的" : "偏低，建议同国换优或挑 IP";
  }else{
    $("statPurity").textContent = "未测";
    $("statPurityD").textContent = "出口纯净度还没测出来";
  }
  const alive = PROBE && typeof PROBE.alive === "number" ? PROBE.alive : POOL.length;
  $("statPool").innerHTML = alive + "<small> 个</small>";
  const byCC = {};
  POOL.forEach(n => { const c = String(n.country || "").toUpperCase(); if(c) byCC[c] = (byCC[c]||0)+1; });
  const top = Object.entries(byCC).sort((a,b) => b[1]-a[1]).slice(0,3)
    .map(([c,v]) => ccName(c) + " " + v).join(" · ");
  $("statPoolD").textContent = top || "池内暂无候选节点";
  if(PROBE && (typeof PROBE.probed === "number" || typeof PROBE.alive === "number")){
    $("statProbe").innerHTML = (PROBE.alive != null ? PROBE.alive : "–") +
      "<small> / " + (PROBE.probed != null ? PROBE.probed : "–") + " 存活</small>";
    $("statProbeD").textContent = PROBE.last_run ? "上次探测 " + fmtTime(PROBE.last_run) : "探测进行中…";
  }else{
    $("statProbe").textContent = "–";
    $("statProbeD").textContent = "暂无探测数据";
  }
  $("homeSub").textContent = EXITS.length
    ? EXITS.length + " 个出口各自钉一个节点，一号一 IP，互不干扰。"
    : "每个出口各自钉一个节点，一号一 IP，互不干扰。";
}
function fmtUptime(sec){
  if(typeof sec !== "number" || sec < 0) return "–";
  const d = Math.floor(sec/86400), h = Math.floor(sec%86400/3600), m = Math.floor(sec%3600/60);
  return d > 0 ? d + " 天 " + h + " 小时" : h > 0 ? h + " 小时 " + m + " 分" : m + " 分钟";
}
function loadBarHtml(pct){
  const p = Math.max(0, Math.min(100, Math.round(pct)));
  return '<span class="bar"><i class="' + (p >= 90 ? "hot" : "") + '" style="width:' + p + '%"></i></span>';
}
function renderServer(s){
  if(!s) return;
  if(Array.isArray(s.load) && s.load.length === 3){
    const cores = s.cpu_count || 1;
    $("loadCpu").innerHTML = "CPU 负载 <b>" + s.load[0].toFixed(2) + "</b> / " +
      s.load[1].toFixed(2) + " / " + s.load[2].toFixed(2) + "（" + cores + " 核）" +
      loadBarHtml(s.load[0] / cores * 100);
  }
  if(s.mem_total_mb){
    $("loadMem").innerHTML = "内存 <b>" + s.mem_used_mb + "MB</b> / " + s.mem_total_mb +
      "MB（可用 " + s.mem_available_mb + "MB）" + loadBarHtml(s.mem_used_mb / s.mem_total_mb * 100);
  }
  if(s.disk_total_gb){
    $("loadDisk").innerHTML = "磁盘 <b>" + s.disk_used_gb + "GB</b> / " + s.disk_total_gb +
      "GB（剩 " + s.disk_free_gb + "GB）" + loadBarHtml(s.disk_used_gb / s.disk_total_gb * 100);
  }
  $("loadUp").innerHTML = "已运行 <b>" + fmtUptime(s.uptime_sec) + "</b>";
}
function renderCountSel(){
  const sel = $("exitCountSel");
  const opts = [2,4,6,8].filter(v => v <= MAX_EXITS);
  if(EXIT_COUNT && !opts.includes(EXIT_COUNT)) opts.push(EXIT_COUNT);
  opts.sort((a,b) => a-b);
  sel.innerHTML = opts.map(v =>
    '<option value="' + v + '"' + (v === EXIT_COUNT ? " selected" : "") + '>' + v + ' 个</option>').join("");
}

/* ============ 总览：出口卡 ============ */
function proxyAddr(e){
  let b = String(e.import_b || "");
  if(b){
    if(b.includes("@:")) b = b.replace("@:", "@" + location.hostname + ":");
    return "socks5://" + b;
  }
  return "socks5://" + (e.auth_user || "用户") + ":密码@" + location.hostname + ":" + e.port;
}
function importLine(e){
  let a = String(e.import_a || "");
  if(a){
    if(a.startsWith(":")) a = location.hostname + a;
    return a;
  }
  return location.hostname + ":" + e.port + ":" + (e.auth_user || "") + ":密码";
}
function statusBadge(e){
  const s = String(e.status || "").toLowerCase();
  if(s === "online") return '<span class="badge ok">● 在线</span>';
  if(s === "failed" || s === "error" || s === "dead") return '<span class="badge err">● ' + esc(e.status) + '</span>';
  if(s === "stopped" || s === "off" || s === "disabled") return '<span class="badge off">● 已停止</span>';
  return '<span class="badge warn">● ' + esc(e.status || "未知") + '</span>';
}
function modeValue(e){
  const p = e.policy || {};
  if(p.mode === "fixed") return "fixed";
  if(p.country) return "region";
  return "auto";
}
function exitCard(e){
  const cc = String(e.country || (e.policy && e.policy.country) || "").toUpperCase();
  const p = e.policy || {};
  const score = typeof e.purity === "number" ? e.purity : -1;
  const risk = e.shared_risk || "unknown";
  const riskPct = risk === "low" ? 18 : risk === "mid" ? 52 : risk === "high" ? 86 : 0;
  const riskColor = risk === "low" ? "var(--green)" : risk === "mid" ? "var(--amber)"
                  : risk === "high" ? "var(--red)" : "var(--muted)";
  const lat = typeof e.latency_ms === "number" && e.latency_ms > 0 ? Math.round(e.latency_ms) : null;
  const tl = typeLabel(e.node_type);
  const mv = modeValue(e);
  const isFav = e.node_id && FAVS.has(e.node_id);
  const stopped = ["stopped","off","disabled"].includes(String(e.status || "").toLowerCase());
  const started = e.started_at ? " · 启动于 " + fmtTime(e.started_at) : "";
  const lockTxt = p.country ? " · 锁定 " + ccName(String(p.country).toUpperCase()) : "";
  const authTxt = e.auth_mode === "own" ? "独立账号 " + (e.auth_user || "")
                : "共用账号 " + (e.auth_user || SHARED_USER || "");
  let html = '<article class="exit">'
    + '<div class="head"><div class="flag">' + esc(cc || "??") + '</div>'
    + '<div><div class="name">出口 ' + esc(e.id) + ' · ' + esc(ccName(cc)) + '</div>'
    + '<div class="sub">代理口 ' + esc(e.port) + (e.proto ? " · " + esc(String(e.proto).toUpperCase()) + " 隧道" : "")
    + lockTxt + started + '</div></div>'
    + statusBadge(e) + '</div>'
    + '<div class="ip">' + esc(e.exit_ip || "—") + '</div>'
    + '<div class="isp">节点 IP ' + esc(e.node_ip || "—")
    + ' · <span class="pill ' + tl[1] + '">' + tl[0] + '</span>'
    + (e.node_id ? ' · <span class="mono" style="font-size:12px">' + esc(e.node_id) + '</span>' : "")
    + '<br>' + esc(authTxt) + '</div>';
  if(e.fail_reason) html += '<div class="fail">⚠ ' + esc(e.fail_reason) + '</div>';
  if(e.policy_note) html += '<div class="pnote">' + esc(e.policy_note) + '</div>';
  if(e.manual_check && typeof e.manual_check === "object"){
    const mc = e.manual_check;
    const bits = [];
    if(mc.exit_ip) bits.push("实测出口 " + mc.exit_ip);
    if(mc.country) bits.push(ccName(String(mc.country).toUpperCase()));
    if(typeof mc.latency_ms === "number") bits.push(Math.round(mc.latency_ms) + "ms");
    if(mc.time || mc.checked_at) bits.push(fmtTime(mc.time || mc.checked_at));
    if(bits.length) html += '<div class="isp">上次检测：' + esc(bits.join(" · ")) + '</div>';
  }
  html += '<div class="meters">'
    + '<div class="meter"><div class="k"><span>纯净度</span></div>'
    + '<div class="v" style="color:' + (score >= 0 ? scoreColor(score) : "var(--muted)") + '">'
    + (score >= 0 ? score : "未测") + '</div>'
    + '<div class="bar"><i style="width:' + Math.max(0, Math.min(100, score)) + '%;background:'
    + (score >= 0 ? scoreColor(score) : "var(--muted)") + '"></i></div></div>'
    + '<div class="meter"><div class="k"><span>共享风险</span><span>估算</span></div>'
    + '<div class="v" style="font-size:16px;padding-top:5px">' + riskBadge(risk) + '</div>'
    + '<div class="bar"><i style="width:' + riskPct + '%;background:' + riskColor + '"></i></div></div>'
    + '<div class="meter"><div class="k"><span>延迟</span></div>'
    + '<div class="v">' + (lat != null ? lat + '<small style="font-size:12px;color:var(--muted)"> ms</small>' : "—") + '</div>'
    + '<div class="bar"><i style="width:' + (lat != null ? Math.max(8, 100 - lat/12) : 0) + '%;background:var(--cyan)"></i></div></div>'
    + '</div>'
    + '<div class="proxy"><span>socks5://' + esc(e.auth_user || "用户") + ':••••••@'
    + esc(location.hostname) + ':' + esc(e.port) + '</span>'
    + '<button class="btn ghost sm" data-act="copyProxy" data-exit="' + esc(e.id) + '">复制代理</button>'
    + '<button class="btn ghost sm" data-act="copyImport" data-exit="' + esc(e.id) + '">导入行</button></div>'
    + '<div class="modeRow"><label>选线模式 <select data-mode="' + esc(e.id) + '" style="padding:7px 10px;font-size:13px">'
    + '<option value="auto"' + (mv === "auto" ? " selected" : "") + '>自动选线</option>'
    + '<option value="region"' + (mv === "region" ? " selected" : "") + '>固定地区' + (p.country ? "（" + esc(ccName(String(p.country).toUpperCase())) + "）" : "") + '</option>'
    + '<option value="fixed"' + (mv === "fixed" ? " selected" : "") + '>固定 IP</option>'
    + '<option value="fav">仅用收藏</option>'
    + '</select></label>'
    + '<label>IP 类型 <select data-iptype="' + esc(e.id) + '" style="padding:7px 10px;font-size:13px">'
    + '<option value="any"' + ((p.ip_type || "any") === "any" ? " selected" : "") + '>不限</option>'
    + '<option value="residential"' + (p.ip_type === "residential" ? " selected" : "") + '>住宅</option>'
    + '<option value="datacenter"' + (p.ip_type === "datacenter" ? " selected" : "") + '>机房</option>'
    + '</select></label></div>'
    + '<div class="actions">'
    + '<button class="btn gold sm" data-act="pick" data-exit="' + esc(e.id) + '">🎯 挑 IP</button>'
    + '<button class="btn ghost sm" data-act="country" data-exit="' + esc(e.id) + '">🌍 换国家</button>'
    + '<button class="btn ghost sm" data-act="sameBest" data-exit="' + esc(e.id) + '">⟳ 同国换优</button>'
    + '<button class="btn ghost sm" data-act="check" data-exit="' + esc(e.id) + '">✓ 检测</button>'
    + '<button class="btn ghost sm" data-act="fav" data-exit="' + esc(e.id) + '">' + (isFav ? "⭐ 已收藏" : "☆ 收藏节点") + '</button>'
    + '<button class="btn ghost sm" data-act="auth" data-exit="' + esc(e.id) + '">🔐 账号</button>'
    + (stopped
        ? '<button class="btn ghost sm" data-act="start" data-exit="' + esc(e.id) + '">▶ 启动</button>'
        : '<button class="btn ghost sm" data-act="stop" data-exit="' + esc(e.id) + '">⏸ 停止</button>')
    + '</div></article>';
  return html;
}
function renderExits(){
  $("exitGrid").innerHTML = EXITS.length ? EXITS.map(exitCard).join("")
    : '<div class="empty">暂无出口，调整上方出口数量试试。</div>';
}
function findExit(id){ return EXITS.find(e => String(e.id) === String(id)) || null; }

/* ============ 出口操作 ============ */
async function doSwitch(exitId, nodeId, btn){
  return busy(btn, "切换中…", async () => {
    const d = await api("./api/exits/switch", {body:{exit:Number(exitId), node_id:nodeId}, timeout:90000});
    if(d.fallback) toast("出口 " + exitId + " 指定节点没连上，已同国兜底到 " + (d.actual_node || "其他节点"));
    else toast("出口 " + exitId + " 已切换 ✅");
    await loadExits(true);
    return d;
  });
}
async function exitAction(act, exitId, btn){
  const e = findExit(exitId);
  if(!e) return;
  try{
    if(act === "copyProxy"){ copyText(proxyAddr(e), "出口 " + exitId + " 代理地址已复制 ✅"); return; }
    if(act === "copyImport"){ copyText(importLine(e), "出口 " + exitId + " 导入行已复制 ✅"); return; }
    if(act === "pick"){ openPicker(exitId); return; }
    if(act === "country"){ openCountry(exitId); return; }
    if(act === "auth"){ openAuth(exitId); return; }
    if(act === "sameBest"){
      const cc = String(e.country || (e.policy && e.policy.country) || "").toUpperCase();
      if(!cc){ toast("出口 " + exitId + " 还没有国家信息，先换国家或挑 IP"); return; }
      const bound = boundNodeIds(e.id);
      const cands = POOL.filter(n =>
        String(n.country || "").toUpperCase() === cc &&
        n.id !== e.node_id && !bound.has(n.id) &&
        (!e.node_ip || n.ip !== e.node_ip))
        .sort((a,b) => (b.score ?? -1) - (a.score ?? -1));
      if(!cands.length){ toast(ccName(cc) + "池内没有其他可用候选，暂时换不了"); return; }
      const best = cands[0];
      if(typeof e.purity === "number" && e.purity >= 0 && (best.score ?? -1) <= e.purity &&
         !confirm("同国最优候选纯净度 " + (best.score ?? "未测") + "，不比当前 " + e.purity + " 高，还要换吗？"))
        return;
      await doSwitch(exitId, best.id, btn);
      return;
    }
    if(act === "check"){
      await busy(btn, "检测中…", async () => {
        const d = await api("./api/exits/check", {body:{exit:Number(exitId)}, timeout:60000});
        toast("出口 " + exitId + " 检测：" + checkSummary(d.result));
        await loadExits(true);
      });
      return;
    }
    if(act === "fav"){
      if(!e.node_id){ toast("出口 " + exitId + " 当前没有节点，收藏不了"); return; }
      await busy(btn, "…", async () => {
        const d = await api("./api/toggle_favorite", {body:{id:e.node_id}});
        if(Array.isArray(d.favorite_node_ids)) FAVS = new Set(d.favorite_node_ids);
        else FAVS.has(e.node_id) ? FAVS.delete(e.node_id) : FAVS.add(e.node_id);
        toast(FAVS.has(e.node_id) ? "已收藏当前节点 ⭐" : "已取消收藏");
        renderExits(); renderPool();
      });
      return;
    }
    if(act === "start" || act === "stop"){
      if(act === "stop" && !confirm("停止出口 " + exitId + "？该口代理将不可用，直到再次启动。")) return;
      await busy(btn, act === "start" ? "启动中…" : "停止中…", async () => {
        await api("./api/exits/" + act, {body:{exit:Number(exitId)}, timeout:90000});
        toast("出口 " + exitId + (act === "start" ? " 已启动 ✅" : " 已停止"));
        await loadExits(true);
      });
      return;
    }
  }catch(err){
    toast("操作失败：" + err.message);
    loadExits(true);
  }
}
function checkSummary(r){
  if(!r || typeof r !== "object") return "无结果返回";
  const bits = [];
  const ok = r.ok != null ? r.ok : (r.success != null ? r.success : null);
  if(ok != null) bits.push(ok ? "通 ✅" : "不通 ❌");
  if(r.exit_ip) bits.push("出口 " + r.exit_ip);
  if(r.country) bits.push(ccName(String(r.country).toUpperCase()));
  if(typeof r.latency_ms === "number") bits.push(Math.round(r.latency_ms) + "ms");
  if(typeof r.purity === "number" && r.purity >= 0) bits.push("纯净度 " + r.purity);
  if(r.error) bits.push(String(r.error));
  if(r.message && !bits.length) bits.push(String(r.message));
  if(!bits.length){
    const s = JSON.stringify(r);
    bits.push(s.length > 140 ? s.slice(0,140) + "…" : s);
  }
  return bits.join(" · ");
}
async function onModeChange(sel){
  const exitId = sel.dataset.mode, e = findExit(exitId), v = sel.value;
  if(!e) return;
  const p = e.policy || {};
  sel.disabled = true;
  try{
    if(v === "fav"){
      toast("后端出口策略暂不支持「仅用收藏」，已为你打开节点池的收藏筛选，挑好后切到该出口即可");
      gotoPage("pool");
      $("fStatus").value = "fav"; poolPage = 1; renderPool();
      renderExits();
      return;
    }
    if(v === "auto"){
      await api("./api/exits/set_mode", {body:{exit:Number(exitId), mode:"auto"}});
      toast("出口 " + exitId + " 已设为自动选线" +
        (p.country ? "（仍锁定 " + ccName(String(p.country).toUpperCase()) + "，换国家可改）" : ""));
    }else if(v === "fixed"){
      if(!e.node_id){ toast("出口 " + exitId + " 还没有节点，先挑 IP"); renderExits(); return; }
      await api("./api/exits/set_fixed", {body:{exit:Number(exitId), node_id:e.node_id}, timeout:90000});
      toast("出口 " + exitId + " 已设为固定 IP，掉线只重连当前节点");
    }else if(v === "region"){
      if(p.country){
        await api("./api/exits/set_mode", {body:{exit:Number(exitId), mode:"auto"}});
        toast("出口 " + exitId + " 已固定地区：" + ccName(String(p.country).toUpperCase()));
      }else{
        openCountry(exitId);
        renderExits();
        return;
      }
    }
    await loadExits(true);
  }catch(err){
    toast("切换模式失败：" + err.message);
    renderExits();
  }finally{ sel.disabled = false; }
}
async function onIpTypeChange(sel){
  const exitId = sel.dataset.iptype, e = findExit(exitId);
  if(!e) return;
  const p = e.policy || {};
  const cc = String(p.country || e.country || "").toUpperCase();
  if(!cc){
    toast("出口 " + exitId + " 还没锁定国家，先「换国家」再设 IP 类型");
    renderExits(); return;
  }
  sel.disabled = true;
  try{
    const d = await api("./api/exits/set_policy",
      {body:{exit:Number(exitId), country:cc, ip_type:sel.value}, timeout:90000});
    toast(d.message || ("出口 " + exitId + " IP 类型已更新"));
    await loadExits(true);
  }catch(err){
    toast("设置 IP 类型失败：" + err.message);
    renderExits();
  }finally{ sel.disabled = false; }
}

/* ============ 节点池 ============ */
function renderCountryOptions(){
  const counts = {};
  NODES.forEach(n => { const c = nCC(n); if(c) counts[c] = (counts[c]||0)+1; });
  POOL.forEach(n => { const c = String(n.country || "").toUpperCase();
    if(c && !(c in counts)) counts[c] = 0; });
  const opts = Object.keys(counts).sort()
    .map(c => '<option value="' + esc(c) + '">' + esc(c) + " " + esc(ccName(c)) +
      (counts[c] ? "（" + counts[c] + "）" : "") + '</option>').join("");
  [["fCountry","全部国家"],["pCountry","全部国家"]].forEach(([id,label]) => {
    const sel = $(id), cur = sel.value;
    sel.innerHTML = '<option value="">' + label + '</option>' + opts;
    sel.value = cur;
  });
  const fc = $("sForceCountry"), curFc = fc.value;
  fc.innerHTML = '<option value="">不限</option>' + opts;
  fc.value = curFc || String(STATE.force_country || "").toUpperCase();
}
function filteredNodes(){
  const c = $("fCountry").value, t = $("fType").value,
        s = $("fStatus").value, sort = $("fSort").value,
        q = $("fQ").value.trim().toLowerCase();
  let rows = NODES.filter(n => {
    if(c && nCC(n) !== c) return false;
    if(t && nType(n) !== t) return false;
    if(s === "fav" && !FAVS.has(n.id)) return false;
    if(s && s !== "fav" && nStatus(n) !== s) return false;
    if(q && !(nIp(n) + " " + nOwner(n) + " " + (n.id || "") + " " + (n.host_name || ""))
        .toLowerCase().includes(q)) return false;
    return true;
  });
  rows.sort((a,b) => {
    if(sort === "lat"){
      const la = nLat(a), lb = nLat(b);
      return (la == null ? 1e9 : la) - (lb == null ? 1e9 : lb);
    }
    if(sort === "live") return (nUptimeSec(b) || 0) - (nUptimeSec(a) || 0);
    return nScore(b) - nScore(a);
  });
  return rows;
}
function poolPageRows(){
  const rows = filteredNodes();
  const pages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
  if(poolPage > pages) poolPage = pages;
  return {rows, pages, pageRows: rows.slice((poolPage-1)*PAGE_SIZE, poolPage*PAGE_SIZE)};
}
function renderPool(){
  const {rows, pages, pageRows} = poolPageRows();
  $("pgInfo").textContent = "第 " + poolPage + " / " + pages + " 页 · 共 " + rows.length + " 个节点";
  $("pgFirst").disabled = $("pgPrev").disabled = poolPage <= 1;
  $("pgNext").disabled = $("pgLast").disabled = poolPage >= pages;
  if(!pageRows.length){
    $("nodeBody").innerHTML = '<tr><td colspan="9" class="empty">没有符合条件的节点，换个筛选试试。</td></tr>';
    return;
  }
  $("nodeBody").innerHTML = pageRows.map(n => {
    const cc = nCC(n), score = nScore(n), lat = nLat(n), tl = typeLabel(nType(n));
    const st = nStatus(n);
    const stPill = st === "alive" ? '<span class="pill alive">可用</span>'
                 : st === "dead" ? '<span class="pill dead">失效</span>'
                 : '<span class="pill wait">待检测</span>';
    const poolNode = poolById(n.id);
    const risk = (poolNode && poolNode.shared_risk) || estRisk(n.purity);
    const up = nUptimeSec(n);
    const boundExit = EXITS.find(e => e.node_id === n.id);
    return "<tr>"
      + "<td><b>" + esc(cc) + " · " + esc(ccName(cc)) + "</b>"
      + (n.proto ? ' <span style="color:var(--muted);font-size:12px">' + esc(String(n.proto).toUpperCase()) + "</span>" : "")
      + (boundExit ? ' <span class="pill alive">出口' + esc(boundExit.id) + "在用</span>" : "")
      + '<br><span class="mono" style="color:var(--muted);font-size:12.5px">' + esc(nIp(n)) + "</span></td>"
      + '<td><span class="pill ' + tl[1] + '">' + tl[0] + "</span></td>"
      + '<td class="score ' + scoreClass(score) + '">' + (score >= 0 ? score : "未测") + "</td>"
      + "<td>" + riskBadge(risk) + "</td>"
      + '<td class="mono">' + (lat != null ? Math.round(lat) + " ms" : "—") + "</td>"
      + '<td class="hide-m">' + (up != null ? fmtDur(up) : "—") + "</td>"
      + '<td class="hide-m">' + esc(nOwner(n) || "—") + "</td>"
      + "<td>" + stPill + "</td>"
      + '<td style="white-space:nowrap">'
      + '<button class="star' + (FAVS.has(n.id) ? " on" : "") + '" data-node-act="fav" data-node="'
      + esc(n.id) + '" title="收藏">' + (FAVS.has(n.id) ? "★" : "☆") + "</button>"
      + '<button class="btn ghost sm" data-node-act="test" data-node="' + esc(n.id) + '">测</button> '
      + '<button class="btn gold sm" data-node-act="menu" data-node="' + esc(n.id) + '">切到出口 ▾</button>'
      + "</td></tr>";
  }).join("");
}
async function nodeAction(act, nodeId, btn){
  const n = NODES.find(x => x.id === nodeId);
  try{
    if(act === "fav"){
      await busy(btn, null, async () => {
        const d = await api("./api/toggle_favorite", {body:{id:nodeId}});
        if(Array.isArray(d.favorite_node_ids)) FAVS = new Set(d.favorite_node_ids);
        else FAVS.has(nodeId) ? FAVS.delete(nodeId) : FAVS.add(nodeId);
        toast(FAVS.has(nodeId) ? "已收藏 ⭐" : "已取消收藏");
        renderPool(); renderExits();
      });
      return;
    }
    if(act === "test"){
      await busy(btn, "测…", async () => {
        await api("./api/test_nodes", {body:{ids:[nodeId]}, timeout:120000});
        toast("节点 " + (n ? nIp(n) : nodeId) + " 检测完成，正在刷新结果…");
        await loadAll(true);
      });
      return;
    }
    if(act === "menu"){ openExitMenu(btn, nodeId); return; }
  }catch(err){ toast("操作失败：" + err.message); }
}
function openExitMenu(btn, nodeId){
  const m = $("exitMenu");
  const n = NODES.find(x => x.id === nodeId);
  const label = n ? (nCC(n) + " " + ccName(nCC(n)) + " " + nIp(n)) : nodeId;
  m.innerHTML = '<div style="padding:9px 12px;color:var(--muted);font-size:12.5px">把 '
    + esc(label) + " 切到哪个出口？（共 " + EXITS.length + " 个）</div>"
    + (EXITS.length ? EXITS.map(e => {
        const cc = String(e.country || "").toUpperCase();
        const score = typeof e.purity === "number" ? e.purity : -1;
        return '<button data-menu-exit="' + esc(e.id) + '" data-menu-node="' + esc(nodeId) + '"'
          + ' style="display:flex;width:100%;align-items:center;gap:10px;padding:11px 12px;border:0;'
          + 'border-radius:11px;cursor:pointer;background:transparent;color:var(--text);text-align:left"'
          + ' onmouseover="this.style.background=\'rgba(245,185,66,.16)\'"'
          + ' onmouseout="this.style.background=\'transparent\'">'
          + '<b style="color:var(--gold)">出口 ' + esc(e.id) + "</b>"
          + "<span>" + esc(cc) + " " + esc(ccName(cc)) + "</span>"
          + '<span class="mono" style="margin-left:auto;color:var(--muted);font-size:12px">'
          + esc(e.exit_ip || e.node_ip || "—") + "</span>"
          + '<span class="score ' + scoreClass(score) + '">' + (score >= 0 ? score : "未测") + "</span>"
          + "</button>";
      }).join("") : '<div style="padding:12px;color:var(--muted)">暂无出口</div>');
  m.style.display = "block";
  const r = btn.getBoundingClientRect();
  m.style.left = Math.max(8, Math.min(r.left, innerWidth - 328)) + "px";
  m.style.top = Math.max(8, Math.min(r.bottom + 8, innerHeight - m.offsetHeight - 16)) + "px";
}
function closeExitMenu(){ $("exitMenu").style.display = "none"; }

/* ============ 挑 IP 弹窗 ============ */
let pickerExit = null, pickedNode = "";
function openPicker(exitId){
  pickerExit = exitId; pickedNode = "";
  $("pickerTitle").textContent = "出口 " + exitId + " · 挑 IP";
  /* 国家筛选默认带入该出口锁定的国家（固定地区取 policy.country；
     自动/固定 IP 取当前节点国家），免得锁了英国打开还是上次的日本 */
  const e = findExit(exitId) || {};
  const pol = e.policy || {};
  const cc = String((modeValue(e) === "region" ? pol.country : e.country) || "").toUpperCase();
  const sel = $("pCountry");
  if(cc && ![...sel.options].some(o => o.value === cc)){
    const o = document.createElement("option");
    o.value = cc; o.textContent = cc + " " + ccName(cc);
    sel.appendChild(o);
  }
  sel.value = cc;
  renderPicker();
  $("pickerMask").classList.add("show");
}
function pickerRows(){
  const c = $("pCountry").value, t = $("pType").value,
        sort = $("pSort").value, q = $("pQ").value.trim().toLowerCase();
  const bound = boundNodeIds(Number(pickerExit));
  let rows = POOL.filter(n => {
    const cc = String(n.country || "").toUpperCase();
    if(c && cc !== c) return false;
    if(t && normType(n.type) !== t) return false;
    if(q && !((n.ip || "") + " " + (n.id || "")).toLowerCase().includes(q)) return false;
    return true;
  }).map(n => ({...n, _lat: nodeLatById(n.id), _bound: bound.has(n.id)}));
  rows.sort((a,b) => sort === "lat"
    ? (a._lat == null ? 1e9 : a._lat) - (b._lat == null ? 1e9 : b._lat)
    : (b.score ?? -1) - (a.score ?? -1));
  return rows;
}
function renderPicker(){
  const rows = pickerRows();
  const shown = rows.slice(0, 100);
  $("pickerList").innerHTML = (shown.map(n => {
    const cc = String(n.country || "").toUpperCase();
    const score = typeof n.score === "number" ? n.score : -1;
    const tl = typeLabel(n.type);
    const sel = pickedNode === n.id;
    return '<label class="pickItem' + (sel ? " sel" : "") + '"'
      + (n._bound ? ' style="opacity:.45"' : "") + ">"
      + '<input type="radio" name="pick" value="' + esc(n.id) + '"'
      + (sel ? " checked" : "") + (n._bound ? " disabled" : "") + ">"
      + '<span style="flex:1;min-width:0"><b>' + esc(cc) + " · " + esc(ccName(cc)) + "</b> "
      + '<span class="pill ' + tl[1] + '">' + tl[0] + "</span>"
      + (n.proto ? ' <span style="color:var(--muted);font-size:12px">' + esc(String(n.proto).toUpperCase()) + "</span>" : "")
      + (n._bound ? ' <span class="pill wait">已被其他出口占用</span>' : "")
      + '<br><span class="mono" style="color:var(--muted);font-size:13px">' + esc(n.ip || n.id) + "</span></span>"
      + '<span style="text-align:right"><span class="score ' + scoreClass(score)
      + '" style="font-size:19px">' + (score >= 0 ? score : "未测") + "</span>"
      + '<span style="color:var(--muted);font-size:12px"> 纯净度</span><br>'
      + riskBadge(n.shared_risk || "unknown")
      + '<span class="mono" style="color:var(--muted);font-size:12.5px"> '
      + (n._lat != null ? Math.round(n._lat) + "ms" : "延迟—") + "</span></span>"
      + "</label>";
  }).join("") || '<p style="color:var(--muted)">池内没有符合条件的节点，先刷新节点池或换个筛选。</p>')
    + (rows.length > shown.length
      ? '<p style="color:var(--muted);font-size:13px">共 ' + rows.length + " 个候选，只显示前 "
        + shown.length + " 个，用筛选/搜索缩小范围。</p>" : "");
  $("pickerList").querySelectorAll('input[name="pick"]').forEach(r =>
    r.addEventListener("change", () => { pickedNode = r.value; renderPicker(); }));
}
async function checkPickerPurity(btn){
  /* 只测当前筛选里显示出来且未测的节点；已测的走后端缓存，不重复消耗额度 */
  const ids = pickerRows().slice(0, 100)
    .filter(n => typeof n.score !== "number" || n.score < 0)
    .map(n => n.id).filter(Boolean);
  if(!ids.length){ toast("当前列表没有未测节点，纯净度都测过了"); return; }
  await busy(btn, "检测中…", async () => {
    let done = 0, quota = false;
    /* 后端单次上限 20 个，分批串行 */
    for(let i = 0; i < ids.length && !quota; i += 20){
      const d = await api("./api/check_purity", {body:{ids: ids.slice(i, i+20)}, timeout:180000});
      const results = d.results || {};
      POOL.forEach(n => {
        const r = results[n.id];
        if(r && typeof r.score === "number") n.score = r.score;
      });
      done += Object.values(results).filter(r => r && typeof r.score === "number").length;
      quota = !!d.quota_exceeded;
      renderPicker();
    }
    $("pSort").value = "score";
    renderPicker();
    toast(quota
      ? "今日纯净度检测额度已用完，已测 " + done + " 个，剩下的明天再测"
      : "纯净度检测完成：" + done + " 个节点已出分，已按纯净度优先排序 ✅");
  }).catch(err => toast("测纯净度失败：" + err.message));
}
async function confirmPicker(btn){
  if(!pickedNode){ toast("先选一个 IP 再钉"); return; }
  await busy(btn, "切换中…", async () => {
    await api("./api/exits/set_fixed", {body:{exit:Number(pickerExit), node_id:pickedNode}, timeout:90000});
    $("pickerMask").classList.remove("show");
    toast("出口 " + pickerExit + " 已钉住所选 IP（固定 IP 模式）✅");
    await loadExits(true);
  }).catch(err => { toast("挑 IP 失败：" + err.message); loadExits(true); });
}

/* ============ 换国家弹窗 ============ */
let countryExit = null, pickedCountry = "";
function openCountry(exitId){
  countryExit = exitId;
  const e = findExit(exitId);
  pickedCountry = String((e && e.policy && e.policy.country) || (e && e.country) || "").toUpperCase();
  $("countryTitle").textContent = "出口 " + exitId + " · 换国家";
  const counts = {};
  POOL.forEach(n => { const c = String(n.country || "").toUpperCase(); if(c) counts[c] = (counts[c]||0)+1; });
  const list = Object.entries(counts).sort((a,b) => b[1]-a[1]);
  $("countryGrid").innerHTML = list.length ? list.map(([c,v]) =>
    '<button data-country="' + esc(c) + '"' + (c === pickedCountry ? ' class="sel"' : "") + ">"
    + esc(c) + " " + esc(ccName(c)) + "<small>池内 " + v + " 个节点</small></button>").join("")
    : '<p style="color:var(--muted);grid-column:1/-1">节点池暂无候选国家，先刷新节点池。</p>';
  $("countryGrid").querySelectorAll("[data-country]").forEach(b =>
    b.addEventListener("click", () => {
      pickedCountry = b.dataset.country;
      $("countryGrid").querySelectorAll("button").forEach(x =>
        x.classList.toggle("sel", x === b));
    }));
  $("countryMask").classList.add("show");
}
async function confirmCountry(btn){
  if(!pickedCountry){ toast("先选一个国家"); return; }
  const e = findExit(countryExit);
  const ipType = (e && e.policy && e.policy.ip_type) || "any";
  await busy(btn, "切换中…", async () => {
    await api("./api/exits/set_mode", {body:{exit:Number(countryExit), mode:"auto"}});
    const d = await api("./api/exits/set_policy",
      {body:{exit:Number(countryExit), country:pickedCountry, ip_type:ipType}, timeout:90000});
    $("countryMask").classList.remove("show");
    toast(d.message || ("出口 " + countryExit + " 已切到" + ccName(pickedCountry) + " ✅"));
    await loadExits(true);
  }).catch(err => { toast("换国家失败：" + err.message); loadExits(true); });
}

/* ============ 单口代理账号弹窗 ============ */
let authExit = null;
function openAuth(exitId){
  authExit = exitId;
  const e = findExit(exitId);
  $("authTitle").textContent = "出口 " + exitId + " · 代理账号";
  $("authHint").textContent = e && e.auth_mode === "own"
    ? "当前使用独立账号 " + (e.auth_user || "") + "。改完立即生效，已连接的客户端需换新账号重连；也可恢复共用账号。"
    : "当前使用共用账号 " + ((e && e.auth_user) || SHARED_USER || "") + "。在这里给该口单独设账号密码，改完立即生效。";
  $("authUser").value = e && e.auth_mode === "own" ? (e.auth_user || "") : "";
  $("authPass").value = "";
  $("btnClearAuth").disabled = !(e && e.auth_mode === "own");
  $("authMask").classList.add("show");
}

/* ============ 设置页 ============ */
function fillSettings(){
  if(document.activeElement && $("page-set").contains(document.activeElement) &&
     ["INPUT","SELECT","TEXTAREA"].includes(document.activeElement.tagName)) return;
  $("sRoutingMode").value = STATE.routing_mode || "auto";
  $("sForceCountry").value = String(STATE.force_country || "").toUpperCase();
  $("sRoutingIpType").value = STATE.routing_ip_type || "all";
  if(STATE.probe_concurrency != null) $("sProbeConc").value = STATE.probe_concurrency;
  if(STATE.proxy_port != null) $("sProxyPort").value = STATE.proxy_port;
  $("sProxyMode").value = STATE.proxy_mode || "both";
  const dc = STATE.discovery_countries;
  $("sDiscovery").textContent = Array.isArray(dc) && dc.length
    ? dc.map(c => String(c).toUpperCase() + " " + ccName(String(c).toUpperCase())).join(" / ")
    : (dc ? String(dc) : "–");
  $("sLastCheck").textContent = STATE.last_check_message || "–";
  if(STATE.username) $("cUsername").value = STATE.username;
  if(STATE.port != null) $("cPort").value = STATE.port;
  if(STATE.secret_path) $("cSecret").value = STATE.secret_path;
}
async function loadScam(){
  try{
    const d = await api("./api/scamalytics_config", {timeout:15000});
    scamLoaded = true;
    if(d.user) $("scamUser").value = d.user;
    if(d.host) $("scamHost").value = d.host;
    $("scamKey").placeholder = d.configured
      ? "已配置 " + (d.key_masked || "") + "，留空不修改" : "粘贴欢迎邮件里的 key";
    $("scamStatus").textContent = d.configured
      ? "已启用" + (d.source ? "（来源：" + (d.source === "panel" ? "面板保存" : "环境变量") + "）" : "")
        + (d.today_used != null ? "，今日已用 " + d.today_used +
            (d.daily_limit != null ? " / " + d.daily_limit : "") + " 次（本地上限）" : "")
      : "未配置，当前使用兜底数据源验纯净度";
  }catch(e){
    $("scamStatus").textContent = "读取 Scamalytics 配置失败：" + e.message;
  }
}
function logCat(l){
  const txt = ((l.level || "") + " " + (l.type || "") + " " + (l.module || "") + " " +
               (l.message || l.text || "")).toLowerCase();
  if(/error|fail|错误|失败|异常|exception/.test(txt)) return "error";
  if(/switch|切换|换优|换节点|兜底/.test(txt)) return "switch";
  if(/probe|探测|巡检|检测|check/.test(txt)) return "probe";
  if(/connect|连接|隧道|出口|vpn|proxy/.test(txt)) return "conn";
  return "other";
}
let LOGS = [];
function renderLogs(){
  const f = $("logFilter").value;
  const rows = LOGS.filter(l => !f || logCat(l) === f);
  $("logCount").textContent = "显示 " + rows.length + " / " + LOGS.length + " 条";
  $("logBox").innerHTML = rows.length ? rows.slice(-400).map(l => {
    const time = l.time || l.timestamp || l.ts || "";
    const level = l.level || l.type || "";
    const msg = l.message || l.text || l.msg || JSON.stringify(l);
    const cat = logCat(l);
    const color = cat === "error" ? "var(--red)" : cat === "switch" ? "var(--gold)"
                : cat === "probe" ? "var(--cyan)" : "#b9c6f2";
    return '<div style="color:' + color + '">'
      + (time ? "[" + esc(fmtTime(time)) + "] " : "")
      + (level ? "[" + esc(level) + "] " : "")
      + (l.module ? "[" + esc(l.module) + "] " : "")
      + esc(msg) + "</div>";
  }).join("") : "没有符合筛选的日志。";
  $("logBox").scrollTop = $("logBox").scrollHeight;
}
async function loadLogs(btn){
  await busy(btn, "刷新中…", async () => {
    const d = await api("./api/logs", {timeout:20000});
    LOGS = Array.isArray(d.logs) ? d.logs : (Array.isArray(d) ? d : []);
    logsLoaded = true;
    renderLogs();
  }).catch(err => toast("加载日志失败：" + err.message));
}

/* ============ 导航 ============ */
function gotoPage(page){
  curPage = page;
  document.querySelectorAll("#nav button[data-page], #tabbar button").forEach(b =>
    b.classList.toggle("on", b.dataset.page === page));
  document.querySelectorAll(".page").forEach(p =>
    p.classList.toggle("on", p.id === "page-" + page));
  window.scrollTo({top:0, behavior:"smooth"});
  if(page === "pool" && !NODES.length) loadNodes();
  if(page === "set"){
    if(!logsLoaded) loadLogs();
    if(!scamLoaded) loadScam();
    fillSettings();
  }
}

/* ============ 事件绑定 ============ */
document.querySelectorAll("#nav button[data-page], #tabbar button").forEach(b =>
  b.addEventListener("click", () => gotoPage(b.dataset.page)));

$("exitGrid").addEventListener("click", ev => {
  const btn = ev.target.closest("[data-act]");
  if(btn) exitAction(btn.dataset.act, btn.dataset.exit, btn);
});
$("exitGrid").addEventListener("change", ev => {
  if(ev.target.matches("[data-mode]")) onModeChange(ev.target);
  if(ev.target.matches("[data-iptype]")) onIpTypeChange(ev.target);
});
$("exitCountSel").addEventListener("change", async ev => {
  const count = Number(ev.target.value);
  ev.target.disabled = true;
  try{
    const d = await api("./api/exits/set_count", {body:{count}, timeout:90000});
    toast(d.warning || ("已切换为 " + count + " 个出口，节点池的切换菜单会自动跟随"));
    await loadExits(true);
  }catch(err){
    toast("调整出口数量失败：" + err.message);
    renderCountSel();
  }finally{ ev.target.disabled = false; }
});
async function refreshPool(btn){
  await busy(btn, "刷新中…", async () => {
    const d = await api("./api/refresh_nodes", {body:{}, timeout:120000});
    toast(d.message || "节点池刷新已触发，正在拉取最新列表…");
    await loadAll(true);
  }).catch(err => toast("刷新节点池失败：" + err.message));
}
$("btnRefreshPool").addEventListener("click", ev => refreshPool(ev.currentTarget));
$("btnPoolRefresh").addEventListener("click", ev => refreshPool(ev.currentTarget));
$("btnCheckAll").addEventListener("click", async ev => {
  if(!EXITS.length){ toast("暂无出口可检测"); return; }
  await busy(ev.currentTarget, "检测中…", async () => {
    const results = [];
    for(const e of EXITS){
      try{
        const d = await api("./api/exits/check", {body:{exit:Number(e.id)}, timeout:60000});
        results.push("出口" + e.id + " " + checkSummary(d.result));
      }catch(err){ results.push("出口" + e.id + " 检测失败：" + err.message); }
    }
    toast(results.join("；"));
    await loadExits(true);
  });
});
$("btnCopyAll").addEventListener("click", () => {
  if(!EXITS.length){ toast("暂无出口可复制"); return; }
  copyText(EXITS.map(proxyAddr).join("\n"), "已复制全部 " + EXITS.length + " 个代理地址，去指纹浏览器粘贴吧 ✅");
});

/* 节点池筛选/分页/批量 */
["fCountry","fType","fStatus","fSort","fQ"].forEach(id =>
  $(id).addEventListener("input", () => { poolPage = 1; renderPool(); }));
$("pgFirst").addEventListener("click", () => { poolPage = 1; renderPool(); });
$("pgPrev").addEventListener("click", () => { poolPage = Math.max(1, poolPage-1); renderPool(); });
$("pgNext").addEventListener("click", () => { poolPage += 1; renderPool(); });
$("pgLast").addEventListener("click", () => { poolPage = poolPageRows().pages; renderPool(); });
$("nodeBody").addEventListener("click", ev => {
  const btn = ev.target.closest("[data-node-act]");
  if(btn) nodeAction(btn.dataset.nodeAct, btn.dataset.node, btn);
});
$("exitMenu").addEventListener("click", async ev => {
  const btn = ev.target.closest("[data-menu-exit]");
  if(!btn) return;
  closeExitMenu();
  try{ await doSwitch(btn.dataset.menuExit, btn.dataset.menuNode, null); }
  catch(err){ toast("切换失败：" + err.message); loadExits(true); }
});
document.addEventListener("click", ev => {
  const m = $("exitMenu");
  if(m.style.display === "block" && !m.contains(ev.target) &&
     !ev.target.closest('[data-node-act="menu"]')) closeExitMenu();
});
$("btnTestPage").addEventListener("click", async ev => {
  const ids = poolPageRows().pageRows.map(n => n.id).filter(Boolean);
  if(!ids.length){ toast("本页没有节点可检测"); return; }
  await busy(ev.currentTarget, "检测中…", async () => {
    /* 后端单次上限默认 5 个，分批串行测完整页 */
    for(let i = 0; i < ids.length; i += 5)
      await api("./api/test_nodes", {body:{ids: ids.slice(i, i+5)}, timeout:180000});
    toast("本页 " + ids.length + " 个节点检测完成，正在刷新结果…");
    await loadAll(true);
  }).catch(err => toast("批量检测失败：" + err.message));
});
$("btnFireEye").addEventListener("click", async ev => {
  const ids = poolPageRows().pageRows.map(n => n.id).filter(Boolean);
  if(!ids.length){ toast("本页没有节点可验"); return; }
  await busy(ev.currentTarget, "验纯中…", async () => {
    const d = await api("./api/check_purity", {body:{ids}, timeout:180000});
    toast(d.message || ("火眼金睛已验完本页 " + ids.length + " 个节点纯净度，正在刷新…"));
    await loadAll(true);
  }).catch(err => toast("火眼金睛失败：" + err.message));
});
$("btnClearPurity").addEventListener("click", () =>
  toast("后端暂未提供清除纯净度缓存的接口，缓存会随节点刷新自动过期；想立即重验可用「火眼金睛」"));

/* 弹窗通用关闭 */
document.querySelectorAll("[data-close]").forEach(b =>
  b.addEventListener("click", () => $(b.dataset.close).classList.remove("show")));
["countryMask","pickerMask","authMask"].forEach(id =>
  $(id).addEventListener("click", ev => { if(ev.target.id === id) $(id).classList.remove("show"); }));
document.addEventListener("keydown", ev => {
  if(ev.key === "Escape"){
    ["countryMask","pickerMask","authMask"].forEach(id => $(id).classList.remove("show"));
    closeExitMenu();
  }
});
["pCountry","pType","pSort","pQ"].forEach(id =>
  $(id).addEventListener("input", renderPicker));
$("btnConfirmPicker").addEventListener("click", ev => confirmPicker(ev.currentTarget));
$("btnPickerPurity").addEventListener("click", ev => checkPickerPurity(ev.currentTarget));
$("btnConfirmCountry").addEventListener("click", ev => confirmCountry(ev.currentTarget));

/* 单口账号 */
$("authForm").addEventListener("submit", async ev => {
  ev.preventDefault();
  const user = $("authUser").value.trim(), pass = $("authPass").value;
  if(!user || !pass){ toast("账号和密码都要填"); return; }
  await busy($("btnSaveAuth"), "保存中…", async () => {
    const d = await api("./api/exits/set_auth_exit", {body:{exit:Number(authExit), user, pass}});
    patchExitAuth(authExit, d.exit_auth); renderExits();
    $("authMask").classList.remove("show");
    toast("出口 " + authExit + " 独立账号已保存 ✅");
    await loadExits(true);
  }).catch(err => toast("保存失败：" + err.message));
});
$("btnClearAuth").addEventListener("click", async ev => {
  if(!confirm("出口 " + authExit + " 恢复使用共用账号？")) return;
  await busy(ev.currentTarget, "处理中…", async () => {
    const d = await api("./api/exits/clear_auth_exit", {body:{exit:Number(authExit)}});
    patchExitAuth(authExit, d.exit_auth); renderExits();
    $("authMask").classList.remove("show");
    toast("出口 " + authExit + " 已恢复共用账号 ✅");
    await loadExits(true);
  }).catch(err => toast("操作失败：" + err.message));
});

/* 设置表单 */
$("settingsForm").addEventListener("submit", async ev => {
  ev.preventDefault();
  const routingMode = $("sRoutingMode").value;
  const forceCountry = $("sForceCountry").value;
  if(routingMode === "fixed_region" && !forceCountry){
    toast("固定地区模式要先选一个锁定的国家"); return;
  }
  const body = {
    proxy_port: Number($("sProxyPort").value) || STATE.proxy_port,
    routing_mode: routingMode,
    force_country: forceCountry,
    routing_ip_type: $("sRoutingIpType").value,
    probe_concurrency: Number($("sProbeConc").value) || STATE.probe_concurrency || 3,
    proxy_mode: $("sProxyMode").value
    /* proxy_user / proxy_pass 不带：共用账号在上方表单单独改，留空不改 */
  };
  await busy($("btnSaveSettings"), "保存中…", async () => {
    const d = await api("./api/update_settings", {body, timeout:60000});
    toast(d.message || "设置已保存，立即生效 ✅");
    if(d.restart_needed) toast("设置已保存，服务正在重启，几秒后刷新页面");
    await loadNodes(true);
  }).catch(err => toast("保存设置失败：" + err.message));
});
$("sharedAuthForm").addEventListener("submit", async ev => {
  ev.preventDefault();
  const user = $("sharedAuthUser").value.trim(), pass = $("sharedAuthPass").value;
  if(!user || !pass){ toast("共用账号和密码都要填"); return; }
  await busy($("btnSaveSharedAuth"), "保存中…", async () => {
    const d = await api("./api/exits/set_auth", {body:{user, pass}});
    if(d.shared_user) SHARED_USER = d.shared_user;
    if(d.exits_auth) Object.keys(d.exits_auth).forEach(id => patchExitAuth(id, d.exits_auth[id]));
    renderExits();
    $("sharedAuthPass").value = "";
    toast("共用代理账号已更新，全部出口的复制地址已同步 ✅");
    await loadExits(true);
  }).catch(err => toast("保存失败：" + err.message));
});
$("credForm").addEventListener("submit", async ev => {
  ev.preventDefault();
  const username = $("cUsername").value.trim();
  const password = $("cPassword").value;
  const port = Number($("cPort").value);
  const secretPath = $("cSecret").value.trim();
  if(!username){ toast("面板账号不能为空"); return; }
  if(!port || port < 1 || port > 65535){ toast("网页管理端口要在 1–65535 之间"); return; }
  if(!/^[A-Za-z0-9]+$/.test(secretPath)){ toast("登录安全后缀只能由字母和数字组成"); return; }
  if(!confirm("确认保存面板账号设置？改账号/密码后需重新登录，改端口/后缀会重启面板。")) return;
  await busy($("btnSaveCred"), "保存中…", async () => {
    const d = await api("./api/update_credentials",
      {body:{username, password, port, secret_path:secretPath}, timeout:60000});
    $("cPassword").value = "";
    if(d.restart_needed){
      toast("已保存，面板重启中，4 秒后跳转到新地址…");
      setTimeout(() => {
        location.href = location.protocol + "//" + location.hostname + ":" + port + "/" + secretPath + "/";
      }, 4000);
    }else if(d.reauth_required){
      toast("账号密码已保存，请重新登录…");
      setTimeout(() => location.reload(), 1500);
    }else{
      toast(d.message || "面板账号已保存 ✅");
      await loadNodes(true);
    }
  }).catch(err => toast("保存失败：" + err.message));
});
$("scamForm").addEventListener("submit", async ev => {
  ev.preventDefault();
  const user = $("scamUser").value.trim();
  const key = $("scamKey").value.trim();
  const host = $("scamHost").value.trim();
  if(!user){ toast("请填 API 用户名（欢迎邮件里的 user）"); return; }
  await busy($("btnSaveScam"), "保存中…", async () => {
    const d = await api("./api/scamalytics_config", {body:{user, key, host}, timeout:60000});
    $("scamKey").value = "";
    toast(d.message || "Scamalytics 配置已保存 ✅");
    await loadScam();
  }).catch(err => toast("保存失败：" + err.message));
});
$("btnClearScam").addEventListener("click", async ev => {
  if(!confirm("清除面板保存的 Scamalytics 配置？清除后回退到环境变量，没配环境变量就用兜底数据源。")) return;
  await busy(ev.currentTarget, "清除中…", async () => {
    const d = await api("./api/scamalytics_config", {body:{clear:true}, timeout:60000});
    $("scamUser").value = ""; $("scamKey").value = ""; $("scamHost").value = "";
    toast(d.message || "已清除 ✅");
    await loadScam();
  }).catch(err => toast("清除失败：" + err.message));
});
async function checkUpdate(btn){
  $("updateStatus").textContent = "正在检查…";
  await busy(btn, "检查中…", async () => {
    const d = await api("./api/check_update", {timeout:60000});
    let txt;
    if(d.update_available){
      txt = "发现新版 " + (d.latest_tag || d.latest || d.latest_version || "");
      if(d.update_command) txt += "，升级命令：" + d.update_command;
    }else if(d.message) txt = d.message;
    else txt = "当前 " + (d.current_version_label || d.current_version || "") + " 已是最新正式版";
    $("updateStatus").textContent = txt;
    toast(txt);
  }).catch(err => {
    $("updateStatus").textContent = "检查失败：" + err.message;
    toast("检查更新失败：" + err.message);
  });
}
$("btnCheckUpdate").addEventListener("click", ev => checkUpdate(ev.currentTarget));
$("btnNavCheckUpdate").addEventListener("click", ev => checkUpdate(ev.currentTarget));
$("btnLogout").addEventListener("click", async ev => {
  if(!confirm("退出登录？")) return;
  await busy(ev.currentTarget, "退出中…", async () => {
    await api("./api/logout", {body:{}});
    location.reload();
  }).catch(err => toast("退出失败：" + err.message));
});
$("logFilter").addEventListener("change", renderLogs);
$("btnRefreshLogs").addEventListener("click", ev => loadLogs(ev.currentTarget));

/* ============ 启动与自动刷新 ============ */
loadAll();
setInterval(() => { if(!document.hidden) loadExits(true); }, 15000);
setInterval(() => { if(!document.hidden && curPage === "pool") loadNodes(true); }, 60000);
</script>
</body>
</html>
"""

def check_proxy_health() -> dict[str, Any]:
    # 1. 检测代理服务端口是否在监听
    is_ipv6 = ":" in LOCAL_PROXY_HOST
    af = socket.AF_INET6 if is_ipv6 else socket.AF_INET
    s = None
    try:
        s = socket.socket(af, socket.SOCK_STREAM)
        s.settimeout(1.5)
        connect_host = LOCAL_PROXY_HOST
        if connect_host in ("::", "0.0.0.0", ""):
            connect_host = "::1" if is_ipv6 else "127.0.0.1"
        try:
            s.connect((connect_host, LOCAL_PROXY_PORT))
        except Exception as e:
            if connect_host == "::1":
                s.close()
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(1.5)
                s.connect(("127.0.0.1", LOCAL_PROXY_PORT))
            else:
                raise e
    except Exception as e:
        diag = vpn_utils.diagnose_local_obstructions(LOCAL_PROXY_PORT, host=LOCAL_PROXY_HOST)
        diag_msg = diag[1] if diag else f"端口 {LOCAL_PROXY_PORT} 连接失败，原因: {e}"
        return {
            "ok": False,
            "error": f"代理服务未运行 ({diag_msg})"
        }
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass

    # 2. 检测虚拟网卡 tun0 是否存在 (Linux 下)
    tun_path = Path("/sys/class/net/tun0")
    if sys.platform.startswith("linux") and not tun_path.exists():
        return {
            "ok": False,
            "error": "[错误代码 3004] [ERR_ROUTE_DEV_NOT_FOUND] VPN 虚拟网卡 (tun0) 未启用，请确保当前已成功连接 VPN 节点"
        }

    # 3. 使用 curl 通过本地 SOCKS5 代理接口测试 IP 与实际延迟
    def _curl_check_ip(url: str) -> dict[str, Any] | None:
        proxy_hosts = []
        if LOCAL_PROXY_HOST == "::":
            proxy_hosts = ["[::1]", "127.0.0.1"]
        elif LOCAL_PROXY_HOST == "0.0.0.0":
            proxy_hosts = ["127.0.0.1"]
        elif ":" in LOCAL_PROXY_HOST:
            proxy_hosts = [f"[{LOCAL_PROXY_HOST}]", "127.0.0.1"]
        else:
            proxy_hosts = [LOCAL_PROXY_HOST]

        for p_host in proxy_hosts:
            proxy_url = f"socks5h://{p_host}:{LOCAL_PROXY_PORT}"
            proxy_user, proxy_pass = proxy_server.get_proxy_credentials()
            cmd = [
                "curl", "-s",
                "-w", "\n%{time_total} %{http_code}",
                "-x", proxy_url,
                url,
                "--max-time", "5"
            ]
            if proxy_user is not None and proxy_pass is not None:
                cmd.extend(["--proxy-user", f"{proxy_user}:{proxy_pass}"])
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=6)
                if res.returncode == 0:
                    lines = res.stdout.strip().splitlines()
                    if len(lines) >= 2:
                        ip = lines[0].strip()
                        time_info = lines[1].strip().split()
                        if len(time_info) == 2:
                            total_time_str, http_code = time_info
                            if http_code == "200" and ip:
                                latency_ms = int(float(total_time_str) * 1000)
                                return {"ok": True, "ip": ip, "latency_ms": latency_ms}
            except Exception:
                pass
        return None

    try:
        result = _curl_check_ip("http://ip.sb")
        if result:
            return result
        result = _curl_check_ip("http://api.ipify.org")
        if result:
            return result
            
        # 此时外网测试失败，检测本地代理端口是否依然能连通。若仍能连通，直接抛出出口测试失败，不调用占用诊断
        port_still_listening = False
        test_sock = None
        try:
            test_sock = socket.socket(af, socket.SOCK_STREAM)
            test_sock.settimeout(1.0)
            connect_host = LOCAL_PROXY_HOST
            if connect_host in ("::", "0.0.0.0", ""):
                connect_host = "::1" if is_ipv6 else "127.0.0.1"
            try:
                test_sock.connect((connect_host, LOCAL_PROXY_PORT))
                port_still_listening = True
            except Exception:
                if connect_host == "::1":
                    test_sock.close()
                    test_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    test_sock.settimeout(1.0)
                    test_sock.connect(("127.0.0.1", LOCAL_PROXY_PORT))
                    port_still_listening = True
        except Exception:
            pass
        finally:
            if test_sock is not None:
                try:
                    test_sock.close()
                except Exception:
                    pass

        if not port_still_listening:
            diag = vpn_utils.diagnose_local_obstructions(LOCAL_PROXY_PORT, host=LOCAL_PROXY_HOST)
            if diag:
                return {"ok": False, "error": f"出口连接测试失败 | 本机诊断结果: {diag[1]}"}
            
        return {"ok": False, "error": "出口连接测试失败 (ip.sb 和 api.ipify.org 均无法连通，可能是节点已失效或 VPS 防火墙限制了 UDP/TCP 出站端口)"}
    except Exception as e:
        return {"ok": False, "error": f"出口连接测试异常: {e}"}

def reset_proxy_failure_counter(node_id: str = "") -> None:
    global consecutive_proxy_failures, last_proxy_failure_node_id
    with lock:
        consecutive_proxy_failures = 0
        last_proxy_failure_node_id = node_id

def record_proxy_failure(node_id: str) -> int:
    global consecutive_proxy_failures, last_proxy_failure_node_id
    with lock:
        if node_id != last_proxy_failure_node_id:
            consecutive_proxy_failures = 0
            last_proxy_failure_node_id = node_id
        consecutive_proxy_failures += 1
        return consecutive_proxy_failures

def background_proxy_checker() -> None:
    global last_checker_heartbeat, is_connecting
    time.sleep(30)
    while True:
        last_checker_heartbeat = time.time()
        try:
            if is_connecting:
                time.sleep(5)
                continue

            checked_node_id = active_openvpn_node_id
            res = check_proxy_health()
            if checked_node_id != active_openvpn_node_id:
                continue
            if res["ok"]:
                reset_proxy_failure_counter(checked_node_id)
                set_state(
                    proxy_ok=True,
                    proxy_ip=res["ip"],
                    proxy_latency_ms=res["latency_ms"],
                    proxy_error=""
                )
                log_to_json("INFO", "Proxy", f"代理可用，IP: {res['ip']}, 延迟: {res['latency_ms']} ms")
            else:
                error_msg = res.get("error", "未知错误")
                failure_count = record_proxy_failure(checked_node_id) if checked_node_id else 0
                process_exited = bool(checked_node_id) and not active_openvpn_running()
                should_recover = process_exited or failure_count >= PROXY_FAILURE_THRESHOLD
                if checked_node_id:
                    print(f"[警告] {LOCAL_PROXY_PORT} 端口本地代理当前不可用！原因: {error_msg}", flush=True)
                    log_to_json(
                        "WARNING",
                        "Proxy",
                        f"代理不可用 ({failure_count}/{PROXY_FAILURE_THRESHOLD}): {error_msg}",
                    )
                display_error = error_msg
                if checked_node_id and not process_exited and not should_recover:
                    display_error = f"{error_msg}（连续失败 {failure_count}/{PROXY_FAILURE_THRESHOLD}，暂不切换）"
                set_state(
                    proxy_ok=False,
                    proxy_ip="-",
                    proxy_latency_ms=0,
                    proxy_error=display_error,
                )

                # A dead OpenVPN process is recovered immediately. Transient
                # external probe failures must cross the configured threshold.
                if checked_node_id and should_recover:
                    reset_proxy_failure_counter(checked_node_id)
                    ui_cfg = load_ui_config()
                    routing_mode = ui_cfg.get("routing_mode", "auto")
                    if routing_mode != "fixed_ip":
                        with lock:
                            nodes = read_nodes()
                            active_node = next((n for n in nodes if n.get("id") == checked_node_id), None)
                            if active_node:
                                mark_blacklisted(active_node, f"代理连通性检测失败: {error_msg}")
                                active_node["probe_status"] = "unavailable"
                                write_json(NODES_FILE, nodes)
                        auto_switch_node()
                    else:
                        print(f"[代理守护线程] 固定 IP 模式下代理不可用，正在尝试重启连接同一节点: {checked_node_id}", flush=True)
                        try:
                            connect_node(checked_node_id)
                        except Exception as e:
                            print(f"[代理守护线程] 重启固定节点失败: {e}", flush=True)
        except Exception as e:
            print(f"[错误] 代理后台检测发生异常: {e}", flush=True)
            log_to_json("ERROR", "Proxy", f"检测守护线程发生异常: {e}")
        time.sleep(30)

def active_node_pinger() -> None:
    global last_pinger_heartbeat
    while True:
        last_pinger_heartbeat = time.time()
        try:
            if active_openvpn_running() and active_openvpn_node_id:
                nodes = read_nodes()
                node = next((n for n in nodes if n.get("id") == active_openvpn_node_id), None)
                if node:
                    ip = node.get("ip") or node.get("remote_host")
                    port = parse_int(node.get("remote_port"))
                    fallback = parse_int(node.get("ping"))
                    if ip:
                        latency = vpn_utils.ping_latency_ms(ip, port, fallback)
                        if latency > 0:
                            set_state(active_node_latency=f"{latency} ms")
                        else:
                            set_state(active_node_latency="检测超时")
                    else:
                        set_state(active_node_latency="检测超时")
                else:
                    set_state(active_node_latency="检测超时")
            elif is_connecting:
                set_state(active_node_latency="测试中...")
            else:
                set_state(active_node_latency="无活动连接")
        except Exception as e:
            print(f"[ERROR] active_node_pinger error: {e}", flush=True)
        time.sleep(10)


class Handler(BaseHTTPRequestHandler):
    def get_secret_path(self) -> str:
        ui_cfg = load_ui_config()
        return ui_cfg.get("secret_path", "")

    def is_authorized(self) -> bool:
        ui_cfg = load_ui_config()
        pwd = ui_cfg.get("password")
        if not pwd:
            print("[Auth] 管理后台密码为空，已拒绝访问。请检查 ui_auth.json。", flush=True)
            return False
        
        cookie_header = self.headers.get("Cookie", "")
        cookies = {}
        if cookie_header:
            for item in cookie_header.split(";"):
                item = item.strip()
                if "=" in item:
                    k, v = item.split("=", 1)
                    cookies[k.strip()] = v.strip()
        
        session_token = cookies.get("session")
        if not session_token:
            return False
            
        purge_expired_sessions()
        with lock:
            exp_time = active_sessions.get(session_token)
            if exp_time is not None and exp_time > time.time():
                return True
        return False

    def validate_path(self) -> str:
        secret_path = self.get_secret_path()
        request_path = urllib.parse.urlsplit(self.path).path
        if not secret_path:
            return request_path
        if request_path == f"/{secret_path}":
            self.send_response(HTTPStatus.FOUND)
            self.send_header("Location", f"/{secret_path}/")
            self.end_headers()
            return ""
        prefix = f"/{secret_path}/"
        if request_path.startswith(prefix):
            return "/" + request_path[len(prefix):]
        self.send_response(HTTPStatus.NOT_FOUND)
        self.end_headers()
        return ""

    def log_message(self, format: str, *args: Any) -> None:
        print(f"[{self.log_date_time_string()}] {format % args}", flush=True)

    def send_bytes(self, body: bytes, content_type: str, status: HTTPStatus = HTTPStatus.OK) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, data: Any, status: HTTPStatus = HTTPStatus.OK) -> None:
        self.send_bytes(json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8", status)

    def read_request_body(self, max_bytes: int = 65536) -> bytes:
        length = parse_int(self.headers.get("Content-Length"))
        if length < 0:
            raise ValueError("Content-Length 无效")
        if length > max_bytes:
            raise ValueError(f"请求体过大，最大允许 {max_bytes} 字节")
        return self.rfile.read(length) if length > 0 else b""

    def read_json_body(self, max_bytes: int = 65536) -> dict[str, Any]:
        body = self.read_request_body(max_bytes)
        if not body:
            return {}
        data = json.loads(body.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("请求 JSON 必须是对象")
        return data

    def do_GET(self) -> None:
        if urllib.parse.urlsplit(self.path).path.startswith("/api/v1/"):
            v1_dispatch(self, "GET")
            return
        effective_path = self.validate_path()
        if effective_path == "": return
        
        if not self.is_authorized():
            if effective_path in ("/", "/index.html"):
                self.send_bytes(LOGIN_HTML.encode("utf-8"), "text/html; charset=utf-8")
                return
            else:
                self.send_json({"error": "Unauthorized"}, HTTPStatus.UNAUTHORIZED)
                return
                
        if effective_path in ("/", "/index.html"):
            self.send_bytes(INDEX_HTML.encode("utf-8"), "text/html; charset=utf-8")
        elif effective_path.startswith("/api/exits"):
            exits_panel_get(self, effective_path)
        elif effective_path == "/api/nodes":
            global last_active_ping_time, last_active_latency, active_openvpn_node_id
            nodes = read_nodes()
            connection_state = get_state()
            connection_ready = connection_ready_for_ui(connection_state)
            active_node = next((n for n in nodes if connection_ready and n.get("id") == active_openvpn_node_id), None)
            for n in nodes:
                n["active"] = bool(connection_ready and n.get("id") == active_openvpn_node_id)
            if active_node:
                ip = active_node.get("ip") or active_node.get("remote_host")
                if ip:
                    now = time.time()
                    if now - last_active_ping_time > 15.0:
                        last_active_ping_time = now
                        def bg_ping(ip_addr: str, port: int, fallback: int) -> None:
                            global last_active_latency
                            try:
                                latency = vpn_utils.ping_latency_ms(ip_addr, port, fallback)
                                if latency > 0:
                                    last_active_latency = latency
                            except Exception:
                                pass
                        threading.Thread(
                            target=bg_ping, 
                            args=(ip, parse_int(active_node.get("remote_port")), parse_int(active_node.get("ping"))),
                            daemon=True
                        ).start()
                    if last_active_latency > 0:
                        active_node["latency_ms"] = last_active_latency
            _probe_map = _load_probe_map()
            _ip_cache = _load_ip_cache_memo()
            _known_ids = {str(n.get("id") or "") for n in nodes}
            nodes.extend(_pool_extra_nodes(_known_ids, _ip_cache))
            _apply_probe_overlay(nodes, _probe_map)
            purity_cache = load_purity_cache()
            now_ts = int(time.time())
            stripped_nodes = []
            for n in nodes:
                stripped = n.copy()
                if "config_text" in stripped:
                    del stripped["config_text"]
                node_ip = str(n.get("ip") or n.get("remote_host") or "")
                cached = purity_cache.get(node_ip) if node_ip else None
                if purity_entry_fresh(cached, now_ts):
                    stripped["purity"] = cached
                stripped_nodes.append(stripped)
            self.send_json({"nodes": stripped_nodes, "state": get_state()})
        elif effective_path == "/api/scamalytics_config":
            settings = scamalytics_settings()
            self.send_json({
                "ok": True,
                "configured": bool(settings["user"] and settings["key"]),
                "user": settings["user"],
                "key_masked": mask_secret(settings["key"]),
                "host": settings["host"],
                "source": settings["source"],
                "today_used": scamalytics_quota_used_today(),
                "daily_limit": SCAMALYTICS_DAILY_LIMIT,
            })
        elif effective_path == "/api/check_update":
            try:
                self.send_json(check_latest_release())
            except Exception as exc:
                self.send_json(
                    {"ok": False, "error": f"无法检查 GitHub 正式版更新: {exc}"},
                    HTTPStatus.BAD_GATEWAY,
                )
        elif effective_path.startswith("/configs/"):
            filename = urllib.parse.unquote(effective_path.removeprefix("/configs/"))
            with lock:
                nodes = read_nodes()
                node = next((n for n in nodes if Path(n.get("config_file", "")).name == filename), None)
            if node and node.get("config_text"):
                self.send_bytes(node["config_text"].encode("utf-8"), "application/x-openvpn-profile")
            else:
                self.send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)
        elif effective_path == "/api/gateway_status":
            web_ui_status = {
                "name": "Web 管理服务",
                "status": "running",
                "details": f"监听地址: {load_ui_config().get('host', UI_HOST)}:{load_ui_config().get('port', UI_PORT)}",
                "error": ""
            }
            proxy_ok = False
            proxy_err = ""
            is_ipv6 = ":" in LOCAL_PROXY_HOST
            af = socket.AF_INET6 if is_ipv6 else socket.AF_INET
            s = None
            try:
                s = socket.socket(af, socket.SOCK_STREAM)
                s.settimeout(0.5)
                connect_host = LOCAL_PROXY_HOST
                if connect_host in ("::", "0.0.0.0", ""):
                    connect_host = "::1" if is_ipv6 else "127.0.0.1"
                try:
                    s.connect((connect_host, LOCAL_PROXY_PORT))
                    proxy_ok = True
                except Exception:
                    if connect_host == "::1":
                        s.close()
                        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        s.settimeout(0.5)
                        s.connect(("127.0.0.1", LOCAL_PROXY_PORT))
                        proxy_ok = True
                    else:
                        raise
            except Exception as e:
                diag = vpn_utils.diagnose_local_obstructions(LOCAL_PROXY_PORT, host=LOCAL_PROXY_HOST)
                proxy_err = diag[1] if diag else f"本地代理网关无法连通: {e}"
            finally:
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass
            proxy_gateway_status = {
                "name": "本地代理网关",
                "status": "running" if proxy_ok else "stopped",
                "details": f"监听地址: {LOCAL_PROXY_HOST}:{LOCAL_PROXY_PORT}",
                "error": proxy_err
            }
            ovpn_ok = active_openvpn_running()
            ovpn_err = ""
            ovpn_details = "未连接"
            if ovpn_ok:
                ovpn_details = f"已连接节点: {active_openvpn_node_id}"
                if sys.platform.startswith("linux"):
                    if not Path("/sys/class/net/tun0").exists():
                        ovpn_err = "[警告] 虚拟网卡 (tun0) 未启用，可能存在策略路由配置问题。"
            else:
                if active_openvpn_node_id:
                    ovpn_err = "连接已中断或 OpenVPN 核心程序异常退出。"
                    ovpn_details = f"尝试连接节点 {active_openvpn_node_id} 失败"
            openvpn_status = {
                "name": "OpenVPN 核心连接",
                "status": "running" if ovpn_ok else "stopped",
                "details": ovpn_details,
                "error": ovpn_err
            }
            now = time.time()
            server_uptime = now - server_start_time
            collector_ok = (last_collector_heartbeat > 0.0 and now - last_collector_heartbeat < (CHECK_INTERVAL_SECONDS * 1.5)) or (server_uptime < 15.0)
            collector_status = {
                "name": "节点同步守护线程",
                "status": "running" if collector_ok else "stopped",
                "details": f"上次心跳: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(last_collector_heartbeat)) if last_collector_heartbeat > 0 else '等待启动'}",
                "error": "" if collector_ok else "线程可能已异常终止，导致无法在后台拉取和测速新节点。"
            }
            checker_ok = (last_checker_heartbeat > 0.0 and now - last_checker_heartbeat < 90.0) or (server_uptime < 35.0)
            checker_status = {
                "name": "出口检测守护线程",
                "status": "running" if checker_ok else "stopped",
                "details": f"上次心跳: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(last_checker_heartbeat)) if last_checker_heartbeat > 0 else '等待启动'}",
                "error": "" if checker_ok else "线程可能已挂起或终止，导致无法实时获取代理出口状态。"
            }
            pinger_ok = (last_pinger_heartbeat > 0.0 and now - last_pinger_heartbeat < 30.0) or (server_uptime < 15.0)
            pinger_status = {
                "name": "延迟测速守护线程",
                "status": "running" if pinger_ok else "stopped",
                "details": f"上次心跳: {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(last_pinger_heartbeat)) if last_pinger_heartbeat > 0 else '等待启动'}",
                "error": "" if pinger_ok else "线程可能已中止，无法实时刷新活动节点的 Ping 延迟。"
            }
            self.send_json({
                "ok": True,
                "services": [
                    web_ui_status,
                    proxy_gateway_status,
                    openvpn_status,
                    collector_status,
                    checker_status,
                    pinger_status
                ]
            })
        elif effective_path == "/api/logs":
            logs_dir = DATA_DIR / "logs"
            date_str = time.strftime("%Y-%m-%d", time.localtime())
            log_file = logs_dir / f"{date_str}.json"
            entries: list[dict[str, Any]] = []
            if log_file.exists():
                try:
                    with lock:
                        entries = read_recent_log_entries(log_file)
                except Exception as e:
                    print(f"[API Logs] Error reading log file: {e}", flush=True)
            self.send_json({"logs": entries})
        else:
            self.send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        global is_connecting
        if urllib.parse.urlsplit(self.path).path.startswith("/api/v1/"):
            v1_dispatch(self, "POST")
            return
        effective_path = self.validate_path()
        if effective_path == "": return
        
        if effective_path == "/api/login":
            try:
                payload = self.read_json_body()
                input_pwd = str(payload.get("password") or "")
                input_uname = str(payload.get("username") or "")
                
                ui_cfg = load_ui_config()
                expected_pwd = ui_cfg.get("password", "")
                expected_uname = ui_cfg.get("username", "admin")
                
                password_matches = bool(expected_pwd) and secrets.compare_digest(input_pwd, str(expected_pwd))
                username_matches = secrets.compare_digest(input_uname, str(expected_uname))
                if password_matches and username_matches:
                    token = uuid.uuid4().hex
                    purge_expired_sessions()
                    with lock:
                        active_sessions[token] = time.time() + 30 * 24 * 3600
                    body = json.dumps({"ok": True}).encode("utf-8")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Cache-Control", "no-store")
                    secret_path = self.get_secret_path()
                    cookie_path = f"/{secret_path}/" if secret_path else "/"
                    self.send_header("Set-Cookie", f"session={token}; Path={cookie_path}; HttpOnly; SameSite=Lax; Max-Age=2592000")
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_json({"ok": False, "error": "用户名或密码不正确，请重新输入"}, HTTPStatus.FORBIDDEN)
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        if effective_path == "/api/logout":
            try:
                cookie_header = self.headers.get("Cookie", "")
                cookies = {}
                if cookie_header:
                    for item in cookie_header.split(";"):
                        item = item.strip()
                        if "=" in item:
                            k, v = item.split("=", 1)
                            cookies[k.strip()] = v.strip()
                session_token = cookies.get("session")
                if session_token:
                    with lock:
                        active_sessions.pop(session_token, None)
                secret_path = self.get_secret_path()
                cookie_path = f"/{secret_path}/" if secret_path else "/"
                body = json.dumps({"ok": True}).encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Set-Cookie", f"session=; Path={cookie_path}; HttpOnly; SameSite=Lax; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT")
                self.end_headers()
                self.wfile.write(body)
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        if not self.is_authorized():
            self.send_json({"error": "Unauthorized"}, HTTPStatus.UNAUTHORIZED)
            return

        if effective_path.startswith("/api/exits"):
            exits_panel_post(self, effective_path)
            return

        if effective_path == "/api/update_credentials":
            try:
                payload = self.read_json_body()
                new_username = str(payload.get("username") or "").strip()
                new_password = str(payload.get("password") or "")
                new_port = payload.get("port")
                new_suffix = str(payload.get("secret_path") or "").strip()
                
                ui_cfg = load_ui_config()
                if not new_username or (not new_password and not ui_cfg.get("password")):
                    self.send_json({"ok": False, "error": "用户名不能为空；首次设置时密码不能为空"}, HTTPStatus.BAD_REQUEST)
                    return
                
                try:
                    new_port_int = int(new_port)
                    if not (1 <= new_port_int <= 65535):
                        raise ValueError()
                except (TypeError, ValueError):
                    self.send_json({"ok": False, "error": "网页管理端口范围必须是 1 至 65535"}, HTTPStatus.BAD_REQUEST)
                    return

                if not new_suffix or not re.match(r"^[A-Za-z0-9]+$", new_suffix):
                    self.send_json({"ok": False, "error": "安全后缀仅能由英文字母和数字组成"}, HTTPStatus.BAD_REQUEST)
                    return

                expected_username = ui_cfg.get("username", "")
                expected_password = ui_cfg.get("password", "")
                expected_port = ui_cfg.get("port", 8787)
                expected_suffix = ui_cfg.get("secret_path", "")

                if ports_conflict(new_port_int, ui_cfg.get("proxy_port", 7928)):
                    self.send_json({"ok": False, "error": "网页管理端口不能与代理出站端口相同"}, HTTPStatus.BAD_REQUEST)
                    return

                ui_cfg["username"] = new_username
                if new_password:
                    ui_cfg["password"] = new_password
                ui_cfg["port"] = new_port_int
                ui_cfg["secret_path"] = new_suffix
                
                auth_file = DATA_DIR / "ui_auth.json"
                reauth_required = new_username != expected_username or (new_password and new_password != expected_password)
                with lock:
                    DATA_DIR.mkdir(exist_ok=True, parents=True)
                    write_json(auth_file, ui_cfg)
                    if reauth_required:
                        active_sessions.clear()
                
                restart_needed = (new_port_int != expected_port or new_suffix != expected_suffix)
                if restart_needed:
                    self.send_json({"ok": True, "restart_needed": True, "reauth_required": reauth_required, "message": "配置更新成功，网页管理端口或路径已变更，将在 2 秒内重启..."})
                    
                    def restart_server():
                        time.sleep(2)
                        print("[系统] 管理后台安全配置更新，进程即将退出以触发自动重启...", flush=True)
                        os._exit(0)
                    
                    threading.Thread(target=restart_server, daemon=True).start()
                else:
                    self.send_json({"ok": True, "restart_needed": False, "reauth_required": reauth_required, "message": "账号密码配置更新成功，已即时生效！"})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        elif effective_path == "/api/update_settings":
            try:
                payload = self.read_json_body()
                
                new_proxy_port = payload.get("proxy_port")
                routing_mode = str(payload.get("routing_mode") or "auto").strip()
                force_country = normalize_routing_country(payload.get("force_country"), read_nodes())
                routing_ip_type = str(payload.get("routing_ip_type") or "all").strip()
                probe_concurrency_raw = payload.get("probe_concurrency")
                probe_concurrency_value: int | None = None
                if probe_concurrency_raw is not None:
                    try:
                        probe_concurrency_value = int(probe_concurrency_raw)
                        if not (1 <= probe_concurrency_value <= 10):
                            raise ValueError()
                    except (TypeError, ValueError):
                        self.send_json({"ok": False, "error": "节点探测并发数必须是 1 至 10 之间的整数"}, HTTPStatus.BAD_REQUEST)
                        return
                new_proxy_user = str(payload.get("proxy_user") or "").strip()
                new_proxy_pass = str(payload.get("proxy_pass") or "")
                new_proxy_mode = normalize_proxy_mode(payload.get("proxy_mode"))
                if new_proxy_user and (not (3 <= len(new_proxy_user) <= 32) or not re.fullmatch(r"[A-Za-z0-9_-]+", new_proxy_user)):
                    self.send_json({"ok": False, "error": "代理账号需 3-32 位字母/数字/_/-"}, HTTPStatus.BAD_REQUEST)
                    return
                if new_proxy_pass and (not (8 <= len(new_proxy_pass) <= 64) or any(c.isspace() for c in new_proxy_pass)):
                    self.send_json({"ok": False, "error": "代理密码需 8-64 位且不能含空格"}, HTTPStatus.BAD_REQUEST)
                    return
                
                try:
                    new_proxy_port_int = int(new_proxy_port)
                    if not (1024 <= new_proxy_port_int <= 65535):
                        raise ValueError()
                except (TypeError, ValueError):
                    self.send_json({"ok": False, "error": "代理出站端口范围必须是 1024 至 65535"}, HTTPStatus.BAD_REQUEST)
                    return
                
                if routing_mode not in ("auto", "fixed_ip", "fixed_region", "favorites"):
                    self.send_json({"ok": False, "error": "无效的路由配置模式"}, HTTPStatus.BAD_REQUEST)
                    return
                if routing_mode == "fixed_region" and not force_country:
                    self.send_json({"ok": False, "error": "启用固定地区前，请先选择一个要锁定的国家"}, HTTPStatus.BAD_REQUEST)
                    return
                if routing_ip_type not in ("all", "residential", "hosting"):
                    self.send_json({"ok": False, "error": "无效的IP出站类型过滤"}, HTTPStatus.BAD_REQUEST)
                    return
                
                ui_cfg = load_ui_config()
                expected_proxy_port = ui_cfg.get("proxy_port", 7928)
                fixed_node_id = current_fixed_node_id(ui_cfg) if routing_mode == "fixed_ip" else ""
                
                if ports_conflict(ui_cfg.get("port", 8787), new_proxy_port_int):
                    self.send_json({"ok": False, "error": "代理出站端口不能与网页管理端口相同"}, HTTPStatus.BAD_REQUEST)
                    return
                if routing_mode == "fixed_ip" and not fixed_node_id:
                    self.send_json({"ok": False, "error": "启用固定 IP 前，请先连接一个要锁定的节点"}, HTTPStatus.BAD_REQUEST)
                    return
                
                ui_cfg["proxy_port"] = new_proxy_port_int
                ui_cfg["routing_mode"] = routing_mode
                ui_cfg["force_country"] = force_country
                ui_cfg["routing_ip_type"] = routing_ip_type
                if probe_concurrency_value is not None:
                    ui_cfg["probe_concurrency"] = probe_concurrency_value
                old_proxy_user = str(ui_cfg.get("proxy_user") or "")
                old_proxy_pass = str(ui_cfg.get("proxy_pass") or "")
                old_proxy_mode = normalize_proxy_mode(ui_cfg.get("proxy_mode"))
                if new_proxy_user:
                    ui_cfg["proxy_user"] = new_proxy_user
                if new_proxy_pass:
                    ui_cfg["proxy_pass"] = new_proxy_pass
                ui_cfg["proxy_mode"] = new_proxy_mode
                proxy_auth_changed = (
                    (bool(new_proxy_user) and new_proxy_user != old_proxy_user)
                    or (bool(new_proxy_pass) and new_proxy_pass != old_proxy_pass)
                    or new_proxy_mode != old_proxy_mode
                )
                if routing_mode == "favorites":
                    ui_cfg["fav_fail_fallback"] = False
                if routing_mode == "fixed_ip":
                    ui_cfg["fixed_node_id"] = fixed_node_id
                
                auth_file = DATA_DIR / "ui_auth.json"
                with lock:
                    DATA_DIR.mkdir(exist_ok=True, parents=True)
                    write_json(auth_file, ui_cfg)

                if proxy_auth_changed:
                    write_proxy_env_file(
                        str(ui_cfg.get("proxy_user") or ""),
                        str(ui_cfg.get("proxy_pass") or ""),
                        new_proxy_mode,
                    )
                    os.environ["LOCAL_PROXY_USER"] = str(ui_cfg.get("proxy_user") or "")
                    os.environ["LOCAL_PROXY_PASS"] = str(ui_cfg.get("proxy_pass") or "")
                    os.environ["LOCAL_PROXY_MODE"] = new_proxy_mode
                    os.environ["LOCAL_PROXY_HOST"] = "0.0.0.0"

                policy_message = enforce_active_node_allowed_by_routing(ui_cfg, "路由设置已更新")

                restart_needed = (new_proxy_port_int != expected_proxy_port) or proxy_auth_changed
                if restart_needed:
                    self.send_json({"ok": True, "restart_needed": True, "message": "配置更新成功，代理设置变更，将在 2 秒内重启..."})
                    
                    def restart_server():
                        time.sleep(2)
                        print("[系统] 代理出站端口变更，进程即将退出以触发自动重启...", flush=True)
                        os._exit(0)
                    
                    threading.Thread(target=restart_server, daemon=True).start()
                else:
                    message = policy_message or "配置更新成功，已即时生效！"
                    self.send_json({"ok": True, "restart_needed": False, "message": message})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        elif effective_path == "/api/update_routing":
            try:
                payload = self.read_json_body()
                routing_mode = str(payload.get("routing_mode") or "auto").strip()
                force_country = normalize_routing_country(payload.get("force_country"), read_nodes())
                routing_ip_type = str(payload.get("routing_ip_type") or "all").strip()
                fav_fail_fallback = False
                
                if routing_mode not in ("auto", "fixed_ip", "fixed_region", "favorites"):
                    self.send_json({"ok": False, "error": "无效的路由配置模式"}, HTTPStatus.BAD_REQUEST)
                    return
                if routing_mode == "fixed_region" and not force_country:
                    self.send_json({"ok": False, "error": "启用固定地区前，请先选择一个要锁定的国家"}, HTTPStatus.BAD_REQUEST)
                    return
                if routing_ip_type not in ("all", "residential", "hosting"):
                    self.send_json({"ok": False, "error": "无效的IP出站类型过滤"}, HTTPStatus.BAD_REQUEST)
                    return
                
                ui_cfg = load_ui_config()
                fixed_node_id = current_fixed_node_id(ui_cfg) if routing_mode == "fixed_ip" else ""
                if routing_mode == "fixed_ip" and not fixed_node_id:
                    self.send_json({"ok": False, "error": "启用固定 IP 前，请先连接一个要锁定的节点"}, HTTPStatus.BAD_REQUEST)
                    return

                ui_cfg["routing_mode"] = routing_mode
                ui_cfg["force_country"] = force_country
                ui_cfg["routing_ip_type"] = routing_ip_type
                ui_cfg["fav_fail_fallback"] = fav_fail_fallback
                if routing_mode == "fixed_ip":
                    ui_cfg["fixed_node_id"] = fixed_node_id
                ui_cfg.pop("enable_force_country", None)
                
                auth_file = DATA_DIR / "ui_auth.json"
                with lock:
                    DATA_DIR.mkdir(exist_ok=True, parents=True)
                    write_json(auth_file, ui_cfg)

                policy_message = enforce_active_node_allowed_by_routing(ui_cfg, "出站路由配置已更新")
                
                self.send_json({"ok": True, "message": policy_message or "出站路由配置更新成功，已即时生效！"})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        elif effective_path == "/api/toggle_favorite":
            try:
                payload = self.read_json_body()
                node_id = str(payload.get("id") or "").strip()
                if not node_id:
                    self.send_json({"ok": False, "error": "节点 ID 不能为空"}, HTTPStatus.BAD_REQUEST)
                    return
                
                ui_cfg = load_ui_config()
                fav_ids = ui_cfg.get("favorite_node_ids", [])
                if not isinstance(fav_ids, list):
                    fav_ids = []
                
                if node_id in fav_ids:
                    fav_ids.remove(node_id)
                else:
                    fav_ids.append(node_id)
                
                ui_cfg["favorite_node_ids"] = fav_ids
                auth_file = DATA_DIR / "ui_auth.json"
                with lock:
                    DATA_DIR.mkdir(exist_ok=True, parents=True)
                    write_json(auth_file, ui_cfg)

                policy_message = None
                if ui_cfg.get("routing_mode") == "favorites":
                    policy_message = enforce_active_node_allowed_by_routing(ui_cfg, "收藏列表已更新")
                
                self.send_json({"ok": True, "favorite_node_ids": fav_ids, "message": policy_message or ""})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        if effective_path == "/api/check":
            try:
                self.send_json({"ok": True, "message": maintain_valid_nodes(force=True)})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/refresh_nodes":
            try:
                payload = self.read_json_body()
                if "discovery_countries" in payload:
                    discovery_countries = persist_discovery_countries(
                        payload.get("discovery_countries")
                    )
                else:
                    discovery_countries = normalize_discovery_countries(
                        load_ui_config().get("discovery_countries")
                    )
                if maintenance_lock.locked():
                    self.send_json({
                        "ok": True,
                        "message": "节点维护任务正在运行，国家范围已保存并将在下一轮生效",
                        "running": True,
                        "discovery_countries": discovery_countries,
                    })
                else:
                    threading.Thread(target=maintain_valid_nodes, args=(False,), daemon=True).start()
                    self.send_json({
                        "ok": True,
                        "message": "已在后台启动节点更新流程",
                        "running": True,
                        "discovery_countries": discovery_countries,
                    })
            except ValueError as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/scamalytics_config":
            try:
                payload = self.read_json_body()
                if payload.get("clear"):
                    with lock:
                        try:
                            SCAMALYTICS_CONFIG_FILE.unlink()
                        except OSError:
                            pass
                    self.send_json({"ok": True, "message": "已清除面板保存的 Scamalytics 配置，将回退到环境变量或兜底数据源。"})
                    return
                new_user = str(payload.get("user") or "").strip()
                new_key = str(payload.get("key") or "").strip()
                new_host = str(payload.get("host") or "").strip()
                if not new_key:
                    new_key = scamalytics_settings()["key"]
                if not (1 <= len(new_user) <= 64) or any(c.isspace() for c in new_user):
                    self.send_json({"ok": False, "error": "API 用户名需 1-64 位且不能含空格"}, HTTPStatus.BAD_REQUEST)
                    return
                if not (8 <= len(new_key) <= 128) or any(c.isspace() for c in new_key):
                    self.send_json({"ok": False, "error": "API Key 需 8-128 位且不能含空格（留空表示不修改）"}, HTTPStatus.BAD_REQUEST)
                    return
                if not new_host:
                    new_host = "api.scamalytics.com"
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9]", new_host):
                    self.send_json({"ok": False, "error": "API 主机格式不正确，应为欢迎邮件示例里的接口主机，如 api13.scamalytics.com"}, HTTPStatus.BAD_REQUEST)
                    return
                with lock:
                    DATA_DIR.mkdir(exist_ok=True, parents=True)
                    write_json(SCAMALYTICS_CONFIG_FILE, {"user": new_user, "key": new_key, "host": new_host})
                self.send_json({"ok": True, "message": "Scamalytics 配置已保存，立即生效，无需重启。"})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        elif effective_path == "/api/proxy_auth":
            try:
                payload = self.read_json_body()
                new_user = str(payload.get("user") or "").strip()
                new_pass = str(payload.get("password") or "")
                if not (3 <= len(new_user) <= 32) or not re.fullmatch(r"[A-Za-z0-9_-]+", new_user):
                    self.send_json({"ok": False, "error": "代理账号需 3-32 位字母/数字/_/-"}, HTTPStatus.BAD_REQUEST)
                    return
                if not (8 <= len(new_pass) <= 64) or any(c.isspace() for c in new_pass):
                    self.send_json({"ok": False, "error": "代理密码需 8-64 位且不能含空格"}, HTTPStatus.BAD_REQUEST)
                    return
                ui_cfg = load_ui_config()
                ui_cfg["proxy_user"] = new_user
                ui_cfg["proxy_pass"] = new_pass
                auth_file = DATA_DIR / "ui_auth.json"
                with lock:
                    DATA_DIR.mkdir(exist_ok=True, parents=True)
                    write_json(auth_file, ui_cfg)
                write_proxy_env_file(new_user, new_pass, normalize_proxy_mode(ui_cfg.get("proxy_mode")))
                os.environ["LOCAL_PROXY_USER"] = new_user
                os.environ["LOCAL_PROXY_PASS"] = new_pass
                os.environ["LOCAL_PROXY_HOST"] = "0.0.0.0"
                self.send_json({"ok": True, "restart_needed": True, "message": "代理账号已保存，服务将在 2 秒内重启，重启后需重新登录面板，再用新账号连接代理。"})
                def restart_server():
                    time.sleep(2)
                    print("[系统] 代理账号已更新，进程即将退出以触发自动重启...", flush=True)
                    os._exit(0)
                threading.Thread(target=restart_server, daemon=True).start()
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            return

        elif effective_path == "/api/test_nodes":
            try:
                payload = self.read_json_body(max_bytes=262144)
                node_ids = payload.get("ids", [])
                if not isinstance(node_ids, list):
                    self.send_json({"ok": False, "error": "节点 ID 列表无效"}, HTTPStatus.BAD_REQUEST)
                    return
                node_ids = [str(node_id or "").strip() for node_id in node_ids]
                node_ids = [node_id for node_id in node_ids if node_id]
                if len(node_ids) > MANUAL_TEST_NODE_LIMIT:
                    self.send_json({"ok": False, "error": f"单次最多测试 {MANUAL_TEST_NODE_LIMIT} 个节点"}, HTTPStatus.BAD_REQUEST)
                    return
                if not maintenance_lock.acquire(blocking=False):
                    self.send_json({"ok": False, "error": "当前已有连接或节点维护任务正在运行，请稍后再试"}, HTTPStatus.CONFLICT)
                    return
                with lock:
                    if is_connecting:
                        maintenance_lock.release()
                        self.send_json({"ok": False, "error": "当前已有连接或节点维护任务正在运行，请稍后再试"}, HTTPStatus.CONFLICT)
                        return
                    is_connecting = True
                try:
                    set_state(is_connecting=True, last_check_message="正在手动测试节点可用性...")
                    tested_nodes = test_multiple_nodes(node_ids)
                    self.send_json({"ok": True, "nodes": tested_nodes})
                finally:
                    with lock:
                        is_connecting = False
                    set_state(is_connecting=False)
                    maintenance_lock.release()
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/check_purity":
            try:
                payload = self.read_json_body(max_bytes=262144)
                node_ids = payload.get("ids", [])
                if not isinstance(node_ids, list):
                    self.send_json({"ok": False, "error": "节点 ID 列表无效"}, HTTPStatus.BAD_REQUEST)
                    return
                node_ids = [str(node_id or "").strip() for node_id in node_ids]
                node_ids = [node_id for node_id in node_ids if node_id]
                if len(node_ids) > PURITY_BATCH_LIMIT:
                    self.send_json({"ok": False, "error": f"单次最多检测 {PURITY_BATCH_LIMIT} 个节点"}, HTTPStatus.BAD_REQUEST)
                    return
                nodes_by_id = {str(n.get("id")): n for n in read_nodes() if n.get("id")}
                cache = load_purity_cache()
                now_ts = int(time.time())
                results: dict[str, dict] = {}
                quota_exceeded = False
                cache_dirty = False
                for node_id in node_ids:
                    node = nodes_by_id.get(node_id)
                    ip = str((node or {}).get("ip") or (node or {}).get("remote_host") or "")
                    if not node or not ip:
                        results[node_id] = {"error": "无IP"}
                        continue
                    cached = cache.get(ip)
                    if purity_entry_fresh(cached, now_ts):
                        entry = dict(cached)
                        entry["cached"] = True
                        results[node_id] = entry
                        continue
                    if quota_exceeded:
                        results[node_id] = {"error": "quota"}
                        continue
                    try:
                        with probe_budget.acquire():
                            entry = check_ip_purity(ip)
                    except PurityQuotaError:
                        quota_exceeded = True
                        results[node_id] = {"error": "quota"}
                        continue
                    except Exception as exc:
                        results[node_id] = {"error": str(exc)[:120]}
                        continue
                    cache[ip] = entry
                    cache_dirty = True
                    entry = dict(entry)
                    entry["cached"] = False
                    results[node_id] = entry
                if cache_dirty:
                    save_purity_cache(cache)
                self.send_json({"ok": True, "results": results, "quota_exceeded": quota_exceeded})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/disconnect":
            try:
                cancel_background_refill()
                cancel_pending_connection_attempt()
                ui_cfg = load_ui_config()
                ui_cfg["connection_enabled"] = False
                auth_file = DATA_DIR / "ui_auth.json"
                with lock:
                    DATA_DIR.mkdir(exist_ok=True, parents=True)
                    write_json(auth_file, ui_cfg)
                
                clear_active_connection_state("手动断开连接")
                global last_active_ping_time, last_active_latency
                last_active_ping_time = 0.0
                last_active_latency = 0
                global consecutive_proxy_failures, last_proxy_failure_node_id
                consecutive_proxy_failures = 0
                last_proxy_failure_node_id = ""
                self.send_json({"ok": True})
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/connect":
            previous_node_id = active_openvpn_node_id if active_openvpn_running() else ""
            try:
                payload = self.read_json_body()
                self.send_json({"ok": True, "message": connect_node(str(payload.get("id") or ""))})
            except ConnectionCancelled as exc:
                self.send_json({"ok": False, "cancelled": True, "error": str(exc)}, HTTPStatus.CONFLICT)
            except RuntimeError as exc:
                if str(exc).startswith("当前已有"):
                    self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.CONFLICT)
                    return
                threading.Thread(
                    target=recover_after_manual_connect_failure,
                    args=(previous_node_id,),
                    daemon=True,
                ).start()
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
            except Exception as exc:
                threading.Thread(
                    target=recover_after_manual_connect_failure,
                    args=(previous_node_id,),
                    daemon=True,
                ).start()
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/test_node":
            try:
                payload = self.read_json_body()
                node_id = str(payload.get("id") or "")
                if not node_id.strip():
                    self.send_json({"ok": False, "error": "节点 ID 不能为空"}, HTTPStatus.BAD_REQUEST)
                    return
                if not maintenance_lock.acquire(blocking=False):
                    self.send_json({"ok": False, "error": "当前已有连接或节点维护任务正在运行，请稍后再试"}, HTTPStatus.CONFLICT)
                    return
                with lock:
                    if is_connecting:
                        maintenance_lock.release()
                        self.send_json({"ok": False, "error": "当前已有连接或节点维护任务正在运行，请稍后再试"}, HTTPStatus.CONFLICT)
                        return
                    is_connecting = True
                try:
                    set_state(is_connecting=True, last_check_message="正在手动测试节点可用性...")
                    updated_node = test_node_by_id(node_id)
                    self.send_json({"ok": True, "node": updated_node})
                finally:
                    with lock:
                        is_connecting = False
                    set_state(is_connecting=False)
                    maintenance_lock.release()
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        elif effective_path == "/api/test_proxy":
            try:
                self.read_request_body()
                result = check_proxy_health()
                if result["ok"]:
                    set_state(
                        proxy_ok=True,
                        tunnel_ready=active_openvpn_running(),
                        proxy_ready=active_openvpn_running(),
                        proxy_ip=result["ip"],
                        proxy_latency_ms=result["latency_ms"],
                        proxy_error=""
                    )
                else:
                    set_state(
                        proxy_ok=False,
                        proxy_ready=False,
                        proxy_ip="-",
                        proxy_latency_ms=0,
                        proxy_error=result.get("error", "未知错误")
                    )
                self.send_json(result)
            except Exception as exc:
                self.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)
        else:
            self.send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)

class Tee:
    def __init__(self, file_path: str):
        Path(file_path).parent.mkdir(exist_ok=True, parents=True)
        self.file = open(file_path, "a", encoding="utf-8")
        self.stdout = sys.stdout

    def write(self, data: str) -> None:
        self.stdout.write(data)
        self.file.write(data)
        self.file.flush()

    def flush(self) -> None:
        self.stdout.flush()
        self.file.flush()

    def isatty(self) -> bool:
        return self.stdout.isatty()

    def __getattr__(self, attr: str) -> Any:
        return getattr(self.stdout, attr)


_POOL_CC_CN = {
    "JP": "日本", "KR": "韩国", "US": "美国", "TH": "泰国", "VN": "越南",
    "SG": "新加坡", "TW": "台湾", "HK": "香港", "GB": "英国", "DE": "德国",
    "AU": "澳大利亚", "CA": "加拿大", "FR": "法国",
}
_ip_cache_memo: dict[str, Any] = {"mtime": 0.0, "data": {}}


def _load_ip_cache_memo() -> dict[str, Any]:
    path = DATA_DIR / "ip_cache.json"
    try:
        mtime = path.stat().st_mtime
    except Exception:
        return {}
    if _ip_cache_memo["mtime"] != mtime:
        try:
            data = json.loads(path.read_text())
            if isinstance(data, dict):
                _ip_cache_memo["mtime"] = mtime
                _ip_cache_memo["data"] = data
        except Exception:
            pass
    return _ip_cache_memo["data"]


def _load_probe_map() -> dict[str, Any]:
    try:
        data = json.loads(exits_engine.PROBE_FILE.read_text())
        nodes = data.get("nodes") if isinstance(data, dict) else None
        return nodes if isinstance(nodes, dict) else {}
    except Exception:
        return {}


def _config_node_dict(node_id: str, with_text: bool = True) -> dict[str, Any] | None:
    """长尾节点（仅存在于 configs 目录、未进 nodes.json）按 ID 现拼节点字典。"""
    parts = str(node_id or "").split("_")
    if len(parts) != 4:
        return None
    cc, ip, port_s = parts[0], parts[1], parts[2]
    cfg_path = CONFIG_DIR / f"{node_id}.ovpn"
    if not cfg_path.is_file():
        return None
    node: dict[str, Any] = {
        "id": node_id,
        "country": _POOL_CC_CN.get(cc, cc),
        "country_short": cc,
        "geo_country_short": cc,
        "host_name": "",
        "ip": ip,
        "remote_host": ip,
        "remote_port": parse_int(port_s),
        "proto": "tcp",
        "score": 0,
        "ping": 0,
        "speed": 0,
        "sessions": 0,
        "owner": "",
        "asn": "",
        "as_name": "",
        "location": "",
        "ip_type": "",
        "ip_type_confidence": "",
        "ip_type_reason": "",
        "ip_type_sources": [],
        "quality": "",
        "is_hosting": False,
        "is_mobile": False,
        "is_proxy": False,
        "latency_ms": 0,
        "probe_status": "not_checked",
        "probe_message": "",
        "probed_at": 0,
        "fetched_at": 0,
        "config_file": str(cfg_path),
        "active": False,
    }
    if with_text:
        try:
            node["config_text"] = cfg_path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            node["config_text"] = ""
    return node


def _enrich_synthetic_node(node: dict[str, Any], ip_cache: dict[str, Any]) -> None:
    ip = str(node.get("ip") or "")
    if not ip:
        return
    ent = ip_cache.get(ip)
    if isinstance(ent, dict) and ent:
        for field in ("owner", "asn", "as_name", "location", "quality"):
            if ent.get(field):
                node[field] = ent[field]
        if ent.get("geo_country_short"):
            node["geo_country_short"] = ent["geo_country_short"]
        if ent.get("ip_type"):
            node["ip_type"] = ent["ip_type"]
        for field in ("is_hosting", "is_mobile", "is_proxy"):
            if field in ent:
                node[field] = bool(ent[field])
        return
    info = exits_engine.node_info_of(ip)
    if info:
        if info.get("isp"):
            node["owner"] = info["isp"]
        if info.get("org"):
            node["as_name"] = info["org"]
        if info.get("type"):
            node["ip_type"] = info["type"]


def _pool_extra_nodes(known_ids: set[str], ip_cache: dict[str, Any]) -> list[dict[str, Any]]:
    """configs 目录扫描出的多国长尾节点（与引擎节点池同源同范围）。"""
    pool_cc = set(getattr(exits_engine, "POOL_COUNTRIES", []) or [])
    out: list[dict[str, Any]] = []
    try:
        names = os.listdir(CONFIG_DIR)
    except Exception:
        names = []
    for name in names:
        if not name.endswith("_tcp.ovpn"):
            continue
        node_id = name[: -len(".ovpn")]
        if node_id in known_ids:
            continue
        parts = node_id.split("_")
        if len(parts) != 4 or parts[0] not in pool_cc:
            continue
        node = _config_node_dict(node_id, with_text=False)
        if node is None:
            continue
        _enrich_synthetic_node(node, ip_cache)
        known_ids.add(node_id)
        out.append(node)
    return out


def _apply_probe_overlay(nodes: list[dict[str, Any]], probe_map: dict[str, Any]) -> None:
    for n in nodes:
        ent = probe_map.get(str(n.get("id") or ""))
        if isinstance(ent, dict) and ent:
            status = ent.get("status")
            if status == "alive":
                n["probe_status"] = "available"
                lat = parse_int(ent.get("latency_ms"))
                if lat > 0:
                    n["latency_ms"] = lat
                if ent.get("ts"):
                    n["probed_at"] = ent["ts"]
            elif status == "dead":
                n["probe_status"] = "unavailable"
                if ent.get("ts"):
                    n["probed_at"] = ent["ts"]
        if not n.get("probe_status"):
            n["probe_status"] = "not_checked"


# 管家与多出口引擎（exits_engine）之间的桥：
# - 引擎在独立线程启动；面板走 /api/exits/*（会话鉴权）；
# - 驱动 API 走 /api/v1/*（引擎令牌 + 本机/白名单）。
# 公网主机名仅用于生成导入行，默认留空由面板用当前域名拼，绝不硬编码生产地址。
PUBLIC_HOST = os.environ.get("JINDOUYUN_PUBLIC_HOST", "")


def _migrate_legacy_config() -> None:
    """V1 单出口配置迁移为 V2 出口 1 策略（仅引擎配置不存在时执行一次）。"""
    try:
        if exits_engine.CONFIG_FILE.exists():
            return
        ui_cfg = load_ui_config()
        exits_engine.BASE_DIR.mkdir(parents=True, exist_ok=True)
        cfg = exits_engine.default_config()
        mode = str(ui_cfg.get("routing_mode") or "auto")
        ip_type = str(ui_cfg.get("routing_ip_type") or "all")
        pol = {"country": str(ui_cfg.get("force_country") or ""),
               "ip_type": "residential" if ip_type in ("residential", "home") else ("datacenter" if ip_type in ("datacenter", "dc") else "any"),
               "mode": "fixed" if mode == "fixed_ip" and ui_cfg.get("fixed_node_id") else "auto",
               "fixed_node_id": str(ui_cfg.get("fixed_node_id") or "")}
        if pol["country"] or pol["mode"] == "fixed":
            cfg["policies"]["1"] = pol
        exits_engine.CONFIG = cfg
        exits_engine.save_config()
        # 老单连接停用，多出口接管代理口
        if ui_cfg.get("connection_enabled"):
            ui_cfg["connection_enabled"] = False
            write_json(DATA_DIR / "ui_auth.json", ui_cfg)
        print("[迁移] V1 单出口配置已迁移为出口 1 策略，老单连接停用", flush=True)
    except Exception as exc:
        print(f"[迁移] 老配置迁移失败（用默认配置继续）：{exc}", flush=True)


def _engine_boot() -> None:
    try:
        _migrate_legacy_config()
        exits_engine.start_all()
        print("[多出口] 子系统已启动", flush=True)
    except Exception as exc:
        print(f"[多出口] 子系统启动失败：{exc}", flush=True)


def _exit_auth_fields(exit_id: int, port: int) -> dict[str, Any]:
    """单口复制凭据字段：设了独立账密用独立的，否则共用。复制代理/导入行/复制全部共用此口径。"""
    ee = exits_engine
    user, pw = ee.effective_proxy_auth({"id": exit_id})
    return {
        "auth_user": user,
        "auth_mode": "own" if ee.exit_proxy_auth(exit_id) else "shared",
        "import_a": f"{PUBLIC_HOST}:{port}:{user}:{pw}" if PUBLIC_HOST else f":{port}:{user}:{pw}",
        "import_b": f"{user}:{pw}@{PUBLIC_HOST}:{port}" if PUBLIC_HOST else f"{user}:{pw}@:{port}",
    }


def _exit_payload() -> dict[str, Any]:
    ee = exits_engine
    # 不持锁读快照：出口连接中持锁时间长，面板/API 不能被堵住
    if True:
        exits = [ee.exit_public(e) for e in sorted(list(ee.EXITS.values()), key=lambda x: x["id"])]
        for item in exits:
            item.update(_exit_auth_fields(item["id"], item["port"]))
        shared_user, _ = ee.proxy_auth_pair()
        pool = ee.load_node_pool()
    nodes: list[dict[str, Any]] = []
    for x in pool:
        nodes.append({"id": x["id"], "score": x.get("score", -1),
                      "country": x.get("country", ""), "ip": x.get("ip", ""),
                      "proto": x.get("proto", "tcp"),
                      "shared_risk": ee.shared_risk_of(x.get("ip", "")),
                      "type": ee.node_type_of(x.get("ip", ""))})
    return {"ok": True, "exits": exits, "nodes": nodes,
            "exit_count": ee.CONFIG.get("exit_count"), "max_exits": ee.MAX_EXITS,
            "shared_user": shared_user, "probe": ee.probe_meta(),
            "server": ee.server_load()}


def exits_panel_get(handler: Any, effective_path: str) -> None:
    ee = exits_engine
    try:
        if effective_path == "/api/exits":
            handler.send_json(_exit_payload())
        elif effective_path == "/api/exits/library":
            handler.send_json({"ok": True, "rows": ee.library_rows(), "meta": ee.LIB_META})
        else:
            handler.send_json({"ok": False, "error": "未知接口"}, HTTPStatus.NOT_FOUND)
    except Exception as exc:
        handler.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)


def exits_panel_post(handler: Any, effective_path: str) -> None:
    ee = exits_engine
    try:
        payload = handler.read_json_body()
        n = parse_int(payload.get("exit"))
        if effective_path == "/api/exits/set_count":
            done, err = ee.apply_exit_count(parse_int(payload.get("count")))
            handler.send_json({"ok": done,
                               "error": None if done else (err or None),
                               "warning": err if done and err else None,
                               "exit_count": ee.CONFIG.get("exit_count")},
                              HTTPStatus.OK if done else HTTPStatus.BAD_REQUEST)
        elif effective_path == "/api/exits/set_policy":
            done, msg = ee.apply_exit_policy(n, str(payload.get("country") or ""),
                                             str(payload.get("ip_type") or "any"))
            handler.send_json({"ok": done, "message": msg if done else None,
                               "error": None if done else msg},
                              HTTPStatus.OK if done else HTTPStatus.BAD_REQUEST)
        elif effective_path == "/api/exits/set_mode":
            done, msg = ee.set_exit_mode(n, str(payload.get("mode") or "auto"))
            handler.send_json({"ok": done, "message": msg if done else None,
                               "error": None if done else msg},
                              HTTPStatus.OK if done else HTTPStatus.BAD_REQUEST)
        elif effective_path == "/api/exits/set_fixed":
            done, msg = ee.set_exit_fixed(n, str(payload.get("node_id") or ""))
            handler.send_json({"ok": done, "message": msg if done else None,
                               "error": None if done else msg},
                              HTTPStatus.OK if done else HTTPStatus.BAD_REQUEST)
        elif effective_path == "/api/exits/switch":
            res = ee.switch_exit(n, str(payload.get("node_id") or ""))
            with ee.LOCK:
                e = ee.EXITS.get(n)
            handler.send_json({"ok": res["ok"], "error": res["error"] or None,
                               "requested_node": res["requested_node"],
                               "actual_node": res["actual_node"],
                               "fallback": res["fallback"],
                               "exit": ee.exit_public(e) if e else None},
                              HTTPStatus.OK if res["ok"] else HTTPStatus.BAD_GATEWAY)
        elif effective_path == "/api/exits/check":
            with ee.LOCK:
                e = ee.EXITS.get(n)
            if e is None:
                handler.send_json({"ok": False, "error": f"出口 {n} 不存在"}, HTTPStatus.NOT_FOUND)
                return
            handler.send_json({"ok": True, "result": ee.manual_check_exit(e)})
        elif effective_path == "/api/exits/set_auth":
            done, err = ee.set_proxy_auth(str(payload.get("user") or ""),
                                          str(payload.get("pass") or ""))
            # 回带全部出口新凭据字段：前端即时刷新复制链接，不等慢速 /api/exits
            exits_auth = {str(eid): _exit_auth_fields(eid, ee.exit_port(eid))
                          for eid in sorted(ee.EXITS)} if done else {}
            handler.send_json({"ok": done, "error": err or None,
                               "shared_user": ee.proxy_auth_pair()[0] if done else None,
                               "exits_auth": exits_auth},
                              HTTPStatus.OK if done else HTTPStatus.BAD_REQUEST)
        elif effective_path == "/api/exits/set_auth_exit":
            done, err = ee.set_exit_proxy_auth(n, str(payload.get("user") or ""),
                                               str(payload.get("pass") or ""))
            handler.send_json({"ok": done, "error": err or None,
                               "exit_auth": _exit_auth_fields(n, ee.exit_port(n)) if done else None},
                              HTTPStatus.OK if done else HTTPStatus.BAD_REQUEST)
        elif effective_path == "/api/exits/clear_auth_exit":
            done, err = ee.clear_exit_proxy_auth(n)
            handler.send_json({"ok": done, "error": err or None,
                               "exit_auth": _exit_auth_fields(n, ee.exit_port(n)) if done else None},
                              HTTPStatus.OK if done else HTTPStatus.BAD_REQUEST)
        elif effective_path == "/api/exits/library_check":
            threading.Thread(target=ee.library_batch_check,
                             args=(str(payload.get("country") or ""),
                                   str(payload.get("ip_type") or "any")),
                             daemon=True).start()
            handler.send_json({"ok": True, "message": "批量检测已触发"})
        elif effective_path == "/api/exits/start":
            done, err = ee.start_exit(n)
            handler.send_json({"ok": done, "error": err or None},
                              HTTPStatus.OK if done else HTTPStatus.BAD_GATEWAY)
        elif effective_path == "/api/exits/stop":
            ee.stop_exit(n)
            handler.send_json({"ok": True})
        else:
            handler.send_json({"ok": False, "error": "未知接口"}, HTTPStatus.NOT_FOUND)
    except Exception as exc:
        handler.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)


def v1_dispatch(handler: Any, method: str) -> None:
    """驱动 API（与新版同形）：令牌鉴权 + 仅本机/白名单。"""
    ee = exits_engine
    path = urllib.parse.urlsplit(handler.path).path
    if not ee.api_client_allowed(handler.client_address[0]):
        handler.send_json({"ok": False, "error": f"来源 {handler.client_address[0]} 不在白名单（仅本机/白名单可访问）"}, HTTPStatus.FORBIDDEN)
        return
    auth = handler.headers.get("Authorization") or ""
    if not auth.startswith("Bearer ") or auth[7:].strip() != ee.API_TOKEN:
        handler.send_json({"ok": False, "error": "缺少或错误的 API 令牌"}, HTTPStatus.UNAUTHORIZED)
        return
    try:
        if method == "GET":
            if path == "/api/v1/exits":
                data = [ee.exit_public(e) for e in sorted(list(ee.EXITS.values()), key=lambda x: x["id"])]
                handler.send_json({"ok": True, "exits": data, "exit_count": ee.CONFIG.get("exit_count")})
                return
            if path == "/api/v1/nodes":
                pool = ee.load_node_pool()
                quota: dict[str, int] = {}
                out_nodes: list[dict[str, Any]] = []
                for x in pool:
                    cc = x.get("country", "")
                    if quota.get(cc, 0) >= 20:
                        continue
                    quota[cc] = quota.get(cc, 0) + 1
                    out_nodes.append(x)
                handler.send_json({"ok": True, "nodes": out_nodes,
                                   "total": len(pool), "total_jp_tcp": len(pool)})
                return
            if path == "/api/v1/status":
                handler.send_json({"ok": True, "memory": ee.memory_info(),
                                   "exit_count": ee.CONFIG.get("exit_count"),
                                   "max_exits": ee.MAX_EXITS,
                                   "default_exits": ee.DEFAULT_EXITS})
                return
            m = re.fullmatch(r"/api/v1/exits/(\d+)/ip", path)
            if m:
                n = int(m.group(1))
                with ee.LOCK:
                    e = ee.EXITS.get(n)
                if e is None:
                    handler.send_json({"ok": False, "error": f"出口 {n} 不存在"}, HTTPStatus.NOT_FOUND)
                    return
                ip = ee.check_exit_ip(e)
                if ip:
                    with ee.LOCK:
                        e["exit_ip"] = ip
                        e["last_ip_check"] = time.strftime("%Y-%m-%d %H:%M:%S")
                    ee.save_state()
                handler.send_json({"ok": True, "exit_id": n, "exit_ip": ip,
                                   "node_ip": e.get("node_ip", ""),
                                   "match": bool(ip) and ip == e.get("node_ip", "")})
                return
        else:  # POST
            body = handler.read_json_body()
            m = re.fullmatch(r"/api/v1/exits/(\d+)/switch", path)
            if m:
                n = int(m.group(1))
                node_id = str(body.get("node_id") or "")
                if not node_id:
                    handler.send_json({"ok": False, "error": "缺少 node_id"}, HTTPStatus.BAD_REQUEST)
                    return
                res = ee.switch_exit(n, node_id)
                with ee.LOCK:
                    e = ee.EXITS.get(n)
                handler.send_json({"ok": res["ok"], "exit": ee.exit_public(e) if e else None,
                                   "error": res["error"] or None,
                                   "requested_node": res["requested_node"],
                                   "actual_node": res["actual_node"],
                                   "fallback": res["fallback"]},
                                  HTTPStatus.OK if res["ok"] else HTTPStatus.BAD_GATEWAY)
                return
            if path == "/api/v1/exits/count":
                done, err = ee.apply_exit_count(parse_int(body.get("count")))
                handler.send_json({"ok": done, "exit_count": ee.CONFIG.get("exit_count"),
                                   "error": None if done else (err or None),
                                   "warning": err if done and err else None},
                                  HTTPStatus.OK if done else HTTPStatus.BAD_REQUEST)
                return
        handler.send_json({"ok": False, "error": "未知接口"}, HTTPStatus.NOT_FOUND)
    except Exception as exc:
        handler.send_json({"ok": False, "error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)

def main() -> None:
    ensure_dirs()
    kill_existing_openvpn_processes()
    
    log_file = DATA_DIR / "vpngate.log"
    tee = Tee(str(log_file))
    sys.stdout = tee
    sys.stderr = tee

    write_json(
        STATE_FILE,
        {
            "api_url": API_URL,
            "mirror_url": MIRROR_HTTPS_URL,
            "target_valid_nodes": TARGET_VALID_NODES,
            "fetch_interval_seconds": FETCH_INTERVAL_SECONDS,
            "check_interval_seconds": CHECK_INTERVAL_SECONDS,
            "local_proxy": f"http://{'[' + LOCAL_PROXY_HOST + ']' if ':' in LOCAL_PROXY_HOST else LOCAL_PROXY_HOST}:{LOCAL_PROXY_PORT}",
            "active_openvpn_node_id": "",
            "last_fetch_status": "starting",
            "last_fetch_source": "",
            "last_check_message": "服务已启动，正在初始化网络并获取候选 VPN 节点...",
            "is_connecting": True,
            "tunnel_ready": False,
            "proxy_ready": False,
            "proxy_ok": False,
            "pending_node_id": "",
            "active_node_latency": "正在准备",
            "blacklisted_nodes": 0,
        },
    )
    # V2：先迁移老配置（停用老单连接），再决定是否启动老网关，
    # 避免老网关抢占出口 1 的 7928 端口。
    _migrate_legacy_config()
    _legacy_enabled = bool(load_ui_config().get("connection_enabled", False))
    if _legacy_enabled:
        threading.Thread(target=proxy_server.start_proxy_server, args=(LOCAL_PROXY_HOST, LOCAL_PROXY_PORT), daemon=True).start()
    else:
        print("[网关] 老单连接停用，代理口由多出口引擎监听", flush=True)

    # Wait for the gateway to officially start
    print("[网关] 正在启动代理网关...", flush=True)
    gateway_ready = False
    is_ipv6 = ":" in LOCAL_PROXY_HOST
    af = socket.AF_INET6 if is_ipv6 else socket.AF_INET
    for _ in range(30 if _legacy_enabled else 0):
        s = None
        try:
            s = socket.socket(af, socket.SOCK_STREAM)
            s.settimeout(0.5)
            connect_host = LOCAL_PROXY_HOST
            if connect_host in ("::", "0.0.0.0", ""):
                connect_host = "::1" if is_ipv6 else "127.0.0.1"
            try:
                s.connect((connect_host, LOCAL_PROXY_PORT))
                gateway_ready = True
                break
            except Exception:
                if connect_host == "::1":
                    try:
                        s.close()
                        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        s.settimeout(0.5)
                        s.connect(("127.0.0.1", LOCAL_PROXY_PORT))
                        gateway_ready = True
                        break
                    except Exception:
                        pass
                raise
        except Exception:
            time.sleep(0.5)
        finally:
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
            
    if gateway_ready:
        print("[网关] 代理网关已成功启动监听，启动同步与检测脚本...", flush=True)
    else:
        print("[警告] 代理网关启动超时，继续执行脚本...", flush=True)

    try:
        exits_engine.PROBE_CONCURRENCY = bounded_int(load_ui_config().get("probe_concurrency"), 3, 1, 10)
    except Exception:
        pass
    threading.Thread(target=_engine_boot, daemon=True).start()
    threading.Thread(target=collector_loop, daemon=True).start()
    threading.Thread(target=ip_enrichment_loop, daemon=True).start()
    threading.Thread(target=background_proxy_checker, daemon=True).start()
    threading.Thread(target=active_node_pinger, daemon=True).start()
    
    ui_cfg = load_ui_config()
    ui_host = ui_cfg.get("host", UI_HOST)
    ui_port = bounded_int(ui_cfg.get("port"), UI_PORT, 1, 65535)
    
    print(f"UI: http://{ui_host}:{ui_port}/", flush=True)
    print(f"Proxy: http://{LOCAL_PROXY_HOST}:{LOCAL_PROXY_PORT}", flush=True)
    DualStackHTTPServer((ui_host, ui_port), Handler).serve_forever()

if __name__ == "__main__":
    main()
