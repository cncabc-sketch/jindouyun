from __future__ import annotations

"""筋斗云多出口引擎（V2）：由 vpngate_manager.py 以模块方式加载。
状态文件在 JINDOUYUN_ENGINE_DIR（默认数据目录下 engine/），
节点池/纯净度只读管家维护的数据目录。"""

import html
import json
import os
import queue
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

_ROOT_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("JINDOUYUN_DATA_DIR") or os.environ.get("VPNGATE_DATA_DIR") or (_ROOT_DIR / "vpngate_data")).resolve()
BASE_DIR = Path(os.environ.get("JINDOUYUN_ENGINE_DIR") or (DATA_DIR / "engine")).resolve()
UI_PORT = int(os.environ.get("JINDOUYUN_UI_PORT", "8787"))
PROXY_HOST = os.environ.get("JINDOUYUN_PROXY_HOST", "0.0.0.0")
BASE_PROXY_PORT = int(os.environ.get("JINDOUYUN_BASE_PROXY_PORT", "7927"))  # 出口 n 端口 = BASE + n（出口1=7928）
MAX_EXITS = 8
DEFAULT_EXITS = 4
PROBE_CONCURRENCY = 3  # 探测并发预算，由管家按面板设置同步（1-10）
DEFAULT_MEM_RESERVE_MB = 60  # 每新增一口要求剩余的可用内存下限（实测每口约 28MB，留足余量）
OPENVPN_CONNECT_TIMEOUT = 45
IP_CHECK_URL = "http://api.ipify.org"
# failed/假活出口定时重试（看门狗扩展）：最小间隔 90 秒、指数退避上限 900 秒。
# 假活判定：online 口每 ZOMBIE_CHECK_INTERVAL 秒经本口代理做一次端到端实测，
# 连续 ZOMBIE_FAIL_THRESHOLD 次不通判假活。
RETRY_MIN_INTERVAL = 90
RETRY_MAX_INTERVAL = 900
ZOMBIE_CHECK_INTERVAL = int(os.environ.get("JINDOUYUN_ZOMBIE_CHECK_INTERVAL", "120"))
ZOMBIE_FAIL_THRESHOLD = int(os.environ.get("JINDOUYUN_ZOMBIE_FAIL_THRESHOLD", "2"))

CONFIG_FILE = BASE_DIR / "config.json"
STATE_FILE = BASE_DIR / "state.json"
API_TOKEN_FILE = BASE_DIR / "api_token"
PANEL_SECRET_FILE = BASE_DIR / "panel_secret"
PROXY_AUTH_FILE = BASE_DIR / "proxy_auth"
PROXY_AUTH_PER_EXIT_FILE = BASE_DIR / "proxy_auth_per_exit.json"
DEAD_NODES_FILE = BASE_DIR / "dead_nodes.json"
PROBE_FILE = BASE_DIR / "probe_state.json"
NODE_INFO_FILE = BASE_DIR / "node_info.json"
AUTH_FILE = BASE_DIR / "vpngate_auth.txt"
CONFIGS_DIR = DATA_DIR / "configs"  # 与管家共用节点池配置目录
LOGS_DIR = BASE_DIR / "logs"

sys.path.insert(0, str(BASE_DIR))
import proxy_server_multi  # noqa: E402  （多出口参数化代理）
import vpn_utils  # noqa: E402
import snapshot_utils  # noqa: E402

LOCK = threading.RLock()
EXITS: dict[int, dict] = {}   # id -> exit dict
CONFIG: dict = {}
API_TOKEN = ""
PANEL_SECRET = ""
SHUTTING_DOWN = False


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


# ---------------------------------------------------------------- 派生值
def exit_port(n: int) -> int:
    return BASE_PROXY_PORT + n


def exit_tun(n: int) -> str:
    return f"tun{19 + n}"  # tun20+，避开单连接时代的 tun0


def exit_table(n: int) -> int:
    return 119 + n  # 策略路由表 120+


def exit_rule_prio(n: int) -> int:
    return 31199 + n  # 规则优先级 31200+，远离内核自动分配区间


# ---------------------------------------------------------------- 配置/状态
def default_config() -> dict:
    return {
        "exit_count": 4,
        "mem_reserve_mb": DEFAULT_MEM_RESERVE_MB,
        "api_whitelist": [],
        "nodes": {},
        "policies": {
            "1": {"country": "JP", "ip_type": "residential"},
            "2": {"country": "KR", "ip_type": "residential"},
            "3": {"country": "US", "ip_type": "residential"},
            "4": {"country": "TH", "ip_type": "residential"},
        },
        "note": "默认 4 口；选线 1=JP/2=KR/3=US/4=TH，类型全住宅；口数上限 8",
    }


def load_config() -> dict:
    global CONFIG
    if CONFIG_FILE.exists():
        try:
            CONFIG = json.loads(CONFIG_FILE.read_text())
        except Exception as e:
            log(f"[配置] 读取失败，用默认配置：{e}")
            CONFIG = default_config()
    else:
        CONFIG = default_config()
        save_config()
    CONFIG.setdefault("exit_count", DEFAULT_EXITS)
    CONFIG.setdefault("mem_reserve_mb", DEFAULT_MEM_RESERVE_MB)
    CONFIG.setdefault("api_whitelist", [])
    CONFIG.setdefault("nodes", {})
    # 选线策略初始值（用户 2026-11-28 定）：1=JP、2=KR、3=US、4=TH，类型全住宅
    CONFIG.setdefault("policies", {})
    _pol_changed = False
    for _n, _cc in (("1", "JP"), ("2", "KR"), ("3", "US"), ("4", "TH")):
        if _n not in CONFIG["policies"]:
            CONFIG["policies"][_n] = {"country": _cc, "ip_type": "residential"}
            _pol_changed = True
    if _pol_changed:
        save_config()
    return CONFIG


def save_config() -> None:
    CONFIG_FILE.write_text(json.dumps(CONFIG, ensure_ascii=False, indent=2))


def save_state() -> None:
    try:
        snap = {
            "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
            "exit_count": CONFIG.get("exit_count"),
            "memory": memory_info(),
            "exits": [exit_public(e) for e in sorted(EXITS.values(), key=lambda x: x["id"])],
        }
        STATE_FILE.write_text(json.dumps(snap, ensure_ascii=False, indent=2))
    except Exception as e:
        log(f"[状态] 保存失败：{e}")


def ensure_secret_file(path: Path, generator) -> str:
    if path.exists():
        v = path.read_text().strip()
        if v:
            return v
    v = generator()
    path.write_text(v)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return v


# ---------------------------------------------------------------- 内存
def memory_info() -> dict:
    mem = {"total_mb": 0, "available_mb": 0}
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                mem["total_mb"] = int(line.split()[1]) // 1024
            elif line.startswith("MemAvailable:"):
                mem["available_mb"] = int(line.split()[1]) // 1024
    except Exception:
        pass
    try:
        rss_kb = 0
        for line in Path("/proc/self/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                rss_kb = int(line.split()[1])
                break
        mem["manager_rss_mb"] = rss_kb // 1024
    except Exception:
        mem["manager_rss_mb"] = 0
    ovpn = 0
    for e in EXITS.values():
        p = e.get("ovpn_proc")
        if p is not None and p.poll() is None:
            try:
                for line in Path(f"/proc/{p.pid}/status").read_text().splitlines():
                    if line.startswith("VmRSS:"):
                        ovpn += int(line.split()[1]) // 1024
                        break
            except Exception:
                pass
    mem["openvpn_rss_mb"] = ovpn
    return mem


_LOAD_CACHE: dict = {"ts": 0.0, "data": None}


def server_load() -> dict:
    """服务器负载（面板总览用）：只读 /proc + statvfs，5 秒缓存，不拖慢面板。"""
    now = time.time()
    if _LOAD_CACHE["data"] is not None and now - _LOAD_CACHE["ts"] < 5:
        return _LOAD_CACHE["data"]
    data: dict = {}
    try:
        l1, l5, l15 = os.getloadavg()
        data["load"] = [round(l1, 2), round(l5, 2), round(l15, 2)]
    except Exception:
        data["load"] = None
    data["cpu_count"] = os.cpu_count() or 1
    mem = memory_info()
    total = mem.get("total_mb", 0)
    avail = mem.get("available_mb", 0)
    data["mem_total_mb"] = total
    data["mem_available_mb"] = avail
    data["mem_used_mb"] = max(0, total - avail) if total else 0
    try:
        du = shutil.disk_usage("/")
        data["disk_total_gb"] = round(du.total / 1073741824, 1)
        data["disk_used_gb"] = round(du.used / 1073741824, 1)
        data["disk_free_gb"] = round(du.free / 1073741824, 1)
    except Exception:
        data["disk_total_gb"] = data["disk_used_gb"] = data["disk_free_gb"] = None
    try:
        data["uptime_sec"] = int(float(Path("/proc/uptime").read_text().split()[0]))
    except Exception:
        data["uptime_sec"] = None
    _LOAD_CACHE["ts"] = now
    _LOAD_CACHE["data"] = data
    return data


def memory_guard_ok(additional_exits: int) -> tuple[bool, str]:
    """新增出口前的内存护栏：每口要求 mem_reserve_mb 可用内存。"""
    if additional_exits <= 0:
        return True, ""
    reserve = int(CONFIG.get("mem_reserve_mb", DEFAULT_MEM_RESERVE_MB))
    avail = memory_info()["available_mb"]
    need = reserve * additional_exits
    log(f"[护栏] 新增 {additional_exits} 口：可用 {avail}MB，需预留 {need}MB（每口 {reserve}MB）")
    if avail < need:
        return False, (
            f"内存不足：可用 {avail}MB，新增 {additional_exits} 口需预留 {need}MB"
            f"（每口 {reserve}MB），已拒绝"
        )
    return True, ""


# ---------------------------------------------------------------- 节点池（只读管家数据）
# 候选国家（用户 2026-11-28 定：4 口分钉不同国家）；仍只收 TCP。
POOL_COUNTRIES = {"JP", "KR", "US", "TH", "VN", "SG", "TW", "HK", "GB", "DE", "AU", "CA", "FR"}


# ------------------------------------------------ 死节点黑名单（测试实例本地）
# openvpn 连接级失败（连不上 / AUTH_FAILED 等）记入 dead_nodes.json（600），
# load_node_pool() 构建池子时排除；条目 24 小时过期自动放回（志愿者节点会复活）。
# 只做本地拉黑，不删共享的 configs 配置文件。
DEAD_NODE_TTL_SEC = 24 * 3600
_DEAD_LOCK = threading.Lock()


def load_dead_nodes() -> dict:
    try:
        data = json.loads(DEAD_NODES_FILE.read_text())
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _dead_ts(ent) -> float:
    try:
        return float(ent.get("ts", 0))
    except Exception:
        return 0.0


def dead_node_ids() -> set[str]:
    now = time.time()
    return {
        nid for nid, ent in load_dead_nodes().items()
        if isinstance(ent, dict) and now - _dead_ts(ent) < DEAD_NODE_TTL_SEC
    }


def note_node_failure(node_id: str, reason: str) -> None:
    """把一次 openvpn 连接级失败记入死节点黑名单（累计次数、刷新时间）。"""
    if not node_id:
        return
    now = time.time()
    with _DEAD_LOCK:
        data = load_dead_nodes()
        prev = data.get(node_id)
        prev = prev if isinstance(prev, dict) else {}
        try:
            prev_count = int(prev.get("count", 0))
        except Exception:
            prev_count = 0
        data[node_id] = {
            "ts": now,
            "time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "reason": str(reason or "")[:200],
            "count": prev_count + 1,
        }
        data = {k: v for k, v in data.items()
                if isinstance(v, dict) and now - _dead_ts(v) < DEAD_NODE_TTL_SEC}
        try:
            tmp = DEAD_NODES_FILE.with_name(DEAD_NODES_FILE.name + ".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(data, f, ensure_ascii=False, indent=1)
            os.chmod(tmp, 0o600)
            os.replace(tmp, DEAD_NODES_FILE)
            os.chmod(DEAD_NODES_FILE, 0o600)
        except Exception as e:
            log(f"[黑名单] 写入 dead_nodes.json 失败：{e}")
            return
    log(f"[黑名单] 节点 {node_id} 记入死节点黑名单（24 小时内不再选用）：{str(reason or '')[:80]}")


# ------------------------------------------------ 节点 ISP/类型判定（ip-api，本地缓存）
# 数据源 ip-api.com batch 接口（一次最多 100 个 IP）；只查池内靠前节点，
# 结果落盘 node_info.json（IP -> {isp, org, as, type, ts}，已判定条目 TTL 7 天，
# 未知条目 24 小时后重试）。判定：hosting=true → 机房（datacenter）；
# 否则有正常 ISP → 住宅（residential）；查不到/异常 → 未知（unknown）。
# 绝不消耗 Scamalytics 配额（本地日限且试用 2026-12-08 到期）。
NODE_INFO_TTL_SEC = 7 * 24 * 3600
NODE_INFO_UNKNOWN_TTL_SEC = 24 * 3600
IP_API_BATCH_URL = "http://ip-api.com/batch?fields=query,countryCode,isp,org,as,proxy,hosting"
_NODE_INFO_LOCK = threading.Lock()
NODE_INFO: dict = {}   # ip -> {"isp","org","as","type","ts"}


def load_node_info() -> None:
    try:
        data = json.loads(NODE_INFO_FILE.read_text())
        if isinstance(data, dict):
            with _NODE_INFO_LOCK:
                NODE_INFO.clear()
                NODE_INFO.update({k: v for k, v in data.items() if isinstance(v, dict)})
    except Exception:
        pass


def save_node_info() -> None:
    with _NODE_INFO_LOCK:
        snap = dict(NODE_INFO)
    try:
        tmp = NODE_INFO_FILE.with_name(NODE_INFO_FILE.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(snap, f, ensure_ascii=False, indent=1)
        os.chmod(tmp, 0o600)
        os.replace(tmp, NODE_INFO_FILE)
        os.chmod(NODE_INFO_FILE, 0o600)
    except Exception as e:
        log(f"[类型] 写入 node_info.json 失败：{e}")


def node_info_of(ip: str) -> dict | None:
    with _NODE_INFO_LOCK:
        ent = NODE_INFO.get(ip)
        return dict(ent) if isinstance(ent, dict) else None


def node_type_of(ip: str) -> str:
    ent = node_info_of(ip)
    if ent and ent.get("type") in ("residential", "datacenter"):
        return ent["type"]
    return "unknown"


def _classify_ip_api(item: dict) -> str:
    if item.get("hosting"):
        return "datacenter"
    if (item.get("isp") or "").strip():
        return "residential"
    return "unknown"


def ensure_node_info(ips: list[str]) -> int:
    """补齐给定 IP 的 ISP/类型判定（缓存新鲜则跳过）；返回本次新查数量。"""
    now = time.time()
    want: list[str] = []
    seen: set[str] = set()
    with _NODE_INFO_LOCK:
        for ip in ips:
            if not ip or ip in seen:
                continue
            seen.add(ip)
            ent = NODE_INFO.get(ip)
            if isinstance(ent, dict):
                ttl = (NODE_INFO_TTL_SEC
                       if ent.get("type") in ("residential", "datacenter")
                       else NODE_INFO_UNKNOWN_TTL_SEC)
                if now - float(ent.get("ts", 0)) < ttl:
                    continue
            want.append(ip)
    if not want:
        return 0
    got = 0
    for i in range(0, len(want), 100):
        chunk = want[i:i + 100]
        try:
            req = urllib.request.Request(
                IP_API_BATCH_URL,
                data=json.dumps(chunk).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=25) as resp:
                items = json.loads(resp.read().decode("utf-8", "replace"))
        except Exception as e:
            log(f"[类型] ip-api batch 查询失败（{len(chunk)} 个 IP）：{e}")
            continue
        if not isinstance(items, list):
            continue
        stamp = time.time()
        with _NODE_INFO_LOCK:
            for item in items:
                if not isinstance(item, dict):
                    continue
                ip = item.get("query", "")
                if not ip:
                    continue
                NODE_INFO[ip] = {
                    "isp": item.get("isp", "") or "",
                    "org": item.get("org", "") or "",
                    "as": item.get("as", "") or "",
                    "type": _classify_ip_api(item),
                    "ts": stamp,
                }
                got += 1
        if i + 100 < len(want):
            time.sleep(2)
    if got:
        save_node_info()
        log(f"[类型] ip-api 新判定 {got} 个 IP（结果缓存：已判定 7 天 / 未知 24 小时）")
    return got


# ------------------------------------------------ 节点活性探测（旁路，只读）
# 后台低强度探测：每国纯净度前 8 的节点做 TCP 连通探测（解析 .ovpn 的 remote），
# 约 5 分钟一轮、最多 2 路并发；连续 2 轮不通的节点从池子/下拉/API 中排除，
# 探测恢复 alive 后自动放回。与 dead_nodes（真实连接失败 24h 黑名单）并行不冲突。
# 探测不碰隧道/看门狗/检查按钮；正被出口绑定的节点不探测。
PROBE_TOP_PER_COUNTRY = 8
PROBE_INTERVAL_SEC = 300
PROBE_CONNECT_TIMEOUT = 3
PROBE_EXCLUDE_FAILS = 2
_PROBE_LOCK = threading.Lock()
PROBE_STATE: dict = {}   # node_id -> {"status","ts","time","fails"}
PROBE_META = {"last_run": "", "probed": 0, "alive": 0}


def load_probe_state() -> None:
    try:
        data = json.loads(PROBE_FILE.read_text())
        nodes = data.get("nodes", {}) if isinstance(data, dict) else {}
        meta = data.get("meta", {}) if isinstance(data, dict) else {}
        with _PROBE_LOCK:
            PROBE_STATE.clear()
            PROBE_STATE.update({k: v for k, v in nodes.items() if isinstance(v, dict)})
            PROBE_META.update({k: meta.get(k, PROBE_META[k]) for k in PROBE_META if k in meta})
    except Exception:
        pass


def save_probe_state() -> None:
    with _PROBE_LOCK:
        snap = {"nodes": dict(PROBE_STATE), "meta": dict(PROBE_META)}
    try:
        tmp = PROBE_FILE.with_name(PROBE_FILE.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(snap, f, ensure_ascii=False, indent=1)
        os.chmod(tmp, 0o600)
        os.replace(tmp, PROBE_FILE)
        os.chmod(PROBE_FILE, 0o600)
    except Exception as e:
        log(f"[探测] 写入 probe_state.json 失败：{e}")


def probe_excluded_ids() -> set[str]:
    with _PROBE_LOCK:
        return {
            nid for nid, ent in PROBE_STATE.items()
            # UDP 节点无法用 TCP connect 探测，恒不因探测被排除（状态未知，
            # 以真实 OpenVPN 连接结果 + dead_nodes 黑名单为准）
            if not nid.endswith("_udp")
            and ent.get("status") == "dead" and int(ent.get("fails", 0)) >= PROBE_EXCLUDE_FAILS
        }


def probe_meta() -> dict:
    with _PROBE_LOCK:
        return {
            "probed": len(PROBE_STATE),
            "alive": sum(1 for v in PROBE_STATE.values() if v.get("status") == "alive"),
            "last_run": PROBE_META.get("last_run", ""),
        }


def _probe_remote(config_file: str) -> tuple[str, int] | None:
    try:
        for line in Path(config_file).read_text(errors="replace").splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[0] == "remote":
                return parts[1], int(parts[2])
    except Exception:
        pass
    return None


def _tcp_probe(host: str, port: int, timeout: int = PROBE_CONNECT_TIMEOUT) -> tuple[bool, int | None]:
    """TCP 连通探测，返回 (是否连通, 延迟毫秒)。"""
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    except Exception:
        return False, None
    if not infos:
        return False, None
    sockaddr = infos[0][4]
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    t0 = time.monotonic()
    try:
        s.connect(sockaddr)
        return True, int(round((time.monotonic() - t0) * 1000))
    except Exception:
        return False, None
    finally:
        try:
            s.close()
        except Exception:
            pass


def _tcp_alive(host: str, port: int, timeout: int = PROBE_CONNECT_TIMEOUT) -> bool:
    return _tcp_probe(host, port, timeout)[0]


def probe_round() -> None:
    pool = load_node_pool(apply_probe_filter=False)
    bound = bound_node_ids()
    by_cc: dict[str, list[dict]] = {}
    for x in pool:  # pool 已按纯净度降序
        by_cc.setdefault(x.get("country", ""), []).append(x)
    targets: list[dict] = []
    for cc, xs in by_cc.items():
        # 只探测 TCP 节点（UDP 无 TCP connect 语义，探了必误判死亡）；
        # UDP 节点不占探测名额，状态保持未知、允许切换尝试
        tcp_xs = [x for x in xs if x.get("proto", "tcp") == "tcp"]
        for x in tcp_xs[:PROBE_TOP_PER_COUNTRY]:
            if x["id"] not in bound:
                targets.append(x)
    if not targets:
        return
    results: dict[str, tuple[bool, int | None]] = {}
    q: "queue.Queue[dict]" = queue.Queue()
    for t in targets:
        q.put(t)

    def _worker() -> None:
        while True:
            try:
                t = q.get_nowait()
            except queue.Empty:
                return
            remote = _probe_remote(t.get("config_file", ""))
            results[t["id"]] = _tcp_probe(remote[0], remote[1]) if remote else (False, None)
            q.task_done()

    threads = [threading.Thread(target=_worker, daemon=True) for _ in range(max(1, min(int(PROBE_CONCURRENCY or 3), 10, len(targets))))]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    now = time.time()
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    with _PROBE_LOCK:
        for nid, (alive, lat) in results.items():
            prev = PROBE_STATE.get(nid, {})
            fails = 0 if alive else int(prev.get("fails", 0)) + 1
            PROBE_STATE[nid] = {
                "status": "alive" if alive else "dead",
                "ts": now,
                "time": stamp,
                "fails": fails,
                "latency_ms": lat if alive else None,
            }
        PROBE_META["last_run"] = stamp
        PROBE_META["probed"] = len(PROBE_STATE)
        PROBE_META["alive"] = sum(1 for v in PROBE_STATE.values() if v.get("status") == "alive")
    save_probe_state()
    alive_n = sum(1 for v in results.values() if v[0])
    log(f"[探测] 一轮完成：探测 {len(results)} 个，存活 {alive_n} 个，"
        f"累计排除 {len(probe_excluded_ids())} 个")
    # 顺带补齐类型判定：本轮探测目标 + 已绑定节点的 IP（缓存新鲜自动跳过）
    info_ips = [t.get("ip", "") for t in targets]
    with LOCK:
        info_ips += [e.get("node_ip", "") for e in EXITS.values()]
    try:
        ensure_node_info(info_ips)
    except Exception as e:
        log(f"[类型] 探测轮次补判定异常：{e}")


def probe_loop() -> None:
    load_probe_state()
    time.sleep(20)
    while not SHUTTING_DOWN:
        try:
            probe_round()
        except Exception as e:
            log(f"[探测] 本轮异常：{e}")
        for _ in range(PROBE_INTERVAL_SEC):
            if SHUTTING_DOWN:
                break
            time.sleep(1)


_PURITY_CACHE_LOCK = threading.Lock()
_PURITY_CACHE: dict = {}
_PURITY_CACHE_KEY: tuple | None = None  # (path, mtime_ns, size)


def purity_cache() -> dict:
    """纯净度缓存内存版：文件未变不重读重解析。

    shared_risk_of 对池内每节点调用，旧实现每节点重读整个
    purity_cache.json，池子越大 /api/exits 越慢（韩国机实测约16秒）。
    按 (路径, mtime_ns, 大小) 判变，新检测写入后自动重读；口径不变。
    返回的 dict 只读使用，调用方不得修改。"""
    global _PURITY_CACHE, _PURITY_CACHE_KEY
    path = DATA_DIR / "purity_cache.json"
    try:
        st = path.stat()
        key = (str(path), st.st_mtime_ns, st.st_size)
    except Exception:
        return {}
    with _PURITY_CACHE_LOCK:
        if key == _PURITY_CACHE_KEY:
            return _PURITY_CACHE
        try:
            data = json.loads(path.read_text())
        except Exception:
            return {}
        _PURITY_CACHE = data if isinstance(data, dict) else {}
        _PURITY_CACHE_KEY = key
        return _PURITY_CACHE


def load_node_pool(apply_probe_filter: bool = True) -> list[dict]:
    purity = purity_cache()
    prod_active = ""  # 正式版：本管家即唯一管家，无需再避让其他管家的在用节点

    def score_of(ip: str) -> int:
        e = purity.get(ip, {})
        return e.get("score", -1) if isinstance(e, dict) else -1

    pool: list[dict] = []
    seen: set[str] = set()

    # 来源 1：nodes.json（精选节点，带元数据）
    try:
        nodes = json.loads((DATA_DIR / "nodes.json").read_text())
    except Exception:
        nodes = []
    for x in nodes:
        cc = x.get("country_short", "")
        if cc not in POOL_COUNTRIES or x.get("proto") not in ("tcp", "udp"):
            continue
        if x.get("id") == prod_active:
            continue
        pool.append(
            {
                "id": x["id"],
                "ip": x.get("ip", ""),
                "score": score_of(x.get("ip", "")),
                "config_file": x.get("config_file", ""),
                "country": cc,
                "proto": x.get("proto", "tcp"),
            }
        )
        seen.add(x["id"])

    # 来源 2：数据目录 configs 扫描（文件名 CC_ip_port_{tcp,udp}.ovpn），
    # 补全多国长尾节点。只读文件名不读内容，条目只存轻量字段。
    try:
        names = os.listdir(DATA_DIR / "configs")
    except Exception:
        names = []
    for name in names:
        if not (name.endswith("_tcp.ovpn") or name.endswith("_udp.ovpn")):
            continue
        node_id = name[: -len(".ovpn")]
        if node_id in seen or node_id == prod_active:
            continue
        parts = node_id.split("_")
        if len(parts) != 4:
            continue
        cc, ip, proto = parts[0], parts[1], parts[3]
        if cc not in POOL_COUNTRIES or proto not in ("tcp", "udp"):
            continue
        pool.append(
            {
                "id": node_id,
                "ip": ip,
                "score": score_of(ip),
                "config_file": str(DATA_DIR / "configs" / name),
                "country": cc,
                "proto": proto,
            }
        )
        seen.add(node_id)

    dead = dead_node_ids()
    if dead:
        pool = [x for x in pool if x["id"] not in dead]
    if apply_probe_filter:
        pex = probe_excluded_ids()
        if pex:
            pool = [x for x in pool if x["id"] not in pex]
    pool.sort(key=lambda d: d["score"], reverse=True)
    return pool


def find_node(node_id: str) -> dict | None:
    for x in load_node_pool():
        if x["id"] == node_id:
            return x
    return None


def select_candidates(country: str | None = None,
                      exclude_ids: set[str] | None = None,
                      limit: int | None = None,
                      pool: list[dict] | None = None,
                      ip_type: str = "any",
                      exclude_ips: set[str] | None = None) -> list[dict]:
    """参数化候选挑选：手动兜底 / 看门狗补选 / 启动补选 / 选线共用。

    country=None 不限国家；exclude_ids 是调用方排除集（已被他口绑定、刚失败的
    指定节点等）；exclude_ips 是 IP 级排他排除集（他口绑定节点 IP 与他口当前
    实测出口 IP，见 other_exits_ips）——同 IP 不同端口的条目一并排除，保证
    两口出口 IP 不撞；bad_egress 中继节点恒排除；池子本身已排除死节点黑名单
    与探测连续不通节点。排序恒为纯净度降序。
    ip_type ∈ any/residential/datacenter：非 any 时只保留 node_info 判定为
    该类型的节点（未知类型不入选，选线调用方会先 ensure_node_info 补判定）。"""
    pool = pool if pool is not None else load_node_pool()
    excl = set(exclude_ids or ()) | set(CONFIG.get("bad_egress_nodes", []))
    excl_ips = set(exclude_ips or ())
    out = [x for x in pool
           if (country is None or x.get("country") == country)
           and x["id"] not in excl
           and x.get("ip", "") not in excl_ips]
    if ip_type in ("residential", "datacenter"):
        out = [x for x in out if node_type_of(x.get("ip", "")) == ip_type]
    out.sort(key=lambda d: d["score"], reverse=True)
    return out[:limit] if limit else out


def pick_node(exclude_ids: set[str],
              exclude_ips: set[str] | None = None) -> dict | None:
    cands = select_candidates(exclude_ids=exclude_ids, limit=1,
                              exclude_ips=exclude_ips)
    return cands[0] if cands else None


def bound_node_ids(except_id: int | None = None) -> set[str]:
    out = set()
    for n, e in EXITS.items():
        if except_id is not None and n == except_id:
            continue
        if e.get("node_id"):
            out.add(e["node_id"])
    return out


def bound_node_ips(except_id: int | None = None) -> set[str]:
    """其他出口绑定节点的 IP 集合（IP 级排他用）。"""
    out = set()
    for n, e in EXITS.items():
        if except_id is not None and n == except_id:
            continue
        ip = e.get("node_ip") or ""
        if ip:
            out.add(ip)
    return out


def exit_ips_in_use(except_id: int | None = None) -> set[str]:
    """其他出口当前实测出口 IP 集合（IP 级排他用）。"""
    out = set()
    for n, e in EXITS.items():
        if except_id is not None and n == except_id:
            continue
        ip = e.get("exit_ip") or ""
        if ip:
            out.add(ip)
    return out


def other_exits_ips(except_id: int | None = None) -> set[str]:
    """IP 级排他排除集：他口绑定节点 IP ∪ 他口当前实测出口 IP。

    所有挑节点路径在节点 ID 排他（bound_node_ids）之外再叠加这一层，
    保证同 IP 不同端口的两个条目不会被两口分别挑中、出口 IP 不撞。"""
    return bound_node_ips(except_id) | exit_ips_in_use(except_id)


def ip_conflict_owner(ip: str, except_id: int | None = None) -> int | None:
    """查占用某 IP 的其他出口编号：他口绑定节点 IP 或其实测出口 IP
    与之相同即冲突。无冲突返回 None。"""
    if not ip:
        return None
    for n, e in EXITS.items():
        if except_id is not None and n == except_id:
            continue
        if e.get("node_ip") == ip or e.get("exit_ip") == ip:
            return n
    return None


# ---------------------------------------------------------------- shell 助手
def run_cmd(cmd: list[str], timeout: int = 20) -> tuple[int, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout + r.stderr).strip()
    except Exception as e:
        return -1, str(e)


def tun_exists(tun: str) -> bool:
    rc, out = run_cmd(["ip", "addr", "show", "dev", tun], timeout=10)
    return rc == 0 and "inet " in out


def setup_policy_routing(n: int) -> bool:
    tun, table, prio = exit_tun(n), exit_table(n), exit_rule_prio(n)
    run_cmd(["ip", "rule", "del", "prio", str(prio)], timeout=10)
    rc1, out1 = run_cmd(["ip", "route", "replace", "default", "dev", tun, "table", str(table)], timeout=10)
    rc2, out2 = run_cmd(["ip", "rule", "add", "prio", str(prio), "oif", tun, "lookup", str(table)], timeout=10)
    ok = rc1 == 0 and rc2 == 0
    if not ok:
        log(f"[出口{n}] 策略路由失败：{out1} {out2}")
    return ok


def cleanup_policy_routing(n: int) -> None:
    tun, table, prio = exit_tun(n), exit_table(n), exit_rule_prio(n)
    run_cmd(["ip", "rule", "del", "prio", str(prio)], timeout=10)
    run_cmd(["ip", "route", "flush", "table", str(table)], timeout=10)


# ---------------------------------------------------------------- OpenVPN
def openvpn_command(config_file: str, tun: str) -> list[str]:
    # 与单连接时代 tun0 的启动参数一致，仅 --dev 与 --config 不同
    return [
        "openvpn",
        "--config", config_file,
        "--dev", tun,
        "--dev-type", "tun",
        "--pull-filter", "ignore", "route-ipv6",
        "--pull-filter", "ignore", "ifconfig-ipv6",
        "--route-delay", "2",
        "--connect-retry-max", "1",
        "--connect-timeout", "15",
        "--auth-user-pass", str(AUTH_FILE),
        "--auth-nocache",
        "--remote-cert-tls", "server",
        "--data-ciphers", "AES-128-CBC:AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305",
        "--verb", "3",
        "--capath", "/etc/ssl/certs",
        "--route-nopull",
    ]


def node_config_path(node_id: str) -> str | None:
    src = DATA_DIR / "configs" / f"{node_id}.ovpn"
    if not src.exists():
        log(f"[配置] 节点配置缺失：{src}")
        return None
    dst = CONFIGS_DIR / f"{node_id}.ovpn"
    if not dst.exists():
        shutil.copyfile(src, dst)
    return str(dst)


def start_openvpn(exit_: dict, node_id: str) -> tuple[bool, str]:
    n, tun = exit_["id"], exit_["tun"]
    cfg = node_config_path(node_id)
    if cfg is None:
        return False, f"节点 {node_id} 无配置文件"
    logf = LOGS_DIR / f"openvpn-exit{n}.log"
    exit_["ovpn_log"] = str(logf)
    with open(logf, "w") as lf:
        proc = subprocess.Popen(
            openvpn_command(cfg, tun),
            stdout=lf, stderr=subprocess.STDOUT, text=True,
        )
    exit_["ovpn_proc"] = proc
    deadline = time.time() + OPENVPN_CONNECT_TIMEOUT
    while time.time() < deadline:
        if proc.poll() is not None:
            tail = ""
            try:
                tail = logf.read_text().splitlines()[-3:]
                tail = " | ".join(tail)
            except Exception:
                pass
            return False, f"openvpn 退出 rc={proc.returncode}：{tail}"
        if tun_exists(tun):
            try:
                if "Initialization Sequence Completed" in logf.read_text():
                    return True, ""
            except Exception:
                pass
        time.sleep(1)
    return False, "等待隧道就绪超时"


def stop_openvpn(exit_: dict) -> None:
    proc = exit_.get("ovpn_proc")
    if proc is not None and proc.poll() is None:
        try:
            proc.terminate()
        except Exception:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except Exception:
                pass
            try:
                proc.wait(timeout=3)
            except Exception:
                pass
    exit_["ovpn_proc"] = None
    tun = exit_["tun"]
    for _ in range(5):
        if not tun_exists(tun):
            break
        time.sleep(1)

# ---------------------------------------------------------------- 代理线程
def start_proxy(exit_: dict) -> None:
    n = exit_["id"]
    stop_ev = threading.Event()
    exit_["proxy_stop"] = stop_ev
    t = threading.Thread(
        target=proxy_server_multi.start_proxy_server,
        args=(PROXY_HOST, exit_["port"], exit_["tun"], stop_ev),
        daemon=True,
    )
    t.start()
    exit_["proxy_thread"] = t
    log(f"[出口{n}] 代理线程已起：{PROXY_HOST}:{exit_['port']}（绑 {exit_['tun']}）")


def stop_proxy(exit_: dict) -> None:
    ev = exit_.get("proxy_stop")
    if ev is not None:
        ev.set()
    t = exit_.get("proxy_thread")
    if t is not None:
        t.join(timeout=3)
    exit_["proxy_thread"] = None
    exit_["proxy_stop"] = None


# ---------------------------------------------------------------- 出口 IP 实测
def proxy_auth_pair() -> tuple[str, str]:
    try:
        user, _, pw = PROXY_AUTH_FILE.read_text().strip().partition(":")
        return user, pw
    except Exception:
        return "", ""


def validate_proxy_cred(user: str, pw: str) -> str:
    """代理凭据校验：合法返回空串，否则返回错误信息（共用与每出口共用同一套规则）。"""
    if not user or not pw:
        return "账号和密码都不能为空"
    if len(user) > 64 or len(pw) > 128:
        return "账号（上限 64 字符）或密码（上限 128 字符）过长"
    if ":" in user or ":" in pw:
        return "账号和密码不能包含冒号"
    if any(c.isspace() for c in user) or any(c.isspace() for c in pw):
        return "账号和密码不能包含空白字符"
    return ""


# ---------------------------------------------------------------- 每出口独立凭据
_PER_EXIT_AUTH: dict[int, tuple[str, str]] = {}
_PER_EXIT_AUTH_LOCK = threading.Lock()


def load_per_exit_auth() -> None:
    """启动时从 proxy_auth_per_exit.json 读每出口独立凭据，注册进 proxy_server_multi。"""
    data = {}
    try:
        raw = json.loads(PROXY_AUTH_PER_EXIT_FILE.read_text())
        if isinstance(raw, dict):
            data = raw
    except Exception:
        data = {}
    with _PER_EXIT_AUTH_LOCK:
        _PER_EXIT_AUTH.clear()
        for k, v in data.items():
            try:
                n = int(k)
                user = str(v.get("user", ""))
                pw = str(v.get("pass", ""))
            except Exception:
                continue
            if user and pw:
                _PER_EXIT_AUTH[n] = (user, pw)
                proxy_server_multi.set_exit_credentials(exit_tun(n), user, pw)
    if _PER_EXIT_AUTH:
        log(f"[筋斗云] 已加载每出口独立凭据：出口 {sorted(_PER_EXIT_AUTH)}")


def _save_per_exit_auth_file() -> None:
    data = {str(n): {"user": u, "pass": pw} for n, (u, pw) in _PER_EXIT_AUTH.items()}
    tmp = PROXY_AUTH_PER_EXIT_FILE.with_name(PROXY_AUTH_PER_EXIT_FILE.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    os.chmod(tmp, 0o600)
    os.replace(tmp, PROXY_AUTH_PER_EXIT_FILE)
    os.chmod(PROXY_AUTH_PER_EXIT_FILE, 0o600)


def exit_proxy_auth(n: int) -> tuple[str, str] | None:
    with _PER_EXIT_AUTH_LOCK:
        return _PER_EXIT_AUTH.get(n)


def effective_proxy_auth(exit_: dict) -> tuple[str, str]:
    """出口实际生效凭据：有独立设置用独立的，否则用共用那对。"""
    own = exit_proxy_auth(exit_["id"])
    if own:
        return own
    return proxy_auth_pair()


def set_exit_proxy_auth(n: int, user: str, pw: str) -> tuple[bool, str]:
    user = (user or "").strip()
    pw = (pw or "").strip()
    err = validate_proxy_cred(user, pw)
    if err:
        return False, err
    with _PER_EXIT_AUTH_LOCK:
        _PER_EXIT_AUTH[n] = (user, pw)
        try:
            _save_per_exit_auth_file()
        except Exception as e:
            return False, f"写入每出口凭据文件失败：{e}"
    proxy_server_multi.set_exit_credentials(exit_tun(n), user, pw)
    log(f"[面板] 出口 {n} 独立代理账号已更新：{user}（热生效，新连接立即使用）")
    return True, ""


def clear_exit_proxy_auth(n: int) -> tuple[bool, str]:
    with _PER_EXIT_AUTH_LOCK:
        _PER_EXIT_AUTH.pop(n, None)
        try:
            _save_per_exit_auth_file()
        except Exception as e:
            return False, f"写入每出口凭据文件失败：{e}"
    proxy_server_multi.clear_exit_credentials(exit_tun(n))
    log(f"[面板] 出口 {n} 已清除独立代理账号，恢复共用凭据")
    return True, ""


def set_proxy_auth(user: str, pw: str) -> tuple[bool, str]:
    """面板自设代理账号密码：校验 -> 原子写回 proxy_auth(600) -> 热更新进程环境变量。

    proxy_server_multi.check_credentials() 每次连接都读 os.environ，
    所以改完环境变量即刻对新连接生效，不重启管家、不动隧道。
    """
    user = (user or "").strip()
    pw = (pw or "").strip()
    err = validate_proxy_cred(user, pw)
    if err:
        return False, err
    try:
        tmp = PROXY_AUTH_FILE.with_name(PROXY_AUTH_FILE.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(f"{user}:{pw}")
        os.chmod(tmp, 0o600)
        os.replace(tmp, PROXY_AUTH_FILE)
        os.chmod(PROXY_AUTH_FILE, 0o600)
    except Exception as e:
        return False, f"写入凭据文件失败：{e}"
    os.environ["LOCAL_PROXY_USER"] = user
    os.environ["LOCAL_PROXY_PASS"] = pw
    log(f"[面板] 代理账号已更新：{user}（凭据已热更新，新连接立即生效）")
    return True, ""


def check_exit_ip(exit_: dict, timeout: int = 20) -> str | None:
    user, pw = effective_proxy_auth(exit_)
    cmd = [
        "curl", "-s", "-m", str(timeout),
        "-x", f"http://127.0.0.1:{exit_['port']}",
        "--proxy-user", f"{user}:{pw}",
        IP_CHECK_URL,
    ]
    rc, out = run_cmd(cmd, timeout=timeout + 5)
    ip = out.strip()
    if rc == 0 and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", ip or ""):
        return ip
    return None


_IP_COUNTRY_CACHE: dict = {}   # ip -> (countryCode, ts)
_IP_COUNTRY_TTL_SEC = 6 * 3600


def measure_ip_country(ip: str) -> str:
    """实测一个 IP 的归属国（ip-api 单查 countryCode，结果缓存 6 小时）。

    查不到/异常返回空串：调用方对「未知」一律放行，
    绝不因查询源故障误杀正常连接。"""
    if not ip:
        return ""
    now = time.time()
    ent = _IP_COUNTRY_CACHE.get(ip)
    if ent and now - ent[1] < _IP_COUNTRY_TTL_SEC:
        return ent[0]
    cc = ""
    try:
        req = urllib.request.Request(
            f"http://ip-api.com/json/{ip}?fields=status,countryCode",
            headers={"User-Agent": "aimilivpn-egress-check/1.0"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        if isinstance(data, dict) and data.get("status") == "success":
            cc = str(data.get("countryCode") or "").strip().upper()
    except Exception:
        cc = ""
    _IP_COUNTRY_CACHE[ip] = (cc, now)
    return cc


def verify_exit_country(n: int, node: dict, ip: str,
                        expected_cc: str = "") -> str:
    """出口国实测验收（借鉴清单第 1 条，2026-12-06 并入）。

    通过/无法判定返回空串；实测国家与期望不符返回原因字符串，
    调用方据此断开并换下一个候选。不符节点记入 bad_egress_nodes，
    与「实测出口 IP 与节点 IP 不一致」同一待遇（选线恒排除）。
    期望国家：显式 expected_cc 优先，其次节点标称国家。"""
    exp = (expected_cc or node.get("country") or "").strip().upper()
    if not exp or not ip:
        return ""
    real = measure_ip_country(ip)
    if not real:
        log(f"[出口{n}] 出口国实测：出口 {ip} 归属国查询无结果，跳过验收（放行）")
        return ""
    if real == exp:
        return ""
    bad = set(CONFIG.get("bad_egress_nodes", []))
    if node.get("id") and node["id"] not in bad:
        bad.add(node["id"])
        CONFIG["bad_egress_nodes"] = sorted(bad)
        save_config()
    log(f"[出口{n}] 出口国实测不符：节点 {node.get('id')} 标称 {exp}，"
        f"实测出口 {ip} 归属 {real}（疑似中继节点），断开换下一个候选")
    return (f"实测出口国 {real} 与锁定国家 {exp} 不符"
            f"（节点 {node.get('id')} 疑似中继）")


def manual_check_exit(exit_: dict) -> dict:
    """面板「检查」按钮：对单个出口做一次真端到端实测。

    用该口生效凭据连本机代理端口、经隧道请求 IP 查询源（与 check_exit_ip 同源），
    记录检查时间/通不通/出口 IP/归属国家/延迟到 exit_["manual_check"]。
    只读动作：不切节点、不重启隧道、不改任何配置；单次超时上限约 15 秒。
    出口未在线（failed/stopped 等）时如实记为不通并写明当前状态。
    """
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    node_id = exit_.get("node_id", "")
    country = node_id.split("_")[0] if node_id else ""
    if country not in POOL_COUNTRIES:
        node = find_node(node_id) if node_id else None
        country = node["country"] if node else ""
    result = {"time": now, "ok": False, "ip": "", "country": country,
              "latency_ms": None, "reason": ""}
    status = exit_.get("status", "")
    if status != "online":
        reason = f"出口未在线（当前状态：{status or '未知'}"
        if exit_.get("fail_reason"):
            reason += f"；{exit_['fail_reason']}"
        result["reason"] = reason + "）"
        with LOCK:
            exit_["manual_check"] = result
        save_state()
        log(f"[面板] 出口 {exit_['id']} 手动检查：不通（{result['reason']}）")
        return result
    user, pw = effective_proxy_auth(exit_)
    cmd = [
        "curl", "-s", "-m", "12",
        "-x", f"http://127.0.0.1:{exit_['port']}",
        "--proxy-user", f"{user}:{pw}",
        "-w", "\n%{http_code} %{time_total}",
        IP_CHECK_URL,
    ]
    rc, out = run_cmd(cmd, timeout=15)
    body = (out or "").strip()
    http_code, tsec = "", None
    lines = body.splitlines()
    if lines:
        m = re.fullmatch(r"(\d{3}) ([\d.]+)", lines[-1].strip())
        if m:
            http_code, tsec = m.group(1), float(m.group(2))
            body = "\n".join(lines[:-1]).strip()
    if rc == 0 and http_code == "200" and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", body or ""):
        result["ok"] = True
        result["ip"] = body
        _real_cc = measure_ip_country(body)
        if _real_cc:
            result["country"] = _real_cc
        if tsec is not None:
            result["latency_ms"] = int(round(tsec * 1000))
        with LOCK:
            exit_["manual_check"] = result
            exit_["exit_ip"] = body
            exit_["last_ip_check"] = now
        save_state()
        log(f"[面板] 出口 {exit_['id']} 手动检查：通，出口 {body}（{country}），延迟 {result['latency_ms']}ms")
        return result
    if http_code == "407":
        result["reason"] = "鉴权失败（407）：该口生效凭据被代理拒绝，请检查本口代理账号设置"
    elif rc == 28:
        result["reason"] = "请求超时（12 秒未完成）：隧道可能不通或节点无响应"
    elif rc == 7:
        result["reason"] = f"连不上本机代理端口 127.0.0.1:{exit_['port']}：代理未监听"
    elif rc in (52, 56):
        result["reason"] = "代理连接中断/无响应：隧道可能已断开"
    elif http_code:
        result["reason"] = f"IP 查询源返回 HTTP {http_code}，未取得有效出口 IP"
    else:
        result["reason"] = f"检查失败（curl rc={rc}）：{(out or '')[:120]}"
    with LOCK:
        exit_["manual_check"] = result
    save_state()
    log(f"[面板] 出口 {exit_['id']} 手动检查：不通（{result['reason']}）")
    return result


# ---------------------------------------------------------------- 出口生命周期
def new_exit(n: int) -> dict:
    return {
        "id": n,
        "port": exit_port(n),
        "tun": exit_tun(n),
        "table": exit_table(n),
        "node_id": "",
        "node_ip": "",
        "purity": -1,
        "status": "stopped",   # stopped/starting/online/switching/failed
        "fail_reason": "",
        "exit_ip": "",
        "last_ip_check": "",
        "started_at": "",
        "manual_check": None,
        "last_switch": None,
        "policy_note": "",
        "retry_attempts": 0,     # 看门狗定时重试：已连续失败次数（退避计数）
        "next_retry_at": 0.0,    # 看门狗定时重试：下次可重试的 epoch（0=立即可试）
        "last_retry_at": 0.0,
        "zombie_fails": 0,       # 假活巡检：连续端到端不通次数
        "last_e2e_at": 0.0,      # 假活巡检：上次端到端实测 epoch
        "ovpn_proc": None,
        "ovpn_log": "",
        "proxy_thread": None,
        "proxy_stop": None,
    }


def shared_risk_of(ip: str) -> str:
    """共享风险估算（与纯净度分开标）：公开志愿池同一出口多人共用是底色，
    无实时共享人数数据源时，用纯净度缓存的 proxy 标记 + 分数做三档估算，
    未检测过返回 unknown，UI 明示为估算、不冒充实测。"""
    if not ip:
        return "unknown"
    purity = purity_cache()
    ent = purity.get(ip) if isinstance(purity, dict) else None
    if not isinstance(ent, dict) or ent.get("score") is None:
        return "unknown"
    score = ent.get("score", -1)
    if ent.get("proxy"):
        return "high" if score < 70 else "mid"
    if score >= 95:
        return "low"
    if score >= 80:
        return "mid"
    return "high"


def exit_public(e: dict) -> dict:
    return {
        "id": e["id"],
        "port": e["port"],
        "tun": e["tun"],
        "table": e["table"],
        "node_id": e.get("node_id", ""),
        "node_ip": e.get("node_ip", ""),
        "purity": e.get("purity", -1),
        "status": e.get("status", ""),
        "fail_reason": e.get("fail_reason", ""),
        "exit_ip": e.get("exit_ip", ""),
        "exit_ip_matches_node": bool(e.get("exit_ip")) and e.get("exit_ip") == e.get("node_ip"),
        "last_ip_check": e.get("last_ip_check", ""),
        "started_at": e.get("started_at", ""),
        "manual_check": e.get("manual_check"),
        "last_switch": e.get("last_switch"),
        "retry_attempts": e.get("retry_attempts", 0),
        "next_retry_in_sec": (max(0, int(e["next_retry_at"] - time.time()))
                              if e.get("next_retry_at") else 0),
        "policy": exit_policy(e["id"]),
        "policy_note": e.get("policy_note", ""),
        "node_type": node_type_of(e.get("node_ip", "")) if e.get("node_ip") else "unknown",
        "shared_risk": shared_risk_of(e.get("node_ip", "")),
        "country": node_country(e.get("node_id", "")),
        "proto": (e.get("node_id", "").rsplit("_", 1)[-1] if "_" in e.get("node_id", "") else ""),
        "latency_ms": (PROBE_STATE.get(e.get("node_id", ""), {}) or {}).get("latency_ms"),
    }


def node_country(node_id: str) -> str:
    """从节点 id 前缀取国家码（节点已消失也能判）；不在池国家集合内返回空串。"""
    if not node_id:
        return ""
    cc = node_id.split("_")[0]
    return cc if cc in POOL_COUNTRIES else ""


def exit_policy(n: int) -> dict:
    """出口 n 的选线策略 {country, ip_type, mode, fixed_node_id}。

    扩展（承接「固定 IP 模式」）：mode=auto 为选线模式（按国家+
    类型自动挑、自动换）；mode=fixed 为固定模式，优先重连 fixed_node_id，
    该节点不在池或连不上时按同国同类型自动补选，补选成功后把
    fixed_node_id 更新为新节点（2026-12-21 修复：旧逻辑死磕已消失的
    固定节点、永不自愈）。无策略时 country 空、ip_type=any、mode=auto。"""
    p = (CONFIG.get("policies", {}) or {}).get(str(n)) or {}
    cc = p.get("country", "") or ""
    if cc not in POOL_COUNTRIES:
        cc = ""
    ty = p.get("ip_type", "any") or "any"
    if ty not in ("any", "residential", "datacenter"):
        ty = "any"
    mode = p.get("mode", "auto") or "auto"
    if mode not in ("auto", "fixed"):
        mode = "auto"
    return {"country": cc, "ip_type": ty, "mode": mode,
            "fixed_node_id": p.get("fixed_node_id", "") or ""}


def _policy_candidates(e: dict, pool: list[dict], exclude: set[str],
                       country: str, ip_type: str, limit: int,
                       exclude_ips: set[str] | None = None) -> list[dict]:
    """按（国家, 类型）挑候选：先补齐该国靠前节点的类型判定再过滤；
    同国同类型无候选时降级为同国不限类型，并在日志与出口 policy_note 明示。
    country 为空表示不限国家（仅无策略出口的兜底路径用）。
    降级只放宽类型，节点 ID 排他与 IP 级排他（exclude/exclude_ips）在
    两轮挑选里都不放宽，更不跨国。"""
    n = e["id"]
    if ip_type in ("residential", "datacenter"):
        top_ips = [x["ip"] for x in pool
                   if (not country or x.get("country") == country)][:15]
        ensure_node_info(top_ips)
    cands = select_candidates(country=country or None, exclude_ids=exclude,
                              limit=limit, pool=pool, ip_type=ip_type,
                              exclude_ips=exclude_ips)
    if cands:
        e["policy_note"] = ""
        return cands
    if ip_type in ("residential", "datacenter"):
        label = "住宅" if ip_type == "residential" else "机房"
        note = f"{country or '不限国家'}的{label}节点无可用，已降级不限类型"
        log(f"[出口{n}] 选线降级：{note}")
        e["policy_note"] = note
        return select_candidates(country=country or None, exclude_ids=exclude,
                                 limit=limit, pool=pool, ip_type="any",
                                 exclude_ips=exclude_ips)
    e["policy_note"] = ""
    return []


def start_exit(n: int, node_id: str | None = None, max_candidates: int = 8,
               country: str | None = None, ip_type: str | None = None) -> tuple[bool, str]:
    """拉起出口 n。node_id 为空时按选线策略自动挑；死节点自动换下一个候选。

    策略解析：显式 country/ip_type 参数优先，其次该出口 policy（国家+类型都锁）。
    钉子节点已消失时按 policy 补选；同国同类型无候选先降级同国不限类型
    （日志与 policy_note 明示），仍无候选保持失败、绝不跨国漂移。"""
    with LOCK:
        e = EXITS.get(n)
        if e is None:
            e = new_exit(n)
            EXITS[n] = e
        if e["status"] == "online":
            return True, "已在线"
        e["status"] = "starting"
        e["fail_reason"] = ""
        pol = exit_policy(n)
        eff_type = ip_type if ip_type is not None else pol["ip_type"]
        candidates: list[dict] = []
        pool = load_node_pool()
        exclude = bound_node_ids(except_id=n)
        exclude_ips = other_exits_ips(except_id=n)
        _fixed_id = pol.get("fixed_node_id", "") if pol.get("mode") == "fixed" else ""
        if _fixed_id and not node_id:
            _fnode = next((x for x in load_node_pool(apply_probe_filter=False)
                           if x["id"] == _fixed_id), None)
            # 固定节点优先，但不在池/连不上时同国同类型补选（不跨国）；
            # 补选候选排在固定节点之后，成功后在上线处回写 fixed_node_id。
            _cc = pol["country"] or node_country(_fixed_id)
            _fallback = []
            if _cc:
                _fallback = _policy_candidates(
                    e, pool, exclude | {_fixed_id}, _cc, eff_type,
                    max_candidates, exclude_ips=exclude_ips)
            if _fnode is None and not _fallback:
                e["status"] = "failed"
                e["fail_reason"] = (
                    f"固定节点 {_fixed_id} 不在节点池"
                    + (f"，同国（{_cc}）无可用候选" if _cc else ""))
                save_state()
                return False, e["fail_reason"]
            if _fnode is None:
                log(f"[出口{n}] 固定节点 {_fixed_id} 不在节点池，"
                    f"按同国（{_cc}）同类型自动补选")
            candidates = ([_fnode] if _fnode is not None else []) + _fallback
        elif node_id:
            node = next((x for x in pool if x["id"] == node_id), None)
            if node is not None:
                candidates = [node]
            else:
                cc = country or pol["country"] or node_country(node_id)
                if cc:
                    log(f"[出口{n}] 钉子节点 {node_id} 不在节点池，按策略同国（{cc}）自动补选")
                    candidates = _policy_candidates(e, pool, exclude, cc,
                                                    eff_type, max_candidates,
                                                    exclude_ips=exclude_ips)
                if not candidates:
                    e["status"] = "failed"
                    e["fail_reason"] = f"节点 {node_id} 不在节点池"
                    if cc:
                        e["fail_reason"] += f"，同国（{cc}）无可用候选"
                    save_state()
                    return False, e["fail_reason"]
        else:
            eff_cc = country if country is not None else pol["country"]
            if eff_cc:
                candidates = _policy_candidates(e, pool, exclude, eff_cc,
                                                eff_type, max_candidates,
                                                exclude_ips=exclude_ips)
                if not candidates:
                    e["status"] = "failed"
                    _lbl = {"residential": "住宅",
                            "datacenter": "机房"}.get(eff_type, "")
                    e["fail_reason"] = (
                        f"{eff_cc}{_lbl}节点已被其他出口占满或无可用"
                        f"（节点/IP 双重排他后为空），保持失败待重试"
                        f"（不跨国、不放宽 IP 排他）")
                    e["policy_note"] = e["fail_reason"]
                    log(f"[出口{n}] {e['fail_reason']}")
                    save_state()
                    return False, e["fail_reason"]
            else:
                candidates = select_candidates(exclude_ids=exclude,
                                               limit=max_candidates, pool=pool,
                                               exclude_ips=exclude_ips)
        last_err = "无可用候选节点"
        for cand in candidates:
            e["node_id"] = cand["id"]
            e["node_ip"] = cand["ip"]
            e["purity"] = cand["score"]
            log(f"[出口{n}] 尝试连接 {cand['id']}（纯净度 {cand['score']}）")
            ok, err = start_openvpn(e, cand["id"])
            if not ok:
                note_node_failure(cand["id"], err)
                last_err = err
                log(f"[出口{n}] {cand['id']} 连接失败：{err}")
                stop_openvpn(e)
                continue
            if not setup_policy_routing(n):
                last_err = "策略路由设置失败"
                stop_openvpn(e)
                cleanup_policy_routing(n)
                continue
            ensure_proxy_running(n)
            time.sleep(1)
            e["started_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
            ip = check_exit_ip(e)
            if ip:
                e["exit_ip"] = ip
                e["last_ip_check"] = time.strftime("%Y-%m-%d %H:%M:%S")
                _owner = ip_conflict_owner(ip, except_id=n)
                if _owner is not None:
                    # IP 级排他兜底：实测出口与他口相同绝不并存上线——
                    # 断开、本候选在本次流程内出局、按原策略试下一个。
                    last_err = (f"实测出口 IP {ip} 与 {_owner} 号口冲突"
                                f"（IP 排他），已断开换下一个候选")
                    log(f"[出口{n}] IP 排他：{cand['id']} 实测出口 {ip} "
                        f"已被 {_owner} 号口使用，断开并换下一个候选")
                    e["exit_ip"] = ""
                    stop_openvpn(e)
                    cleanup_policy_routing(n)
                    continue
                _cc_bad = verify_exit_country(
                    n, cand, ip, pol["country"] or cand.get("country", ""))
                if _cc_bad:
                    # 出口国实测验收：实测归属国与锁定国家不符（疑似中继
                    # 节点）——断开、本候选出局、按原策略试下一个。
                    last_err = _cc_bad
                    e["exit_ip"] = ""
                    stop_openvpn(e)
                    cleanup_policy_routing(n)
                    continue
                if ip != cand["ip"]:
                    log(f"[出口{n}] 警告：实测出口 {ip} 与节点 {cand['ip']} 不一致")
                    bad = set(CONFIG.get("bad_egress_nodes", []))
                    bad.add(cand["id"])
                    CONFIG["bad_egress_nodes"] = sorted(bad)
                    save_config()
            else:
                log(f"[出口{n}] 警告：隧道已起但出口 IP 实测失败（稍后复查）")
            e["status"] = "online"
            e["fail_reason"] = ""
            e["retry_attempts"] = 0
            e["next_retry_at"] = 0.0
            e["zombie_fails"] = 0
            if _fixed_id and cand["id"] != _fixed_id:
                _pol = dict((CONFIG.get("policies", {}) or {}).get(str(n)) or {})
                _pol["mode"] = "fixed"
                _pol["fixed_node_id"] = cand["id"]
                if cand.get("country"):
                    _pol["country"] = cand["country"]
                CONFIG.setdefault("policies", {})[str(n)] = _pol
                log(f"[出口{n}] 固定节点已由 {_fixed_id} 补选更新为 {cand['id']}")
            CONFIG.setdefault("nodes", {})[str(n)] = cand["id"]
            save_config()
            save_state()
            log(f"[出口{n}] 上线：{cand['id']} 出口 {e['exit_ip'] or '待查'}")
            return True, ""
        e["status"] = "failed"
        e["fail_reason"] = last_err
        save_state()
        return False, last_err


def stop_exit(n: int) -> None:
    with LOCK:
        e = EXITS.get(n)
        if e is None:
            return
        log(f"[出口{n}] 停机")
        stop_openvpn(e)
        cleanup_policy_routing(n)
        stop_proxy(e)
        e["status"] = "stopped"
        e["exit_ip"] = ""
        save_state()


def ensure_proxy_running(n: int) -> None:
    """出口在线时保证其代理线程在跑；线程退出则重起。"""
    e = EXITS.get(n)
    if e is None:
        return
    t = e.get("proxy_thread")
    if t is not None and t.is_alive():
        return
    start_proxy(e)
    time.sleep(0.5)


def _connect_exit_to(e: dict, node: dict) -> tuple[bool, str]:
    """把出口 e 的隧道接到 node（调用前隧道须已停）。成功则置 online 并落盘。"""
    n = e["id"]
    e["node_id"] = node["id"]
    e["node_ip"] = node["ip"]
    e["purity"] = node["score"]
    ok, err = start_openvpn(e, node["id"])
    if not ok:
        note_node_failure(node["id"], err)
        stop_openvpn(e)
        return False, err
    if not setup_policy_routing(n):
        stop_openvpn(e)
        cleanup_policy_routing(n)
        return False, "策略路由设置失败"
    ensure_proxy_running(n)
    e["started_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
    ip = check_exit_ip(e)
    if ip:
        e["exit_ip"] = ip
        e["last_ip_check"] = time.strftime("%Y-%m-%d %H:%M:%S")
        _owner = ip_conflict_owner(ip, except_id=n)
        if _owner is not None:
            # IP 级排他兜底：实测出口与他口相同绝不并存上线，判本次连接失败，
            # 由调用方（手动兜底/选线循环）在同国范围内换下一个候选。
            log(f"[出口{n}] IP 排他：{node['id']} 实测出口 {ip} 已被 "
                f"{_owner} 号口使用，断开判失败")
            e["exit_ip"] = ""
            stop_openvpn(e)
            cleanup_policy_routing(n)
            return False, f"实测出口 IP {ip} 与 {_owner} 号口冲突（IP 排他）"
        _cc_bad = verify_exit_country(
            n, node, ip, exit_policy(n)["country"] or node.get("country", ""))
        if _cc_bad:
            # 出口国实测验收不符：判本次连接失败，调用方同国换下一个。
            e["exit_ip"] = ""
            stop_openvpn(e)
            cleanup_policy_routing(n)
            return False, _cc_bad
        if ip != node["ip"]:
            log(f"[出口{n}] 警告：实测出口 {ip} 与节点 {node['ip']} 不一致")
            bad = set(CONFIG.get("bad_egress_nodes", []))
            bad.add(node["id"])
            CONFIG["bad_egress_nodes"] = sorted(bad)
            save_config()
    e["status"] = "online"
    e["fail_reason"] = ""
    e["retry_attempts"] = 0
    e["next_retry_at"] = 0.0
    e["zombie_fails"] = 0
    CONFIG.setdefault("nodes", {})[str(n)] = node["id"]
    save_config()
    save_state()
    return True, ""


def switch_exit(n: int, node_id: str) -> dict:
    """给某口切节点：只停该口隧道，代理线程保持运行，其余口不受影响。

    同国兜底：指定节点连接失败后，自动按纯净度降序试同国其他候选
    （排除黑名单/已被他口绑定/bad_egress），最多再试 6 个；任一成功即绑定。
    全部失败时尝试恢复原节点，恢复不了保持 failed。
    返回 {ok, error, requested_node, actual_node, fallback}。
    节点已被其他出口绑定是规则拒绝，不触发兜底。"""
    with LOCK:
        e = EXITS.get(n)
        res = {"ok": False, "error": "", "requested_node": node_id,
               "actual_node": "", "fallback": False}
        if e is None or e["status"] not in ("online", "failed"):
            res["error"] = f"出口 {n} 未运行，无法切换"
            return res
        node = find_node(node_id)
        if node is None:
            res["error"] = f"节点 {node_id} 不在节点池"
            return res
        if node["id"] in bound_node_ids(except_id=n):
            res["error"] = f"节点 {node_id} 已被其他出口绑定"
            return res
        _owner = ip_conflict_owner(node.get("ip", ""), except_id=n)
        if _owner is not None:
            res["error"] = (f"该 IP 已被 {_owner} 号口使用"
                            f"（{node.get('ip', '')}，节点 {node_id}，IP 排他）")
            return res
        # 手动切换不受选线国家锁：策略国家跟随所选节点，避免出口国验收误杀
        _node_cc = node.get("country") or node_country(node_id)
        if _node_cc:
            _pol = dict((CONFIG.get("policies", {}) or {}).get(str(n)) or {})
            if _pol.get("country") != _node_cc:
                _pol["country"] = _node_cc
                _pol.setdefault("ip_type", "any")
                _pol.setdefault("mode", "auto")
                CONFIG.setdefault("policies", {})[str(n)] = _pol
                save_config()
        old = e["node_id"]
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        e["status"] = "switching"
        save_state()
        log(f"[出口{n}] 切节点：{old} -> {node_id}")
        stop_openvpn(e)
        cleanup_policy_routing(n)
        ok, err = _connect_exit_to(e, node)
        if ok:
            res.update(ok=True, actual_node=node["id"])
            e["last_switch"] = {"time": stamp, "requested": node_id,
                                "actual": node["id"], "fallback": False,
                                "ok": True, "message": ""}
            save_state()
            log(f"[出口{n}] 切换完成：{node_id} 出口 {e['exit_ip'] or '待查'}")
            return res
        # 指定节点失败（已记黑名单）：同国兜底
        cc = node.get("country") or node_country(node_id)
        last_err = err
        if cc:
            cands = select_candidates(
                country=cc,
                exclude_ids=bound_node_ids(except_id=n) | {node_id},
                exclude_ips=other_exits_ips(except_id=n),
                limit=6)
            for cand in cands:
                log(f"[出口{n}] 指定节点 {node_id} 失效，兜底试同国候选 {cand['id']}")
                stop_openvpn(e)
                cleanup_policy_routing(n)
                ok2, err2 = _connect_exit_to(e, cand)
                if ok2:
                    msg = f"指定节点 {node_id} 已失效，已自动换为同国节点 {cand['id']}"
                    res.update(ok=True, actual_node=cand["id"], fallback=True)
                    e["last_switch"] = {"time": stamp, "requested": node_id,
                                        "actual": cand["id"], "fallback": True,
                                        "ok": True, "message": msg}
                    save_state()
                    log(f"[出口{n}] 兜底成功：{msg}，出口 {e['exit_ip'] or '待查'}")
                    return res
                last_err = err2
        # 兜底全灭：尝试恢复原节点
        if old and old != node_id:
            old_node = find_node(old)
            if old_node is not None:
                stop_openvpn(e)
                cleanup_policy_routing(n)
                ok3, _err3 = _connect_exit_to(e, old_node)
                if ok3:
                    msg = (f"指定节点 {node_id} 及同国候选均连接失败，"
                           f"已恢复原节点 {old}")
                    res.update(error=msg, actual_node=old)
                    e["last_switch"] = {"time": stamp, "requested": node_id,
                                        "actual": old, "fallback": False,
                                        "ok": False, "message": msg}
                    save_state()
                    log(f"[出口{n}] 切换失败但已恢复原节点 {old}")
                    return res
        e["status"] = "failed"
        e["fail_reason"] = last_err
        res["error"] = f"新节点连接失败，同国兜底亦无可用节点：{last_err}"
        res["actual_node"] = e.get("node_id", "")
        e["last_switch"] = {"time": stamp, "requested": node_id,
                            "actual": "", "fallback": False,
                            "ok": False, "message": res["error"]}
        save_state()
        return res


def apply_exit_policy(n: int, country: str, ip_type: str) -> tuple[bool, str]:
    """保存出口 n 的选线策略并立即按策略选线（保存即生效）。

    策略落盘 config.policies；随后在（国家, 类型）范围内挑最优（池子已按
    探测存活过滤、纯净度降序），同范围无候选时降级同国不限类型
    （policy_note 明示），仍无候选则报错、绝不跨国。当前节点已符合
    策略则沿用不动。手动切节点不改策略，节点死了看门狗仍按策略拉回。"""
    if country not in POOL_COUNTRIES:
        return False, f"国家 {country} 不在候选国家集合内"
    if ip_type not in ("any", "residential", "datacenter"):
        return False, f"IP 类型 {ip_type} 无效"
    with LOCK:
        _prev_pol = (CONFIG.get("policies", {}) or {}).get(str(n)) or {}
        CONFIG.setdefault("policies", {})[str(n)] = {
            "country": country, "ip_type": ip_type,
            "mode": _prev_pol.get("mode", "auto"),
            "fixed_node_id": _prev_pol.get("fixed_node_id", ""),
        }
        save_config()
        e = EXITS.get(n)
        if e is None:
            return True, "策略已保存（出口未运行，下次启动按策略选线）"
        log(f"[出口{n}] 选线设置：国家 {country}，类型 {ip_type}")
        pool = load_node_pool()
        exclude = bound_node_ids(except_id=n)
        exclude_ips = other_exits_ips(except_id=n)
        cands = _policy_candidates(e, pool, exclude, country, ip_type, 8,
                                   exclude_ips=exclude_ips)
        if not cands:
            e["policy_note"] = (f"选线 {country}/{ip_type} 同国无可用候选"
                                f"（可能已被其他出口占满，节点/IP 双重排他）")
            save_state()
            return False, f"选线失败：{country} 同国无可用候选（不跨国）"
        cur_id = e.get("node_id", "")
        cur = next((x for x in pool if x["id"] == cur_id), None)
        if (e["status"] == "online" and cur is not None
                and cur.get("country") == country
                and (ip_type == "any" or node_type_of(cur.get("ip", "")) == ip_type)):
            e["policy_note"] = f"选线已生效（沿用当前节点 {cur_id}）"
            save_state()
            log(f"[出口{n}] 选线已生效：沿用当前节点 {cur_id}")
            return True, e["policy_note"]
        if e["status"] not in ("online", "failed"):
            return False, f"出口 {n} 当前状态 {e['status']}，暂不能选线"
        stop_openvpn(e)
        cleanup_policy_routing(n)
        last_err = "无可用候选"
        for cand in cands:
            ok, err = _connect_exit_to(e, cand)
            if ok:
                note = f"选线已生效：{country}/{ip_type} → {cand['id']}"
                if e.get("policy_note"):
                    note = e["policy_note"] + "；" + note
                e["policy_note"] = note
                save_state()
                log(f"[出口{n}] {note}，出口 {e['exit_ip'] or '待查'}")
                return True, note
            last_err = err
            stop_openvpn(e)
            cleanup_policy_routing(n)
        e["status"] = "failed"
        e["fail_reason"] = last_err
        save_state()
        return False, f"选线候选全部连接失败：{last_err}"


def apply_exit_count(n: int) -> tuple[bool, str]:
    """口数设置：保存即生效，不重启服务。1 号口不可关闭（n>=1）。

    单个 failed 出口重试失败、新口启动失败都不得中止整单：口数照常
    落盘，失败口保持 failed 并登记退避、由看门狗后台继续重试；
    返回 (True, 警告串) 与整单失败 (False, 原因) 明确区分。"""
    if n < 1:
        return False, "1 号出口不可关闭：口数最小为 1"
    if n > MAX_EXITS:
        return False, f"口数上限为 {MAX_EXITS}"
    with LOCK:
        live = sorted(i for i in EXITS
                      if EXITS[i]["status"] in ("online", "starting",
                                                "switching", "failed"))
        target = n
        warnings: list[str] = []
        if target > len(live):
            ok, reason = memory_guard_ok(target - len(live))
            if not ok:
                log(f"[口数] 内存护栏拒绝：{reason}")
                return False, reason
        # 先重试已失败的出口（重新自动挑节点，不死守坏节点），再补新口；
        # 仅当目标口数不少于现有口数时重试，缩口时直接关停高位口。
        # 重试失败只记警告、保持 failed 退避重试，不阻断扩口。
        if target >= len(live):
            for fid in list(live):
                if EXITS[fid]["status"] != "failed":
                    continue
                pin = CONFIG.get("nodes", {}).get(str(fid))
                _pol_f = exit_policy(fid)
                ok_f, err_f = start_exit(
                    fid, None,
                    country=(node_country(pin)
                             if pin and not _pol_f["country"] else None))
                if not ok_f:
                    _schedule_retry(EXITS[fid], time.time())
                    warnings.append(f"出口 {fid} 仍 failed（{err_f}），"
                                    f"已转入后台退避重试")
                    log(f"[口数] 出口 {fid} 重试失败不阻断扩口：{err_f}")
        if target > len(live):
            add = target - len(live)
            log(f"[口数] 目标 {target} 口，现有 {len(live)} 口，新增 {add} 口")
            # 新口编号优先补空缺（现有编号可能不连续），不越上限
            new_ids = [i for i in range(1, MAX_EXITS + 1)
                       if i not in live][:add]
            for new_id in new_ids:
                cfg_node = CONFIG.get("nodes", {}).get(str(new_id))
                ok2, err2 = start_exit(new_id, cfg_node)
                if not ok2:
                    _schedule_retry(EXITS[new_id], time.time())
                    warnings.append(f"新出口 {new_id} 启动失败仍 failed"
                                    f"（{err2}），已转入后台退避重试")
                    log(f"[口数] 新出口 {new_id} 启动失败不阻断整单：{err2}")
        elif target < len(live):
            while len(live) > target:
                rid = max(live)
                if rid == 1:
                    break  # 1 号口永不关闭
                stop_exit(rid)
                live.remove(rid)
        CONFIG["exit_count"] = n
        save_config()
        save_state()
        if warnings:
            return True, (f"口数已调整为 {n}，但" + "；".join(warnings))
        return True, ""

def _schedule_retry(e: dict, now: float) -> float:
    """登记一次重试失败并算下次重试时间：指数退避 90→180→360→720→900（封顶）。"""
    e["retry_attempts"] = int(e.get("retry_attempts", 0)) + 1
    delay = min(RETRY_MIN_INTERVAL * (2 ** (e["retry_attempts"] - 1)),
                RETRY_MAX_INTERVAL)
    e["next_retry_at"] = now + delay
    return delay


def _retry_failed_exit(n: int, e: dict, now: float) -> None:
    """failed 出口按选线策略定时重试：start_exit 内部按 policy 挑节点
    （固定模式只连固定节点），成功清零退避，失败登记退避。"""
    e["last_retry_at"] = now
    log(f"[出口{n}] 定时重试：第 {int(e.get('retry_attempts', 0)) + 1} 次，"
        f"按选线策略重连（原因：{e.get('fail_reason') or '未知'}）")
    ok, err = start_exit(n)
    if ok:
        e["retry_attempts"] = 0
        e["next_retry_at"] = 0.0
        e["zombie_fails"] = 0
        log(f"[出口{n}] 定时重试成功，已恢复在线：{e.get('node_id')} "
            f"出口 {e.get('exit_ip') or '待查'}")
    else:
        delay = _schedule_retry(e, time.time())
        log(f"[出口{n}] 定时重试失败：{err}；{delay:.0f} 秒后第 "
            f"{e['retry_attempts'] + 1} 次重试")
    save_state()


def _watchdog_dead_proc(n: int, e: dict) -> None:
    """online 口隧道进程已退出：先重连原节点，失败再按选线策略补选
    （固定模式只重试固定节点）；仍失败则转入定时重试退避。"""
    proc = e.get("ovpn_proc")
    rc = proc.returncode if proc is not None else "?"
    log(f"[出口{n}] 看门狗：隧道进程已退出（rc={rc}），尝试重连原节点")
    e["status"] = "failed"
    e["fail_reason"] = f"隧道进程退出 rc={rc}"
    node_id = e["node_id"]
    stop_openvpn(e)
    cleanup_policy_routing(n)
    ok, err = start_openvpn(e, node_id) if node_id else (False, "无绑定节点")
    if not ok and node_id:
        note_node_failure(node_id, err)
    if ok and setup_policy_routing(n):
        ensure_proxy_running(n)
        e["status"] = "online"
        e["retry_attempts"] = 0
        e["next_retry_at"] = 0.0
        ip = check_exit_ip(e)
        _cc_bad = ""
        if ip:
            e["exit_ip"] = ip
            e["last_ip_check"] = time.strftime("%Y-%m-%d %H:%M:%S")
            _node = find_node(node_id) if node_id else None
            _cc_bad = verify_exit_country(
                n, _node or {"id": node_id,
                             "country": node_country(node_id)}, ip,
                exit_policy(n)["country"])
        if not _cc_bad:
            log(f"[出口{n}] 看门狗重连成功")
            save_state()
            return
        # 重连后出口国实测不符：拆隧道，落到下方选线补选路径。
        log(f"[出口{n}] 看门狗：重连后 {_cc_bad}，拆隧道改走选线补选")
        stop_openvpn(e)
        cleanup_policy_routing(n)
        e["status"] = "failed"
        e["fail_reason"] = _cc_bad
        ok = False
        err = _cc_bad
    if ok:
        err = "策略路由设置失败"
    log(f"[出口{n}] 看门狗重连失败：{err}")
    recovered = False
    if exit_policy(n).get("mode") == "fixed":
        log(f"[出口{n}] 看门狗：固定模式，先重试固定节点，死了同国补选")
        ok3, err3 = start_exit(n)
        if ok3:
            recovered = True
        else:
            log(f"[出口{n}] 固定节点重连失败：{err3}")
    else:
        cc = node_country(node_id)
        if cc:
            pol = exit_policy(n)
            log(f"[出口{n}] 看门狗：按选线策略自动补选（国家 "
                f"{pol['country'] or cc}、类型 {pol['ip_type']}，不跨国）")
            stop_openvpn(e)
            cleanup_policy_routing(n)
            ok2, err2 = start_exit(
                n, None, country=None if pol["country"] else cc)
            if ok2:
                recovered = True
            else:
                log(f"[出口{n}] 策略范围内无可用节点，保持失败（不跨国）：{err2}")
    if not recovered and e.get("status") == "failed":
        delay = _schedule_retry(e, time.time())
        log(f"[出口{n}] 看门狗：转入定时重试，{delay:.0f} 秒后按选线策略重试")
    save_state()


def _watchdog_e2e_check(n: int, e: dict, now: float) -> None:
    """online 口假活巡检：周期性经本口代理做端到端实测（复用 check_exit_ip，
    与面板检查同源）。连续多次不通判假活：原节点记黑名单、拆隧道、
    转 failed 并立即按选线策略重试一次（后续失败走退避）。"""
    if now - float(e.get("last_e2e_at", 0.0)) < ZOMBIE_CHECK_INTERVAL:
        return
    e["last_e2e_at"] = now
    ip = check_exit_ip(e, timeout=8)
    if ip:
        _node_id = e.get("node_id", "")
        _node = find_node(_node_id) if _node_id else None
        _cc_bad = verify_exit_country(
            n, _node or {"id": _node_id,
                         "country": node_country(_node_id)}, ip,
            exit_policy(n)["country"])
        if _cc_bad:
            # 巡检发现实测出口国漂移（节点中途变中继）：与假活同级处理，
            # 拆隧道并立即按选线策略重连。
            log(f"[出口{n}] 看门狗：巡检发现 {_cc_bad}，拆隧道并按选线策略重连")
            if _node_id:
                note_node_failure(_node_id, _cc_bad)
            stop_openvpn(e)
            cleanup_policy_routing(n)
            e["status"] = "failed"
            e["fail_reason"] = _cc_bad
            e["zombie_fails"] = 0
            e["retry_attempts"] = 0
            e["next_retry_at"] = 0.0
            save_state()
            _retry_failed_exit(n, e, time.time())
            return
        if e.get("zombie_fails"):
            log(f"[出口{n}] 看门狗：端到端恢复（出口 {ip}），假活计数清零")
        e["zombie_fails"] = 0
        e["exit_ip"] = ip
        e["last_ip_check"] = time.strftime("%Y-%m-%d %H:%M:%S")
        return
    e["zombie_fails"] = int(e.get("zombie_fails", 0)) + 1
    log(f"[出口{n}] 看门狗：端到端不通（第 {e['zombie_fails']}/"
        f"{ZOMBIE_FAIL_THRESHOLD} 次）")
    if e["zombie_fails"] < ZOMBIE_FAIL_THRESHOLD:
        save_state()
        return
    node_id = e.get("node_id", "")
    log(f"[出口{n}] 看门狗：判定假活（进程存活但端到端连续 "
        f"{ZOMBIE_FAIL_THRESHOLD} 次不通），拆隧道并按选线策略重连")
    if node_id:
        note_node_failure(node_id, "假活：进程存活但端到端不通")
    stop_openvpn(e)
    cleanup_policy_routing(n)
    e["status"] = "failed"
    e["fail_reason"] = "假活：进程存活但端到端不通"
    e["zombie_fails"] = 0
    e["retry_attempts"] = 0
    e["next_retry_at"] = 0.0
    save_state()
    _retry_failed_exit(n, e, time.time())


def watchdog_loop() -> None:
    while not SHUTTING_DOWN:
        time.sleep(20)
        if SHUTTING_DOWN:
            break
        with LOCK:
            exit_count = int(CONFIG.get("exit_count", 0) or 0)
            for n, e in list(EXITS.items()):
                status = e.get("status")
                if status in ("starting", "switching"):
                    continue  # 启动/手动切换进行中，本轮跳过不打架
                now = time.time()
                if status == "failed":
                    if n > exit_count:
                        continue
                    if e.get("next_retry_at", 0.0) and now < e["next_retry_at"]:
                        continue  # 退避未到点
                    _retry_failed_exit(n, e, now)
                    continue
                if status != "online":
                    continue
                proc = e.get("ovpn_proc")
                if proc is not None and proc.poll() is not None:
                    _watchdog_dead_proc(n, e)
                else:
                    _watchdog_e2e_check(n, e, now)


def stop_all_exits() -> None:
    for n in sorted(EXITS.keys(), reverse=True):
        try:
            stop_exit(n)
        except Exception as e:
            log(f"[出口{n}] 停机异常：{e}")


def cleanup_stale_test_resources() -> None:
    """启动时清理本管家上次运行的历史残留（仅匹配 aimilivpn/jdy 相关资源）。"""
    rc, out = run_cmd(
        ["bash", "-c", "ps aux | grep '[o]penvpn.*--dev tun2' | awk '{print $2}'"],
        timeout=10,
    )
    for pid in out.split():
        if pid.isdigit():
            log(f"[清理] 杀残留 openvpn PID {pid}")
            run_cmd(["kill", pid], timeout=10)
    time.sleep(1)
    for n in range(1, MAX_EXITS + 1):
        cleanup_policy_routing(n)
        tun = exit_tun(n)
        if tun_exists(tun):
            run_cmd(["ip", "link", "delete", tun], timeout=10)

# ------------------------------------------------ 节点库（面板板块）
TYPE_LABELS = {"any": "全部类型", "residential": "住宅IP",
               "datacenter": "机房IP", "unknown": "未知"}
LIB_TOP_PER_COUNTRY = 20
LIB_META = {"time": "", "count": 0, "scope": ""}


def library_rows() -> list[dict]:
    """节点库行数据：全池（不做探测排除，以便显示死亡状态），每国按纯净度前 20。
    状态：被出口绑定=在线；探测 alive=存活；探测 dead=死亡；无记录=未知。"""
    pool = load_node_pool(apply_probe_filter=False)
    bound = bound_node_ids()
    with _PROBE_LOCK:
        probe = {k: dict(v) for k, v in PROBE_STATE.items()}
    per_cc: dict[str, int] = {}
    rows: list[dict] = []
    for x in pool:  # pool 已按纯净度降序
        cc = x.get("country", "")
        if per_cc.get(cc, 0) >= LIB_TOP_PER_COUNTRY:
            continue
        per_cc[cc] = per_cc.get(cc, 0) + 1
        remote = _probe_remote(x.get("config_file", ""))
        port: object = remote[1] if remote else ""
        if not port:
            parts = x["id"].split("_")
            port = parts[2] if len(parts) == 4 else ""
        ent = probe.get(x["id"], {})
        if x["id"] in bound:
            status = "在线"
        elif ent.get("status") == "alive":
            status = "存活"
        elif ent.get("status") == "dead":
            status = "死亡"
        else:
            status = "未知"
        info = node_info_of(x.get("ip", "")) or {}
        rows.append({
            "id": x["id"],
            "country": cc,
            "ip": x.get("ip", ""),
            "port": port,
            "score": x.get("score", -1),
            "status": status,
            "latency_ms": ent.get("latency_ms"),
            "probe_time": ent.get("time", ""),
            "isp": info.get("isp", ""),
            "type": info.get("type", "unknown") if info else "unknown",
        })
    return rows


def library_batch_check(country: str = "", ip_type: str = "any") -> None:
    """「批量检测本页」：对筛选出的节点立即跑一轮 TCP 探测并补齐类型判定，
    刷新 probe_state（状态/延迟）与 node_info。由后台线程调用，不挂面板请求。
    类型筛选在补齐判定之后再应用，未知节点也有机会被判明。"""
    rows = [r for r in library_rows() if not country or r["country"] == country]
    ensure_node_info([r["ip"] for r in rows])
    if ip_type in ("residential", "datacenter"):
        rows = [r for r in rows if node_type_of(r["ip"]) == ip_type]
    pool = load_node_pool(apply_probe_filter=False)
    by_id = {x["id"]: x for x in pool}
    results: dict[str, tuple[bool, int | None]] = {}
    q: "queue.Queue[dict]" = queue.Queue()
    for r in rows:
        # UDP 节点跳过 TCP 探测（状态保持未知，不误判死亡、不进排除集）
        if by_id.get(r["id"], {}).get("proto", "tcp") == "udp":
            continue
        q.put(r)

    def _w() -> None:
        while True:
            try:
                r = q.get_nowait()
            except queue.Empty:
                return
            node = by_id.get(r["id"], {})
            remote = _probe_remote(node.get("config_file", ""))
            results[r["id"]] = _tcp_probe(remote[0], remote[1]) if remote else (False, None)
            q.task_done()

    threads = [threading.Thread(target=_w, daemon=True) for _ in range(2)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    now = time.time()
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    with _PROBE_LOCK:
        for nid, (alive, lat) in results.items():
            prev = PROBE_STATE.get(nid, {})
            fails = 0 if alive else int(prev.get("fails", 0)) + 1
            PROBE_STATE[nid] = {
                "status": "alive" if alive else "dead",
                "ts": now,
                "time": stamp,
                "fails": fails,
                "latency_ms": lat if alive else None,
            }
        PROBE_META["last_run"] = stamp
        PROBE_META["probed"] = len(PROBE_STATE)
        PROBE_META["alive"] = sum(1 for v in PROBE_STATE.values()
                                  if v.get("status") == "alive")
    save_probe_state()
    LIB_META.update({
        "time": stamp,
        "count": len(results),
        "scope": f"{country or '全部国家'}/{TYPE_LABELS.get(ip_type, '全部类型')}",
    })
    alive_n = sum(1 for v in results.values() if v[0])
    log(f"[节点库] 批量检测完成：{LIB_META['scope']}，共 {len(results)} 个，存活 {alive_n} 个")


# ---------------------------------------------------------------- HTTP：面板 + 驱动 API
def api_client_allowed(client_ip: str) -> bool:
    if client_ip in ("127.0.0.1", "::1") or client_ip.startswith("::ffff:127."):
        return True
    return client_ip in CONFIG.get("api_whitelist", [])


# 国家筛选脚本（原生 JS，无框架）：NODE_OPTS 由服务端在页面里输出，
# 点国家按钮后把每个出口行的切节点下拉重填为该国节点（保持纯净度排序）。
_CC_FILTER_JS = """
var NODE_OPTS = __NODE_OPTS__;
function applyCC(cc) {
  try { localStorage.setItem('jdy_cc_filter', cc); } catch (e) {}
  document.querySelectorAll('.ccbtn').forEach(function (b) {
    b.style.fontWeight = (b.getAttribute('data-cc') === cc) ? 'bold' : '';
  });
  document.querySelectorAll('select[name="node_id"]').forEach(function (sel) {
    var cur = sel.value;
    sel.innerHTML = '';
    NODE_OPTS.forEach(function (o) {
      if (cc === 'ALL' || o.cc === cc) {
        var op = document.createElement('option');
        op.value = o.v;
        op.textContent = o.t;
        sel.appendChild(op);
      }
    });
    for (var i = 0; i < sel.options.length; i++) {
      if (sel.options[i].value === cur) { sel.selectedIndex = i; break; }
    }
  });
}
document.querySelectorAll('.ccbtn').forEach(function (b) {
  b.addEventListener('click', function () { applyCC(b.getAttribute('data-cc')); });
});
var _savedCC = 'ALL';
try { _savedCC = localStorage.getItem('jdy_cc_filter') || 'ALL'; } catch (e) {}
applyCC(_savedCC);
"""


# 节点库筛选脚本（原生 JS）：按国家 + IP 类型过滤表格行，并更新显示计数。
_LIB_JS = """
function applyLib() {
  var cc = document.getElementById('lib_cc').value;
  var ty = document.getElementById('lib_type').value;
  var n = 0;
  document.querySelectorAll('#libtable tr[data-cc]').forEach(function (tr) {
    var ok = (cc === '' || tr.getAttribute('data-cc') === cc) &&
             (ty === 'any' || tr.getAttribute('data-type') === ty);
    tr.style.display = ok ? '' : 'none';
    if (ok) n++;
  });
  var c = document.getElementById('lib_count');
  if (c) c.textContent = n;
}
applyLib();
"""


# 一键复制脚本：优先 navigator.clipboard，失败退化为选中文本 + execCommand；
# 成功后按钮短暂显示「已复制 ✓」。
_COPY_JS = """
document.querySelectorAll('.cpbtn').forEach(function (b) {
  b.addEventListener('click', function () {
    var fb = b.getAttribute('data-fallback');
    var el = fb ? document.getElementById(fb) : null;
    var txt = b.getAttribute('data-copy') || (el ? el.value : '');
    function done() {
      var old = b.textContent;
      b.textContent = '已复制 ✓';
      setTimeout(function () { b.textContent = old; }, 1200);
    }
    function fallback() {
      if (el) { el.focus(); el.select(); try { document.execCommand('copy'); } catch (e) {} }
      done();
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(txt).then(done).catch(fallback);
    } else { fallback(); }
  });
});
"""




# ---------------------------------------------------------------- 驱动 API 追加

def set_exit_mode(n: int, mode: str) -> tuple[bool, str]:
    """设置出口 n 的模式（auto 选线 / fixed 固定）。仅落盘，不立即切换。"""
    if mode not in ("auto", "fixed"):
        return False, f"模式 {mode} 无效"
    with LOCK:
        pol = dict((CONFIG.get("policies", {}) or {}).get(str(n)) or {})
        pol.setdefault("country", "")
        pol.setdefault("ip_type", "any")
        pol["mode"] = mode
        CONFIG.setdefault("policies", {})[str(n)] = pol
        save_config()
    log(f"[出口{n}] 模式已设为 {mode}")
    return True, "模式已保存"


def set_exit_fixed(n: int, node_id: str) -> tuple[bool, str]:
    """承接老版「固定 IP 模式」的按出口实现。

    node_id 非空：该出口进入固定模式并立即切换到该节点（该节点连不上
    时同国同类型补选并回写固定节点）；node_id 为空：退出固定模式回到选线，
    并按当前选线策略重新挑节点上线。"""
    with LOCK:
        pol = dict((CONFIG.get("policies", {}) or {}).get(str(n)) or {})
        pol.setdefault("country", "")
        pol.setdefault("ip_type", "any")
        if node_id:
            node = next((x for x in load_node_pool(apply_probe_filter=False)
                         if x["id"] == node_id), None)
            if node is None:
                return False, f"节点 {node_id} 不在节点池，无法固定"
            if node_id in bound_node_ids(except_id=n):
                return False, f"节点 {node_id} 已被其他出口绑定，无法固定"
            _owner = ip_conflict_owner(node.get("ip", ""), except_id=n)
            if _owner is not None:
                return False, (f"该 IP 已被 {_owner} 号口使用"
                               f"（{node.get('ip', '')}），无法固定到节点 {node_id}")
            pol["mode"] = "fixed"
            pol["fixed_node_id"] = node_id
            if node.get("country"):
                pol["country"] = node["country"]
            CONFIG.setdefault("policies", {})[str(n)] = pol
            save_config()
            log(f"[出口{n}] 固定模式：钉死节点 {node_id}")
            stop_exit(n)
            ok, err = start_exit(n)
            if ok:
                _actual = (CONFIG.get("nodes", {}) or {}).get(str(n), node_id)
                if _actual != node_id:
                    return True, f"固定节点连不上，已同国补选并固定到节点 {_actual}"
                return True, f"已固定到节点 {node_id}"
            return False, f"固定节点连接失败（同国补选亦无可用）：{err}"
        pol["mode"] = "auto"
        pol["fixed_node_id"] = ""
        CONFIG.setdefault("policies", {})[str(n)] = pol
        save_config()
        log(f"[出口{n}] 已退出固定模式，回到选线（{pol['country'] or '不限国家'}/{pol['ip_type']}）")
        e = EXITS.get(n)
        if e is not None and e.get("status") != "online":
            ok, err = start_exit(n)
            if not ok:
                return False, f"已退出固定模式，但按选线重连失败：{err}"
        return True, "已退出固定模式，回到选线模式"


def seed_node_info_from_legacy() -> int:
    """用管家 ip_enrichment 已富化好的 nodes.json（ip_type/owner/asn）
    给引擎的 node_info 打底，避免重复烧 ip-api 判定额度。仅补空缺。"""
    try:
        nodes = json.loads((DATA_DIR / "nodes.json").read_text())
    except Exception:
        return 0
    mapping = {"residential": "residential", "datacenter": "datacenter",
               "hosting": "datacenter", "business": "datacenter",
               "机房IP": "datacenter", "住宅IP": "residential"}
    added = 0
    now = int(time.time())
    for x in nodes if isinstance(nodes, list) else []:
        ip = x.get("ip", "")
        if not ip or ip in NODE_INFO:
            continue
        ty = mapping.get(str(x.get("ip_type", "")).strip())
        if not ty:
            continue
        NODE_INFO[ip] = {"isp": x.get("owner", "") or x.get("as_name", ""),
                         "org": x.get("as_name", ""), "as": x.get("asn", ""),
                         "type": ty, "ts": now, "seeded": "legacy_enrichment"}
        added += 1
    if added:
        save_node_info()
    return added


def start_all() -> None:
    """引擎启动入口（由管家在自己的线程里调用）。"""
    global API_TOKEN, PANEL_SECRET
    BASE_DIR.mkdir(parents=True, exist_ok=True)
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    load_config()
    load_node_info()
    load_probe_state()
    API_TOKEN = ensure_secret_file(API_TOKEN_FILE, lambda: secrets.token_urlsafe(32))
    PANEL_SECRET = ensure_secret_file(PANEL_SECRET_FILE, lambda: secrets.token_hex(16))
    proxy_pair = ensure_secret_file(
        PROXY_AUTH_FILE,
        lambda: f"mg{secrets.token_hex(3)}:{secrets.token_urlsafe(18)}")
    pu, _, pp = proxy_pair.partition(":")
    os.environ["LOCAL_PROXY_USER"] = pu
    os.environ["LOCAL_PROXY_PASS"] = pp
    os.environ["LOCAL_PROXY_MODE"] = "both"
    load_per_exit_auth()
    if not AUTH_FILE.exists() and (DATA_DIR / "vpngate_auth.txt").exists():
        shutil.copyfile(DATA_DIR / "vpngate_auth.txt", AUTH_FILE)
        try:
            os.chmod(AUTH_FILE, 0o600)
        except OSError:
            pass
    seeded = seed_node_info_from_legacy()
    log(f"[多出口引擎] 启动：目录 {BASE_DIR}，数据 {DATA_DIR}，"
        f"代理口 {BASE_PROXY_PORT + 1} 起，老富化种子 {seeded} 条")
    cleanup_stale_test_resources()
    for n in range(1, int(CONFIG.get("exit_count", 2)) + 1):
        cfg_node = CONFIG.get("nodes", {}).get(str(n))
        ok, err = start_exit(n, cfg_node)
        if not ok:
            log(f"[多出口引擎] 出口 {n} 启动失败：{err}（其余口继续）")
    threading.Thread(target=watchdog_loop, daemon=True).start()
    threading.Thread(target=probe_loop, daemon=True).start()
    save_state()
    log("[多出口引擎] 驱动 API：/api/v1/exits、/api/v1/exits/<n>/ip、"
        "/api/v1/exits/<n>/switch、/api/v1/nodes、/api/v1/status（Bearer 令牌，仅本机/白名单）")
