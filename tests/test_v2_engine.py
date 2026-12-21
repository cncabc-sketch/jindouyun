"""筋斗云 V2 多出口引擎测试：UDP 入池、出口上限、共享风险估算、脱敏。"""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("JINDOUYUN_DATA_DIR", tempfile.mkdtemp(prefix="jdy-v2-test-"))

import exits_engine as ee


class V2EngineTests(unittest.TestCase):
    def test_exit_limits(self):
        self.assertEqual(ee.MAX_EXITS, 8)
        self.assertEqual(ee.DEFAULT_EXITS, 4)
        self.assertEqual(ee.exit_port(1), 7928)
        self.assertEqual(ee.exit_port(8), 7935)

    def test_udp_nodes_enter_pool_and_not_probe_killed(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            (data / "configs").mkdir()
            nodes = [
                {"id": "TH_27.130.84.144_1238_udp", "country_short": "TH",
                 "proto": "udp", "ip": "27.130.84.144",
                 "config_file": str(data / "configs" / "TH_27.130.84.144_1238_udp.ovpn")},
                {"id": "JP_1.2.3.4_1194_tcp", "country_short": "JP",
                 "proto": "tcp", "ip": "1.2.3.4",
                 "config_file": str(data / "configs" / "JP_1.2.3.4_1194_tcp.ovpn")},
            ]
            (data / "nodes.json").write_text(json.dumps(nodes))
            (data / "purity_cache.json").write_text(json.dumps({
                "27.130.84.144": {"score": 98, "proxy": False},
                "1.2.3.4": {"score": 90, "proxy": True},
            }))
            with mock.patch.object(ee, "DATA_DIR", data), \
                 mock.patch.object(ee, "CONFIGS_DIR", data / "configs"):
                pool = ee.load_node_pool(apply_probe_filter=False)
                ids = {x["id"] for x in pool}
                self.assertIn("TH_27.130.84.144_1238_udp", ids)
                # UDP 不被探测排除误杀
                self.assertNotIn("TH_27.130.84.144_1238_udp", ee.probe_excluded_ids())
                # 共享风险估算与纯净度分开
                self.assertEqual(ee.shared_risk_of("27.130.84.144"), "low")
                self.assertIn(ee.shared_risk_of("1.2.3.4"), ("mid", "high"))
                self.assertEqual(ee.shared_risk_of("9.9.9.9"), "unknown")

    def test_purity_cache_memory_hit_and_refresh(self):
        """回归：shared_risk_of 不得每节点重读重解析纯净度缓存
        （/api/exits 约16秒根因）；文件变更后自动刷新，口径不变。"""
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp)
            cache_file = data / "purity_cache.json"
            cache_file.write_text(json.dumps({
                "1.1.1.1": {"score": 98, "proxy": False},
                "2.2.2.2": {"score": 85, "proxy": False},
                "3.3.3.3": {"score": 50, "proxy": True},
            }))
            with mock.patch.object(ee, "DATA_DIR", data):
                self.assertEqual(ee.shared_risk_of("1.1.1.1"), "low")
                self.assertEqual(ee.shared_risk_of("2.2.2.2"), "mid")
                self.assertEqual(ee.shared_risk_of("3.3.3.3"), "high")
                # 缓存命中：文件未变时不再解析
                with mock.patch.object(ee.json, "loads",
                                       wraps=json.loads) as loads:
                    for _ in range(50):
                        ee.shared_risk_of("1.1.1.1")
                    loads.assert_not_called()
                # 文件变更（新检测写入）后读到新值
                cache_file.write_text(json.dumps({
                    "1.1.1.1": {"score": 40, "proxy": True},
                }))
                os.utime(cache_file, ns=(0, 10**18))
                self.assertEqual(ee.shared_risk_of("1.1.1.1"), "high")
                self.assertEqual(ee.shared_risk_of("2.2.2.2"), "unknown")

    def test_no_production_hardcoding(self):
        root = Path(__file__).resolve().parent.parent
        for name in ("vpngate_manager.py", "exits_engine.py", "proxy_server_multi.py"):
            text = (root / name).read_text(encoding="utf-8")
            self.assertNotIn("168.107", text, name)
            self.assertNotIn("aimilivpn-merge", text, name)



class ApplyExitCountWithFailedExitTests(unittest.TestCase):
    """回归：单个 failed 出口不得堵住扩口/缩口（2026-12-18 悉尼补测发现）。"""

    def setUp(self):
        self._saved_exits = ee.EXITS
        self._saved_config = ee.CONFIG
        ee.EXITS = {}
        for i in range(1, 5):
            e = ee.new_exit(i)
            e["status"] = "failed" if i == 3 else "online"
            ee.EXITS[i] = e
        ee.CONFIG = {"exit_count": 4, "nodes": {}, "policies": {}}

    def tearDown(self):
        ee.EXITS = self._saved_exits
        ee.CONFIG = self._saved_config

    def _fake_start(self, fail_ids):
        def start(n, node_id=None, **kw):
            e = ee.EXITS.get(n)
            if e is None:
                e = ee.new_exit(n)
                ee.EXITS[n] = e
            if n in fail_ids:
                e["status"] = "failed"
                e["fail_reason"] = "同国无可用候选（测试）"
                return False, e["fail_reason"]
            e["status"] = "online"
            return True, ""
        return start

    def _run(self, count, fail_ids):
        with mock.patch.object(ee, "start_exit", side_effect=self._fake_start(fail_ids)), \
             mock.patch.object(ee, "stop_exit",
                               side_effect=lambda n: ee.EXITS[n].update(status="stopped")), \
             mock.patch.object(ee, "memory_guard_ok", return_value=(True, "")), \
             mock.patch.object(ee, "save_config"), \
             mock.patch.object(ee, "save_state"):
            return ee.apply_exit_count(count)

    def test_expand_with_failed_exit_succeeds(self):
        ok, msg = self._run(8, fail_ids={3})
        self.assertTrue(ok)
        self.assertEqual(ee.CONFIG["exit_count"], 8)
        for i in (5, 6, 7, 8):
            self.assertEqual(ee.EXITS[i]["status"], "online")
        # failed 口状态保留并登记退避重试
        self.assertEqual(ee.EXITS[3]["status"], "failed")
        self.assertGreater(ee.EXITS[3]["next_retry_at"], 0)
        # 警告串区分「扩口成功但某口仍 failed」
        self.assertIn("口数已调整为 8", msg)
        self.assertIn("出口 3 仍 failed", msg)

    def test_expand_new_exit_failure_does_not_abort(self):
        ok, msg = self._run(8, fail_ids={3, 6})
        self.assertTrue(ok)
        self.assertEqual(ee.CONFIG["exit_count"], 8)
        self.assertEqual(ee.EXITS[6]["status"], "failed")
        self.assertEqual(ee.EXITS[8]["status"], "online")
        self.assertIn("新出口 6", msg)

    def test_shrink_with_failed_exit_succeeds(self):
        ok, msg = self._run(2, fail_ids={3})
        self.assertTrue(ok)
        self.assertEqual(ee.CONFIG["exit_count"], 2)
        self.assertEqual(ee.EXITS[1]["status"], "online")
        self.assertEqual(ee.EXITS[2]["status"], "online")
        self.assertEqual(ee.EXITS[3]["status"], "stopped")
        self.assertEqual(ee.EXITS[4]["status"], "stopped")

    def test_shrink_keeps_failed_exit_below_target(self):
        # 缩到 3：failed 的 3 号口保留、状态不变，只关 4 号口
        ok, msg = self._run(3, fail_ids={3})
        self.assertTrue(ok)
        self.assertEqual(ee.CONFIG["exit_count"], 3)
        self.assertEqual(ee.EXITS[3]["status"], "failed")
        self.assertEqual(ee.EXITS[4]["status"], "stopped")

class FixedNodeFallbackTests(unittest.TestCase):
    """回归（2026-12-21）：固定节点消失/连不上时同国补选并回写钉子，
    不得死磕已消失节点永不自愈。"""

    FIXED = {"id": "JP_1.1.1.1_1194_tcp", "ip": "1.1.1.1",
             "country": "JP", "score": 98}
    FALLBACK = {"id": "JP_2.2.2.2_1194_tcp", "ip": "2.2.2.2",
                "country": "JP", "score": 97}

    def setUp(self):
        self._saved_exits = ee.EXITS
        self._saved_config = ee.CONFIG
        ee.EXITS = {1: ee.new_exit(1)}
        ee.CONFIG = {"exit_count": 4, "nodes": {}, "policies": {
            "1": {"country": "JP", "ip_type": "residential",
                  "mode": "fixed", "fixed_node_id": self.FIXED["id"]}}}

    def tearDown(self):
        ee.EXITS = self._saved_exits
        ee.CONFIG = self._saved_config

    def _run(self, pool, fallback, fail_ids=()):
        def fake_openvpn(e, node_id):
            return (False, "连不上（测试）") if node_id in fail_ids else (True, "")
        with mock.patch.object(ee, "load_node_pool", return_value=pool), \
             mock.patch.object(ee, "_policy_candidates",
                               return_value=fallback) as pick, \
             mock.patch.object(ee, "start_openvpn", side_effect=fake_openvpn), \
             mock.patch.object(ee, "setup_policy_routing", return_value=True), \
             mock.patch.object(ee, "ensure_proxy_running"), \
             mock.patch.object(ee, "check_exit_ip",
                               side_effect=lambda e: e["node_ip"]), \
             mock.patch.object(ee, "verify_exit_country", return_value=""), \
             mock.patch.object(ee, "note_node_failure"), \
             mock.patch.object(ee, "stop_openvpn"), \
             mock.patch.object(ee, "cleanup_policy_routing"), \
             mock.patch.object(ee, "save_config"), \
             mock.patch.object(ee, "save_state"), \
             mock.patch.object(ee.time, "sleep"):
            ok, err = ee.start_exit(1)
        return ok, err, pick

    def test_fixed_node_gone_falls_back_same_country_and_repins(self):
        ok, err, pick = self._run([self.FALLBACK], [self.FALLBACK])
        self.assertTrue(ok, err)
        self.assertEqual(ee.EXITS[1]["node_id"], self.FALLBACK["id"])
        self.assertEqual(ee.CONFIG["policies"]["1"]["fixed_node_id"],
                         self.FALLBACK["id"])
        # 补选必须锁同国同类型、且排除原固定节点
        args, kwargs = pick.call_args
        self.assertEqual(args[3], "JP")
        self.assertEqual(args[4], "residential")
        self.assertIn(self.FIXED["id"], args[2])

    def test_fixed_node_unreachable_falls_back_and_repins(self):
        ok, err, _ = self._run([self.FIXED, self.FALLBACK], [self.FALLBACK],
                               fail_ids={self.FIXED["id"]})
        self.assertTrue(ok, err)
        self.assertEqual(ee.CONFIG["policies"]["1"]["fixed_node_id"],
                         self.FALLBACK["id"])

    def test_fixed_node_gone_no_fallback_keeps_pin_and_fails(self):
        ok, err, _ = self._run([], [])
        self.assertFalse(ok)
        self.assertIn("不在节点池", err)
        self.assertEqual(ee.CONFIG["policies"]["1"]["fixed_node_id"],
                         self.FIXED["id"])


class ServerLoadTests(unittest.TestCase):
    def test_server_load_shape_and_cache(self):
        ee._LOAD_CACHE["data"] = None
        d = ee.server_load()
        self.assertEqual(len(d["load"]), 3)
        self.assertGreaterEqual(d["cpu_count"], 1)
        self.assertGreater(d["mem_total_mb"], 0)
        self.assertEqual(d["mem_used_mb"],
                         max(0, d["mem_total_mb"] - d["mem_available_mb"]))
        self.assertGreater(d["disk_total_gb"], 0)
        self.assertGreaterEqual(d["disk_used_gb"], 0)
        self.assertGreater(d["uptime_sec"], 0)
        # 5 秒内走缓存，同一对象
        self.assertIs(ee.server_load(), d)


if __name__ == "__main__":
    unittest.main()
