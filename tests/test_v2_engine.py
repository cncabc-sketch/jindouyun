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

    def test_no_production_hardcoding(self):
        root = Path(__file__).resolve().parent.parent
        for name in ("vpngate_manager.py", "exits_engine.py", "proxy_server_multi.py"):
            text = (root / name).read_text(encoding="utf-8")
            self.assertNotIn("168.107", text, name)
            self.assertNotIn("aimilivpn-merge", text, name)


if __name__ == "__main__":
    unittest.main()
