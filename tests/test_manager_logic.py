from __future__ import annotations

import base64
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import proxy_server
import snapshot_utils

_import_data_dir = tempfile.TemporaryDirectory()
_original_data_dir = os.environ.get("VPNGATE_DATA_DIR")
os.environ["VPNGATE_DATA_DIR"] = _import_data_dir.name
try:
    import vpngate_manager as manager
finally:
    if _original_data_dir is None:
        os.environ.pop("VPNGATE_DATA_DIR", None)
    else:
        os.environ["VPNGATE_DATA_DIR"] = _original_data_dir


class FakeProcess:
    def __init__(self) -> None:
        self.running = True
        self.terminated = False

    def poll(self):
        return None if self.running else 0

    def terminate(self) -> None:
        self.terminated = True
        self.running = False

    def wait(self, timeout=None):
        self.running = False
        return 0

    def kill(self) -> None:
        self.running = False


def valid_snapshot_rows(rows: list[tuple[str, str, str]]) -> str:
    csv_rows = [
        "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,OpenVPN_ConfigData_Base64"
    ]
    for index, (ip, country_long, country_short) in enumerate(rows):
        config_text = (
            "client\n"
            "dev tun\n"
            "proto udp\n"
            f"remote {ip} 1194 udp\n"
            "resolv-retry infinite\n"
            "nobind\n"
            "<ca>\nCA\n</ca>\n"
            "<cert>\nCERT\n</cert>\n"
            "<key>\nKEY\n</key>\n"
        )
        config = base64.b64encode(config_text.encode("utf-8")).decode("ascii")
        csv_rows.append(
            f"vpn{index}.example,{ip},100,20,1000,{country_long},{country_short},1,{config}"
        )
    return "\n".join(csv_rows) + "\n"


def valid_snapshot(ip: str = "198.51.100.10") -> str:
    return valid_snapshot_rows([(ip, "Japan", "JP")])


class ManagerLogicTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        root = Path(self.temp_dir.name)
        self.path_patches = [
            mock.patch.object(manager, "DATA_DIR", root),
            mock.patch.object(manager, "CONFIG_DIR", root / "configs"),
            mock.patch.object(manager, "NODES_FILE", root / "nodes.json"),
            mock.patch.object(manager, "STATE_FILE", root / "state.json"),
            mock.patch.object(manager, "AUTH_FILE", root / "auth.txt"),
            mock.patch.object(manager, "BLACKLIST_FILE", root / "blacklist.json"),
            mock.patch.object(manager, "API_CACHE_FILE", root / "api_snapshot.csv"),
            mock.patch.object(manager, "API_CACHE_META_FILE", root / "api_snapshot.meta.json"),
            mock.patch.object(manager, "BUNDLED_SNAPSHOT_FILE", root / "bundled_snapshot.csv"),
            mock.patch.object(manager.vpn_utils, "DATA_DIR", root),
            mock.patch.object(manager.vpn_utils, "IP_CACHE_FILE", root / "ip_cache.json"),
        ]
        for patcher in self.path_patches:
            patcher.start()
        manager.ensure_dirs()
        manager.active_openvpn_process = None
        manager.pending_openvpn_process = None
        manager.active_openvpn_node_id = ""
        manager.active_connection_cancel_event = None
        manager.is_connecting = False
        manager.consecutive_proxy_failures = 0
        manager.last_proxy_failure_node_id = ""
        manager.background_refill_thread = None
        manager.background_refill_cancel_event.clear()
        manager.active_sessions.clear()

    def tearDown(self) -> None:
        if manager.connection_attempt_lock.locked():
            manager.connection_attempt_lock.release()
        manager.background_refill_cancel_event.set()
        manager.background_refill_thread = None
        for patcher in reversed(self.path_patches):
            patcher.stop()
        self.temp_dir.cleanup()

    def write_nodes(self, count: int) -> list[dict]:
        nodes = []
        for index in range(count):
            node_id = f"node-{index}"
            nodes.append(
                {
                    "id": node_id,
                    "ip": f"192.0.2.{index + 1}",
                    "remote_host": f"192.0.2.{index + 1}",
                    "remote_port": 1194,
                    "ping": index + 1,
                    "score": 1000 - index,
                    "config_text": "client\nremote 192.0.2.1 1194 udp\n",
                    "config_file": str(manager.CONFIG_DIR / f"{node_id}.ovpn"),
                    "probe_status": "not_checked",
                    "probed_at": 0,
                    "active": False,
                }
            )
        manager.write_json(manager.NODES_FILE, nodes)
        return nodes

    def test_node_probe_stops_after_target_batch(self) -> None:
        nodes = self.write_nodes(12)
        calls = []

        def fake_openvpn(config_file, **kwargs):
            calls.append(config_file)
            return True, "ready", None

        with (
            mock.patch.object(manager.vpn_utils, "ping_latency_ms", return_value=10),
            mock.patch.object(manager.vpn_utils, "enrich_ip_info"),
            mock.patch.object(manager, "run_openvpn_until_ready", side_effect=fake_openvpn),
            mock.patch.object(manager, "NODE_PROBE_WORKERS", 5),
        ):
            results = manager.test_multiple_nodes(
                [node["id"] for node in nodes],
                target_available=3,
            )

        self.assertEqual(5, len(calls))
        self.assertEqual(5, len(results))
        stored = manager.read_nodes()
        self.assertEqual(5, sum(node.get("probe_status") == "available" for node in stored))
        self.assertEqual(7, sum(node.get("probe_status") == "not_checked" for node in stored))

    def test_ip_classification_separates_proxy_use_from_network_type(self) -> None:
        residential, residential_reason = manager.vpn_utils.classify_ip_type(
            {
                "isp": "Sony Network Communications Inc.",
                "org": "Sony Network Communications Inc.",
                "proxy": True,
                "hosting": False,
                "mobile": False,
            }
        )
        softether, softether_reason = manager.vpn_utils.classify_ip_type(
            {
                "isp": "SoftEther",
                "org": "SoftEther Corporation",
                "proxy": True,
                "hosting": False,
                "mobile": False,
            }
        )
        hosting, hosting_reason = manager.vpn_utils.classify_ip_type(
            {"proxy": True, "hosting": True, "mobile": False}
        )
        mobile, mobile_reason = manager.vpn_utils.classify_ip_type(
            {"proxy": False, "hosting": False, "mobile": True}
        )
        unknown, unknown_reason = manager.vpn_utils.classify_ip_type(
            {"proxy": True, "hosting": False, "mobile": False}
        )

        self.assertEqual(("residential", "consumer_or_unclassified_network"), (residential, residential_reason))
        self.assertEqual(("hosting", "proxy_provider_datacenter"), (softether, softether_reason))
        self.assertEqual(("hosting", "hosting_flag"), (hosting, hosting_reason))
        self.assertEqual(("mobile", "mobile_flag"), (mobile, mobile_reason))
        self.assertEqual(("unknown", "missing_provider_data"), (unknown, unknown_reason))
        self.assertEqual("low", manager.vpn_utils.classification_confidence(unknown_reason))

    def test_ip_enrichment_reclassifies_legacy_cache_and_keeps_proxy_quality(self) -> None:
        ip = "118.240.250.95"
        manager.vpn_utils.IP_CACHE_FILE.write_text(
            json.dumps(
                {
                    ip: {
                        "ip_type": "hosting",
                        "quality": "proxy",
                        "cached_at": 9999999999,
                        "classification_version": 1,
                    }
                }
            ),
            encoding="utf-8",
        )
        api_result = [
            {
                "status": "success",
                "query": ip,
                "country": "Japan",
                "regionName": "Tokyo",
                "city": "Tokyo",
                "isp": "Sony Network Communications Inc.",
                "org": "Sony Network Communications Inc.",
                "as": "AS2527 Sony Network Communications Inc.",
                "asname": "Sony Network Communications Inc.",
                "proxy": True,
                "hosting": False,
                "mobile": False,
            }
        ]
        response = mock.MagicMock()
        response.read.return_value = json.dumps(api_result).encode("utf-8")
        response.__enter__.return_value = response
        node = {"id": "sony", "ip": ip}

        with mock.patch.object(manager.vpn_utils.urllib.request, "urlopen", return_value=response) as urlopen_mock:
            manager.vpn_utils.enrich_ip_info([node])

        self.assertEqual("residential", node["ip_type"])
        self.assertEqual("proxy", node["quality"])
        self.assertTrue(node["is_proxy"])
        self.assertFalse(node["is_hosting"])
        urlopen_mock.assert_called_once()
        cache = json.loads(manager.vpn_utils.IP_CACHE_FILE.read_text(encoding="utf-8"))
        self.assertEqual(manager.vpn_utils.IP_CLASSIFICATION_VERSION, cache[ip]["classification_version"])

    def test_ambiguous_datacenter_uses_secondary_source_and_geo_country(self) -> None:
        ip = "219.100.37.98"
        primary_payload = [{
            "status": "success",
            "query": ip,
            "country": "Japan",
            "countryCode": "JP",
            "regionName": "Tokyo",
            "city": "Chiyoda",
            "isp": "SoftEther",
            "org": "SoftEther Corporation",
            "as": "AS36599 SoftEther",
            "asname": "SOFTETHER",
            "proxy": True,
            "hosting": False,
            "mobile": False,
        }]
        primary = mock.MagicMock()
        primary.read.return_value = json.dumps(primary_payload).encode("utf-8")
        primary.__enter__.return_value = primary
        secondary = mock.MagicMock()
        secondary.read.return_value = json.dumps({"is_datacenter": True, "is_vpn": True}).encode("utf-8")
        secondary.__enter__.return_value = secondary
        node = {"id": "softether", "ip": ip}

        with mock.patch.object(
            manager.vpn_utils.urllib.request,
            "urlopen",
            side_effect=[primary, secondary],
        ):
            manager.vpn_utils.enrich_ip_info([node])

        self.assertEqual("hosting", node["ip_type"])
        self.assertEqual("high", node["ip_type_confidence"])
        self.assertEqual("datacenter", node["quality"])
        self.assertTrue(node["is_hosting"])
        self.assertEqual(["ip-api.com", "ipapi.is"], node["ip_type_sources"])
        self.assertEqual("JP", node["geo_country_short"])

    def test_unverified_datacenter_conflict_becomes_unknown(self) -> None:
        ip = "203.0.113.10"
        primary_payload = [{
            "status": "success",
            "query": ip,
            "country": "Japan",
            "countryCode": "JP",
            "regionName": "Tokyo",
            "city": "Tokyo",
            "isp": "Example VPS",
            "org": "Example VPS Hosting",
            "as": "AS64500 Example",
            "asname": "EXAMPLE",
            "proxy": True,
            "hosting": False,
            "mobile": False,
        }]
        primary = mock.MagicMock()
        primary.read.return_value = json.dumps(primary_payload).encode("utf-8")
        primary.__enter__.return_value = primary
        node = {"id": "ambiguous", "ip": ip}

        with mock.patch.object(
            manager.vpn_utils.urllib.request,
            "urlopen",
            side_effect=[primary, TimeoutError("secondary unavailable")],
        ):
            manager.vpn_utils.enrich_ip_info([node])

        self.assertEqual("unknown", node["ip_type"])
        self.assertEqual("low", node["ip_type_confidence"])
        strict = manager.apply_routing_filters([node], {"routing_mode": "auto", "routing_ip_type": "residential"})
        self.assertEqual([], strict)

    def test_missing_provider_data_uses_secondary_source_or_stays_unknown(self) -> None:
        ip = "203.0.113.11"
        primary_payload = [{
            "status": "success",
            "query": ip,
            "country": "Japan",
            "countryCode": "JP",
            "regionName": "Tokyo",
            "city": "Tokyo",
            "isp": "",
            "org": "",
            "as": "",
            "asname": "",
            "proxy": True,
            "hosting": False,
            "mobile": False,
        }]
        primary = mock.MagicMock()
        primary.read.return_value = json.dumps(primary_payload).encode("utf-8")
        primary.__enter__.return_value = primary
        node = {"id": "missing-provider", "ip": ip}

        with mock.patch.object(
            manager.vpn_utils.urllib.request,
            "urlopen",
            side_effect=[primary, TimeoutError("secondary unavailable")],
        ):
            manager.vpn_utils.enrich_ip_info([node])

        self.assertEqual("unknown", node["ip_type"])
        self.assertEqual("provider_data_unverified", node["ip_type_reason"])
        self.assertEqual("low", node["ip_type_confidence"])
        strict = manager.apply_routing_filters(
            [node],
            {"routing_mode": "auto", "routing_ip_type": "residential"},
        )
        self.assertEqual([], strict)

    def test_strict_residential_filter_requires_medium_or_high_confidence(self) -> None:
        nodes = [
            {"id": "low", "ip_type": "residential", "ip_type_confidence": "low"},
            {"id": "medium", "ip_type": "residential", "ip_type_confidence": "medium"},
            {"id": "mobile", "ip_type": "mobile", "ip_type_confidence": "high"},
            {"id": "hosting", "ip_type": "hosting", "ip_type_confidence": "high"},
        ]

        strict = manager.apply_routing_filters(
            nodes,
            {"routing_mode": "auto", "routing_ip_type": "residential"},
        )

        self.assertEqual(["medium", "mobile"], [node["id"] for node in strict])

    def test_background_ip_enrichment_merges_metadata_without_replacing_status(self) -> None:
        nodes = self.write_nodes(2)
        nodes[0]["probe_status"] = "available"
        manager.write_json(manager.NODES_FILE, nodes)

        def fake_enrich(items):
            for item in items:
                item["ip_type"] = "residential"
                item["quality"] = "proxy"
                item["owner"] = "Consumer ISP"
                item["is_proxy"] = True

        with mock.patch.object(manager.vpn_utils, "enrich_ip_info", side_effect=fake_enrich):
            changed = manager.enrich_stored_nodes()

        stored = manager.read_nodes()
        self.assertGreater(changed, 0)
        self.assertEqual("available", next(node for node in stored if node["id"] == "node-0")["probe_status"])
        self.assertTrue(all(node["ip_type"] == "residential" for node in stored))

    def test_source_deadline_still_tries_official_http(self) -> None:
        csv_text = valid_snapshot()

        def fake_fetch(url, verify_ssl=True, deadline_seconds=None):
            if url == manager.API_HTTPS_URL:
                raise manager.SourceDeadlineExceeded("slow official source")
            if url == manager.API_HTTP_URL:
                return csv_text
            raise AssertionError(f"unexpected source: {url}")

        with (
            mock.patch.object(manager, "fetch_api_text_with_deadline", side_effect=fake_fetch) as fetch_mock,
            mock.patch.object(manager, "load_blacklist", return_value={}),
            mock.patch.object(manager, "log_to_json"),
        ):
            nodes = manager.fetch_candidates()

        self.assertEqual(1, len(nodes))
        self.assertEqual(
            [manager.API_HTTPS_URL, manager.API_HTTP_URL],
            [call.args[0] for call in fetch_mock.call_args_list],
        )

    def test_probe_failure_preserves_existing_ip_metadata(self) -> None:
        nodes = self.write_nodes(1)
        nodes[0].update(
            {
                "owner": "Existing ISP",
                "location": "日本 东京",
                "ip_type": "residential",
                "ip_type_confidence": "medium",
            }
        )
        manager.write_json(manager.NODES_FILE, nodes)

        with (
            mock.patch.object(manager.vpn_utils, "ping_latency_ms", return_value=0),
            mock.patch.object(manager, "run_openvpn_until_ready", return_value=(False, "offline", None)),
        ):
            manager.test_multiple_nodes([nodes[0]["id"]])

        stored = manager.read_nodes()[0]
        self.assertEqual("unavailable", stored["probe_status"])
        self.assertEqual("Existing ISP", stored["owner"])
        self.assertEqual("日本 东京", stored["location"])
        self.assertEqual("residential", stored["ip_type"])
        self.assertEqual("medium", stored["ip_type_confidence"])

    def test_country_matching_accepts_iso_and_legacy_name(self) -> None:
        node = {"country": "日本", "country_short": "JP"}
        self.assertTrue(manager.country_matches(node["country"], "JP", node["country_short"]))
        self.assertTrue(manager.country_matches(node["country"], "日本", node["country_short"]))
        self.assertFalse(manager.country_matches(node["country"], "KR", node["country_short"]))
        self.assertEqual("JP", manager.normalize_routing_country("日本", [node]))

    def test_web_and_proxy_ports_must_be_distinct(self) -> None:
        self.assertTrue(manager.ports_conflict(8787, "8787"))
        self.assertFalse(manager.ports_conflict(8787, 7928))

    def test_ui_connection_requires_tunnel_and_proxy_readiness(self) -> None:
        manager.active_openvpn_node_id = "node-1"
        manager.active_openvpn_process = FakeProcess()
        base_state = {"is_connecting": False, "tunnel_ready": True, "proxy_ready": False, "proxy_ok": False}
        self.assertFalse(manager.connection_ready_for_ui(base_state))
        ready_state = {**base_state, "proxy_ready": True, "proxy_ok": True}
        self.assertTrue(manager.connection_ready_for_ui(ready_state))

    def test_manual_disconnect_state_clears_all_readiness_flags(self) -> None:
        nodes = self.write_nodes(1)
        nodes[0]["active"] = True
        manager.write_json(manager.NODES_FILE, nodes)
        manager.set_state(
            is_connecting=True,
            tunnel_ready=True,
            proxy_ready=True,
            proxy_ok=True,
            proxy_ip="198.51.100.20",
        )

        with mock.patch.object(manager, "stop_active_openvpn") as stop_mock:
            manager.clear_active_connection_state("手动断开连接")

        stop_mock.assert_called_once_with()
        state = manager.get_state()
        self.assertFalse(state["is_connecting"])
        self.assertFalse(state["tunnel_ready"])
        self.assertFalse(state["proxy_ready"])
        self.assertFalse(state["proxy_ok"])
        self.assertEqual("-", state["proxy_ip"])
        self.assertFalse(any(node.get("active") for node in manager.read_nodes()))

    def test_ui_auth_json_is_written_private(self) -> None:
        auth_file = manager.DATA_DIR / "ui_auth.json"
        manager.write_json(auth_file, {"username": "test", "password": "secret"})
        if os.name != "nt":
            self.assertEqual(0o600, stat.S_IMODE(auth_file.stat().st_mode))

    def test_source_deadline_limits_total_fetch_time(self) -> None:
        def slow_fetch(url, verify_ssl=True):
            threading.Event().wait(0.1)
            return valid_snapshot()

        with mock.patch.object(manager, "fetch_api_text", side_effect=slow_fetch):
            started = manager.time.monotonic()
            with self.assertRaises(manager.SourceDeadlineExceeded):
                manager.fetch_api_text_with_deadline(
                    manager.API_HTTPS_URL,
                    deadline_seconds=0.01,
                )

        self.assertLess(manager.time.monotonic() - started, 0.08)

    def test_node_probe_stops_after_systemic_openvpn_failure(self) -> None:
        nodes = self.write_nodes(12)

        with (
            mock.patch.object(manager.vpn_utils, "ping_latency_ms", return_value=10),
            mock.patch.object(
                manager,
                "run_openvpn_until_ready",
                return_value=(False, "[ERR_OVPN_TUN_NOT_AVAILABLE] missing TUN", None),
            ) as openvpn_mock,
            mock.patch.object(manager, "NODE_PROBE_WORKERS", 5),
            mock.patch.object(manager, "log_to_json"),
        ):
            results = manager.test_multiple_nodes(
                [node["id"] for node in nodes],
                target_available=3,
            )

        self.assertEqual(5, openvpn_mock.call_count)
        self.assertEqual(5, len(results))
        stored = manager.read_nodes()
        self.assertEqual(5, sum(node.get("probe_status") == "unavailable" for node in stored))
        self.assertEqual(7, sum(node.get("probe_status") == "not_checked" for node in stored))

    def test_maintenance_does_not_start_second_batch_after_systemic_failure(self) -> None:
        candidates = self.write_nodes(12)

        with (
            mock.patch.object(manager, "fetch_candidates", return_value=candidates),
            mock.patch.object(manager.vpn_utils, "ping_latency_ms", return_value=10),
            mock.patch.object(
                manager,
                "run_openvpn_until_ready",
                return_value=(False, "[ERR_OVPN_CMD_NOT_FOUND] openvpn missing", None),
            ) as openvpn_mock,
            mock.patch.object(manager, "NODE_PROBE_WORKERS", 5),
            mock.patch.object(manager, "log_to_json"),
        ):
            result = manager.maintain_valid_nodes()

        self.assertEqual(5, openvpn_mock.call_count)
        self.assertIn("Tested 5", result)

    def test_cancel_pending_connection_stops_handshake_process(self) -> None:
        process = FakeProcess()
        event = threading.Event()
        manager.pending_openvpn_process = process
        manager.active_connection_cancel_event = event
        manager.is_connecting = True
        previous_epoch = manager.connection_epoch

        manager.cancel_pending_connection_attempt()

        self.assertTrue(event.is_set())
        self.assertTrue(process.terminated)
        self.assertIsNone(manager.pending_openvpn_process)
        self.assertFalse(manager.is_connecting)
        self.assertEqual(previous_epoch + 1, manager.connection_epoch)

    def test_proxy_failures_reset_when_node_changes(self) -> None:
        self.assertEqual(1, manager.record_proxy_failure("node-a"))
        self.assertEqual(2, manager.record_proxy_failure("node-a"))
        self.assertEqual(1, manager.record_proxy_failure("node-b"))
        manager.reset_proxy_failure_counter("node-b")
        self.assertEqual(1, manager.record_proxy_failure("node-b"))

    def test_failed_switch_preflight_keeps_current_connection(self) -> None:
        nodes = self.write_nodes(2)
        nodes[0]["active"] = True
        manager.write_json(manager.NODES_FILE, nodes)
        current_process = FakeProcess()
        manager.active_openvpn_process = current_process
        manager.active_openvpn_node_id = nodes[0]["id"]

        with (
            mock.patch.object(
                manager,
                "run_openvpn_until_ready",
                return_value=(False, "preflight failed", None),
            ),
            mock.patch.object(manager, "log_to_json"),
        ):
            with self.assertRaisesRegex(RuntimeError, "已保留当前连接"):
                manager.connect_node(nodes[1]["id"])

        self.assertIs(manager.active_openvpn_process, current_process)
        self.assertEqual(nodes[0]["id"], manager.active_openvpn_node_id)
        self.assertTrue(current_process.running)
        stored = {node["id"]: node for node in manager.read_nodes()}
        self.assertEqual("unavailable", stored[nodes[1]["id"]]["probe_status"])

    def test_proxy_failure_does_not_report_connection_success(self) -> None:
        nodes = self.write_nodes(1)
        process = FakeProcess()

        with (
            mock.patch.object(
                manager,
                "run_openvpn_until_ready",
                return_value=(True, "ready", process),
            ),
            mock.patch.object(manager, "setup_policy_routing", return_value=False),
            mock.patch.object(manager, "cleanup_policy_routing"),
            mock.patch.object(manager.vpn_utils, "ping_latency_ms", return_value=10),
            mock.patch.object(manager, "check_proxy_health", return_value={"ok": False, "error": "no route"}),
            mock.patch.object(manager, "log_to_json"),
        ):
            with self.assertRaisesRegex(RuntimeError, "代理出口不可用"):
                manager.connect_node(nodes[0]["id"])

        self.assertFalse(process.running)
        self.assertIsNone(manager.active_openvpn_process)
        self.assertEqual("", manager.active_openvpn_node_id)
        stored = manager.read_nodes()
        self.assertEqual("unavailable", stored[0]["probe_status"])

    def test_manual_failure_recovery_prefers_previous_node(self) -> None:
        with (
            mock.patch.object(manager, "active_openvpn_running", return_value=False),
            mock.patch.object(manager, "connect_node", return_value="connected") as connect_mock,
            mock.patch.object(manager, "log_to_json"),
            mock.patch.object(manager, "auto_switch_node") as auto_switch_mock,
        ):
            manager.recover_after_manual_connect_failure("old-node")

        connect_mock.assert_called_once_with("old-node")
        auto_switch_mock.assert_not_called()

    def test_auto_switch_exhaustion_schedules_background_refill(self) -> None:
        with (
            mock.patch.object(manager, "schedule_background_refill", return_value=True) as schedule_mock,
            mock.patch.object(manager, "log_to_json") as log_mock,
        ):
            manager.auto_switch_node(attempt=3)

        schedule_mock.assert_called_once_with()
        log_mock.assert_called_once_with("INFO", "Main", "连续自动切换失败，已启动唯一后台节点补齐任务")

    def test_physical_interface_detection_is_cached(self) -> None:
        original_cache = manager.vpn_utils.physical_interface_cache
        manager.vpn_utils.physical_interface_cache = (None, 0.0)
        try:
            with mock.patch.object(
                manager.vpn_utils,
                "_detect_physical_interface",
                return_value="eth0",
            ) as detect_mock:
                self.assertEqual("eth0", manager.vpn_utils.get_physical_interface())
                self.assertEqual("eth0", manager.vpn_utils.get_physical_interface())
            detect_mock.assert_called_once_with()
        finally:
            manager.vpn_utils.physical_interface_cache = original_cache

    def test_forced_refresh_keeps_healthy_active_connection(self) -> None:
        process = FakeProcess()
        manager.active_openvpn_process = process
        manager.active_openvpn_node_id = "active-node"

        with (
            mock.patch.object(manager, "fetch_candidates", return_value=[]),
            mock.patch.object(manager, "stop_active_openvpn") as stop_mock,
            mock.patch.object(manager, "log_to_json"),
        ):
            result = manager.maintain_valid_nodes(force=True)

        self.assertEqual("没有拉取到新节点", result)
        self.assertTrue(process.running)
        stop_mock.assert_not_called()

    def test_fetch_timeout_skips_insecure_https_retry(self) -> None:
        csv_text = valid_snapshot()

        def fake_fetch(url, verify_ssl):
            if url.startswith("https://"):
                raise TimeoutError("timed out")
            return csv_text

        with (
            mock.patch.object(manager, "fetch_api_text", side_effect=fake_fetch) as fetch_mock,
            mock.patch.object(manager, "load_blacklist", return_value={}),
            mock.patch.object(manager, "set_state"),
            mock.patch.object(manager, "log_to_json"),
        ):
            nodes = manager.fetch_candidates()

        self.assertEqual(1, len(nodes))
        self.assertEqual(
            [mock.call(manager.API_HTTPS_URL, True), mock.call(manager.API_HTTP_URL, True)],
            fetch_mock.call_args_list,
        )

    def test_discovery_countries_are_normalized_and_persisted(self) -> None:
        countries = manager.persist_discovery_countries(["jp", "US", "JP", "bad", ""])

        self.assertEqual(["JP", "US"], countries)
        self.assertEqual(["JP", "US"], manager.load_ui_config()["discovery_countries"])
        self.assertEqual(["JP", "US"], manager.get_state()["discovery_countries"])

    def test_fetch_filters_country_after_source_is_accepted(self) -> None:
        csv_text = valid_snapshot_rows(
            [
                ("198.51.100.60", "Japan", "JP"),
                ("198.51.100.61", "United States", "US"),
            ]
        )
        manager.persist_discovery_countries(["JP"])

        with (
            mock.patch.object(manager, "fetch_api_text", return_value=csv_text) as fetch_mock,
            mock.patch.object(manager, "load_blacklist", return_value={}),
            mock.patch.object(manager, "log_to_json"),
        ):
            nodes = manager.fetch_candidates()

        self.assertEqual(["JP"], [node["country_short"] for node in nodes])
        fetch_mock.assert_called_once_with(manager.API_HTTPS_URL, True)
        self.assertEqual(csv_text, manager.API_CACHE_FILE.read_text(encoding="utf-8"))
        self.assertIn("成功获取 2 个", manager.get_state()["last_fetch_message"])
        self.assertIn("保留 1 个", manager.get_state()["last_fetch_message"])

    def test_empty_country_result_does_not_fall_through_to_next_source(self) -> None:
        csv_text = valid_snapshot_rows(
            [
                ("198.51.100.70", "Japan", "JP"),
                ("198.51.100.71", "United States", "US"),
            ]
        )
        manager.persist_discovery_countries(["DE"])

        with (
            mock.patch.object(manager, "fetch_api_text", return_value=csv_text) as fetch_mock,
            mock.patch.object(manager, "load_blacklist", return_value={}),
            mock.patch.object(manager, "log_to_json"),
        ):
            nodes = manager.fetch_candidates()

        self.assertEqual([], nodes)
        fetch_mock.assert_called_once_with(manager.API_HTTPS_URL, True)
        state = manager.get_state()
        self.assertEqual("ok", state["last_fetch_status"])
        self.assertEqual("official_https", state["last_fetch_source"])
        self.assertIn("保留 0 个", state["last_fetch_message"])

    def test_node_table_contains_latency_country_panel_and_test_action(self) -> None:
        self.assertIn('<th>延迟</th>', manager.INDEX_HTML)
        self.assertIn('切到出口', manager.INDEX_HTML)
        self.assertIn('id="fCountry"', manager.INDEX_HTML)
        self.assertIn('批量检测本页', manager.INDEX_HTML)
        self.assertIn('id="btnPickerPurity"', manager.INDEX_HTML)
        self.assertIn('测纯净度', manager.INDEX_HTML)
        self.assertIn('async function checkPickerPurity', manager.INDEX_HTML)
        self.assertIn('当前列表没有未测节点', manager.INDEX_HTML)

    def test_web_dashboard_has_browser_freeze_safeguards(self) -> None:
        self.assertNotIn("backdrop-filter", manager.LOGIN_HTML)
        self.assertNotIn("backdrop-filter", manager.INDEX_HTML)
        self.assertNotIn("background-attachment: fixed", manager.INDEX_HTML)
        self.assertIn("@media (prefers-reduced-motion: reduce)", manager.LOGIN_HTML)
        self.assertIn("@media (prefers-reduced-motion: reduce)", manager.INDEX_HTML)
        self.assertIn("const PAGE_SIZE = 20;", manager.INDEX_HTML)
        self.assertIn("poolPage", manager.INDEX_HTML)
        self.assertIn("document.hidden", manager.INDEX_HTML)
        self.assertEqual(500, manager.WEB_LOG_MAX_ENTRIES)

    def test_web_dashboard_has_cross_browser_interaction_safeguards(self) -> None:
        self.assertNotIn("fonts.googleapis.com", manager.LOGIN_HTML)
        self.assertNotIn("fonts.googleapis.com", manager.INDEX_HTML)
        self.assertIn('const pwd = document.getElementById("password").value;', manager.LOGIN_HTML)
        self.assertIn("function fetchWithTimeout", manager.LOGIN_HTML)
        self.assertIn("AbortController", manager.INDEX_HTML)
        self.assertIn("function esc(", manager.INDEX_HTML)
        self.assertNotIn('class="vps-recommend-tab"', manager.INDEX_HTML)
        self.assertNotIn('vps_recommend_modal', manager.INDEX_HTML)
        self.assertIn('https://t.me/bajiewankeji', manager.INDEX_HTML)
        self.assertIn('@media(max-width:900px)', manager.INDEX_HTML)

    def test_dashboard_javascript_is_valid(self) -> None:
        if not shutil.which("node"):
            self.skipTest("Node.js is not installed; JavaScript syntax check skipped")
        scripts = re.findall(r"<script>(.*?)</script>", manager.INDEX_HTML, re.DOTALL)
        self.assertTrue(scripts)
        with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as handle:
            handle.write("\n".join(scripts))
            script_path = handle.name
        try:
            result = subprocess.run(
                ["node", "--check", script_path],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(0, result.returncode, result.stderr)
        finally:
            Path(script_path).unlink(missing_ok=True)

    def test_random_password_uses_cryptographic_randomness(self) -> None:
        with mock.patch.object(manager.secrets, "choice", side_effect=list("aA0aA0aA0aA0")) as choice:
            password = manager.generate_random_password()

        self.assertEqual("aA0aA0aA0aA0", password)
        self.assertEqual(12, choice.call_count)

    def test_expired_sessions_are_removed(self) -> None:
        manager.active_sessions.update({"expired": 99.0, "active": 101.0})

        removed = manager.purge_expired_sessions(now=100.0)

        self.assertEqual(1, removed)
        self.assertEqual({"active": 101.0}, manager.active_sessions)

    def test_web_log_reader_only_returns_recent_valid_entries(self) -> None:
        log_file = manager.DATA_DIR / "logs" / "current.json"
        log_file.parent.mkdir(parents=True)
        with log_file.open("w", encoding="utf-8") as f:
            for index in range(520):
                f.write(json.dumps({"index": index}) + "\n")
            f.write("not-json\n")

        entries = manager.read_recent_log_entries(log_file)

        self.assertEqual(500, len(entries))
        self.assertEqual(20, entries[0]["index"])
        self.assertEqual(519, entries[-1]["index"])

    def test_web_update_controls_only_expose_stable_main_channel(self) -> None:
        self.assertEqual("2.0.0", manager.APP_VERSION)
        self.assertEqual("V2.0.0 筋斗云版", manager.APP_VERSION_LABEL)
        self.assertIn("检查更新", manager.INDEX_HTML)
        self.assertIn("/api/check_update", manager.INDEX_HTML)
        self.assertNotIn("/tree/bate", manager.INDEX_HTML)
        self.assertNotIn(">测试版<", manager.INDEX_HTML)

    def test_installer_updates_only_from_main(self) -> None:
        install_text = (manager.ROOT_DIR / "install.sh").read_text(encoding="utf-8")

        self.assertIn('DEPLOY_BRANCH="main"', install_text)
        self.assertIn('branch = "main"', install_text)
        self.assertNotIn("CURRENT_BRANCH", install_text)
        self.assertNotIn("origin/master", install_text)
        self.assertNotIn("bate", install_text.lower())

    def test_installer_uses_secure_credentials_and_current_version(self) -> None:
        install_text = (manager.ROOT_DIR / "install.sh").read_text(encoding="utf-8")

        self.assertNotIn("random.choices", install_text)
        self.assertIn("secrets.choice", install_text)
        self.assertIn('get_app_version()', install_text)
        self.assertNotIn("管理终端 v2.0", install_text)
        self.assertIn("5-90 秒", install_text)
        self.assertIn('new_pwd = input("请输入新管理密码 (不能为空): ")', install_text)
        self.assertIn('state["active_openvpn_node_id"] = ""', install_text)
        self.assertIn("ip link show dev tun0", install_text)
        self.assertIn("pidof openvpn", install_text)
        self.assertIn('chmod 600 "$AUTH_FILE"', install_text)
        self.assertIn("AIMILIVPN_NONINTERACTIVE", install_text)
        self.assertIn('["ip", "rule", "del", "table", "100"]', install_text)
        self.assertIn('/etc/sysctl.d/99-aimilivpn.conf', install_text)
        self.assertNotIn('http://[::1]:${PROXY_PORT}', install_text)

    def test_openvpn_command_requires_server_certificate_usage(self) -> None:
        with mock.patch.object(manager, "get_openvpn_version", return_value=2.5):
            command = manager.openvpn_command("node.ovpn", route_nopull=True)
        index = command.index("--remote-cert-tls")
        self.assertEqual("server", command[index + 1])

    def test_release_workflow_uses_full_patch_version(self) -> None:
        workflow_text = (manager.ROOT_DIR / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")

        self.assertIn("default: v1.0.3", workflow_text)
        self.assertIn("筋斗云 JindouYun V$(tr -d '\\r\\n' < VERSION) 正式版", workflow_text)
        self.assertNotIn("cut -d. -f1,2 VERSION", workflow_text)

    def test_latest_release_check_ignores_non_version_name_text(self) -> None:
        release = {
            "tag_name": "v2.2.0",
            "name": "AimiliVPN V2.2 正式版",
            "published_at": "2026-09-01T00:00:00Z",
            "draft": False,
            "prerelease": False,
        }
        with mock.patch.object(manager, "fetch_api_text", return_value=json.dumps(release)) as fetch_mock:
            result = manager.check_latest_release()

        self.assertTrue(result["ok"])
        self.assertTrue(result["update_available"])
        self.assertEqual("2.2.0", result["latest_version"])
        self.assertEqual("v2.2.0", result["latest_tag"])
        self.assertEqual(
            "https://github.com/cncabc-sketch/jindouyun/releases/tag/v2.2.0",
            result["release_url"],
        )
        fetch_mock.assert_called_once_with(manager.GITHUB_LATEST_RELEASE_API, True)

    def test_latest_release_check_reports_current_formal_version(self) -> None:
        release = {
            "tag_name": "v1.0.3",
            "name": "筋斗云 JindouYun V1.0.3 正式版",
            "draft": False,
            "prerelease": False,
        }
        with mock.patch.object(manager, "fetch_api_text", return_value=json.dumps(release)):
            result = manager.check_latest_release()

        self.assertFalse(result["update_available"])
        self.assertEqual("V2.0.0 筋斗云版", result["current_version_label"])

    def test_latest_release_check_reports_source_update_command(self) -> None:
        release = {"tag_name": "v2.2.0", "draft": False, "prerelease": False}
        with (
            mock.patch.object(manager, "fetch_api_text", return_value=json.dumps(release)),
            mock.patch.object(manager, "DEPLOYMENT_MODE", "source"),
            mock.patch.object(manager, "DEPLOYMENT_MODE_LABEL", "Python 源码"),
            mock.patch.object(manager, "UPDATE_COMMAND", "jdy update"),
        ):
            result = manager.check_latest_release()

        self.assertEqual("source", result["deployment_mode"])
        self.assertEqual("jdy update", result["update_command"])

    def test_latest_release_check_reports_docker_update_command(self) -> None:
        release = {"tag_name": "v2.2.0", "draft": False, "prerelease": False}
        with (
            mock.patch.object(manager, "fetch_api_text", return_value=json.dumps(release)),
            mock.patch.object(manager, "DEPLOYMENT_MODE", "docker"),
            mock.patch.object(manager, "DEPLOYMENT_MODE_LABEL", "Docker 容器"),
            mock.patch.object(
                manager,
                "UPDATE_COMMAND",
                "docker compose pull && docker compose up -d",
            ),
        ):
            result = manager.check_latest_release()

        self.assertEqual("docker", result["deployment_mode"])
        self.assertEqual(
            "docker compose pull && docker compose up -d",
            result["update_command"],
        )

    def test_fetch_uses_github_mirror_after_official_sources(self) -> None:
        csv_text = valid_snapshot()

        def fake_fetch(url, verify_ssl):
            if url == manager.MIRROR_HTTPS_URL:
                return csv_text
            raise TimeoutError("blocked")

        with (
            mock.patch.object(manager, "fetch_api_text", side_effect=fake_fetch) as fetch_mock,
            mock.patch.object(manager, "load_blacklist", return_value={}),
            mock.patch.object(manager, "log_to_json"),
            mock.patch.object(manager, "read_mirror_freshness", return_value=(0.0, "")),
        ):
            nodes = manager.fetch_candidates()

        self.assertEqual(1, len(nodes))
        self.assertEqual(
            [manager.API_HTTPS_URL, manager.API_HTTP_URL, manager.MIRROR_HTTPS_URL],
            [call.args[0] for call in fetch_mock.call_args_list],
        )
        self.assertEqual(csv_text, manager.API_CACHE_FILE.read_text(encoding="utf-8"))
        self.assertEqual("github_pages_https", manager.get_state()["last_fetch_source"])

    def test_http_source_does_not_replace_trusted_cache(self) -> None:
        cached_text = valid_snapshot("198.51.100.20")
        http_text = valid_snapshot("198.51.100.21")
        manager.API_CACHE_FILE.write_text(cached_text, encoding="utf-8")

        def fake_fetch(url, verify_ssl):
            if url == manager.API_HTTP_URL:
                return http_text
            raise TimeoutError("TLS unavailable")

        with (
            mock.patch.object(manager, "fetch_api_text", side_effect=fake_fetch),
            mock.patch.object(manager, "load_blacklist", return_value={}),
            mock.patch.object(manager, "log_to_json"),
        ):
            nodes = manager.fetch_candidates()

        self.assertEqual("198.51.100.21", nodes[0]["ip"])
        self.assertEqual(cached_text, manager.API_CACHE_FILE.read_text(encoding="utf-8"))

    def test_fetch_falls_back_to_local_cache(self) -> None:
        cached_text = valid_snapshot("198.51.100.30")
        manager.API_CACHE_FILE.write_text(cached_text, encoding="utf-8")

        with (
            mock.patch.object(manager, "fetch_api_text", side_effect=TimeoutError("all blocked")),
            mock.patch.object(manager, "load_blacklist", return_value={}),
            mock.patch.object(manager, "log_to_json"),
        ):
            nodes = manager.fetch_candidates()

        self.assertEqual("198.51.100.30", nodes[0]["ip"])
        self.assertEqual("local_cache", manager.get_state()["last_fetch_source"])

    def test_bundled_snapshot_seeds_local_cache(self) -> None:
        bundled_text = valid_snapshot("198.51.100.40")
        manager.BUNDLED_SNAPSHOT_FILE.write_text(bundled_text, encoding="utf-8")

        with (
            mock.patch.object(manager, "fetch_api_text", side_effect=TimeoutError("all blocked")),
            mock.patch.object(manager, "load_blacklist", return_value={}),
            mock.patch.object(manager, "log_to_json"),
        ):
            nodes = manager.fetch_candidates()

        self.assertEqual("198.51.100.40", nodes[0]["ip"])
        self.assertEqual(bundled_text, manager.API_CACHE_FILE.read_text(encoding="utf-8"))
        self.assertEqual("bundled_initial", manager.get_state()["last_fetch_source"])

    def test_snapshot_rejects_executable_openvpn_directive(self) -> None:
        unsafe_config = (
            "client\ndev tun\nproto udp\nremote 198.51.100.50 1194 udp\n"
            "script-security 2\nup /tmp/payload\n"
            "<ca>\nCA\n</ca>\n<cert>\nCERT\n</cert>\n<key>\nKEY\n</key>\n"
        )
        encoded = base64.b64encode(unsafe_config.encode("utf-8")).decode("ascii")
        csv_text = (
            "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,OpenVPN_ConfigData_Base64\n"
            f"vpn.example,198.51.100.50,100,20,1000,Japan,JP,1,{encoded}\n"
        )

        with self.assertRaisesRegex(ValueError, "no valid nodes"):
            snapshot_utils.parse_and_validate_snapshot(csv_text)


class PuritySourceTests(unittest.TestCase):
    def _scamalytics_payload(self, score: int, **proxy_flags) -> dict:
        proxy = {"is_datacenter": False, "is_vpn": False, "is_resproxy": False}
        proxy.update(proxy_flags)
        return {
            "scamalytics": {
                "status": "ok",
                "scamalytics_score": score,
                "scamalytics_proxy": proxy,
            }
        }

    def test_scamalytics_score_maps_to_purity(self) -> None:
        with (
            mock.patch.object(manager, "SCAMALYTICS_API_USER", "user"),
            mock.patch.object(manager, "SCAMALYTICS_API_KEY", "key"),
            mock.patch.object(
                manager,
                "_purity_http_get_json",
                return_value=self._scamalytics_payload(37, is_resproxy=True),
            ) as http_mock,
        ):
            entry = manager.check_ip_purity_scamalytics("219.100.37.172")

        self.assertEqual(63, entry["score"])
        self.assertEqual(37, entry["risk"])
        self.assertEqual("scamalytics", entry["source"])
        self.assertEqual("住宅IP", entry["type"])
        self.assertTrue(entry["proxy"])
        url = http_mock.call_args[0][0]
        self.assertIn("/v3/user/", url)
        self.assertIn("ip=219.100.37.172", url)

    def test_scamalytics_datacenter_type(self) -> None:
        with (
            mock.patch.object(manager, "SCAMALYTICS_API_USER", "user"),
            mock.patch.object(manager, "SCAMALYTICS_API_KEY", "key"),
            mock.patch.object(
                manager,
                "_purity_http_get_json",
                return_value=self._scamalytics_payload(10, is_datacenter=True),
            ),
        ):
            entry = manager.check_ip_purity_scamalytics("203.0.113.9")

        self.assertEqual(90, entry["score"])
        self.assertEqual("机房/企业", entry["type"])

    def test_scamalytics_http_error_is_sanitised(self) -> None:
        with (
            mock.patch.object(manager, "SCAMALYTICS_API_USER", "user"),
            mock.patch.object(manager, "SCAMALYTICS_API_KEY", "key"),
            mock.patch.object(
                manager,
                "_purity_http_get_json",
                side_effect=RuntimeError("failed https://host/v3/user/?key=SECRET"),
            ),
        ):
            with self.assertRaises(RuntimeError) as ctx:
                manager.check_ip_purity_scamalytics("203.0.113.9")

        self.assertNotIn("SECRET", str(ctx.exception))

    def test_scamalytics_quota_exhaustion_raises(self) -> None:
        with (
            mock.patch.object(manager, "SCAMALYTICS_API_USER", "user"),
            mock.patch.object(manager, "SCAMALYTICS_API_KEY", "key"),
            mock.patch.object(manager, "_scamalytics_quota_take", return_value=False),
        ):
            with self.assertRaises(manager.PurityQuotaError):
                manager.check_ip_purity_scamalytics("203.0.113.9")

    def test_scamalytics_daily_quota_file(self) -> None:
        quota_file = manager.DATA_DIR / "purity_quota_test.json"
        today = manager.time.strftime("%Y-%m-%d")
        try:
            quota_file.write_text(
                json.dumps({"date": today, "scamalytics": manager.SCAMALYTICS_DAILY_LIMIT}),
                encoding="utf-8",
            )
            with mock.patch.object(manager, "PURITY_QUOTA_FILE", quota_file):
                self.assertFalse(manager._scamalytics_quota_take())
            quota_file.write_text(
                json.dumps({"date": today, "scamalytics": 0}), encoding="utf-8"
            )
            with mock.patch.object(manager, "PURITY_QUOTA_FILE", quota_file):
                self.assertTrue(manager._scamalytics_quota_take())
            saved = json.loads(quota_file.read_text(encoding="utf-8"))
            self.assertEqual(1, saved["scamalytics"])
        finally:
            quota_file.unlink(missing_ok=True)

    def test_chain_prefers_scamalytics_when_configured(self) -> None:
        sentinel = {"score": 88, "source": "scamalytics"}
        with (
            mock.patch.object(manager, "SCAMALYTICS_API_USER", "user"),
            mock.patch.object(manager, "SCAMALYTICS_API_KEY", "key"),
            mock.patch.object(manager, "check_ip_purity_scamalytics", return_value=sentinel),
            mock.patch.object(
                manager, "check_ip_purity_proxycheck", side_effect=AssertionError("must not be called")
            ),
        ):
            self.assertIs(sentinel, manager.check_ip_purity("203.0.113.9"))

    def test_chain_falls_back_when_scamalytics_fails(self) -> None:
        sentinel = {"score": 70, "source": "proxycheck.io"}
        with (
            mock.patch.object(manager, "SCAMALYTICS_API_USER", "user"),
            mock.patch.object(manager, "SCAMALYTICS_API_KEY", "key"),
            mock.patch.object(
                manager, "check_ip_purity_scamalytics", side_effect=RuntimeError("down")
            ),
            mock.patch.object(manager, "check_ip_purity_proxycheck", return_value=sentinel),
        ):
            self.assertIs(sentinel, manager.check_ip_purity("203.0.113.9"))

    def test_chain_without_key_uses_proxycheck(self) -> None:
        sentinel = {"score": 70, "source": "proxycheck.io"}
        with (
            mock.patch.object(manager, "SCAMALYTICS_API_USER", ""),
            mock.patch.object(manager, "SCAMALYTICS_API_KEY", ""),
            mock.patch.object(
                manager, "check_ip_purity_scamalytics", side_effect=AssertionError("must not be called")
            ),
            mock.patch.object(manager, "check_ip_purity_proxycheck", return_value=sentinel),
        ):
            self.assertIs(sentinel, manager.check_ip_purity("203.0.113.9"))

    def test_purity_entry_fresh_requires_scamalytics_source_when_configured(self) -> None:
        now = int(manager.time.time())
        proxycheck_entry = {"source": "proxycheck.io", "checked_at": now, "score": 30}
        scamalytics_entry = {"source": "scamalytics", "checked_at": now, "score": 63}
        expired_entry = {
            "source": "scamalytics",
            "checked_at": now - manager.PURITY_CACHE_TTL_SECONDS - 1,
            "score": 63,
        }
        with (
            mock.patch.object(manager, "SCAMALYTICS_API_USER", "user"),
            mock.patch.object(manager, "SCAMALYTICS_API_KEY", "key"),
        ):
            self.assertFalse(manager.purity_entry_fresh(proxycheck_entry, now))
            self.assertTrue(manager.purity_entry_fresh(scamalytics_entry, now))
            self.assertFalse(manager.purity_entry_fresh(expired_entry, now))
        with (
            mock.patch.object(manager, "SCAMALYTICS_API_USER", ""),
            mock.patch.object(manager, "SCAMALYTICS_API_KEY", ""),
        ):
            self.assertTrue(manager.purity_entry_fresh(proxycheck_entry, now))

    def test_panel_sorts_nodes_by_purity(self) -> None:
        self.assertIn("按纯净度排序", manager.INDEX_HTML)
        self.assertIn("shared_risk", manager.INDEX_HTML)

    def test_row_to_node_parses_uptime(self) -> None:
        row = {
            "HostName": "public-vpn-1",
            "IP": "203.0.113.10",
            "Score": "1000",
            "Ping": "20",
            "Speed": "1000000",
            "CountryLong": "Japan",
            "CountryShort": "JP",
            "NumVpnSessions": "3",
            "Uptime": "3855284438",
        }
        node = manager.row_to_node(row, "remote 203.0.113.10 1194 udp\n")
        self.assertEqual(3855284438, node["uptime_ms"])
        row.pop("Uptime")
        node = manager.row_to_node(row, "remote 203.0.113.10 1194 udp\n")
        self.assertEqual(0, node["uptime_ms"])

    def test_uptime_bucket_tiers(self) -> None:
        day = 24 * 3600 * 1000
        self.assertEqual(0, manager.uptime_bucket({"uptime_ms": 44 * day}))
        self.assertEqual(0, manager.uptime_bucket({"uptime_ms": 7 * day}))
        self.assertEqual(1, manager.uptime_bucket({"uptime_ms": 3 * day}))
        self.assertEqual(2, manager.uptime_bucket({"uptime_ms": 2 * 3600 * 1000}))
        self.assertEqual(3, manager.uptime_bucket({"uptime_ms": 0}))
        self.assertEqual(3, manager.uptime_bucket({}))

    def test_sort_candidates_prefers_longer_uptime_at_equal_purity(self) -> None:
        now = int(manager.time.time())
        day = 24 * 3600 * 1000
        cache = {
            "203.0.113.1": {"source": "scamalytics", "checked_at": now, "score": 95},
            "203.0.113.2": {"source": "scamalytics", "checked_at": now, "score": 95},
            "203.0.113.3": {"source": "scamalytics", "checked_at": now, "score": 97},
        }
        candidates = [
            {"id": "young-fast", "ip": "203.0.113.1", "latency_ms": 100, "uptime_ms": 2 * 3600 * 1000, "score": 10},
            {"id": "old-slow", "ip": "203.0.113.2", "latency_ms": 900, "uptime_ms": 44 * day, "score": 10},
            {"id": "cleaner-young", "ip": "203.0.113.3", "latency_ms": 500, "uptime_ms": 3600 * 1000, "score": 10},
        ]
        with mock.patch.object(manager, "load_purity_cache", return_value=cache):
            ordered = manager.sort_candidates_purity_first(candidates)
        # Purity stays primary; at equal purity the long-lived node wins
        # over the faster but just-appeared one.
        self.assertEqual(["cleaner-young", "old-slow", "young-fast"], [n["id"] for n in ordered])

    def test_panel_shows_uptime_column(self) -> None:
        self.assertIn("存活", manager.INDEX_HTML)
        self.assertIn("uptime", manager.INDEX_HTML)


class ScamalyticsConfigTests(unittest.TestCase):
    def _env_patches(self, cfg: Path):
        return (
            mock.patch.object(manager, "SCAMALYTICS_API_USER", "envuser"),
            mock.patch.object(manager, "SCAMALYTICS_API_KEY", "envkey456"),
            mock.patch.object(manager, "SCAMALYTICS_API_HOST", "api.scamalytics.com"),
            mock.patch.object(manager, "SCAMALYTICS_CONFIG_FILE", cfg),
        )

    def test_panel_config_overrides_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "scamalytics_config.json"
            cfg.write_text(
                json.dumps({"user": "paneluser", "key": "panelkey123", "host": "api13.scamalytics.com"}),
                encoding="utf-8",
            )
            p_user, p_key, p_host, p_cfg = self._env_patches(cfg)
            with p_user, p_key, p_host, p_cfg:
                settings = manager.scamalytics_settings()
                self.assertEqual("paneluser", settings["user"])
                self.assertEqual("panelkey123", settings["key"])
                self.assertEqual("api13.scamalytics.com", settings["host"])
                self.assertEqual("panel", settings["source"])
                self.assertTrue(manager.scamalytics_configured())

    def test_env_fallback_without_panel_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "missing.json"
            p_user, p_key, p_host, p_cfg = self._env_patches(cfg)
            with p_user, p_key, p_host, p_cfg:
                settings = manager.scamalytics_settings()
                self.assertEqual("envuser", settings["user"])
                self.assertEqual("envkey456", settings["key"])
                self.assertEqual("env", settings["source"])

    def test_partial_panel_config_keeps_env_credentials(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "scamalytics_config.json"
            cfg.write_text(json.dumps({"host": "api99.scamalytics.com"}), encoding="utf-8")
            p_user, p_key, p_host, p_cfg = self._env_patches(cfg)
            with p_user, p_key, p_host, p_cfg:
                settings = manager.scamalytics_settings()
                self.assertEqual("envuser", settings["user"])
                self.assertEqual("envkey456", settings["key"])
                self.assertEqual("api99.scamalytics.com", settings["host"])
                self.assertEqual("env", settings["source"])

    def test_mask_secret(self) -> None:
        self.assertEqual("", manager.mask_secret(""))
        self.assertEqual("••••", manager.mask_secret("abcd"))
        self.assertEqual("••••efgh", manager.mask_secret("abcdefgh"))

    def test_quota_used_today(self) -> None:
        import time

        with tempfile.TemporaryDirectory() as tmp:
            quota = Path(tmp) / "purity_quota.json"
            with mock.patch.object(manager, "PURITY_QUOTA_FILE", quota):
                self.assertEqual(0, manager.scamalytics_quota_used_today())
                quota.write_text(
                    json.dumps({"date": time.strftime("%Y-%m-%d"), "scamalytics": 42}),
                    encoding="utf-8",
                )
                self.assertEqual(42, manager.scamalytics_quota_used_today())
                quota.write_text(
                    json.dumps({"date": "2000-01-01", "scamalytics": 42}),
                    encoding="utf-8",
                )
                self.assertEqual(0, manager.scamalytics_quota_used_today())

    def test_panel_html_has_scamalytics_form(self) -> None:
        self.assertIn('id="scamUser"', manager.INDEX_HTML)
        self.assertIn('id="scamKey"', manager.INDEX_HTML)
        self.assertIn('id="scamHost"', manager.INDEX_HTML)
        self.assertIn("/api/scamalytics_config", manager.INDEX_HTML)


class ProxyServerConcurrencyTests(unittest.TestCase):
    def test_socks5_rejects_client_without_no_auth_method(self) -> None:
        class Client:
            def __init__(self):
                self.incoming = bytearray(b"\x01\x02")
                self.sent = bytearray()
                self.closed = False

            def recv(self, size):
                chunk = self.incoming[:size]
                del self.incoming[:size]
                return bytes(chunk)

            def sendall(self, data):
                self.sent.extend(data)

            def close(self):
                self.closed = True

        client = Client()
        with mock.patch.object(proxy_server, "proxy_auth_enabled", return_value=False):
            proxy_server.socks5_client(client, b"\x05")

        self.assertEqual(b"\x05\xff", bytes(client.sent))
        self.assertTrue(client.closed)

    def test_each_proxy_worker_keeps_its_accepted_socket(self) -> None:
        class Client:
            def __init__(self, name):
                self.name = name

            def close(self):
                pass

        class FakeServer:
            def __init__(self):
                self.items = [(Client("first"), ("first", 1)), (Client("second"), ("second", 2))]

            def setsockopt(self, *args):
                pass

            def bind(self, *args):
                pass

            def listen(self, *args):
                pass

            def accept(self):
                if self.items:
                    return self.items.pop(0)
                raise KeyboardInterrupt()

        class DeferredThread:
            targets = []

            def __init__(self, target, daemon=True):
                self.target = target
                self.targets.append(target)

            def start(self):
                pass

        seen = []
        semaphore = mock.Mock()
        semaphore.acquire.return_value = True
        with (
            mock.patch.object(proxy_server.socket, "socket", return_value=FakeServer()),
            mock.patch.object(proxy_server.threading, "Thread", DeferredThread),
            mock.patch.object(
                proxy_server,
                "proxy_client",
                side_effect=lambda client, address: seen.append((client.name, address[0])),
            ),
            mock.patch.object(proxy_server, "proxy_connection_sem", semaphore),
        ):
            with self.assertRaises(KeyboardInterrupt):
                proxy_server.start_proxy_server("127.0.0.1", 7928)
            for target in DeferredThread.targets:
                target()

        self.assertEqual([("first", "first"), ("second", "second")], seen)


class ProbeBudgetTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        root = Path(self.temp_dir.name)
        self.data_dir_patch = mock.patch.object(manager, "DATA_DIR", root)
        self.data_dir_patch.start()

    def tearDown(self) -> None:
        self.data_dir_patch.stop()
        self.temp_dir.cleanup()

    def test_probe_concurrency_limit_defaults_to_three(self) -> None:
        self.assertEqual(3, manager.probe_concurrency_limit())

    def test_probe_concurrency_limit_uses_saved_setting_and_rejects_out_of_range(self) -> None:
        cfg = manager.load_ui_config()
        cfg["probe_concurrency"] = 5
        manager.write_json(manager.DATA_DIR / "ui_auth.json", cfg)
        self.assertEqual(5, manager.probe_concurrency_limit())
        cfg["probe_concurrency"] = 99
        manager.write_json(manager.DATA_DIR / "ui_auth.json", cfg)
        self.assertEqual(3, manager.probe_concurrency_limit())

    def test_probe_budget_caps_concurrent_probes(self) -> None:
        budget = manager.ProbeBudget()
        counter_lock = threading.Lock()
        state = {"current": 0, "peak": 0}

        def worker() -> None:
            with budget.acquire():
                with counter_lock:
                    state["current"] += 1
                    state["peak"] = max(state["peak"], state["current"])
                manager.time.sleep(0.05)
                with counter_lock:
                    state["current"] -= 1

        with mock.patch.object(manager, "probe_concurrency_limit", return_value=2):
            threads = [threading.Thread(target=worker) for _ in range(6)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=10)
        self.assertEqual(2, state["peak"])
        self.assertEqual(0, budget.in_use())

    def test_probe_budget_serves_priority_before_queued_probes(self) -> None:
        budget = manager.ProbeBudget()
        order: list[str] = []

        def background() -> None:
            with budget.acquire():
                order.append("background")

        def priority() -> None:
            with budget.acquire(priority=True):
                order.append("priority")

        with mock.patch.object(manager, "probe_concurrency_limit", return_value=1):
            with budget.acquire():
                bg_thread = threading.Thread(target=background)
                bg_thread.start()
                manager.time.sleep(0.3)
                prio_thread = threading.Thread(target=priority)
                prio_thread.start()
                manager.time.sleep(0.3)
            bg_thread.join(timeout=10)
            prio_thread.join(timeout=10)
        self.assertEqual(["priority", "background"], order)
        self.assertEqual(0, budget.in_use())


class PickerDefaultCountryTests(unittest.TestCase):
    def test_open_picker_defaults_to_locked_country(self) -> None:
        html = manager.HTML_PAGE if hasattr(manager, "HTML_PAGE") else Path(manager.__file__).read_text(encoding="utf-8")
        self.assertIn('modeValue(e) === "region" ? pol.country : e.country', html)
        self.assertIn('sel.value = cc;', html)

class SidebarNavEntryTests(unittest.TestCase):
    def test_sidebar_feedback_tutorial_and_update_entries(self) -> None:
        html = manager.INDEX_HTML
        self.assertIn('<a href="https://t.me/bajiewankeji" target="_blank" rel="noopener">💬 反馈信息</a>', html)
        self.assertIn('<a href="https://www.youtube.com/@bajiegekeji" target="_blank" rel="noopener">▶️ 视频教程</a>', html)
        self.assertIn('<button id="btnNavCheckUpdate">🔄 更新检查</button>', html)
        self.assertIn('<a href="https://bandwagonhost.com/aff.php?aff=86437" target="_blank" rel="noopener">🚀 高速 VPS</a>', html)
        # 更新检查复用同一函数，只查询不自动升级
        self.assertIn('$("btnCheckUpdate").addEventListener("click", ev => checkUpdate(ev.currentTarget));', html)
        self.assertIn('$("btnNavCheckUpdate").addEventListener("click", ev => checkUpdate(ev.currentTarget));', html)
        # 旧侧边栏底部三链接已删，GitHub 只保留页脚一处
        self.assertNotIn('class="links"', html)
        self.assertEqual(1, html.count("https://github.com/cncabc-sketch/jindouyun"))
        # 导航点击绑定只认 data-page，更新检查按钮不会误触发切页
        self.assertIn('#nav button[data-page]', html)


if __name__ == "__main__":
    unittest.main()


class ExitAuthCopyFieldsTests(unittest.TestCase):
    """回归：单口独立账密的复制字段必须用独立账密，未设口用共用（2026-12-18 用户实测）。"""

    def test_own_auth_copy_fields_use_own_credentials(self):
        ee = manager.exits_engine
        with mock.patch.object(ee, "exit_proxy_auth", return_value=("ownuser", "ownpass123")), \
             mock.patch.object(ee, "effective_proxy_auth", return_value=("ownuser", "ownpass123")), \
             mock.patch.object(manager, "PUBLIC_HOST", "example.com"):
            f = manager._exit_auth_fields(1, 7928)
        self.assertEqual(f["auth_mode"], "own")
        self.assertEqual(f["auth_user"], "ownuser")
        self.assertIn("ownuser:ownpass123@example.com:7928", f["import_b"])
        self.assertIn("example.com:7928:ownuser:ownpass123", f["import_a"])
        self.assertNotIn("shareduser", f["import_b"])

    def test_shared_auth_copy_fields_use_shared_credentials(self):
        ee = manager.exits_engine
        with mock.patch.object(ee, "exit_proxy_auth", return_value=None), \
             mock.patch.object(ee, "effective_proxy_auth", return_value=("shareduser", "sharedpass123")), \
             mock.patch.object(manager, "PUBLIC_HOST", ""):
            f = manager._exit_auth_fields(2, 7929)
        self.assertEqual(f["auth_mode"], "shared")
        self.assertEqual(f["import_b"], "shareduser:sharedpass123@:7929")
        self.assertEqual(f["import_a"], ":7929:shareduser:sharedpass123")
