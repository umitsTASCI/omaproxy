#!/usr/bin/env python3
"""Unit tests for the OmaProxy backend.

Run from the plugin directory:
    python3 -m unittest discover -s tests -v

The tests never touch the user's config, state, gsettings, Hyprland env or
sing-box process: every side effect goes through a temp directory or is
captured by a stub.
"""

import base64
import io
import importlib.machinery
import importlib.util
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "omaproxy"

_TMP = tempfile.TemporaryDirectory(prefix="omaproxy-test-")
os.environ["OMAPROXY_CONFIG_DIR"] = str(Path(_TMP.name) / "config")
os.environ["OMAPROXY_STATE_DIR"] = str(Path(_TMP.name) / "state")
os.environ["XDG_CONFIG_HOME"] = str(Path(_TMP.name) / "xdg-config")
os.environ["XDG_STATE_HOME"] = str(Path(_TMP.name) / "xdg-state")
os.environ.pop("OMAPROXY_SING_BOX", None)

_loader = importlib.machinery.SourceFileLoader("omaproxy_backend", str(SCRIPT))
_spec = importlib.util.spec_from_loader(_loader.name, _loader)
backend = importlib.util.module_from_spec(_spec)
_loader.exec_module(backend)


def b64(value):
    return base64.b64encode(value.encode("utf-8")).decode("ascii")


class ParseLinkTests(unittest.TestCase):
    def test_vless_reality(self):
        raw = backend.parse_link(
            "vless://11111111-2222-3333-4444-555555555555@example.com:443"
            "?security=reality&sni=example.com&pbk=PUBKEY&sid=abcd&fp=chrome"
            "&flow=xtls-rprx-vision&type=tcp#Reality%20Node"
        )
        profile = backend.normalize_profile(raw)
        self.assertEqual(profile["type"], "vless")
        self.assertEqual(profile["name"], "Reality Node")
        self.assertEqual(profile["flow"], "xtls-rprx-vision")
        self.assertTrue(profile["tls"]["enabled"])
        self.assertTrue(profile["tls"]["reality"]["enabled"])
        self.assertEqual(profile["tls"]["reality"]["public_key"], "PUBKEY")
        self.assertEqual(profile["tls"]["reality"]["short_id"], "abcd")

    def test_vless_ws_tls(self):
        raw = backend.parse_link(
            "vless://11111111-2222-3333-4444-555555555555@example.com:443"
            "?security=tls&sni=example.com&type=ws&path=%2Fws&host=cdn.example.com"
            "&alpn=h2,http/1.1#WS"
        )
        profile = backend.normalize_profile(raw)
        self.assertEqual(profile["transport"]["type"], "ws")
        self.assertEqual(profile["transport"]["path"], "/ws")
        self.assertEqual(profile["transport"]["host"], "cdn.example.com")
        self.assertEqual(profile["tls"]["alpn"], ["h2", "http/1.1"])

    def test_vmess_skip_cert_verify_and_sni(self):
        payload = b64(json.dumps({
            "v": "2",
            "ps": "Skip Cert Node",
            "add": "155.117.141.17",
            "port": "1270",
            "id": "11111111-2222-3333-4444-555555555555",
            "aid": "0",
            "scy": "auto",
            "net": "tcp",
            "tls": "tls",
            "sni": "xmfhlpy.com",
            "skip-cert-verify": True,
        }))
        profile = backend.normalize_profile(backend.parse_link("vmess://" + payload))
        self.assertEqual(profile["tls"]["server_name"], "xmfhlpy.com")
        self.assertTrue(profile["tls"]["insecure"])
        payload2 = b64(json.dumps({
            "v": "2", "ps": "Plain", "add": "example.org", "port": "443",
            "id": "11111111-2222-3333-4444-555555555555", "aid": "0",
            "net": "tcp", "tls": "tls", "sni": "example.org",
        }))
        plain = backend.normalize_profile(backend.parse_link("vmess://" + payload2))
        self.assertFalse(plain["tls"]["insecure"])

    def test_vmess_grpc(self):
        payload = b64(json.dumps({
            "v": "2",
            "ps": "VMess Node",
            "add": "example.org",
            "port": "443",
            "id": "11111111-2222-3333-4444-555555555555",
            "aid": "0",
            "scy": "auto",
            "net": "grpc",
            "path": "mygrpc",
            "tls": "tls",
            "sni": "example.org",
        }))
        profile = backend.normalize_profile(backend.parse_link("vmess://" + payload))
        self.assertEqual(profile["type"], "vmess")
        self.assertEqual(profile["transport"]["type"], "grpc")
        self.assertEqual(profile["transport"]["service_name"], "mygrpc")
        self.assertTrue(profile["tls"]["enabled"])
        self.assertEqual(profile["tls"]["server_name"], "example.org")

    def test_vless_skip_cert_verify_query(self):
        profile = backend.normalize_profile(backend.parse_link(
            "vless://11111111-2222-3333-4444-555555555555@example.com:443"
            "?security=tls&sni=example.com&skip-cert-verify=1&type=tcp#S"
        ))
        self.assertTrue(profile["tls"]["insecure"])

    def test_trojan_password_and_tls(self):
        profile = backend.normalize_profile(
            backend.parse_link("trojan://secretpass@example.com:443?sni=example.com#T")
        )
        self.assertEqual(profile["type"], "trojan")
        self.assertEqual(profile["password"], "secretpass")
        self.assertTrue(profile["tls"]["enabled"])

    def test_shadowsocks_base64(self):
        profile = backend.normalize_profile(
            backend.parse_link("ss://" + b64("aes-256-gcm:secret") + "@example.com:8388#SS")
        )
        self.assertEqual(profile["type"], "shadowsocks")
        self.assertEqual(profile["method"], "aes-256-gcm")
        self.assertEqual(profile["password"], "secret")
        self.assertFalse(profile["tls"]["enabled"])

    def test_shadowsocks_plain_userinfo(self):
        profile = backend.normalize_profile(
            backend.parse_link("ss://" + b64("aes-128-gcm:pass word") + "@example.com:8388")
        )
        self.assertEqual(profile["password"], "pass word")

    def test_shadowsocks_plugin_rejected(self):
        link = "ss://" + b64("aes-256-gcm:secret") + "@example.com:8388?plugin=obfs-local"
        with self.assertRaises(ValueError):
            backend.parse_link(link)

    def test_hysteria2(self):
        profile = backend.normalize_profile(
            backend.parse_link("hysteria2://secretpass@example.com:443?sni=example.com#HY2")
        )
        self.assertEqual(profile["type"], "hysteria2")
        self.assertEqual(profile["password"], "secretpass")
        self.assertTrue(profile["tls"]["enabled"])

    def test_rejects_unknown_and_multiline(self):
        for bad in ["http://example.com", "vless://x@example.com:443\nfoo", "", "vless://"]:
            with self.assertRaises(ValueError):
                backend.parse_link(bad)


class ValidationTests(unittest.TestCase):
    def base(self):
        return {
            "type": "vless",
            "server": "example.com",
            "server_port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "tls": {"enabled": True},
            "transport": {"type": "tcp"},
        }

    def test_valid_profile_fills_defaults(self):
        profile = backend.normalize_profile(self.base())
        self.assertEqual(profile["name"], "example.com:443")
        self.assertEqual(profile["tls"]["reality"]["enabled"], False)
        self.assertEqual(profile["transport"]["type"], "tcp")

    def test_control_chars_and_bad_port(self):
        data = self.base()
        data["name"] = "bad\nname"
        with self.assertRaises(ValueError):
            backend.normalize_profile(data)
        data = self.base()
        data["server_port"] = 70000
        with self.assertRaises(ValueError):
            backend.normalize_profile(data)
        data = self.base()
        data["server"] = "bad host"
        with self.assertRaises(ValueError):
            backend.normalize_profile(data)

    def test_flow_needs_tcp_and_tls(self):
        data = self.base()
        data["flow"] = "xtls-rprx-vision"
        data["transport"] = {"type": "ws", "path": "/ws"}
        with self.assertRaises(ValueError):
            backend.normalize_profile(data)
        data = self.base()
        data["flow"] = "xtls-rprx-vision"
        data["tls"] = {"enabled": False}
        with self.assertRaises(ValueError):
            backend.normalize_profile(data)

    def test_reality_requirements(self):
        data = self.base()
        data["tls"] = {"enabled": True, "server_name": "example.com", "reality": {"enabled": True, "public_key": ""}}
        with self.assertRaises(ValueError):
            backend.normalize_profile(data)
        data = self.base()
        data["tls"] = {"enabled": True, "server_name": "", "reality": {"enabled": True, "public_key": "PUBKEY"}}
        with self.assertRaises(ValueError):
            backend.normalize_profile(data)
        data = self.base()
        data["type"] = "shadowsocks"
        data["method"] = "aes-256-gcm"
        data["password"] = "x"
        data["tls"] = {"enabled": True, "server_name": "example.com", "reality": {"enabled": True, "public_key": "PUBKEY"}}
        with self.assertRaises(ValueError):
            backend.normalize_profile(data)

    def test_protocol_forced_tls(self):
        data = {"type": "trojan", "server": "example.com", "server_port": 443, "password": "pw", "tls": {"enabled": False}}
        self.assertTrue(backend.normalize_profile(data)["tls"]["enabled"])
        data = {"type": "shadowsocks", "server": "example.com", "server_port": 8388, "password": "pw", "method": "aes-256-gcm", "tls": {"enabled": True}}
        self.assertFalse(backend.normalize_profile(data)["tls"]["enabled"])
        data = {"type": "hysteria2", "server": "example.com", "server_port": 443, "password": "pw", "tls": {"enabled": False}}
        self.assertTrue(backend.normalize_profile(data)["tls"]["enabled"])


class SingBoxConfigTests(unittest.TestCase):
    def profile(self, **overrides):
        data = {
            "name": "Test",
            "type": "vless",
            "server": "example.com",
            "server_port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "flow": "xtls-rprx-vision",
            "tls": {
                "enabled": True,
                "server_name": "example.com",
                "alpn": ["h2", "http/1.1"],
                "fingerprint": "chrome",
                "reality": {"enabled": True, "public_key": "PUBKEY", "short_id": "abcd"},
            },
            "transport": {"type": "tcp", "path": "", "host": "", "service_name": ""},
        }
        data.update(overrides)
        return backend.normalize_profile(data)

    def test_proxy_mode_config(self):
        cfg = backend.build_singbox_config(self.profile(), "proxy", 2080)
        types = [inbound["type"] for inbound in cfg["inbounds"]]
        self.assertEqual(types, ["mixed"])
        self.assertEqual(cfg["inbounds"][0]["listen_port"], 2080)
        self.assertEqual(cfg["dns"]["final"], "dns-local")
        self.assertNotIn("detour", cfg["dns"]["servers"][0])
        self.assertEqual(cfg["route"]["final"], "proxy")
        self.assertNotIn("sniff", [rule.get("action") for rule in cfg["route"]["rules"]])
        outbound = cfg["outbounds"][0]
        self.assertEqual(outbound["tag"], "proxy")
        self.assertEqual(outbound["flow"], "xtls-rprx-vision")
        self.assertTrue(outbound["tls"]["reality"]["enabled"])
        self.assertEqual(outbound["tls"]["utls"], {"enabled": True, "fingerprint": "chrome"})

    def test_tun_mode_config(self):
        cfg = backend.build_singbox_config(self.profile(), "tun", 2081)
        inbounds = {inbound["tag"]: inbound for inbound in cfg["inbounds"]}
        self.assertIn("tun-in", inbounds)
        self.assertIn("mixed-in", inbounds)
        tun = inbounds["tun-in"]
        self.assertTrue(tun["auto_route"])
        self.assertTrue(tun["strict_route"])
        self.assertEqual(tun["stack"], "gvisor")
        self.assertEqual(tun["interface_name"], "omaproxy0")
        self.assertIn("10.0.0.0/8", tun["route_exclude_address"])
        self.assertEqual(cfg["dns"]["final"], "dns-proxy")
        dns_proxy = next(server for server in cfg["dns"]["servers"] if server["tag"] == "dns-proxy")
        self.assertEqual(dns_proxy["detour"], "proxy")
        actions = [rule.get("action") for rule in cfg["route"]["rules"]]
        self.assertIn("sniff", actions)
        self.assertIn("hijack-dns", actions)

    def test_chain_config(self):
        first = self.profile(name="First")
        second = self.profile(
            name="Second",
            type="shadowsocks",
            method="aes-256-gcm",
            password="pw",
            uuid="",
            flow="",
            tls={"enabled": False},
            transport={"type": "tcp"},
        )
        cfg = backend.build_singbox_config(first, "tun", 2080, second)
        self.assertEqual([item["tag"] for item in cfg["outbounds"]], ["proxy", "chain", "direct"])
        outbounds = {item["tag"]: item for item in cfg["outbounds"]}
        self.assertEqual(outbounds["proxy"]["server"], "example.com")
        self.assertNotIn("detour", outbounds["proxy"])
        self.assertEqual(outbounds["chain"]["server"], "example.com")
        self.assertEqual(outbounds["chain"]["method"], "aes-256-gcm")
        self.assertEqual(outbounds["chain"]["detour"], "proxy")
        self.assertEqual(cfg["route"]["final"], "chain")
        dns_proxy = next(server for server in cfg["dns"]["servers"] if server["tag"] == "dns-proxy")
        self.assertEqual(dns_proxy["detour"], "chain")

        proxy_cfg = backend.build_singbox_config(first, "proxy", 2080, second)
        self.assertEqual(proxy_cfg["route"]["final"], "chain")
        self.assertNotIn("sniff", [rule.get("action") for rule in proxy_cfg["route"]["rules"]])
        self.assertEqual([item["tag"] for item in proxy_cfg["outbounds"]], ["proxy", "chain", "direct"])

    def test_transports(self):
        ws = backend.build_singbox_config(self.profile(
            type="vless", flow="",
            tls={"enabled": True, "server_name": "example.com", "fingerprint": "firefox", "reality": {"enabled": False}},
            transport={"type": "ws", "path": "/ws", "host": "cdn.example.com"},
        ), "proxy", 2080)["outbounds"][0]["transport"]
        self.assertEqual(ws, {"type": "ws", "path": "/ws", "headers": {"Host": "cdn.example.com"}})

        grpc = backend.build_singbox_config(self.profile(
            type="vless", flow="",
            tls={"enabled": True, "server_name": "example.com", "reality": {"enabled": False}},
            transport={"type": "grpc", "service_name": "svc"},
        ), "proxy", 2080)["outbounds"][0]["transport"]
        self.assertEqual(grpc, {"type": "grpc", "service_name": "svc"})

        http = backend.build_singbox_config(self.profile(
            type="vless", flow="",
            tls={"enabled": True, "server_name": "example.com", "reality": {"enabled": False}},
            transport={"type": "http", "path": "/h", "host": "cdn.example.com"},
        ), "proxy", 2080)["outbounds"][0]["transport"]
        self.assertEqual(http, {"type": "http", "path": "/h", "host": ["cdn.example.com"]})

        upgrade = backend.build_singbox_config(self.profile(
            type="vless", flow="",
            tls={"enabled": True, "server_name": "example.com", "reality": {"enabled": False}},
            transport={"type": "httpupgrade", "path": "/u", "host": "cdn.example.com"},
        ), "proxy", 2080)["outbounds"][0]["transport"]
        self.assertEqual(upgrade, {"type": "httpupgrade", "path": "/u", "host": "cdn.example.com"})


class StateAndSystemTests(unittest.TestCase):
    def setUp(self):
        for path in (backend.CONFIG_FILE, backend.STATE_FILE, backend.SB_CONFIG, backend.LOG_FILE):
            try:
                path.unlink()
            except OSError:
                pass
        try:
            backend.ENV_FILE.unlink()
        except OSError:
            pass
        self.cleaned = []

    def tearDown(self):
        self.cleaned = []

    def profile(self, pid, name):
        profile = backend.normalize_profile({
            "type": "vless",
            "server": "example.com",
            "server_port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "tls": {"enabled": True},
        })
        profile["id"] = pid
        profile["name"] = name
        return profile

    def save_profiles(self, profiles, settings=None):
        cfg = backend.default_config()
        cfg["profiles"] = profiles
        if settings:
            cfg["settings"].update(settings)
        backend.save_config(cfg)

    def test_config_roundtrip_and_active_validation(self):
        cfg = backend.default_config()
        profile = backend.normalize_profile({
            "type": "vless", "server": "example.com", "server_port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555", "tls": {"enabled": True},
        })
        profile["id"] = "p-one"
        cfg["profiles"].append(profile)
        cfg["settings"]["active_profile"] = "p-one"
        cfg["settings"]["mode"] = "proxy"
        cfg["settings"]["port"] = 2085
        backend.save_config(cfg)
        loaded = backend.load_config()
        self.assertEqual(len(loaded["profiles"]), 1)
        self.assertEqual(loaded["profiles"][0]["id"], "p-one")
        self.assertEqual(loaded["settings"]["active_profile"], "p-one")
        self.assertEqual(loaded["settings"]["port"], 2085)
        self.assertEqual(stat.S_IMODE(os.stat(backend.CONFIG_FILE).st_mode), 0o600)

    def test_config_chain_sanitization(self):
        p1 = self.profile("p-one", "One")
        p2 = self.profile("p-two", "Two")
        cfg = backend.default_config()
        cfg["profiles"] = [p1, p2]
        cfg["settings"].update({"active_profile": "p-one", "chain_profile": "p-two"})
        backend.save_config(cfg)
        loaded = backend.load_config()
        self.assertEqual(loaded["settings"]["chain_profile"], "p-two")

        cfg["settings"]["chain_profile"] = "p-one"
        backend.save_config(cfg)
        self.assertEqual(backend.load_config()["settings"]["chain_profile"], "")

        cfg["settings"]["chain_profile"] = "p-missing"
        backend.save_config(cfg)
        self.assertEqual(backend.load_config()["settings"]["chain_profile"], "")

        cfg["settings"].update({"active_profile": "", "chain_profile": "p-two"})
        backend.save_config(cfg)
        self.assertEqual(backend.load_config()["settings"]["chain_profile"], "")

    def test_settings_chain_validation(self):
        p1 = self.profile("p-one", "One")
        p2 = self.profile("p-two", "Two")
        self.save_profiles([p1, p2], {"active_profile": "p-one"})

        res = backend.cmd_settings(json.dumps({"chain_profile": "p-two"}))
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["config"]["settings"]["chain_profile"], "p-two")
        self.assertEqual(res["runtime"]["chain_profile_id"], "")

        res = backend.cmd_settings(json.dumps({"chain_profile": "p-one"}))
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "invalid_input")

        res = backend.cmd_settings(json.dumps({"chain_profile": "p-missing"}))
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "chain_missing")

        # Selecting the exit as a standalone server clears the chain.
        res = backend.cmd_settings(json.dumps({"profile_id": "p-two"}))
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["config"]["settings"]["active_profile"], "p-two")
        self.assertEqual(res["config"]["settings"]["chain_profile"], "")

        # Swapping both hops in one call works.
        self.save_profiles([p1, p2], {"active_profile": "p-one", "chain_profile": "p-two"})
        res = backend.cmd_settings(json.dumps({"profile_id": "p-two", "chain_profile": "p-one"}))
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["config"]["settings"]["active_profile"], "p-two")
        self.assertEqual(res["config"]["settings"]["chain_profile"], "p-one")

        res = backend.cmd_settings(json.dumps({"chain_profile": ""}))
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["config"]["settings"]["chain_profile"], "")

    def test_delete_profile_chain_cleanup(self):
        p1 = self.profile("p-one", "One")
        p2 = self.profile("p-two", "Two")
        self.save_profiles([p1, p2], {"active_profile": "p-one", "chain_profile": "p-two"})
        res = backend.cmd_delete_profile("p-two")
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["config"]["settings"]["active_profile"], "p-one")
        self.assertEqual(res["config"]["settings"]["chain_profile"], "")

        # Deleting the first hop promotes the exit to a standalone server.
        self.save_profiles([p1, p2], {"active_profile": "p-one", "chain_profile": "p-two"})
        res = backend.cmd_delete_profile("p-one")
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["config"]["settings"]["active_profile"], "p-two")
        self.assertEqual(res["config"]["settings"]["chain_profile"], "")

    def test_up_rejects_invalid_chain(self):
        p1 = self.profile("p-one", "One")
        p2 = self.profile("p-two", "Two")
        self.save_profiles([p1, p2], {"active_profile": "p-one"})
        res = backend.cmd_up(json.dumps({"chain_profile": "p-one"}))
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "invalid_input")
        res = backend.cmd_up(json.dumps({"chain_profile": "p-missing"}))
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "chain_missing")

    def test_up_starts_chain_and_reuses_same_state(self):
        p1 = self.profile("p-one", "One")
        p2 = self.profile("p-two", "Two")
        self.save_profiles([p1, p2], {"active_profile": "p-one", "mode": "proxy", "port": 2099})
        calls = []

        class FakeProc:
            pid = 4242

            def poll(self):
                return None

        def fake_run(args, timeout=8, env=None):
            calls.append(list(args))
            return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()

        originals = (
            backend.engine_info,
            backend.run_cmd,
            backend.subprocess.Popen,
            backend.apply_system_proxy,
            backend.cleanup_system_proxy,
            backend.stop_process,
            backend.pid_matches,
            backend.probe_tunnel,
        )
        backend.engine_info = lambda: {"installed": True, "path": "/usr/bin/sing-box", "version": "", "tun_capable": False}
        backend.run_cmd = fake_run
        backend.subprocess.Popen = lambda *args, **kwargs: FakeProc()
        backend.apply_system_proxy = lambda port: True
        backend.cleanup_system_proxy = lambda: None
        backend.stop_process = lambda state=None: None
        backend.pid_matches = lambda pid: pid == 4242
        backend.probe_tunnel = lambda port, timeout=9.0: (True, "")
        try:
            res = backend.cmd_up(json.dumps({"chain_profile": "p-two"}))
            self.assertTrue(res["ok"], res)
            self.assertTrue(res["runtime"]["running"])
            self.assertEqual(res["runtime"]["profile_id"], "p-one")
            self.assertEqual(res["runtime"]["chain_profile_id"], "p-two")

            sb = json.loads(backend.SB_CONFIG.read_text(encoding="utf-8"))
            self.assertEqual([item["tag"] for item in sb["outbounds"]], ["proxy", "chain", "direct"])
            self.assertEqual(sb["outbounds"][1]["detour"], "proxy")
            self.assertEqual(sb["route"]["final"], "chain")
            checks = [call for call in calls if "check" in call]
            self.assertEqual(len(checks), 1)

            res2 = backend.cmd_up(json.dumps({"chain_profile": "p-two"}))
            self.assertTrue(res2["ok"], res2)
            self.assertEqual(res2["runtime"]["chain_profile_id"], "p-two")
            self.assertEqual(res2["runtime"]["pid"], 4242)
            self.assertEqual(len([call for call in calls if "check" in call]), 1)
            state_after_same = json.loads(backend.STATE_FILE.read_text(encoding="utf-8"))
            self.assertTrue(state_after_same["running"])
            self.assertEqual(state_after_same["chain_profile_id"], "p-two")

            # Clearing the chain must restart the engine without the second hop.
            res3 = backend.cmd_up(json.dumps({"chain_profile": ""}))
            self.assertTrue(res3["ok"], res3)
            self.assertEqual(res3["runtime"]["chain_profile_id"], "")
            self.assertEqual(len([call for call in calls if "check" in call]), 2)
            sb2 = json.loads(backend.SB_CONFIG.read_text(encoding="utf-8"))
            self.assertEqual([item["tag"] for item in sb2["outbounds"]], ["proxy", "direct"])
            self.assertEqual(sb2["route"]["final"], "proxy")
        finally:
            (
                backend.engine_info,
                backend.run_cmd,
                backend.subprocess.Popen,
                backend.apply_system_proxy,
                backend.cleanup_system_proxy,
                backend.stop_process,
                backend.pid_matches,
                backend.probe_tunnel,
            ) = originals

    def test_rotate_ip_cycles_profiles_and_chains(self):
        p1 = self.profile("p-one", "One")
        p2 = self.profile("p-two", "Two")
        p3 = self.profile("p-three", "Three")
        p1["server"] = "one.example.org"
        p2["server"] = "two.example.org"
        p3["server"] = "three.example.org"
        self.save_profiles([p1, p2, p3], {"active_profile": "p-one", "mode": "proxy", "port": 2099})
        state = backend.default_state()
        state.update({"running": True, "pid": 4999, "mode": "proxy", "port": 2099, "profile_id": "p-one"})
        backend.write_state(state)
        calls = []
        pids = {"next": 5000}

        class FakeProc:
            def __init__(self):
                pids["next"] += 1
                self.pid = pids["next"]

            def poll(self):
                return None

        def fake_run(args, timeout=8, env=None):
            calls.append(list(args))
            return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()

        def fake_fetch(port, timeout=8.0):
            settings = backend.load_config()["settings"]
            key = settings["chain_profile"] or settings["active_profile"]
            ip = {"p-one": "10.0.0.1", "p-two": "10.0.0.2", "p-three": "10.0.0.3"}.get(key, "")
            return ({"ip": ip, "country": "", "country_code": "", "city": "", "isp": "", "latency_ms": 1}, "")

        originals = (
            backend.engine_info,
            backend.run_cmd,
            backend.subprocess.Popen,
            backend.apply_system_proxy,
            backend.cleanup_system_proxy,
            backend.stop_process,
            backend.pid_matches,
            backend.probe_tunnel,
            backend.fetch_exit_info,
        )
        backend.engine_info = lambda: {"installed": True, "path": "/usr/bin/sing-box", "version": "", "tun_capable": False}
        backend.run_cmd = fake_run
        backend.subprocess.Popen = lambda *args, **kwargs: FakeProc()
        backend.apply_system_proxy = lambda port: True
        backend.cleanup_system_proxy = lambda: None
        backend.stop_process = lambda state=None: None
        backend.pid_matches = lambda pid: True
        backend.probe_tunnel = lambda port, timeout=9.0: (True, "")
        backend.fetch_exit_info = fake_fetch
        try:
            seen = []
            for expect, old_ip, new_ip in (
                ("p-two", "10.0.0.1", "10.0.0.2"),
                ("p-three", "10.0.0.2", "10.0.0.3"),
                ("p-one", "10.0.0.3", "10.0.0.1"),
            ):
                res = backend.cmd_rotate()
                self.assertTrue(res["ok"], res)
                self.assertEqual(res["config"]["settings"]["active_profile"], expect)
                self.assertEqual(res["runtime"]["profile_id"], expect)
                self.assertEqual(res["runtime"]["mode"], "proxy")
                self.assertEqual(res["runtime"]["port"], 2099)
                self.assertTrue(res["runtime"]["running"])
                self.assertTrue(res["ip_changed"])
                self.assertEqual(res["rotated_old_ip"], old_ip)
                self.assertEqual(res["rotated_new_ip"], new_ip)
                seen.append(res["runtime"]["pid"])
            self.assertEqual(len(set(seen)), 3)
            self.assertEqual(len([call for call in calls if "check" in call]), 3)

            # One server has no alternative: restart the same route and report
            # that the address did not change.
            self.save_profiles([p1], {"active_profile": "p-one", "mode": "proxy", "port": 2099})
            before = json.loads(backend.STATE_FILE.read_text(encoding="utf-8"))["pid"]
            res = backend.cmd_rotate()
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["runtime"]["profile_id"], "p-one")
            self.assertNotEqual(res["runtime"]["pid"], before)
            self.assertFalse(res["ip_changed"])
            self.assertTrue(res["ip_unchanged"])

            # Chain active: keep the first hop and rotate the exit only.
            self.save_profiles([p1, p2, p3], {"active_profile": "p-one", "chain_profile": "p-two", "mode": "proxy", "port": 2099})
            res = backend.cmd_rotate()
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["runtime"]["profile_id"], "p-one")
            self.assertEqual(res["runtime"]["chain_profile_id"], "p-three")
            self.assertTrue(res["ip_changed"])
            res = backend.cmd_rotate()
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["runtime"]["profile_id"], "p-one")
            self.assertEqual(res["runtime"]["chain_profile_id"], "p-two")

            # No profiles at all: clean error.
            self.save_profiles([], {})
            res = backend.cmd_rotate()
            self.assertFalse(res["ok"])
            self.assertEqual(res["error"], "profile_missing")
        finally:
            (
                backend.engine_info,
                backend.run_cmd,
                backend.subprocess.Popen,
                backend.apply_system_proxy,
                backend.cleanup_system_proxy,
                backend.stop_process,
                backend.pid_matches,
                backend.probe_tunnel,
                backend.fetch_exit_info,
            ) = originals

    def test_rotate_skips_duplicate_endpoints(self):
        p1 = self.profile("p-one", "One")
        p2 = self.profile("p-two", "Two")
        p3 = self.profile("p-three", "Three")
        p1["server"] = "one.example.org"
        p2["server"] = "one.example.org"  # duplicate endpoint (e.g. other SNI)
        p3["server"] = "three.example.org"
        self.save_profiles([p1, p2, p3], {"active_profile": "p-one", "mode": "proxy", "port": 2099})
        state = backend.default_state()
        state.update({"running": True, "pid": 5199, "mode": "proxy", "port": 2099, "profile_id": "p-one"})
        backend.write_state(state)
        starts = []
        pids = {"next": 5200}

        class FakeProc:
            def __init__(self):
                pids["next"] += 1
                self.pid = pids["next"]

            def poll(self):
                return None

        def fake_popen(*args, **kwargs):
            starts.append(backend.load_config()["settings"]["active_profile"])
            return FakeProc()

        originals = (
            backend.engine_info, backend.run_cmd, backend.subprocess.Popen,
            backend.apply_system_proxy, backend.cleanup_system_proxy,
            backend.stop_process, backend.pid_matches, backend.probe_tunnel,
            backend.fetch_exit_info,
        )
        backend.engine_info = lambda: {"installed": True, "path": "/usr/bin/sing-box", "version": "", "tun_capable": False}
        backend.run_cmd = lambda args, timeout=8, env=None: type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()
        backend.subprocess.Popen = fake_popen
        backend.apply_system_proxy = lambda port: True
        backend.cleanup_system_proxy = lambda: None
        backend.stop_process = lambda state=None: None
        backend.pid_matches = lambda pid: True
        backend.probe_tunnel = lambda port, timeout=9.0: (True, "")
        backend.fetch_exit_info = lambda port, timeout=8.0: (
            {"ip": "1.2.3.4", "country": "", "country_code": "", "city": "", "isp": "", "latency_ms": 1}, "")
        try:
            # Candidate p3 gives the same exit IP, so OmaProxy restores p1 and
            # reports the IP as unchanged; duplicate p2 is never tried.
            res = backend.cmd_rotate()
            self.assertTrue(res["ok"], res)
            self.assertFalse(res["ip_changed"])
            self.assertTrue(res["ip_unchanged"])
            self.assertEqual(res["runtime"]["profile_id"], "p-one")
            self.assertTrue(res["runtime"]["running"])
            self.assertEqual(starts, ["p-three", "p-one"])

            # Only duplicate profiles: restart the same route once and report
            # unchanged instead of pretending the IP changed.
            self.save_profiles([p1, p2], {"active_profile": "p-one", "mode": "proxy", "port": 2099})
            starts.clear()
            res = backend.cmd_rotate()
            self.assertTrue(res["ok"], res)
            self.assertTrue(res["ip_unchanged"])
            self.assertEqual(res["runtime"]["profile_id"], "p-one")
            self.assertEqual(starts, ["p-one"])
        finally:
            (
                backend.engine_info, backend.run_cmd, backend.subprocess.Popen,
                backend.apply_system_proxy, backend.cleanup_system_proxy,
                backend.stop_process, backend.pid_matches, backend.probe_tunnel,
                backend.fetch_exit_info,
            ) = originals

    def test_rotate_skips_failed_or_same_ip_candidates_and_restores_on_total_failure(self):
        p1 = self.profile("p-one", "One")
        p2 = self.profile("p-two", "Two")
        p3 = self.profile("p-three", "Three")
        p1["server"] = "one.example.org"
        p2["server"] = "two.example.org"
        p3["server"] = "three.example.org"
        self.save_profiles([p1, p2, p3], {"active_profile": "p-one", "mode": "proxy", "port": 2099})
        state = backend.default_state()
        state.update({"running": True, "pid": 5399, "mode": "proxy", "port": 2099, "profile_id": "p-one"})
        backend.write_state(state)
        pids = {"next": 5400}
        failing = {"p-two"}

        class FakeProc:
            def __init__(self):
                pids["next"] += 1
                self.pid = pids["next"]

            def poll(self):
                return None

        def fake_probe(port, timeout=9.0):
            active = backend.load_config()["settings"]["active_profile"]
            if active in failing:
                return False, "HTTP/1.1 502 Bad Gateway"
            return True, ""

        def fake_fetch(port, timeout=8.0):
            active = backend.load_config()["settings"]["active_profile"]
            ip = {"p-one": "1.1.1.1", "p-two": "1.1.1.1", "p-three": "2.2.2.2"}.get(active, "")
            return ({"ip": ip, "country": "", "country_code": "", "city": "", "isp": "", "latency_ms": 1}, "")

        originals = (
            backend.engine_info, backend.run_cmd, backend.subprocess.Popen,
            backend.apply_system_proxy, backend.cleanup_system_proxy,
            backend.stop_process, backend.pid_matches, backend.probe_tunnel,
            backend.fetch_exit_info,
        )
        backend.engine_info = lambda: {"installed": True, "path": "/usr/bin/sing-box", "version": "", "tun_capable": False}
        backend.run_cmd = lambda args, timeout=8, env=None: type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()
        backend.subprocess.Popen = lambda *args, **kwargs: FakeProc()
        backend.apply_system_proxy = lambda port: True
        backend.cleanup_system_proxy = lambda: None
        backend.stop_process = lambda state=None: None
        backend.pid_matches = lambda pid: True
        backend.probe_tunnel = fake_probe
        backend.fetch_exit_info = fake_fetch
        try:
            res = backend.cmd_rotate()
            self.assertTrue(res["ok"], res)
            self.assertTrue(res["ip_changed"])
            self.assertEqual(res["runtime"]["profile_id"], "p-three")
            self.assertEqual(res["rotated_old_ip"], "1.1.1.1")
            self.assertEqual(res["rotated_new_ip"], "2.2.2.2")

            # When every alternative fails, restore the original connection
            # and report that the IP could not be changed.
            self.save_profiles([p1, p2, p3], {"active_profile": "p-one", "mode": "proxy", "port": 2099})
            state = backend.default_state()
            state.update({"running": True, "pid": 5450, "mode": "proxy", "port": 2099, "profile_id": "p-one"})
            backend.write_state(state)
            failing.update({"p-two", "p-three"})
            res = backend.cmd_rotate()
            self.assertTrue(res["ok"], res)
            self.assertTrue(res["rotate_failed"])
            self.assertFalse(res["ip_changed"])
            self.assertEqual(res["runtime"]["profile_id"], "p-one")
            self.assertTrue(res["runtime"]["running"])
        finally:
            (
                backend.engine_info, backend.run_cmd, backend.subprocess.Popen,
                backend.apply_system_proxy, backend.cleanup_system_proxy,
                backend.stop_process, backend.pid_matches, backend.probe_tunnel,
                backend.fetch_exit_info,
            ) = originals

    def test_quick_proxy_link_connects_proxy_and_dedupes(self):
        calls = []
        pids = {"next": 6000}

        class FakeProc:
            def __init__(self):
                pids["next"] += 1
                self.pid = pids["next"]

            def poll(self):
                return None

        def fake_run(args, timeout=8, env=None):
            calls.append(list(args))
            return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()

        originals = (
            backend.engine_info, backend.run_cmd, backend.subprocess.Popen,
            backend.apply_system_proxy, backend.cleanup_system_proxy,
            backend.stop_process, backend.pid_matches, backend.probe_tunnel,
        )
        backend.engine_info = lambda: {"installed": True, "path": "/usr/bin/sing-box", "version": "", "tun_capable": False}
        backend.run_cmd = fake_run
        backend.subprocess.Popen = lambda *args, **kwargs: FakeProc()
        backend.apply_system_proxy = lambda port: True
        backend.cleanup_system_proxy = lambda: None
        backend.stop_process = lambda state=None: None
        backend.pid_matches = lambda pid: pid > 6000
        backend.probe_tunnel = lambda port, timeout=9.0: (True, "")
        try:
            link = (
                "vless://11111111-2222-3333-4444-555555555555@192.168.49.1:8282"
                "?security=none&type=tcp#NetShare"
            )
            res = backend.cmd_quick_proxy(link)
            self.assertTrue(res["ok"], res)
            self.assertEqual(len(res["config"]["profiles"]), 1)
            profile_id = res["added_id"]
            self.assertEqual(res["config"]["settings"]["active_profile"], profile_id)
            self.assertEqual(res["config"]["settings"]["mode"], "proxy")
            self.assertEqual(res["config"]["settings"]["chain_profile"], "")
            self.assertTrue(res["runtime"]["running"])
            self.assertEqual(res["runtime"]["profile_id"], profile_id)
            self.assertEqual(res["runtime"]["mode"], "proxy")
            sb = json.loads(backend.SB_CONFIG.read_text(encoding="utf-8"))
            self.assertEqual(sb["outbounds"][0]["server"], "192.168.49.1")
            self.assertEqual(sb["outbounds"][0]["server_port"], 8282)

            # Pasting the same link again reuses the profile and stays single-hop.
            p_other = self.profile("p-other", "Other")
            cfg = backend.load_config()
            cfg["profiles"].append(p_other)
            cfg["settings"]["chain_profile"] = "p-other"
            backend.save_config(cfg)
            res2 = backend.cmd_quick_proxy(link)
            self.assertTrue(res2["ok"], res2)
            self.assertEqual(len(res2["config"]["profiles"]), 2)
            self.assertEqual(res2["added_id"], profile_id)
            self.assertEqual(res2["config"]["settings"]["active_profile"], profile_id)
            self.assertEqual(res2["config"]["settings"]["chain_profile"], "")

            res_bad = backend.cmd_quick_proxy("not a link")
            self.assertFalse(res_bad["ok"])
            self.assertEqual(res_bad["error"], "invalid_link")
        finally:
            (
                backend.engine_info, backend.run_cmd, backend.subprocess.Popen,
                backend.apply_system_proxy, backend.cleanup_system_proxy,
                backend.stop_process, backend.pid_matches, backend.probe_tunnel,
            ) = originals

    def test_chain_link_adds_second_hop_and_connects(self):
        p1 = self.profile("p-one", "One")
        self.save_profiles([p1], {"active_profile": "p-one", "mode": "proxy", "port": 2099})
        pids = {"next": 7000}

        class FakeProc:
            def __init__(self):
                pids["next"] += 1
                self.pid = pids["next"]

            def poll(self):
                return None

        originals = (
            backend.engine_info, backend.run_cmd, backend.subprocess.Popen,
            backend.apply_system_proxy, backend.cleanup_system_proxy,
            backend.stop_process, backend.pid_matches, backend.probe_tunnel,
        )
        backend.engine_info = lambda: {"installed": True, "path": "/usr/bin/sing-box", "version": "", "tun_capable": False}
        backend.run_cmd = lambda args, timeout=8, env=None: type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()
        backend.subprocess.Popen = lambda *args, **kwargs: FakeProc()
        backend.apply_system_proxy = lambda port: True
        backend.cleanup_system_proxy = lambda: None
        backend.stop_process = lambda state=None: None
        backend.pid_matches = lambda pid: pid > 7000
        backend.probe_tunnel = lambda port, timeout=9.0: (True, "")
        try:
            link2 = (
                "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@192.168.49.1:8283"
                "?security=none&type=tcp#Second"
            )
            res = backend.cmd_chain_link(link2)
            self.assertTrue(res["ok"], res)
            self.assertEqual(len(res["config"]["profiles"]), 2)
            self.assertEqual(res["config"]["settings"]["active_profile"], "p-one")
            chain_id = res["added_id"]
            self.assertNotEqual(chain_id, "p-one")
            self.assertEqual(res["config"]["settings"]["chain_profile"], chain_id)
            self.assertTrue(res["runtime"]["running"])
            self.assertEqual(res["runtime"]["profile_id"], "p-one")
            self.assertEqual(res["runtime"]["chain_profile_id"], chain_id)

            # A third link replaces the exit hop and reconnects.
            link3 = (
                "vless://12121212-3434-5656-7878-909090909090@192.168.49.1:8284"
                "?security=none&type=tcp#Third"
            )
            first_pid = res["runtime"]["pid"]
            res3 = backend.cmd_chain_link(link3)
            self.assertTrue(res3["ok"], res3)
            self.assertEqual(len(res3["config"]["profiles"]), 3)
            self.assertEqual(res3["config"]["settings"]["active_profile"], "p-one")
            self.assertEqual(res3["config"]["settings"]["chain_profile"], res3["added_id"])
            self.assertNotEqual(res3["runtime"]["pid"], first_pid)
            self.assertEqual(res3["runtime"]["chain_profile_id"], res3["added_id"])

            # No other profile means there is nothing to chain on top of.
            self.save_profiles([p1], {"active_profile": "p-one"})
            same_as_p1 = (
                "vless://11111111-2222-3333-4444-555555555555@example.com:443"
                "?security=tls&type=tcp#One"
            )
            res_single = backend.cmd_chain_link(same_as_p1)
            self.assertFalse(res_single["ok"])
            self.assertEqual(res_single["error"], "invalid_input")
        finally:
            (
                backend.engine_info, backend.run_cmd, backend.subprocess.Popen,
                backend.apply_system_proxy, backend.cleanup_system_proxy,
                backend.stop_process, backend.pid_matches, backend.probe_tunnel,
            ) = originals

    def test_up_probe_failure_marks_tls_error_and_stops_engine(self):
        p1 = self.profile("p-one", "One")
        self.save_profiles([p1], {"active_profile": "p-one", "mode": "proxy", "port": 2099})
        stopped = []

        class FakeProc:
            pid = 8080

            def poll(self):
                return None

        originals = (
            backend.engine_info, backend.run_cmd, backend.subprocess.Popen,
            backend.apply_system_proxy, backend.cleanup_system_proxy,
            backend.stop_process, backend.pid_matches, backend.probe_tunnel,
        )

        popen_state = {"calls": 0}

        def fake_popen(*args, **kwargs):
            popen_state["calls"] += 1
            out = kwargs.get("stdout")
            if out is not None and popen_state["calls"] == 1:
                out.write(b"ERROR tls: failed to verify certificate: x509: certificate is valid for xmfhlpy.com, not m.youtube.com\n")
                out.flush()
            return FakeProc()

        def fake_stop(state=None):
            stopped.append(dict(state or {}))

        backend.engine_info = lambda: {"installed": True, "path": "/usr/bin/sing-box", "version": "", "tun_capable": False}
        backend.run_cmd = lambda args, timeout=8, env=None: type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()
        backend.subprocess.Popen = fake_popen
        backend.apply_system_proxy = lambda port: True
        backend.cleanup_system_proxy = lambda: None
        backend.stop_process = fake_stop
        backend.pid_matches = lambda pid: False
        backend.probe_tunnel = lambda port, timeout=9.0: (False, "HTTP/1.1 502 Bad Gateway")
        try:
            res = backend.cmd_up("{}")
            self.assertTrue(res["ok"], res)
            self.assertFalse(res["runtime"]["running"])
            self.assertEqual(res["runtime"]["error"], "tls_failed")
            self.assertIn("xmfhlpy.com", res["runtime"]["error_detail"])
            self.assertIn({"pid": 8080}, stopped)
            self.assertFalse(backend.SB_CONFIG.exists())

            # A plain failed probe without a TLS error is reported as no_internet.
            backend.probe_tunnel = lambda port, timeout=9.0: (False, "connection refused")
            res2 = backend.cmd_up("{}")
            self.assertTrue(res2["ok"], res2)
            self.assertFalse(res2["runtime"]["running"])
            self.assertEqual(res2["runtime"]["error"], "no_internet")
        finally:
            (
                backend.engine_info, backend.run_cmd, backend.subprocess.Popen,
                backend.apply_system_proxy, backend.cleanup_system_proxy,
                backend.stop_process, backend.pid_matches, backend.probe_tunnel,
            ) = originals

    def test_auto_insecure_profile_is_narrow(self):
        custom = backend.normalize_profile({
            "type": "vless",
            "server": "155.117.141.17",
            "server_port": 1270,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "tls": {"enabled": True, "server_name": "m.youtube.com"},
        })
        mismatch = (
            "ERROR tls: failed to verify certificate: x509: certificate is valid "
            "for xmfhlpy.com, www.xmfhlpy.com, not m.youtube.com"
        )
        self.assertIs(backend.auto_insecure_profile([custom], mismatch), custom)
        self.assertEqual(backend.cert_mismatch_target(mismatch), "m.youtube.com")
        self.assertIsNone(backend.auto_insecure_profile(
            [custom], "x509: certificate is valid for xmfhlpy.com, not other.example"))
        self.assertIsNone(backend.auto_insecure_profile(
            [custom], "x509: certificate signed by unknown authority"))
        self.assertIsNone(backend.auto_insecure_profile(
            [custom], "x509: certificate has expired or is not yet valid"))
        default_sni = backend.normalize_profile({
            "type": "vless",
            "server": "example.com",
            "server_port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "tls": {"enabled": True},
        })
        self.assertIsNone(backend.auto_insecure_profile(
            [default_sni], "x509: certificate is valid for other.com, not example.com"))
        already = json.loads(json.dumps(custom))
        already["tls"]["insecure"] = True
        self.assertIsNone(backend.auto_insecure_profile([already], mismatch))

    def test_up_retries_with_insecure_for_custom_disguise_sni(self):
        profile = backend.normalize_profile({
            "type": "vless",
            "server": "155.117.141.17",
            "server_port": 1270,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "tls": {"enabled": True, "server_name": "m.youtube.com"},
        })
        profile["id"] = "p-sni"
        profile["name"] = "SNI"
        self.save_profiles([profile], {"active_profile": "p-sni", "mode": "proxy", "port": 2099})
        originals = (
            backend.engine_info, backend.run_cmd, backend.subprocess.Popen,
            backend.apply_system_proxy, backend.cleanup_system_proxy,
            backend.stop_process, backend.pid_matches, backend.probe_tunnel,
        )
        starts = []
        probes = {"count": 0}

        class FakeProc:
            pid = 8081

            def poll(self):
                return None

        def fake_popen(*args, **kwargs):
            starts.append(1)
            out = kwargs.get("stdout")
            if out is not None and len(starts) == 1:
                out.write(
                    b"ERROR tls: failed to verify certificate: x509: certificate is valid "
                    b"for xmfhlpy.com, www.xmfhlpy.com, not m.youtube.com\n"
                )
                out.flush()
            return FakeProc()

        def fake_probe(port, timeout=14.0):
            probes["count"] += 1
            if probes["count"] == 1:
                return False, "HTTP/1.1 502 Bad Gateway"
            return True, ""

        backend.engine_info = lambda: {"installed": True, "path": "/usr/bin/sing-box", "version": "", "tun_capable": False}
        backend.run_cmd = lambda args, timeout=8, env=None: type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()
        backend.subprocess.Popen = fake_popen
        backend.apply_system_proxy = lambda port: True
        backend.cleanup_system_proxy = lambda: None
        backend.stop_process = lambda state=None: None
        backend.pid_matches = lambda pid: pid == 8081
        backend.probe_tunnel = fake_probe
        try:
            res = backend.cmd_up("{}")
            self.assertTrue(res["ok"], res)
            self.assertTrue(res["runtime"]["running"])
            self.assertEqual(res["runtime"]["pid"], 8081)
            self.assertEqual(len(starts), 2)
            self.assertEqual(probes["count"], 2)
            saved = backend.load_config()
            saved_profile = next(item for item in saved["profiles"] if item["id"] == "p-sni")
            self.assertTrue(saved_profile["tls"]["insecure"])
            sb_cfg = json.loads(backend.SB_CONFIG.read_text())
            self.assertTrue(sb_cfg["outbounds"][0]["tls"]["insecure"])
        finally:
            (
                backend.engine_info, backend.run_cmd, backend.subprocess.Popen,
                backend.apply_system_proxy, backend.cleanup_system_proxy,
                backend.stop_process, backend.pid_matches, backend.probe_tunnel,
            ) = originals

    def test_up_reports_port_in_use(self):
        p1 = self.profile("p-one", "One")
        self.save_profiles([p1], {"active_profile": "p-one", "mode": "proxy", "port": 2080})
        originals = (
            backend.engine_info, backend.run_cmd, backend.subprocess.Popen,
            backend.apply_system_proxy, backend.cleanup_system_proxy,
            backend.stop_process, backend.pid_matches, backend.probe_tunnel,
        )

        class DeadProc:
            pid = 8082

            def poll(self):
                return 1

        def fake_popen(*args, **kwargs):
            out = kwargs.get("stdout")
            if out is not None:
                out.write(
                    b"FATAL start service: start inbound/mixed[mixed-in]: listen tcp "
                    b"127.0.0.1:2080: bind: address already in use\n"
                )
                out.flush()
            return DeadProc()

        backend.engine_info = lambda: {"installed": True, "path": "/usr/bin/sing-box", "version": "", "tun_capable": False}
        backend.run_cmd = lambda args, timeout=8, env=None: type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()
        backend.subprocess.Popen = fake_popen
        backend.apply_system_proxy = lambda port: True
        backend.cleanup_system_proxy = lambda: None
        backend.stop_process = lambda state=None: None
        backend.pid_matches = lambda pid: False
        backend.probe_tunnel = lambda port, timeout=14.0: (True, "")
        try:
            res = backend.cmd_up("{}")
            self.assertTrue(res["ok"], res)
            self.assertFalse(res["runtime"]["running"])
            self.assertEqual(res["runtime"]["error"], "port_in_use")
            self.assertIn("address already in use", res["runtime"]["error_detail"])
        finally:
            (
                backend.engine_info, backend.run_cmd, backend.subprocess.Popen,
                backend.apply_system_proxy, backend.cleanup_system_proxy,
                backend.stop_process, backend.pid_matches, backend.probe_tunnel,
            ) = originals

    def test_reconcile_boot_change_and_dead_pid(self):
        cleanup_calls = []
        original_cleanup = backend.cleanup_system_proxy
        original_pid = backend.pid_matches
        backend.cleanup_system_proxy = lambda: cleanup_calls.append(True)
        try:
            backend.pid_matches = lambda pid: False
            state = backend.default_state()
            state.update({"running": True, "pid": 123, "mode": "proxy", "system_proxy_applied": True, "boot_id": "old-boot"})
            backend.atomic_write(backend.STATE_FILE, json.dumps(state), 0o600)
            reconciled = backend.reconcile_state()
            self.assertFalse(reconciled["running"])
            self.assertEqual(reconciled["error"], "")
            self.assertFalse(reconciled["system_proxy_applied"])
            self.assertTrue(cleanup_calls)

            state = backend.default_state()
            state.update({"running": True, "pid": 123, "mode": "proxy"})
            backend.write_state(state)
            reconciled = backend.reconcile_state()
            self.assertEqual(reconciled["error"], "engine_exited")
        finally:
            backend.cleanup_system_proxy = original_cleanup
            backend.pid_matches = original_pid

    def test_system_proxy_commands_and_cleanup(self):
        calls = []
        original_run = backend.run_cmd
        original_which = backend.which
        backend.run_cmd = lambda args, timeout=8, env=None: (calls.append(list(args)), type("R", (), {"returncode": 0, "stdout": "ok", "stderr": ""})())[1]
        backend.which = lambda name: "/usr/bin/" + name
        try:
            applied = backend.apply_system_proxy(2080)
            self.assertTrue(applied)
            self.assertTrue(backend.ENV_FILE.exists())
            flat = [" ".join(call) for call in calls]
            self.assertIn("gsettings set org.gnome.system.proxy mode manual", flat)
            self.assertIn("gsettings set org.gnome.system.proxy.http port 2080", flat)
            self.assertIn('hyprctl eval hl.env("http_proxy", "http://127.0.0.1:2080", true)', flat)
            self.assertTrue(any("systemctl --user set-environment http_proxy=http://127.0.0.1:2080" in line for line in flat))
            self.assertTrue(any("dbus-update-activation-environment --systemd http_proxy=http://127.0.0.1:2080" in line for line in flat))

            calls.clear()
            backend.cleanup_system_proxy()
            self.assertFalse(backend.ENV_FILE.exists())
            flat = [" ".join(call) for call in calls]
            self.assertIn("gsettings set org.gnome.system.proxy mode none", flat)
            self.assertIn('hyprctl eval hl.env("http_proxy", "", true)', flat)
            self.assertTrue(any("systemctl --user unset-environment http_proxy" in line for line in flat))
        finally:
            backend.run_cmd = original_run
            backend.which = original_which

    def test_setup_cap_refuses_user_owned_binary(self):
        original_find = backend.find_sing_box
        original_engine = backend.engine_info
        original_run = backend.run_cmd
        calls = []
        try:
            backend.find_sing_box = lambda: str(SCRIPT)
            backend.engine_info = lambda: {"installed": True, "path": str(SCRIPT), "version": "", "tun_capable": False}
            backend.run_cmd = lambda args, timeout=8, env=None: calls.append(args)
            result = backend.cmd_setup_cap()
            self.assertFalse(result["ok"])
            self.assertEqual(result["error"], "setup_failed")
            self.assertIn("not owned by root", result["detail"])
            self.assertEqual(calls, [])
        finally:
            backend.find_sing_box = original_find
            backend.engine_info = original_engine
            backend.run_cmd = original_run

    @unittest.skipIf(os.geteuid() == 0, "pkexec branch only applies to non-root")
    def test_setup_cap_uses_fixed_pkexec_command(self):
        candidate = Path("/usr/bin/true")
        if not candidate.exists():
            self.skipTest("/usr/bin/true missing")
        stat_result = os.stat(candidate)
        if stat_result.st_uid != 0 or (stat_result.st_mode & 0o022):
            self.skipTest("/usr/bin/true is not root-owned")
        original_find = backend.find_sing_box
        original_engine = backend.engine_info
        original_run = backend.run_cmd
        original_which = backend.which
        calls = []
        state = {"calls": 0}

        def fake_engine():
            state["calls"] += 1
            return {
                "installed": True, "path": str(candidate), "version": "test",
                "tun_capable": state["calls"] >= 2, "getcap": True, "setcap": True,
            }

        def fake_run(args, timeout=8, env=None):
            calls.append((list(args), timeout))
            state["calls"] += 1
            return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()

        try:
            backend.find_sing_box = lambda: str(candidate)
            backend.engine_info = fake_engine
            backend.which = lambda name: "/usr/bin/" + name
            backend.run_cmd = fake_run
            result = backend.cmd_setup_cap()
            self.assertTrue(result["ok"], result)
            self.assertEqual(calls[0][0][0:2], ["pkexec", "setcap"])
            self.assertEqual(calls[0][0][2], "cap_net_admin+ep")
            self.assertEqual(calls[0][0][3], os.path.realpath(candidate))
        finally:
            backend.find_sing_box = original_find
            backend.engine_info = original_engine
            backend.run_cmd = original_run
            backend.which = original_which


class FeatureTests(unittest.TestCase):
    def setUp(self):
        for path in (backend.CONFIG_FILE, backend.STATE_FILE, backend.SB_CONFIG, backend.LOG_FILE):
            try:
                path.unlink()
            except OSError:
                pass
        try:
            backend.ENV_FILE.unlink()
        except OSError:
            pass

    def profile(self, pid, name):
        profile = backend.normalize_profile({
            "type": "vless",
            "server": "example.com",
            "server_port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "tls": {"enabled": True},
        })
        profile["id"] = pid
        profile["name"] = name
        return profile

    def save_profiles(self, profiles, settings=None):
        cfg = backend.default_config()
        cfg["profiles"] = profiles
        if settings:
            cfg["settings"].update(settings)
        backend.save_config(cfg)

    def test_favorite_toggle_persists_and_survives_edit(self):
        first = self.profile("p-one", "One")
        second = self.profile("p-two", "Two")
        second["server_port"] = 8443
        self.save_profiles([first, second])

        res = backend.cmd_favorite_profile("p-one")
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["saved_id"], "p-one")
        self.assertEqual(res["favorite"], True)
        loaded = backend.load_config()
        self.assertEqual(loaded["profiles"][0]["favorite"], True)
        self.assertEqual(loaded["profiles"][1]["favorite"], False)
        key_before = backend.profile_connection_key(loaded["profiles"][0])

        # The editor form does not send favorite; editing must not clear it.
        edited = dict(first)
        edited.pop("favorite", None)
        edited["name"] = "Renamed"
        res = backend.cmd_save_profile(json.dumps(edited))
        self.assertTrue(res["ok"], res)
        loaded = backend.load_config()
        self.assertEqual(loaded["profiles"][0]["name"], "Renamed")
        self.assertEqual(loaded["profiles"][0]["favorite"], True)
        self.assertEqual(backend.profile_connection_key(loaded["profiles"][0]), key_before)

        # An explicit favorite=false from a future form clears it.
        edited["favorite"] = False
        res = backend.cmd_save_profile(json.dumps(edited))
        self.assertTrue(res["ok"], res)
        self.assertEqual(backend.load_config()["profiles"][0]["favorite"], False)

        res = backend.cmd_favorite_profile("p-missing")
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "not_found")

    def test_socks_link_selects_default_port_and_roundtrips(self):
        profile = backend.normalize_profile(backend.parse_link("socks5://user:p%40ss@127.0.0.1#Local"))
        self.assertEqual(profile["type"], "socks")
        self.assertEqual(profile["server_port"], 1080)
        self.assertEqual(profile["username"], "user")
        self.assertEqual(profile["password"], "p@ss")
        self.assertFalse(profile["tls"]["enabled"])
        outbound = backend.build_outbound(profile)
        self.assertEqual(outbound["type"], "socks")
        self.assertEqual(outbound["version"], "5")
        self.assertEqual(outbound["username"], "user")
        self.assertEqual(outbound["password"], "p@ss")

        profile["id"] = "p-socks"
        self.save_profiles([profile])
        res = backend.cmd_export_link("p-socks")
        self.assertTrue(res["ok"], res)
        self.assertTrue(res["link"].startswith("socks5://user:p%40ss@127.0.0.1:1080#"))
        again = backend.normalize_profile(backend.parse_link(res["link"]))
        self.assertEqual(backend.profile_connection_key(profile), backend.profile_connection_key(again))

        with self.assertRaises(ValueError):
            backend.normalize_profile({
                "type": "socks", "server": "127.0.0.1", "server_port": 1080,
                "password": "secret",
            })

    def test_export_link_roundtrips_supported_protocols(self):
        data = [
            {
                "id": "p-vless", "name": "VLESS", "type": "vless", "server": "example.com",
                "server_port": 443, "uuid": "11111111-2222-3333-4444-555555555555",
                "flow": "xtls-rprx-vision",
                "tls": {"enabled": True, "server_name": "example.com", "alpn": ["h2", "http/1.1"],
                        "fingerprint": "chrome", "reality": {"enabled": True, "public_key": "PUBKEY", "short_id": "abcd"}},
                "transport": {"type": "tcp"},
            },
            {
                "id": "p-trojan", "name": "Trojan", "type": "trojan", "server": "example.com",
                "server_port": 443, "password": "p@ss word",
                "tls": {"enabled": True, "server_name": "example.com"},
                "transport": {"type": "ws", "path": "/ws", "host": "cdn.example.com"},
            },
            {
                "id": "p-ss", "name": "SS", "type": "shadowsocks", "server": "example.com",
                "server_port": 8388, "method": "aes-256-gcm", "password": "secret",
                "transport": {"type": "tcp"},
            },
            {
                "id": "p-hy2", "name": "HY2", "type": "hysteria2", "server": "example.com",
                "server_port": 443, "password": "secret", "tls": {"enabled": True, "server_name": "example.com"},
                "transport": {"type": "tcp"},
            },
            {
                "id": "p-vmess", "name": "VMess", "type": "vmess", "server": "example.com",
                "server_port": 443, "uuid": "11111111-2222-3333-4444-555555555555",
                "security": "auto", "alter_id": 0,
                "tls": {"enabled": True, "server_name": "example.com"},
                "transport": {"type": "grpc", "service_name": "svc"},
            },
        ]
        profiles = [backend.normalize_profile(item) for item in data]
        self.save_profiles(profiles)
        for original in profiles:
            res = backend.cmd_export_link(original["id"])
            self.assertTrue(res["ok"], (original["type"], res))
            parsed = backend.normalize_profile(backend.parse_link(res["link"]))
            self.assertEqual(
                backend.profile_connection_key(original),
                backend.profile_connection_key(parsed),
                original["type"],
            )
        missing = backend.cmd_export_link("p-missing")
        self.assertEqual(missing["error"], "not_found")

    def test_decode_subscription_links_plain_and_base64(self):
        plain = "\n".join([
            "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls#A",
            "socks5://127.0.0.1:1080#B",
            "not a link",
            "",
        ])
        self.assertEqual(len(backend.decode_subscription_links(plain.encode())), 2)
        encoded = b64(plain)
        self.assertEqual(len(backend.decode_subscription_links(encoded.encode())), 2)
        self.assertEqual(backend.decode_subscription_links(b""), [])
        self.assertEqual(backend.decode_subscription_links(b64("nothing here").encode()), [])

    def test_import_subscription_adds_and_dedupes(self):
        link_a = "vless://11111111-2222-3333-4444-555555555555@a.example:443?security=tls#A"
        link_b = "vless://11111111-2222-3333-4444-555555555555@b.example:443?security=tls#B"
        link_c = "socks5://127.0.0.1:1080#C"
        payload = {"data": b64("\n".join([link_a, link_b])).encode()}

        class FakeResponse:
            def __init__(self, data):
                self.data = data

            def read(self, limit=-1):
                return self.data if limit < 0 else self.data[:limit]

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        original = backend.urllib.request.urlopen
        calls = []

        def fake_urlopen(request, timeout=0):
            calls.append((request.full_url, timeout))
            return FakeResponse(payload["data"])

        try:
            backend.urllib.request.urlopen = fake_urlopen
            res = backend.cmd_import_sub("https://example.com/sub")
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["added_count"], 2)
            self.assertEqual(res["skipped_count"], 0)
            self.assertEqual(calls[0][0], "https://example.com/sub")
            self.assertEqual(len(backend.load_config()["profiles"]), 2)

            payload["data"] = b64("\n".join([link_a, link_b])).encode()
            res = backend.cmd_import_sub("https://example.com/sub")
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["added_count"], 0)
            self.assertEqual(res["skipped_count"], 2)

            payload["data"] = b64("\n".join([link_a, link_c])).encode()
            res = backend.cmd_import_sub("https://example.com/sub")
            self.assertEqual(res["added_count"], 1)
            self.assertEqual(res["skipped_count"], 1)
            cfg = backend.load_config()
            self.assertEqual(len(cfg["profiles"]), 3)
            self.assertTrue(any(p["type"] == "socks" for p in cfg["profiles"]))
        finally:
            backend.urllib.request.urlopen = original

    def test_import_subscription_errors(self):
        self.assertEqual(backend.cmd_import_sub("")["error"], "invalid_input")
        self.assertEqual(backend.cmd_import_sub("ftp://example.com/sub")["error"], "invalid_input")
        self.assertEqual(backend.cmd_import_sub("https://example.com/" + "a" * 4000)["error"], "invalid_input")

        original = backend.urllib.request.urlopen

        def fail_urlopen(request, timeout=0):
            raise backend.urllib.error.URLError("offline")

        class GoodResponse:
            def read(self, limit=-1):
                return b"just some text without links"

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        try:
            backend.urllib.request.urlopen = fail_urlopen
            res = backend.cmd_import_sub("https://example.com/sub")
            self.assertEqual(res["error"], "sub_failed")
            backend.urllib.request.urlopen = lambda request, timeout=0: GoodResponse()
            res = backend.cmd_import_sub("https://example.com/sub")
            self.assertEqual(res["error"], "no_links")
        finally:
            backend.urllib.request.urlopen = original

    def test_exit_info_falls_back_and_rejects_bad_payloads(self):
        original = backend.http_get_via_proxy
        calls = []
        good = json.dumps({
            "success": True, "ip": "203.0.113.9", "country": "Turkey",
            "city": "Istanbul", "connection": {"isp": "Example ISP"},
        }).encode()

        def fake(port, url, timeout=8.0):
            calls.append(url)
            if len(calls) == 1:
                return 200, b"{\"status\":\"fail\"}"
            if len(calls) == 2:
                return 200, good
            return None

        try:
            backend.http_get_via_proxy = fake
            info, detail = backend.fetch_exit_info(2080, timeout=4.0)
            self.assertIsNotNone(info, detail)
            self.assertEqual(info["ip"], "203.0.113.9")
            self.assertEqual(info["country"], "Turkey")
            self.assertEqual(info["city"], "Istanbul")
            self.assertEqual(info["isp"], "Example ISP")
            self.assertGreaterEqual(info["latency_ms"], 0)
            self.assertEqual(len(calls), 2)

            calls.clear()
            backend.http_get_via_proxy = lambda port, url, timeout=8.0: (200, b"{\"ip\":\"not-an-ip\"}")
            info, detail = backend.fetch_exit_info(2080, timeout=4.0)
            self.assertIsNone(info)
            self.assertEqual(detail, "unexpected response")

            backend.http_get_via_proxy = lambda port, url, timeout=8.0: None
            self.assertIsNone(backend.cmd_exit_ip().get("ip"))
            self.assertEqual(backend.cmd_exit_ip()["error"], "not_connected")
        finally:
            backend.http_get_via_proxy = original

    def test_settings_rotate_and_failover_validation(self):
        self.save_profiles([self.profile("p-one", "One")], {"active_profile": "p-one"})
        res = backend.cmd_settings(json.dumps({"rotate_minutes": 15, "auto_failover": True}))
        self.assertTrue(res["ok"], res)
        settings = backend.load_config()["settings"]
        self.assertEqual(settings["rotate_minutes"], 15)
        self.assertEqual(settings["auto_failover"], True)
        self.assertEqual(backend.default_config()["settings"]["rotate_minutes"], 0)
        self.assertEqual(backend.default_config()["settings"]["auto_failover"], False)

        for bad in (-1, 1441, "5", True, 1.5, None):
            res = backend.cmd_settings(json.dumps({"rotate_minutes": bad}))
            self.assertFalse(res["ok"], (bad, res))
            self.assertEqual(res["error"], "invalid_input")
        self.assertEqual(backend.load_config()["settings"]["rotate_minutes"], 15)

        res = backend.cmd_settings(json.dumps({"auto_failover": "yes"}))
        self.assertEqual(res["error"], "invalid_input")
        self.assertEqual(backend.load_config()["settings"]["auto_failover"], True)

        # Corrupt values on disk fall back to safe defaults.
        raw = json.loads(backend.CONFIG_FILE.read_text(encoding="utf-8"))
        raw["settings"]["rotate_minutes"] = 99999
        raw["settings"]["auto_failover"] = "yes"
        backend.CONFIG_FILE.write_text(json.dumps(raw), encoding="utf-8")
        settings = backend.load_config()["settings"]
        self.assertEqual(settings["rotate_minutes"], 0)
        self.assertEqual(settings["auto_failover"], False)


class AdvancedFeatureTests(StateAndSystemTests):
    def test_http_proxy_links_and_outbound(self):
        profile = backend.normalize_profile(
            backend.parse_link("http://user:p%40ss@proxy.example.net:8080#Office HTTP")
        )
        self.assertEqual(profile["type"], "http")
        self.assertEqual(profile["name"], "Office HTTP")
        self.assertEqual(profile["username"], "user")
        self.assertEqual(profile["password"], "p@ss")
        self.assertFalse(profile["tls"]["enabled"])
        self.assertEqual(profile["transport"]["type"], "tcp")
        outbound = backend.build_outbound(profile)
        self.assertEqual(outbound["type"], "http")
        self.assertEqual(outbound["username"], "user")
        self.assertEqual(outbound["password"], "p@ss")
        self.assertNotIn("tls", outbound)

        secure = backend.normalize_profile(
            backend.parse_link("https://proxy.example.net:8443?allowInsecure=1#TLS HTTP")
        )
        self.assertTrue(secure["tls"]["enabled"])
        self.assertTrue(secure["tls"]["insecure"])
        self.assertEqual(secure["tls"]["server_name"], "proxy.example.net")
        self.assertTrue(backend.build_outbound(secure)["tls"]["enabled"])

        # A bare URL without an explicit port is not accepted as a proxy link.
        with self.assertRaises(ValueError):
            backend.parse_link("http://example.com")
        with self.assertRaises(ValueError):
            backend.normalize_profile({
                "type": "http", "server": "proxy.example.net", "server_port": 8080,
                "password": "secret",
            })

        secure["id"] = "p-http"
        self.save_profiles([profile, secure])
        for item in backend.load_config()["profiles"]:
            res = backend.cmd_export_link(item["id"])
            self.assertTrue(res["ok"], res)
            parsed = backend.normalize_profile(backend.parse_link(res["link"]))
            self.assertEqual(
                backend.profile_connection_key(item),
                backend.profile_connection_key(parsed),
                item["id"],
            )

    def test_group_and_duplicate_profile(self):
        profile = backend.normalize_profile({
            "type": "vless", "server": "example.com", "server_port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555", "tls": {"enabled": True},
            "group": "Work", "favorite": True,
        })
        profile["id"] = "p-one"
        profile["name"] = "Alpha"
        self.save_profiles([profile], {"active_profile": "p-one"})
        res = backend.cmd_duplicate_profile("p-one")
        self.assertTrue(res["ok"], res)
        added = res["added_id"]
        self.assertNotEqual(added, "p-one")
        cfg = backend.load_config()
        self.assertEqual(len(cfg["profiles"]), 2)
        copy = cfg["profiles"][1]
        self.assertEqual(copy["id"], added)
        self.assertEqual(copy["name"], "Alpha copy")
        self.assertEqual(copy["group"], "Work")
        self.assertFalse(copy["favorite"])
        self.assertEqual(cfg["settings"]["active_profile"], "p-one")
        missing = backend.cmd_duplicate_profile("p-missing")
        self.assertEqual(missing["error"], "not_found")

        with self.assertRaises(ValueError):
            backend.normalize_profile({
                "type": "vless", "server": "example.com", "server_port": 443,
                "uuid": "11111111-2222-3333-4444-555555555555", "tls": {"enabled": True},
                "group": "g" * 100,
            })

    def test_routing_dns_mtu_and_clash_configuration(self):
        profile = self.profile("p-one", "One")
        cfg = backend.build_singbox_config(
            profile,
            "proxy",
            2080,
            routing={"bypass_domains": ["bank.example", "local.example"], "block_domains": ["ads.example"]},
            dns_server="9.9.9.9",
            dns_strategy="ipv4_only",
            mtu=1400,
            clash_port=29090,
        )
        rules = cfg["route"]["rules"]
        block = next(rule for rule in rules if rule.get("action") == "reject")
        self.assertEqual(block["domain_suffix"], ["ads.example"])
        bypass = next(rule for rule in rules if rule.get("outbound") == "direct" and "domain_suffix" in rule)
        self.assertEqual(bypass["domain_suffix"], ["bank.example", "local.example"])
        self.assertEqual(cfg["dns"]["servers"][0]["server"], "9.9.9.9")
        self.assertEqual(cfg["dns"]["strategy"], "ipv4_only")
        self.assertEqual(cfg["experimental"]["clash_api"]["external_controller"], "127.0.0.1:29090")
        tun = backend.build_singbox_config(profile, "tun", 2080, mtu=1400)
        self.assertEqual(tun["inbounds"][0]["mtu"], 1400)
        self.assertEqual(tun["dns"]["servers"][1]["server"], "1.1.1.1")
        local = backend.build_singbox_config(profile, "local", 2080)
        self.assertEqual([i["type"] for i in local["inbounds"]], ["mixed"])
        self.assertEqual(local["route"]["final"], "proxy")
        self.assertNotIn("experimental", local)

    def test_advanced_settings_validation_and_persistence(self):
        self.save_profiles([self.profile("p-one", "One")], {"active_profile": "p-one"})
        res = backend.cmd_settings(json.dumps({
            "mode": "local",
            "auto_reconnect": True,
            "dns_server": "9.9.9.9",
            "dns_strategy": "ipv6_only",
            "mtu": 1400,
            "bypass_domains": "bank.example, *.local.example, bad_host, -bad.example",
            "block_domains": ["ads.example", "ads.example", "tracker.example"],
        }))
        self.assertTrue(res["ok"], res)
        settings = backend.load_config()["settings"]
        self.assertEqual(settings["mode"], "local")
        self.assertTrue(settings["auto_reconnect"])
        self.assertEqual(settings["dns_server"], "9.9.9.9")
        self.assertEqual(settings["dns_strategy"], "ipv6_only")
        self.assertEqual(settings["mtu"], 1400)
        self.assertEqual(settings["bypass_domains"], ["bank.example", "local.example"])
        self.assertEqual(settings["block_domains"], ["ads.example", "tracker.example"])
        for bad in (
            {"mtu": 100}, {"mtu": True}, {"mtu": "1400"},
            {"dns_server": "bad host"}, {"dns_server": ""},
            {"dns_strategy": "bogus"},
            {"bypass_domains": 42},
            {"auto_reconnect": "yes"},
            {"mode": "bogus"},
        ):
            res = backend.cmd_settings(json.dumps(bad))
            self.assertFalse(res["ok"], (bad, res))
            self.assertEqual(res["error"], "invalid_input")

        raw = json.loads(backend.CONFIG_FILE.read_text(encoding="utf-8"))
        raw["settings"].update({
            "mode": "local", "auto_reconnect": True, "dns_server": "1.1.1.1",
            "dns_strategy": "prefer_ipv4", "mtu": 9000,
            "bypass_domains": ["Example.COM", "*.example.com", "bad host"],
            "block_domains": [],
        })
        backend.CONFIG_FILE.write_text(json.dumps(raw), encoding="utf-8")
        loaded = backend.load_config()["settings"]
        self.assertEqual(loaded["bypass_domains"], ["example.com"])
        self.assertEqual(loaded["mode"], "local")

    def test_duplicate_and_favorite_preserved_for_http(self):
        profile = backend.normalize_profile({
            "type": "http", "server": "proxy.example.net", "server_port": 8080,
            "username": "user", "password": "secret@1",
            "tls": {"enabled": True, "server_name": "proxy.example.net"},
        })
        profile["id"] = "p-http"
        profile["name"] = "HTTP"
        profile["favorite"] = True
        self.save_profiles([profile])
        res = backend.cmd_favorite_profile("p-http")
        self.assertTrue(res["ok"])
        self.assertEqual(res["favorite"], False)
        res = backend.cmd_favorite_profile("p-http")
        self.assertEqual(res["favorite"], True)
        edited = {k: v for k, v in profile.items() if k not in ("favorite", "group")}
        edited["group"] = "Home"
        edited["name"] = "Edited"
        res = backend.cmd_save_profile(json.dumps(edited))
        self.assertTrue(res["ok"], res)
        stored = backend.load_config()["profiles"][0]
        self.assertEqual(stored["name"], "Edited")
        self.assertEqual(stored["group"], "Home")
        self.assertTrue(stored["favorite"])
        self.assertEqual(len(stored["password"]), len("secret@1"))

    def test_diagnostics_and_logs_do_not_leak_credentials(self):
        profile = self.profile("p-one", "One")
        profile["password"] = "super-secret-value"
        profile["uuid"] = "11111111-2222-3333-4444-555555555555"
        self.save_profiles([profile], {"active_profile": "p-one", "mode": "local"})
        backend.LOG_FILE.write_text("line one\nline two\n" + "x" * 100 + "\n", encoding="utf-8")
        res = backend.cmd_diagnostics()
        self.assertTrue(res["ok"], res)
        text = res["diagnostics"]
        self.assertIn("OmaProxy", text)
        self.assertIn("One", text)
        self.assertNotIn("super-secret-value", text)
        self.assertNotIn("11111111-2222-3333-4444-555555555555", text)
        logs = backend.cmd_logs()
        self.assertTrue(logs["ok"])
        self.assertIn("line two", logs["log_tail"])
        self.assertNotIn("super-secret-value", logs["log_tail"])

    def test_connections_and_clash_get(self):
        self.assertEqual(backend.cmd_connections()["error"], "not_connected")
        original = backend.clash_get
        try:
            state = backend.default_state()
            state.update({"running": True, "pid": os.getpid(), "port": 2080, "clash_port": 29090, "mode": "proxy"})
            backend.write_state(state)
            original_pid = backend.pid_matches
            calls = []
            def fake_get(port, path, timeout=3.0):
                calls.append((port, path))
                return {
                    "connections": [
                        {
                            "id": "abcdef1234567890",
                            "metadata": {
                                "host": "example.com",
                                "destinationIP": "93.184.216.34",
                                "destinationPort": "443",
                                "network": "tcp",
                            },
                            "download": 4096,
                            "upload": 512,
                            "chains": ["proxy", "chain-exit"],
                            "rule": "Match",
                        },
                        {"id": "b"},
                    ],
                    "downloadTotal": 12345,
                    "uploadTotal": 678,
                }
            backend.clash_get = fake_get
            backend.pid_matches = lambda pid: True
            try:
                res = backend.cmd_connections()
                self.assertTrue(res["ok"], res)
                self.assertEqual(res["active_connections"], 2)
                self.assertEqual(res["download_total"], 12345)
                self.assertEqual(res["upload_total"], 678)
                self.assertEqual(len(res["items"]), 2)
                first = res["items"][0]
                self.assertEqual(first["host"], "example.com")
                self.assertEqual(first["destination"], "93.184.216.34:443")
                self.assertEqual(first["network"], "tcp")
                self.assertEqual(first["download"], 4096)
                self.assertEqual(first["upload"], 512)
                self.assertEqual(first["chains"], "proxy, chain-exit")
                self.assertEqual(res["items"][1]["host"], "")
                self.assertEqual(calls, [(29090, "/connections")])
                # status payload advertises the backend version
                self.assertEqual(backend.build_status()["version"], backend.APP_VERSION)
                backend.clash_get = lambda port, path, timeout=3.0: None
                self.assertEqual(backend.cmd_connections()["error"], "not_connected")
            finally:
                backend.pid_matches = original_pid
        finally:
            backend.clash_get = original

    def test_split_ip_and_process_lists_validation(self):
        self.assertEqual(
            backend.split_ip_list("10.0.0.0/8, 192.168.1.5, 10.0.0.0/8, bad, 2001:db8::1"),
            ["10.0.0.0/8", "192.168.1.5/32", "2001:db8::1/128"],
        )
        self.assertEqual(
            backend.split_process_list("telegram, spotify bad; curl"),
            ["telegram", "spotify", "bad", "curl"],
        )
        with self.assertRaises(ValueError):
            backend.split_ip_list(42)
        with self.assertRaises(ValueError):
            backend.split_process_list(42)

        self.save_profiles([self.profile("p-one", "One")], {"active_profile": "p-one"})
        res = backend.cmd_settings(json.dumps({"bypass_ips": "10.0.0.0/8, bogus", "bypass_processes": ["steam", "bad name"]}))
        self.assertTrue(res["ok"], res)
        settings = backend.load_config()["settings"]
        self.assertEqual(settings["bypass_ips"], ["10.0.0.0/8"])
        self.assertEqual(settings["bypass_processes"], ["steam"])
        cfg = backend.build_singbox_config(
            self.profile("p-one", "One"), "tun", 2080,
            routing={
                "bypass_domains": [], "block_domains": [],
                "bypass_ips": ["10.0.0.0/8"], "bypass_processes": ["steam"],
            },
        )
        rules = cfg["route"]["rules"]
        self.assertIn({"ip_cidr": ["10.0.0.0/8"], "outbound": "direct"}, rules)
        self.assertIn({"process_name": ["steam"], "outbound": "direct"}, rules)

    def test_backup_export_import_merge_and_replace(self):
        p1 = self.profile("p-one", "One")
        p1["group"] = "Work"
        p1["favorite"] = True
        self.save_profiles([p1], {"active_profile": "p-one", "mode": "local", "mtu": 1400})
        exported = backend.cmd_backup_export()
        self.assertTrue(exported["ok"], exported)
        self.assertEqual(exported["profile_count"], 1)
        raw = base64.b64decode(exported["backup"])
        payload = json.loads(raw)
        self.assertEqual(payload["config"]["settings"]["mtu"], 1400)
        self.assertEqual(payload["config"]["profiles"][0]["group"], "Work")

        # Merge adds a new profile and skips the duplicate.
        p2 = self.profile("p-two", "Two")
        p2["server_port"] = 4443
        backup_data = base64.b64encode(json.dumps({"config": {
            "profiles": [p1, p2, {"type": "vless", "server": "", "server_port": 1}],
            "settings": {"mtu": 1200},
        }}).encode()).decode()
        merged = backend.import_backup_text(backup_data, False)
        self.assertTrue(merged["ok"], merged)
        self.assertEqual(merged["added_count"], 1)
        self.assertEqual(merged["skipped_count"], 2)
        self.assertEqual(merged["config"]["settings"]["mtu"], 1400)
        self.assertEqual(len(merged["config"]["profiles"]), 2)
        merged_ids = {item["id"] for item in merged["config"]["profiles"]}
        self.assertIn("p-two", merged_ids)
        # Merge is idempotent on the connection key.
        again = backend.import_backup_text(json.dumps({"profiles": [p2]}), False)
        self.assertTrue(again["ok"], again)
        self.assertEqual(again["added_count"], 0)

        # Replace restores the backup settings and drops extra profiles.
        replace_data = json.dumps({"config": {
            "profiles": [p1],
            "settings": {"active_profile": "p-one", "mode": "proxy", "port": 2099, "mtu": 1300,
                         "bypass_ips": ["10.0.0.0/8"], "dns_server": "9.9.9.9"},
        }})
        replaced = backend.import_backup_text(replace_data, True)
        self.assertTrue(replaced["ok"], replaced)
        self.assertTrue(replaced["restored"])
        self.assertEqual(len(replaced["config"]["profiles"]), 1)
        self.assertEqual(replaced["config"]["settings"]["mode"], "proxy")
        self.assertEqual(replaced["config"]["settings"]["port"], 2099)
        self.assertEqual(replaced["config"]["settings"]["mtu"], 1300)
        self.assertEqual(replaced["config"]["settings"]["bypass_ips"], ["10.0.0.0/8"])

        bad = backend.import_backup_text("not a backup", False)
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["error"], "invalid_input")
        all_invalid = backend.import_backup_text(json.dumps({"profiles": [{"type": "nope"}]}), True)
        self.assertFalse(all_invalid["ok"])
        self.assertEqual(all_invalid["error"], "invalid_input")

    def test_subscription_accepts_http_proxy_links(self):
        raw = b"http://user:pass@proxy.example:8080#HTTP\nhttps://proxy2.example:8443#HTTPS\nnot a link\n"
        links = backend.decode_subscription_links(raw)
        self.assertEqual(len(links), 2)
        self.assertEqual(backend.parse_link(links[0])["type"], "http")

    def test_ping_returns_latency_stats_and_errors(self):
        self.save_profiles([self.profile("p-one", "One")], {"active_profile": "p-one"})
        original = backend.socket.create_connection
        calls = []
        class FakeSock:
            def __enter__(self): return self
            def __exit__(self, *args): return False
        def fake_connect(address, timeout=None):
            calls.append(address)
            return FakeSock()
        backend.socket.create_connection = fake_connect
        try:
            res = backend.cmd_ping("p-one")
            self.assertTrue(res["ok"], res)
            self.assertEqual(len(calls), 4)
            self.assertEqual(res["loss_percent"], 0)
            self.assertIn("jitter_ms", res)
            self.assertGreaterEqual(res["latency_ms"], 0)
            self.assertEqual(len(res["samples"]), 4)
        finally:
            backend.socket.create_connection = original
        backend.socket.create_connection = lambda *a, **k: (_ for _ in ()).throw(OSError("refused"))
        try:
            fail = backend.cmd_ping("p-one")
            self.assertFalse(fail["ok"])
            self.assertEqual(fail["error"], "test_failed")
            missing = backend.cmd_ping("p-missing")
            self.assertEqual(missing["error"], "not_found")
        finally:
            backend.socket.create_connection = original


    def test_speed_test_requires_tunnel_and_computes_mbps(self):
        self.save_profiles([self.profile("p-one", "One")], {"active_profile": "p-one"})
        self.assertEqual(backend.cmd_speed_test()["error"], "not_connected")
        state = backend.default_state()
        state.update({"running": True, "pid": 9001, "port": 2080, "mode": "local"})
        backend.write_state(state)
        original_pid = backend.pid_matches
        original_dl = backend.http_download_via_proxy
        backend.pid_matches = lambda pid: True
        backend.http_download_via_proxy = lambda port, url, timeout=12.0: (10_000_000, 2.0, 180)
        try:
            res = backend.cmd_speed_test()
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["mbps"], 40.0)
            self.assertEqual(res["bytes"], 10_000_000)
            self.assertEqual(res["seconds"], 2.0)
            self.assertEqual(res["latency_ms"], 180)
            backend.http_download_via_proxy = lambda port, url, timeout=12.0: None
            fail = backend.cmd_speed_test()
            self.assertFalse(fail["ok"])
            self.assertEqual(fail["error"], "test_failed")
        finally:
            backend.http_download_via_proxy = original_dl
            backend.pid_matches = original_pid

    def test_main_diagnostics_dispatch_returns(self):
        # Diagnostics is dispatched outside the main lock wrapper; calling it
        # with the lock already held would deadlock the flock.
        res = backend.main(["omaproxy", "diagnostics"])
        self.assertTrue(res["ok"], res)
        self.assertIn("OmaProxy", res["diagnostics"])
        self.assertIn("profiles:", res["diagnostics"])

    def test_backup_import_reads_one_stdin_line(self):
        self.save_profiles([self.profile("p-one", "One")], {"active_profile": "p-one"})
        exported = backend.cmd_backup_export()
        self.assertTrue(exported["ok"], exported)
        line = exported["backup"] + "\r\n"

        class FakeStdin:
            def __init__(self, data):
                self.buffer = io.BytesIO(data)

        original = backend.sys.stdin
        try:
            backend.sys.stdin = FakeStdin(line.encode("ascii"))
            merged = backend.cmd_backup_import("merge")
            self.assertTrue(merged["ok"], merged)
            self.assertEqual(merged["added_count"], 0)
            self.assertEqual(merged["skipped_count"], 1)
            backend.sys.stdin = FakeStdin(line.encode("ascii"))
            restored = backend.cmd_backup_import("replace")
            self.assertTrue(restored["ok"], restored)
            self.assertTrue(restored["restored"])
            self.assertEqual(len(restored["config"]["profiles"]), 1)
            backend.sys.stdin = FakeStdin(b"garbage\n")
            bad = backend.cmd_backup_import("merge")
            self.assertFalse(bad["ok"])
            self.assertEqual(bad["error"], "invalid_input")
            backend.sys.stdin = FakeStdin(b"")
            empty = backend.cmd_backup_import("replace")
            self.assertFalse(empty["ok"])
            self.assertEqual(empty["error"], "invalid_input")
        finally:
            backend.sys.stdin = original


if __name__ == "__main__":
    unittest.main()
