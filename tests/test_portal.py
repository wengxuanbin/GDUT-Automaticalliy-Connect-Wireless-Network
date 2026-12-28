"""portal 核心逻辑单元测试：不访问真实门户，用本机模拟服务器验证 JSONP 协议。"""
from __future__ import annotations

import copy
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import portal as core  # noqa: E402


class MockPortalState:
    def __init__(self):
        self.online = False
        self.uid = ""
        self.valid_user = "2026000001"
        self.valid_pwd = "test-pass@123"
        self.login_requests: list[tuple[str, dict, dict]] = []
        self.operator_requests: list[dict] = []
        self.status_requests = 0
        self.login_mode = "normal"
        self.status_fail = False


class MockPortalHandler(BaseHTTPRequestHandler):
    state: MockPortalState = None  # type: ignore[assignment]

    def log_message(self, fmt, *args):  # 静默测试日志
        pass

    def _send_jsonp(self, callback: str, payload: dict) -> None:
        text = f"{callback}({json.dumps(payload, ensure_ascii=False)})"
        body = text.encode("gbk")
        self.send_response(200)
        self.send_header("Content-Type", "application/javascript; charset=gbk")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        state = self.state
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query, keep_blank_values=True)
        callback = query.get("callback", [""])[0]

        if parsed.path == "/drcom/chkstatus":
            state.status_requests += 1
            if state.status_fail:
                self.send_response(503)
                self.end_headers()
                return
            self._send_jsonp(callback, {
                "result": 1 if state.online else 0,
                "uid": state.uid if state.online else "",
                "ss5": "10.0.3.6",
            })
            return

        if parsed.path == "/eportal/portal/custom/operator":
            flat = {k: v[0] for k, v in query.items()}
            state.operator_requests.append(flat)
            mode = state.login_mode
            if mode == "operator_http500":
                self.send_error(500)
                return
            if mode == "operator_fail":
                self._send_jsonp(callback, {"code": "0", "result": "fail", "msg": "账户已停机"})
                return
            if mode == "operator_confirm":
                if flat.get("r") == "0":
                    self._send_jsonp(callback, {"code": "1", "result": "fail", "msg": "新计费周期首次wifi登录"})
                else:
                    self._send_jsonp(callback, {"code": "1", "result": "ok", "msg": "计费周期在有效期内"})
                return
            self._send_jsonp(callback, {"code": "1", "result": "ok", "msg": "计费周期在有效期内"})
            return

        if parsed.path == "/eportal/portal/login":
            flat = {k: v[0] for k, v in query.items()}
            state.login_requests.append((parsed.path, flat, dict(self.headers)))
            mode = state.login_mode
            if mode == "http404":
                self.send_error(404)
                return
            if mode == "http500":
                self.send_error(500)
                return
            if mode == "badjson":
                body = b"this is not jsonp"
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=gbk")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if mode == "ok_but_offline":
                self._send_jsonp(callback, {"result": 1})
                return
            if mode == "empty_msg":
                self._send_jsonp(callback, {"result": 0, "msg": ""})
                return
            if mode == "transport_error":
                self._send_jsonp(callback, {"result": 0, "msg": "AC认证失败"})
                return

            account = query.get("user_account", [""])[0]
            user = account[3:] if account.startswith(",0,") else account
            pwd = query.get("user_password", [""])[0]
            if user == state.valid_user and pwd == state.valid_pwd:
                state.online = True
                state.uid = user
                if mode == "disconnect_success":
                    self.close_connection = True
                    return
                self._send_jsonp(callback, {"result": 1, "msg": "Portal协议认证成功！"})
            elif user == "unknownuser":
                self._send_jsonp(callback, {"result": 0, "msg": "用户不存在"})
            elif user == "disabled":
                self._send_jsonp(callback, {"result": 0, "msg": "账号已停机"})
            elif user == "already":
                self._send_jsonp(callback, {"result": 0, "msg": "用户已在线"})
            else:
                self._send_jsonp(callback, {"result": 0, "msg": "密码错误"})
            return

        self.send_error(404)


class PortalServerCase(unittest.TestCase):
    state: MockPortalState

    def setUp(self):
        self.state = MockPortalState()
        handler = type("BoundHandler", (MockPortalHandler,), {"state": self.state})
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self._orig_detect_wifi = core._detect_wifi_ipv4
        core._detect_wifi_ipv4 = lambda: ""

    def tearDown(self):
        core._detect_wifi_ipv4 = self._orig_detect_wifi
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


class PortalClientTests(PortalServerCase):
    def test_check_status_offline_and_online(self):
        client = core.PortalClient(self.base_url, timeout=2)
        status = client.check_status()
        self.assertFalse(status.online)
        self.assertEqual(status.uid, "")

        self.state.online = True
        self.state.uid = "2026000001"
        status = client.check_status()
        self.assertTrue(status.online)
        self.assertEqual(status.uid, "2026000001")

    def test_login_success_sends_eportal_protocol_parameters(self):
        client = core.PortalClient(self.base_url, timeout=2)
        result = client.authenticate(self.state.valid_user, self.state.valid_pwd)
        self.assertTrue(result.ok, result.message)
        self.assertEqual(len(self.state.operator_requests), 1)
        self.assertEqual(self.state.operator_requests[0]["account"], self.state.valid_user)
        self.assertEqual(self.state.operator_requests[0]["r"], "0")
        self.assertEqual(len(self.state.login_requests), 1)
        path, params, headers = self.state.login_requests[0]
        self.assertEqual(path, "/eportal/portal/login")
        self.assertEqual(params["callback"], "dr1003")
        self.assertEqual(params["login_method"], "1")
        self.assertEqual(params["user_account"], ",0," + self.state.valid_user)
        self.assertEqual(params["user_password"], self.state.valid_pwd)
        self.assertEqual(params["terminal_type"], "1")
        self.assertEqual(params["lang"], "zh-cn")
        self.assertEqual(params["jsVersion"], "4.0")
        self.assertEqual(params["wlan_user_mac"], "000000000000")
        self.assertIn("Mozilla", headers.get("User-Agent", ""))
        self.assertEqual(headers.get("Referer"), self.base_url + "/")
        self.assertTrue(self.state.online)

    def test_full_login_page_url_uses_query_identity_parameters(self):
        url = (self.base_url + "/a79.htm?wlanuserip=10.45.0.100"
               "&wlanacname=gdut-ac&wlanacip=172.16.254.6")
        client = core.PortalClient(url, timeout=2)
        result = client.authenticate(self.state.valid_user, self.state.valid_pwd)
        self.assertTrue(result.ok, result.message)
        _, params, headers = self.state.login_requests[0]
        self.assertEqual(params["wlan_user_ip"], "10.45.0.100")
        self.assertEqual(params["wlan_ac_ip"], "172.16.254.6")
        self.assertEqual(params["wlan_ac_name"], "gdut-ac")
        self.assertEqual(params["wlan_user_ipv6"], "")
        self.assertEqual(headers.get("Referer"), url)

    def test_base_portal_auto_detects_wifi_ip_and_default_ac_ip(self):
        core._detect_wifi_ipv4 = lambda: "10.45.82.206"
        client = core.PortalClient(self.base_url, timeout=2)
        result = client.authenticate(self.state.valid_user, self.state.valid_pwd)
        self.assertTrue(result.ok, result.message)
        _, params, _ = self.state.login_requests[0]
        self.assertEqual(params["wlan_user_ip"], "10.45.82.206")
        self.assertEqual(params["wlan_ac_ip"], core.DEFAULT_WLAN_AC_IP)

    def test_stale_wlanuserip_is_replaced_by_detected_wifi_ip(self):
        core._detect_wifi_ipv4 = lambda: "10.45.82.206"
        url = (self.base_url + "/a79.htm?wlanuserip=10.45.3.75"
               "&wlanacname=&wlanacip=172.16.254.6")
        client = core.PortalClient(url, timeout=2)
        result = client.authenticate(self.state.valid_user, self.state.valid_pwd)
        self.assertTrue(result.ok, result.message)
        _, params, _ = self.state.login_requests[0]
        self.assertEqual(params["wlan_user_ip"], "10.45.82.206")
        self.assertEqual(params["wlan_ac_ip"], "172.16.254.6")

    def test_missing_wifi_ip_reports_clear_error(self):
        client = core.PortalClient("http://10.0.3.6", timeout=2)
        result = client.authenticate(self.state.valid_user, self.state.valid_pwd)
        self.assertFalse(result.ok)
        self.assertIn("校园 Wi-Fi", result.message)
        self.assertEqual(self.state.login_requests, [])

    def test_vlan_operator_confirmation_step_retries_with_r1(self):
        self.state.login_mode = "operator_confirm"
        client = core.PortalClient(self.base_url, timeout=2)
        result = client.authenticate(self.state.valid_user, self.state.valid_pwd)
        self.assertTrue(result.ok, result.message)
        self.assertEqual([r["r"] for r in self.state.operator_requests], ["0", "1"])

    def test_vlan_operator_reject_is_reported(self):
        self.state.login_mode = "operator_fail"
        client = core.PortalClient(self.base_url, timeout=2)
        result = client.authenticate(self.state.valid_user, self.state.valid_pwd)
        self.assertFalse(result.ok)
        self.assertIn("停机", result.message)
        self.assertEqual(self.state.login_requests, [])

    def test_wrong_password_returns_message_and_fatal_auth(self):
        client = core.PortalClient(self.base_url, timeout=2)
        result = client.authenticate(self.state.valid_user, "wrong-password")
        self.assertFalse(result.ok)
        self.assertIn("密码错误", result.message)
        info = core.classify_auth_error(result)
        self.assertEqual(info.fatal, "auth")
        self.assertEqual(info.short, "账号或密码错误")

    def test_unknown_user_disabled_and_already_online_are_fatal(self):
        client = core.PortalClient(self.base_url, timeout=2)
        for user, short in (("unknownuser", "账号不存在"), ("disabled", "账号状态异常"),
                            ("already", "账号已在线")):
            with self.subTest(user=user):
                result = client.authenticate(user, "whatever")
                self.assertFalse(result.ok)
                info = core.classify_auth_error(result)
                self.assertEqual(info.fatal, "auth")
                self.assertEqual(info.short, short)

    def test_disconnect_after_login_is_confirmed_by_status(self):
        self.state.login_mode = "disconnect_success"
        client = core.PortalClient(self.base_url, timeout=2)
        result = client.authenticate(self.state.valid_user, self.state.valid_pwd)
        self.assertTrue(result.ok, result.message)
        self.assertTrue(self.state.online)

    def test_login_ok_but_status_still_offline_is_failure(self):
        self.state.login_mode = "ok_but_offline"
        client = core.PortalClient(self.base_url, timeout=2)
        result = client.authenticate(self.state.valid_user, self.state.valid_pwd)
        self.assertFalse(result.ok)
        self.assertIn("状态仍为未认证", result.message)
        info = core.classify_auth_error(result)
        self.assertIsNone(info.fatal)

    def test_login_http_404_is_fatal_config(self):
        self.state.login_mode = "http404"
        client = core.PortalClient(self.base_url, timeout=2)
        result = client.authenticate(self.state.valid_user, self.state.valid_pwd)
        self.assertFalse(result.ok)
        self.assertEqual(result.fatal_hint, "config")
        info = core.classify_auth_error(result)
        self.assertEqual(info.fatal, "config")

    def test_login_http_500_is_transient(self):
        self.state.login_mode = "http500"
        client = core.PortalClient(self.base_url, timeout=2)
        result = client.authenticate(self.state.valid_user, self.state.valid_pwd)
        self.assertFalse(result.ok)
        self.assertIn("500", result.message)
        info = core.classify_auth_error(result)
        self.assertIsNone(info.fatal)

    def test_login_bad_json_is_transient(self):
        self.state.login_mode = "badjson"
        client = core.PortalClient(self.base_url, timeout=2)
        result = client.authenticate(self.state.valid_user, self.state.valid_pwd)
        self.assertFalse(result.ok)
        info = core.classify_auth_error(result)
        self.assertIsNone(info.fatal)

    def test_login_empty_message_uses_safe_fallback(self):
        self.state.login_mode = "empty_msg"
        client = core.PortalClient(self.base_url, timeout=2)
        result = client.authenticate("someuser", "somepass")
        self.assertFalse(result.ok)
        self.assertEqual(result.message, "门户未返回具体原因，请稍后重试")
        self.assertIsNone(core.classify_auth_error(result).fatal)

    def test_generic_failure_message_is_transient(self):
        self.state.login_mode = "transport_error"
        client = core.PortalClient(self.base_url, timeout=2)
        result = client.authenticate(self.state.valid_user, self.state.valid_pwd)
        self.assertFalse(result.ok)
        self.assertEqual(result.message, "AC认证失败")
        self.assertIsNone(core.classify_auth_error(result).fatal)

    def test_unreachable_portal_reports_network_error(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        client = core.PortalClient(f"http://127.0.0.1:{port}", timeout=0.5)
        with self.assertRaises(core.PortalNetworkError):
            client.check_status()
        result = client.authenticate("user", "pass")
        self.assertFalse(result.ok)
        self.assertTrue("无法连接认证服务器" in result.message or "超时" in result.message, result.message)
        self.assertIsNone(core.classify_auth_error(result).fatal)

    def test_portal_client_bypasses_environment_proxy(self):
        saved = {k: os.environ.get(k) for k in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy")}
        try:
            for key in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"):
                os.environ[key] = "http://127.0.0.1:1"
            for key in ("NO_PROXY", "no_proxy"):
                os.environ.pop(key, None)
            self.state.online = True
            self.state.uid = "2026000001"
            client = core.PortalClient(self.base_url, timeout=2)
            status = client.check_status()
            self.assertTrue(status.online)
            result = client.authenticate(self.state.valid_user, self.state.valid_pwd)
            self.assertTrue(result.ok, result.message)
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    def test_service_handles_missing_credentials(self):
        service = core.PortalAuthService(lambda url, timeout: core.PortalClient(self.base_url, timeout))
        result = service.authenticate({"portal_url": self.base_url, "username": "", "request_timeout_seconds": 2}, "")
        self.assertFalse(result.ok)
        self.assertEqual(result.fatal_hint, "auth")

    def test_service_reports_status_error(self):
        service = core.PortalAuthService(lambda url, timeout: core.PortalClient(self.base_url, timeout))
        self.state.status_fail = True
        status = service.check_online({"portal_url": self.base_url, "request_timeout_seconds": 2})
        self.assertFalse(status.online)
        self.assertIn("503", status.error)

    def test_classify_binding_and_password_variants(self):
        for message, short in (("MAC地址绑定失败", "终端绑定受限"),
                               ("password incorrect", "账号或密码错误"),
                               ("账号已欠费", "账号状态异常")):
            info = core.classify_auth_error(core.AuthResult(False, message))
            self.assertEqual(info.fatal, "auth", message)
            self.assertEqual(info.short, short, message)


class JsonpTests(unittest.TestCase):
    def test_parse_jsonp_with_whitespace_and_gbk_text(self):
        raw = "    dr1003({\"result\":0,\"msg\":\"密码错误\"})   ".encode("gbk")
        text = core.decode_portal_bytes(raw, "gbk")
        data = core.parse_jsonp(text)
        self.assertEqual(data["result"], 0)
        self.assertEqual(data["msg"], "密码错误")

    def test_parse_plain_json(self):
        self.assertEqual(core.parse_jsonp('{"result": 1, "uid": "2026000001"}'), {"result": 1, "uid": "2026000001"})

    def test_parse_invalid_raises_protocol_error(self):
        for bad in ("", "   ", "not json", "cb()", "cb([1,2])", "<html>err</html>"):
            with self.subTest(bad=bad):
                with self.assertRaises(core.PortalProtocolError):
                    core.parse_jsonp(bad)

    def test_extract_message(self):
        self.assertEqual(core.extract_message({"msg": " 密码错误 "}), "密码错误")
        self.assertEqual(core.extract_message({"msga": "err"}), "err")
        self.assertEqual(core.extract_message({"msg": "", "info": "x"}), "x")
        self.assertEqual(core.extract_message({}), "")


class ConfigStoreTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def write_raw(self, data):
        (self.dir / "config.json").write_text(
            json.dumps(data, ensure_ascii=False), encoding="utf-8"
        )

    def test_default_config_created(self):
        store = core.ConfigStore(self.dir)
        cfg, pwd = store.snapshot()
        self.assertEqual(cfg["portal_url"], "http://10.0.3.6")
        self.assertEqual(cfg["username"], "")
        self.assertEqual(cfg["toast_duration_seconds"], 2)
        self.assertEqual(cfg["retry_delays_seconds"], [3, 5, 10, 20, 30])
        self.assertEqual(pwd, "")
        self.assertTrue((self.dir / "config.json").exists())
        self.assertIsNone(store.last_error)

    def test_plaintext_password_migrates_and_clears(self):
        self.write_raw({
            "portal_url": "http://10.0.3.6/",
            "username": "2026000001",
            "password": "plain-secret",
        })
        store = core.ConfigStore(self.dir)
        cfg, pwd = store.snapshot()
        self.assertEqual(cfg["portal_url"], "http://10.0.3.6")
        self.assertEqual(pwd, "plain-secret")
        self.assertEqual(cfg["password"], "")
        text = (self.dir / "config.json").read_text(encoding="utf-8")
        self.assertNotIn("plain-secret", text)
        blob = (self.dir / "secret.bin").read_bytes()
        self.assertNotIn(b"plain-secret", blob)
        again = core.ConfigStore(self.dir)
        self.assertEqual(again.snapshot()[1], "plain-secret")

    def test_password_without_username_ignored(self):
        self.write_raw({"username": "", "password": "orphan"})
        store = core.ConfigStore(self.dir)
        self.assertEqual(store.snapshot()[1], "")
        self.assertNotIn("orphan", (self.dir / "config.json").read_text(encoding="utf-8"))

    def test_save_validation_and_update(self):
        store = core.ConfigStore(self.dir)
        store.save_settings("http://10.0.3.6/", " 2026000001 ", "p@ss!")
        cfg, pwd = store.snapshot()
        self.assertEqual(cfg["portal_url"], "http://10.0.3.6")
        self.assertEqual(cfg["username"], "2026000001")
        self.assertEqual(pwd, "p@ss!")
        self.assertNotIn("p@ss!", (self.dir / "config.json").read_text(encoding="utf-8"))

        for url, user, pwd_text in (
            ("", "u", "p"),
            ("ftp://10.0.3.6", "u", "p"),
            ("not-a-url", "u", "p"),
            ("http://10.0.3.6", "", "p"),
            ("http://10.0.3.6", "u", ""),
        ):
            with self.subTest(url=url, user=user, pwd=pwd_text):
                with self.assertRaises(ValueError):
                    store.save_settings(url, user, pwd_text)

    def test_external_reload_and_invalid_json_keeps_previous(self):
        store = core.ConfigStore(self.dir)
        store.save_settings("http://10.0.3.6", "olduser", "oldpass")
        self.write_raw({"portal_url": "http://10.0.3.7", "username": "newuser", "password": "newpass"})
        changed, error = store.reload_if_changed()
        self.assertTrue(changed)
        self.assertIsNone(error)
        cfg, pwd = store.snapshot()
        self.assertEqual(cfg["portal_url"], "http://10.0.3.7")
        self.assertEqual(cfg["username"], "newuser")
        self.assertEqual(pwd, "newpass")

        (self.dir / "config.json").write_text("{broken", encoding="utf-8")
        changed, error = store.reload_if_changed()
        self.assertFalse(changed)
        self.assertIsNotNone(error)
        cfg, pwd = store.snapshot()
        self.assertEqual(cfg["username"], "newuser")
        self.assertEqual(pwd, "newpass")

    def test_normalise_invalid_values(self):
        cfg = core.normalise_config({
            "portal_url": "ftp://bad",
            "username": 123,
            "check_interval_seconds": 0,
            "retry_delays_seconds": "bad",
            "request_timeout_seconds": 999,
            "toast_duration_seconds": 999,
            "toast_sound": "yes",
        })
        self.assertEqual(cfg["portal_url"], "http://10.0.3.6")
        self.assertEqual(cfg["username"], "")
        self.assertEqual(cfg["check_interval_seconds"], 1)
        self.assertEqual(cfg["retry_delays_seconds"], [3, 5, 10, 20, 30])
        self.assertEqual(cfg["request_timeout_seconds"], 120)
        self.assertEqual(cfg["toast_duration_seconds"], 60)
        self.assertIs(cfg["toast_sound"], False)
        cfg2 = core.normalise_config({"retry_delays_seconds": [1, "x", 2.5], "portal_url": "https://a.example:801/portal/"})
        self.assertEqual(cfg2["retry_delays_seconds"], [1, 2.5])
        self.assertEqual(cfg2["portal_url"], "https://a.example:801/portal")

    def test_format_elapsed(self):
        self.assertEqual(core.format_elapsed(0.3), "不到 1 秒")
        self.assertEqual(core.format_elapsed(4.2), "4 秒")
        self.assertEqual(core.format_elapsed(65), "1 分 5 秒")
        self.assertEqual(core.format_elapsed(120), "2 分钟")


@unittest.skipUnless(os.name == "nt", "DPAPI 仅适用于 Windows")
class DpapiTests(unittest.TestCase):
    def test_roundtrip(self):
        payload = "包含中文和符号的密码 !@# 123".encode("utf-8")
        blob = core.dpapi_protect(payload)
        self.assertNotEqual(blob, payload)
        self.assertEqual(core.dpapi_unprotect(blob), payload)


# ---------------------------------------------------------------------------
# 监控状态机测试（假服务，不访问网络）
# ---------------------------------------------------------------------------

class FakeStore:
    def __init__(self, **overrides):
        self.cfg = {
            "portal_url": "http://10.0.3.6",
            "username": "2026000001",
            "password": "",
            "check_interval_seconds": 0.01,
            "retry_delays_seconds": [0.01],
            "request_timeout_seconds": 2,
            "toast_duration_seconds": 2,
            "toast_sound": False,
        }
        self.cfg.update(overrides)
        self.password = "secret"

    def snapshot(self):
        return copy.deepcopy(self.cfg), self.password


class FakeService:
    def __init__(self, online=False, error=""):
        self.online = online
        self.error = error
        self.results: list[core.AuthResult] = []
        self.auth_calls = 0

    def check_online(self, cfg):
        return core.StatusCheck(self.online, "2026000001" if self.online else "",
                                "" if self.online else self.error)

    def authenticate(self, cfg, password):
        self.auth_calls += 1
        result = self.results.pop(0) if self.results else core.AuthResult(True, "认证成功")
        if result.ok:
            self.online = True
        return result


class MonitorHarness:
    def __init__(self, service, store=None):
        self.service = service
        self.store = store or FakeStore()
        self.events = []
        self.stop = threading.Event()
        self.wake = threading.Event()
        self.monitor = core.Monitor(
            service=service, store=self.store, emit=self.events.append,
            stop_event=self.stop, wake_event=self.wake,
        )

    def start(self):
        self.monitor.start()
        return self

    def stop_monitor(self):
        self.stop.set()
        self.wake.set()
        self.monitor.join(2.0)
        if self.monitor.is_alive():
            raise AssertionError("监控线程未能停止")

    def toasts(self, kind=None):
        return [
            e for e in list(self.events)
            if e[0] == "toast" and (kind is None or e[1] == kind)
        ]

    def statuses(self):
        return [e for e in list(self.events) if e[0] == "status"]

    def wait_for(self, predicate, timeout=3.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            time.sleep(0.005)
        return False


class MonitorTests(unittest.TestCase):
    def test_start_online_no_toast(self):
        service = FakeService(online=True)
        h = MonitorHarness(service).start()
        try:
            self.assertTrue(h.wait_for(lambda: any(e[1] == "connected" for e in h.statuses())))
            time.sleep(0.06)
            self.assertEqual(h.toasts(), [])
            self.assertEqual(service.auth_calls, 0)
            self.assertEqual(h.statuses()[-1], ("status", "connected", "10.0.3.6：已认证"))
        finally:
            h.stop_monitor()

    def test_startup_offline_authenticates_automatically(self):
        service = FakeService(online=False)
        h = MonitorHarness(service).start()
        try:
            self.assertTrue(h.wait_for(lambda: h.toasts("success")))
            self.assertEqual(h.toasts("info")[0][2], "正在自动认证")
            self.assertEqual(h.toasts("success")[0][2], "自动认证成功")
            self.assertIn("10.0.3.6", h.toasts("success")[0][3])
            self.assertEqual(service.auth_calls, 1)
            self.assertEqual(h.statuses()[-1][1], "connected")
        finally:
            h.stop_monitor()

    def test_disconnect_triggers_reauth(self):
        service = FakeService(online=True)
        h = MonitorHarness(service).start()
        try:
            self.assertTrue(h.wait_for(lambda: any(e[1] == "connected" for e in h.statuses())))
            service.online = False
            self.assertTrue(h.wait_for(lambda: h.toasts("success")))
            kinds_titles = [(e[1], e[2]) for e in h.toasts()]
            self.assertIn(("warning", "校园网已断开"), kinds_titles)
            self.assertIn(("success", "网络已重新认证"), kinds_titles)
            self.assertIn("校园网认证已恢复", h.toasts("success")[0][3])
            self.assertEqual(service.auth_calls, 1)
        finally:
            h.stop_monitor()

    def test_transient_failure_retries_then_succeeds(self):
        service = FakeService(online=False)
        service.results = [
            core.AuthResult(False, "连接认证服务器超时"),
            core.AuthResult(True, "认证成功"),
        ]
        store = FakeStore(retry_delays_seconds=[2])
        h = MonitorHarness(service, store).start()
        try:
            self.assertTrue(h.wait_for(lambda: h.toasts("success")))
            retry = h.toasts("retry")[0]
            self.assertEqual(retry[2], "认证失败，正在重试")
            self.assertIn("连接认证服务器超时", retry[3])
            self.assertIn("2 秒后进行第 2 次尝试", retry[3])
            self.assertIn("第 2 次尝试", h.toasts("success")[0][3])
            self.assertEqual(service.auth_calls, 2)
        finally:
            h.stop_monitor()

    def test_wrong_password_pauses_until_wake(self):
        service = FakeService(online=False)
        service.results = [
            core.AuthResult(False, "密码错误"),
            core.AuthResult(True, "认证成功"),
        ]
        h = MonitorHarness(service).start()
        try:
            self.assertTrue(h.wait_for(lambda: h.toasts("error")))
            error = h.toasts("error")[0]
            self.assertEqual(error[2], "自动认证已暂停")
            self.assertIn("密码错误", error[3])
            self.assertIn("控制窗口", error[3])
            self.assertTrue(h.wait_for(lambda: h.statuses()[-1][1] == "paused"))
            time.sleep(0.08)
            self.assertEqual(service.auth_calls, 1, "密码错误后不应继续反复尝试")

            h.wake.set()
            self.assertTrue(h.wait_for(lambda: h.toasts("success")))
            self.assertEqual(service.auth_calls, 2)
            self.assertIn("正在重新认证", [e[2] for e in h.toasts("info")])
            self.assertEqual(h.toasts("success")[0][2], "网络已重新认证")
        finally:
            h.stop_monitor()

    def test_config_fatal_pauses(self):
        service = FakeService(online=False)
        service.results = [core.AuthResult(False, "认证接口不可用（HTTP 404），请检查认证地址", fatal_hint="config")]
        h = MonitorHarness(service).start()
        try:
            self.assertTrue(h.wait_for(lambda: h.toasts("error")))
            self.assertIn("认证地址", h.toasts("error")[0][3])
            self.assertTrue(h.wait_for(lambda: h.statuses()[-1][1] == "paused"))
            time.sleep(0.06)
            self.assertEqual(service.auth_calls, 1)
        finally:
            h.stop_monitor()

    def test_toast_duration_is_two_seconds_for_all_kinds(self):
        service = FakeService(online=False)
        service.results = [core.AuthResult(False, "密码错误")]
        h = MonitorHarness(service).start()
        try:
            self.assertTrue(h.wait_for(lambda: h.toasts("error")))
            for toast in h.toasts():
                self.assertEqual(toast[4], 2, "所有提示默认显示 2 秒")
        finally:
            h.stop_monitor()

    def test_second_disconnect_triggers_again(self):
        service = FakeService(online=True)
        h = MonitorHarness(service).start()
        try:
            self.assertTrue(h.wait_for(lambda: any(e[1] == "connected" for e in h.statuses())))
            for round_no in (1, 2):
                service.online = False
                self.assertTrue(
                    h.wait_for(lambda n=round_no: len(h.toasts("success")) >= n),
                    f"第 {round_no} 次掉线未完成重连",
                )
                self.assertEqual(service.auth_calls, round_no)
                time.sleep(0.03)
        finally:
            h.stop_monitor()


if __name__ == "__main__":
    unittest.main(verbosity=2)
