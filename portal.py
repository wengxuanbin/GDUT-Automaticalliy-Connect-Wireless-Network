"""GDUT 无线校园网自动认证核心模块：配置存储、Dr.COM 网页认证与自动重连状态机。

认证站点（默认 http://10.0.3.6）实际协议来自门户页面自带的 a41.js / a40.js：
- 在线检测：GET {portal}/drcom/chkstatus?callback=dr1003&_=... → JSONP，result=1 表示已认证；
- 登录：GET {portal}/drcom/login?callback=dr1003&DDDDD=<账号>&upass=<密码>&0MKKey=123456
        &R1=0&R2=&R3=0&R6=0&para=00&v6ip=&terminal_type=1&lang=zh-cn&jsVersion=4.0&v=...
        登录后再用 /drcom/chkstatus 复核（服务端有时直接断开连接但实际已上线）。

本模块不依赖图形界面，便于单元测试。
"""
from __future__ import annotations

import copy
import ctypes
import http.client
import json
import logging
import math
import os
import re
import socket
import threading
import time
from ctypes import wintypes
from dataclasses import dataclass, field
from http.cookiejar import CookieJar
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode, urlparse
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener

logger = logging.getLogger("autoauth")

APP_TITLE = "GDUT 自动认证"
DEFAULT_PORTAL_URL = "http://10.0.3.6"
# 门户登录参数缺少 wlanacip 时使用的默认 AC 地址（广东工业大学校园网）
DEFAULT_WLAN_AC_IP = "172.16.254.6"

DEFAULT_CONFIG: dict[str, Any] = {
    "portal_url": "http://10.0.3.6",
    "username": "",
    "password": "",
    "check_interval_seconds": 3,
    "retry_delays_seconds": [3, 5, 10, 20, 30],
    "request_timeout_seconds": 8,
    "toast_duration_seconds": 2,
    "toast_sound": False,
}

MUTEX_NAME = "Local\\GDUT_AutoAuth_SingleInstance"
RUN_KEY_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_VALUE_NAME = "GDUT_AutoAuth"

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)
JSONP_CALLBACK = "dr1003"


def make_default_config() -> dict[str, Any]:
    return copy.deepcopy(DEFAULT_CONFIG)


# ---------------------------------------------------------------------------
# Windows DPAPI 密码保护
# ---------------------------------------------------------------------------

class _DataBlob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.c_void_p)]


_crypt32 = None
_kernel32 = None


def _win32_crypt():
    global _crypt32, _kernel32
    if _crypt32 is None:
        crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        crypt32.CryptProtectData.argtypes = [
            ctypes.POINTER(_DataBlob), wintypes.LPCWSTR, ctypes.POINTER(_DataBlob),
            ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_DataBlob),
        ]
        crypt32.CryptProtectData.restype = wintypes.BOOL
        crypt32.CryptUnprotectData.argtypes = [
            ctypes.POINTER(_DataBlob), ctypes.c_void_p, ctypes.POINTER(_DataBlob),
            ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_DataBlob),
        ]
        crypt32.CryptUnprotectData.restype = wintypes.BOOL
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p
        _crypt32, _kernel32 = crypt32, kernel32
    return _crypt32, _kernel32


def dpapi_protect(data: bytes) -> bytes:
    """使用当前 Windows 用户的 DPAPI 密钥加密数据。"""
    crypt32, kernel32 = _win32_crypt()
    buf = ctypes.create_string_buffer(data, len(data))
    in_blob = _DataBlob(len(data), ctypes.cast(buf, ctypes.c_void_p))
    out_blob = _DataBlob()
    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob), APP_TITLE, None, None, None, 0x1, ctypes.byref(out_blob)
    )
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def dpapi_unprotect(blob: bytes) -> bytes:
    """解密由 dpapi_protect 生成的数据（仅当前 Windows 用户可解密）。"""
    crypt32, kernel32 = _win32_crypt()
    buf = ctypes.create_string_buffer(blob, len(blob))
    in_blob = _DataBlob(len(blob), ctypes.cast(buf, ctypes.c_void_p))
    out_blob = _DataBlob()
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob), None, None, None, None, 0x1, ctypes.byref(out_blob)
    )
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


# ---------------------------------------------------------------------------
# 配置读写
# ---------------------------------------------------------------------------

class ConfigError(Exception):
    """config.json 无法读取或格式错误。"""


def _clean_number(value: Any, default: int | float, lo: float, hi: float) -> int | float:
    if isinstance(value, bool):
        return default
    try:
        num = float(value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(num):
        return default
    num = min(max(num, lo), hi)
    return int(num) if num.is_integer() else num


def normalise_portal_url(value: Any) -> Optional[str]:
    """校验 http/https 认证地址，返回去掉末尾斜杠的地址；无效返回 None。"""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > 512:
        return None
    try:
        parsed = urlparse(text)
    except ValueError:
        return None
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return None
    return text.rstrip("/")


def normalise_config(raw: Any) -> dict[str, Any]:
    """把任意来源的配置整理成完整、合法的配置字典（password 始终为空）。"""
    if not isinstance(raw, dict):
        raw = {}
    cfg = make_default_config()

    portal_url = normalise_portal_url(raw.get("portal_url"))
    if portal_url:
        cfg["portal_url"] = portal_url

    username = raw.get("username")
    cfg["username"] = username.strip() if isinstance(username, str) else ""

    cfg["check_interval_seconds"] = _clean_number(
        raw.get("check_interval_seconds"), 3, 1, 600
    )
    delays_raw = raw.get("retry_delays_seconds")
    if isinstance(delays_raw, (list, tuple)) and delays_raw:
        delays = []
        for item in delays_raw[:20]:
            cleaned = _clean_number(item, 0, 1, 3600)
            if cleaned:
                delays.append(cleaned)
        if delays:
            cfg["retry_delays_seconds"] = delays

    cfg["request_timeout_seconds"] = _clean_number(
        raw.get("request_timeout_seconds"), 8, 1, 120
    )
    cfg["toast_duration_seconds"] = _clean_number(
        raw.get("toast_duration_seconds"), 2, 1, 60
    )
    sound = raw.get("toast_sound")
    cfg["toast_sound"] = sound if isinstance(sound, bool) else False
    cfg["password"] = ""
    return cfg


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    tmp.replace(path)


class ConfigStore:
    """线程安全的配置存储：config.json 存普通配置；密码经 DPAPI 加密存 secret.bin。"""

    def __init__(self, base_dir: str | Path):
        self.base_dir = Path(base_dir)
        self.config_path = self.base_dir / "config.json"
        self.secret_path = self.base_dir / "secret.bin"
        self._lock = threading.RLock()
        self._data = make_default_config()
        self._password = ""
        self._mtime_ns: Optional[int] = None
        self.last_error: Optional[str] = None
        self.load_initial()

    def _read_secret_locked(self) -> str:
        try:
            blob = self.secret_path.read_bytes()
        except FileNotFoundError:
            return ""
        except OSError as exc:
            logger.warning("读取 secret.bin 失败：%s", exc)
            return ""
        if not blob:
            return ""
        try:
            return dpapi_unprotect(blob).decode("utf-8")
        except Exception as exc:  # 换了 Windows 用户或文件损坏
            logger.warning("无法解密已保存的密码（可能需要重新设置）：%s", exc)
            return ""

    def _write_config_locked(self, data: dict[str, Any]) -> None:
        text = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
        _atomic_write_bytes(self.config_path, text.encode("utf-8"))
        self._mtime_ns = self.config_path.stat().st_mtime_ns

    def _load_from_disk_locked(self) -> None:
        try:
            st = self.config_path.stat()
            self._mtime_ns = st.st_mtime_ns
            raw_text = self.config_path.read_text(encoding="utf-8-sig")
        except FileNotFoundError:
            data = make_default_config()
            self._write_config_locked(data)
            self._data = data
            self._password = ""
            return
        except OSError as exc:
            raise ConfigError(f"无法读取 config.json：{exc}") from exc

        try:
            raw = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise ConfigError(f"config.json 不是合法的 JSON（第 {exc.lineno} 行）：{exc.msg}") from exc
        if not isinstance(raw, dict):
            raise ConfigError("config.json 顶层必须是一个 JSON 对象")

        data = normalise_config(raw)
        plain = raw.get("password")
        plain = plain if isinstance(plain, str) else ""
        password = ""
        needs_rewrite = False

        if plain:
            needs_rewrite = True
            if data["username"]:
                try:
                    _atomic_write_bytes(self.secret_path, dpapi_protect(plain.encode("utf-8")))
                except Exception as exc:
                    raise ConfigError(f"无法加密 config.json 中的明文密码：{exc}") from exc
                password = plain
                logger.info("已把 config.json 中的明文密码迁移到加密文件 secret.bin")
            else:
                logger.warning("config.json 中填写了 password 但未填写 username，已忽略并清除明文密码")
        else:
            password = self._read_secret_locked()

        data["password"] = ""
        if needs_rewrite:
            try:
                self._write_config_locked(data)
            except OSError as exc:
                logger.warning("清除 config.json 中的明文密码失败：%s", exc)

        self._data = data
        self._password = password

    def load_initial(self) -> Optional[str]:
        with self._lock:
            try:
                self._load_from_disk_locked()
                self.last_error = None
            except ConfigError as exc:
                logger.error("读取配置失败：%s；本次使用默认配置", exc)
                self._data = make_default_config()
                self._password = ""
                self.last_error = str(exc)
            return self.last_error

    def reload_if_changed(self) -> tuple[bool, Optional[str]]:
        """检测 config.json 是否被外部修改并重新加载，返回 (changed, error)。"""
        with self._lock:
            try:
                mtime = self.config_path.stat().st_mtime_ns
            except FileNotFoundError:
                mtime = None
            if mtime is not None and mtime == self._mtime_ns:
                return False, None
            try:
                self._load_from_disk_locked()
                self.last_error = None
                logger.info("检测到 config.json 变化，已重新加载配置")
                return True, None
            except ConfigError as exc:
                try:
                    if self.config_path.exists():
                        self._mtime_ns = self.config_path.stat().st_mtime_ns
                except OSError:
                    pass
                self.last_error = str(exc)
                logger.warning("重新加载 config.json 失败：%s", exc)
                return False, str(exc)

    def snapshot(self) -> tuple[dict[str, Any], str]:
        """返回 (配置副本, 解密后的密码)。密码不会出现在配置字典里。"""
        with self._lock:
            return copy.deepcopy(self._data), self._password

    def save_settings(self, portal_url: str, username: str, password: str) -> None:
        url = normalise_portal_url(portal_url or "")
        if not url:
            raise ValueError("认证地址格式不正确，应为 http:// 或 https:// 开头的地址，例如 http://10.0.3.6")
        user = (username or "").strip()
        pwd = password or ""
        if not user:
            raise ValueError("请输入校园网账号")
        if not pwd:
            raise ValueError("请输入校园网密码")

        try:
            encrypted = dpapi_protect(pwd.encode("utf-8"))
        except Exception as exc:
            raise ValueError(f"密码加密失败：{exc}") from exc

        with self._lock:
            data = copy.deepcopy(self._data)
            data["portal_url"] = url
            data["username"] = user
            data["password"] = ""
            try:
                _atomic_write_bytes(self.secret_path, encrypted)
            except OSError as exc:
                raise ValueError(f"无法保存加密密码：{exc}") from exc
            try:
                self._write_config_locked(data)
            except OSError as exc:
                raise ValueError(f"无法写入 config.json：{exc}") from exc
            self._data = data
            self._password = pwd
            self.last_error = None


# ---------------------------------------------------------------------------
# Dr.COM 门户 HTTP 客户端
# ---------------------------------------------------------------------------

class PortalError(Exception):
    """门户访问异常基类。"""


class PortalNetworkError(PortalError):
    def __init__(self, message: str, disconnected: bool = False):
        super().__init__(message)
        self.disconnected = disconnected


class PortalHttpError(PortalError):
    def __init__(self, message: str, http_status: int):
        super().__init__(message)
        self.http_status = http_status


class PortalProtocolError(PortalError):
    """返回内容不是合法的 JSONP/JSON。"""


@dataclass
class PortalStatus:
    online: bool
    uid: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class StatusCheck:
    online: bool
    uid: str = ""
    error: str = ""


@dataclass
class AuthResult:
    ok: bool
    message: str = ""
    fatal_hint: Optional[str] = None  # "auth" | "config" | None
    raw: Optional[dict[str, Any]] = None


@dataclass
class AuthErrorInfo:
    short: str
    message: str
    fatal: Optional[str] = None


def decode_portal_bytes(raw: bytes, charset: Optional[str] = None) -> str:
    candidates: list[str] = []
    if charset:
        candidates.append(charset)
    candidates.extend(["utf-8", "gb18030", "gbk"])
    for enc in candidates:
        try:
            return raw.decode(enc)
        except (LookupError, UnicodeDecodeError):
            continue
    return raw.decode("gb18030", errors="replace")


def parse_jsonp(text: str, callback: str = JSONP_CALLBACK) -> dict[str, Any]:
    """解析 Dr.COM 返回的 JSONP（callback({...});）或纯 JSON 对象。"""
    s = (text or "").strip()
    if not s:
        raise PortalProtocolError("认证服务器返回空内容")
    if s.startswith("{"):
        try:
            data = json.loads(s)
        except json.JSONDecodeError as exc:
            raise PortalProtocolError("认证服务器返回的 JSON 无法解析") from exc
    else:
        match = re.match(r"^[A-Za-z_$][\w$.]*\s*\((.*)\)\s*;?$", s, re.S)
        if not match:
            raise PortalProtocolError("无法解析认证服务器返回内容")
        payload = match.group(1).strip()
        if not payload:
            raise PortalProtocolError("认证服务器返回内容为空")
        try:
            data = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise PortalProtocolError("认证服务器返回的 JSONP 内容无法解析") from exc
    if not isinstance(data, dict):
        raise PortalProtocolError("认证服务器返回的数据不是 JSON 对象")
    return data


def extract_message(data: dict[str, Any]) -> str:
    for key in ("msg", "msga", "message", "error", "err_msg", "info"):
        value = data.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _result_is_ok(value: Any) -> bool:
    if value is True:
        return True
    if isinstance(value, int):
        return value == 1
    if isinstance(value, str):
        return value.strip().lower() in ("1", "ok", "true", "success")
    return False


def _first_query_value(query: dict[str, list[str]], *keys: str) -> str:
    for key in keys:
        for value in query.get(key, []):
            text = (value or "").strip()
            if text:
                return text
    return ""


class _IpAddrString(ctypes.Structure):
    pass


_IpAddrString._fields_ = [
    ("Next", ctypes.POINTER(_IpAddrString)),
    ("IpAddress", ctypes.c_char * 16),
    ("IpMask", ctypes.c_char * 16),
    ("Context", wintypes.DWORD),
]


class _IpAdapterInfo(ctypes.Structure):
    pass


_IpAdapterInfo._fields_ = [
    ("Next", ctypes.POINTER(_IpAdapterInfo)),
    ("ComboIndex", wintypes.DWORD),
    ("AdapterName", ctypes.c_char * 260),
    ("Description", ctypes.c_char * 132),
    ("AddressLength", wintypes.UINT),
    ("Address", ctypes.c_ubyte * 8),
    ("Index", wintypes.DWORD),
    ("Type", wintypes.UINT),
    ("DhcpEnabled", wintypes.UINT),
    ("CurrentIpAddress", ctypes.POINTER(_IpAddrString)),
    ("IpAddressList", _IpAddrString),
    ("GatewayList", _IpAddrString),
    ("DhcpServer", _IpAddrString),
    ("HaveWins", wintypes.BOOL),
    ("PrimaryWinsServer", _IpAddrString),
    ("SecondaryWinsServer", _IpAddrString),
    ("LeaseObtained", wintypes.LONG),
    ("LeaseExpires", wintypes.LONG),
]

_WIFI_TYPE_IEEE80211 = 71
_WIFI_KEYWORDS = ("wi-fi", "wifi", "wireless", "wlan", "802.11")


def _is_usable_ipv4(ip: str) -> bool:
    try:
        parts = [int(x) for x in ip.split(".")]
    except (TypeError, ValueError):
        return False
    if len(parts) != 4 or any(part < 0 or part > 255 for part in parts):
        return False
    if parts[0] in (0, 127) or parts[0] >= 224:
        return False
    return not (parts[0] == 169 and parts[1] == 254)


def _enumerate_wifi_adapters() -> list[dict[str, Any]]:
    """枚举 Windows 无线网卡及其有效 IPv4 地址（用 GetAdaptersInfo，不依赖默认路由）。"""
    if os.name != "nt":
        return []
    try:
        iphlpapi = ctypes.WinDLL("iphlpapi")
        get_adapters = iphlpapi.GetAdaptersInfo
        get_adapters.argtypes = [ctypes.POINTER(_IpAdapterInfo), ctypes.POINTER(wintypes.ULONG)]
        get_adapters.restype = wintypes.DWORD
        size = wintypes.ULONG(0)
        if get_adapters(None, ctypes.byref(size)) != 111 or not size.value:
            return []
        buffer = ctypes.create_string_buffer(size.value)
        if get_adapters(ctypes.cast(buffer, ctypes.POINTER(_IpAdapterInfo)), ctypes.byref(size)) != 0:
            return []
    except Exception:
        return []

    result: list[dict[str, Any]] = []
    node = ctypes.cast(buffer, ctypes.POINTER(_IpAdapterInfo))
    while node:
        adapter = node.contents
        description = adapter.Description.decode("mbcs", errors="replace") if adapter.Description else ""
        is_wifi = adapter.Type == _WIFI_TYPE_IEEE80211 or any(
            keyword in description.lower() for keyword in _WIFI_KEYWORDS
        )
        if is_wifi:
            ips: list[str] = []
            addr = ctypes.pointer(adapter.IpAddressList)
            while addr:
                ip = addr.contents.IpAddress.decode("ascii", errors="replace")
                if _is_usable_ipv4(ip):
                    ips.append(ip)
                if not addr.contents.Next:
                    break
                addr = addr.contents.Next
            if ips:
                gateways: list[str] = []
                gw = ctypes.pointer(adapter.GatewayList)
                while gw:
                    text = gw.contents.IpAddress.decode("ascii", errors="replace")
                    if text and text != "0.0.0.0":
                        gateways.append(text)
                    if not gw.contents.Next:
                        break
                    gw = gw.contents.Next
                result.append({"description": description, "ips": ips, "gateways": gateways})
        node = adapter.Next
    return result


def _detect_wifi_ipv4() -> str:
    """读取当前已连接校园 Wi-Fi 的 IPv4（优先有网关、10.x 网段的无线网卡地址）。

    不能使用默认路由探测：同时连接有线 PPP 时默认路由会走 Dr.COM，探到的会是 PPP 的 IP。
    """
    adapters = _enumerate_wifi_adapters()
    if not adapters:
        return ""

    def pick(adapter: dict[str, Any]) -> str:
        for ip in adapter["ips"]:
            if ip.startswith("10."):
                return str(ip)
        return str(adapter["ips"][0])

    def score(adapter: dict[str, Any]) -> tuple[int, int, str]:
        ip = pick(adapter)
        return (
            0 if adapter["gateways"] else 1,
            0 if ip.startswith("10.") else 1,
            str(adapter["description"]),
        )

    return pick(sorted(adapters, key=score)[0])


def _detect_local_ip(host: str) -> str:
    """获取访问认证服务器时本机使用的 IPv4 地址（仅用于回环/无无线网卡时的回退）。"""
    if not host:
        return ""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(2)
            sock.connect((host, 80))
            return sock.getsockname()[0]
    except OSError:
        return ""


class PortalClient:
    """Dr.COM 新版门户客户端（eportal login_method=1 + 内核 chkstatus 状态查询）。

    认证站点既可以填根地址（http://10.0.3.6），也可以直接填浏览器里的登录页地址
    （http://10.0.3.6/a79.htm?wlanuserip=<本机WiFiIP>&wlanacname=&wlanacip=<AC IP>），
    后者的查询参数会被用作认证请求里的 wlan_user_ip / wlan_ac_name / wlan_ac_ip。
    """

    EPORTAL_PORT = 801

    def __init__(self, portal_url: str, timeout: float = 8.0, opener=None):
        self.portal_url = portal_url.rstrip("/")
        parsed = urlparse(self.portal_url)
        self.parsed_url = parsed
        self.origin = f"{parsed.scheme}://{parsed.netloc}"
        host = parsed.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        # 测试或自定义部署显式带非标准端口时复用该端口；标准 80/443 或不带端口时用门户脚本里的 epHTTPPort=801
        if parsed.port and parsed.port not in (80, 443):
            eportal_netloc = parsed.netloc
        else:
            eportal_netloc = f"{host}:{self.EPORTAL_PORT}"
        self.eportal_base = f"{parsed.scheme}://{eportal_netloc}/eportal/portal/"

        query = parse_qs(parsed.query, keep_blank_values=True)
        self.wlan_user_ip = _first_query_value(query, "wlanuserip", "wlan_user_ip", "ip")
        self.wlan_ac_ip = _first_query_value(query, "wlanacip", "wlan_ac_ip", "acip") or DEFAULT_WLAN_AC_IP
        self.wlan_ac_name = _first_query_value(query, "wlanacname", "wlan_ac_name")
        mac = _first_query_value(query, "mac", "usermac", "wlanusermac", "wlan_user_mac", "umac")
        mac = re.sub(r"[^0-9A-Fa-f]", "", mac).lower()
        self.wlan_user_mac = mac or "000000000000"

        self.timeout = float(timeout)
        # 必须显式绕过系统/环境变量代理（HTTP_PROXY 等）：校园内网门户不应走代理
        self._opener = opener or build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))
        if parsed.path not in ("", "/") or parsed.query:
            self._referer = self.portal_url
        else:
            self._referer = self.portal_url + "/"

    def _fetch_jsonp(self, url: str, params: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        callback = JSONP_CALLBACK
        query: dict[str, Any] = {"callback": callback}
        if params:
            query.update(params)
        separator = "&" if "?" in url else "?"
        target = f"{url}{separator}{urlencode(query)}"
        request = Request(
            target,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "*/*",
                "Accept-Language": "zh-CN,zh;q=0.9",
                "Referer": self._referer,
            },
        )
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                raw = response.read()
                charset = response.headers.get_content_charset() if response.headers else None
        except HTTPError as exc:
            try:
                err_charset = exc.headers.get_content_charset() if exc.headers else None
                detail = decode_portal_bytes(exc.read(), err_charset).strip().splitlines()
                detail_text = detail[0] if detail else ""
            except Exception:
                detail_text = ""
            suffix = f"（{detail_text[:120]}）" if detail_text and exc.code not in (400, 404, 405) else ""
            raise PortalHttpError(f"认证服务器返回 HTTP {exc.code}{suffix}", exc.code) from exc
        except (http.client.RemoteDisconnected, ConnectionResetError, BrokenPipeError,
                http.client.BadStatusLine, http.client.IncompleteRead) as exc:
            raise PortalNetworkError("认证服务器关闭了连接", disconnected=True) from exc
        except (TimeoutError, socket.timeout) as exc:
            raise PortalNetworkError("连接认证服务器超时") from exc
        except URLError as exc:
            reason = getattr(exc, "reason", exc)
            if isinstance(reason, (TimeoutError, socket.timeout)):
                raise PortalNetworkError("连接认证服务器超时") from exc
            if isinstance(reason, (ConnectionResetError, ConnectionAbortedError)):
                raise PortalNetworkError("认证服务器关闭了连接", disconnected=True) from exc
            raise PortalNetworkError(f"无法连接认证服务器（{reason}）") from exc
        except OSError as exc:
            raise PortalNetworkError(f"无法连接认证服务器（{exc}）") from exc
        text = decode_portal_bytes(raw, charset)
        return parse_jsonp(text, callback)

    def _jsonp_get(self, path: str, params: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        return self._fetch_jsonp(f"{self.origin}/{path.lstrip('/')}", params)

    def _eportal_call(self, endpoint: str, params: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        return self._fetch_jsonp(self.eportal_base + endpoint.lstrip("/"), params)

    def check_status(self) -> PortalStatus:
        data = self._jsonp_get("drcom/chkstatus", {})
        uid = str(data.get("uid") or data.get("AC") or "")
        return PortalStatus(online=_result_is_ok(data.get("result")), uid=uid, raw=data)

    def _vlan_operator(self, username: str) -> tuple[bool, str]:
        """新版门户 is_vlan=1 时的 custom/operator 校验；首次计费周期返回 fail，用 r=1 自动确认。"""
        for step in ("0", "1"):
            data = self._eportal_call("custom/operator", {"account": username, "r": step})
            code = str(data.get("code", "")).strip()
            result = str(data.get("result", "")).strip().lower()
            msg = extract_message(data)
            if code == "1":
                if result == "fail" and step == "0":
                    continue
                return True, msg
            return False, msg
        return False, ""

    def _resolve_wlan_user_ip(self) -> tuple[str, str]:
        """确定登录参数 wlan_user_ip：优先当前 Wi-Fi 网卡 IPv4，其次 URL 里的 wlanuserip。"""
        detected = _detect_wifi_ipv4()
        if detected:
            if self.wlan_user_ip and detected != self.wlan_user_ip:
                logger.info(
                    "检测到当前校园 Wi-Fi 地址 %s，自动替换认证地址中的旧 wlanuserip=%s",
                    detected, self.wlan_user_ip,
                )
            return detected, ""
        if self.wlan_user_ip:
            return self.wlan_user_ip, ""
        host = (self.parsed_url.hostname or "").lower()
        if host in ("127.0.0.1", "localhost", "::1"):
            local = _detect_local_ip(host)
            if local:
                return local, ""
        return "", "未检测到已连接校园 Wi-Fi 的有效 IPv4 地址，请先连接校园 Wi-Fi 后再试"

    def authenticate(self, username: str, password: str) -> AuthResult:
        """提交新版 eportal 登录并用 /drcom/chkstatus 复核。

        门户页面 a41.js/a40.js 中 login_method=1、is_vlan=1、account_prefix=1 时：
        0. 自动读取当前 Wi-Fi 网卡的 IPv4 作为 wlan_user_ip（同时连接有线 PPP 时不会误用 PPP IP）；
           wlanacip 缺省为 172.16.254.6；
        1. GET {origin}:801/eportal/portal/custom/operator?account=<账号>&r=0；
        2. GET {origin}:801/eportal/portal/login?...&login_method=1
             &user_account=,0,<账号>&user_password=<密码>&wlan_user_ip=...&wlan_ac_ip=...
             &wlan_ac_name=...&wlan_user_mac=...&terminal_type=1&lang=zh-cn&jsVersion=4.0；
        3. Dr.COM 在认证尝试时可能直接断开原连接，随后查询状态并按结果判定。
        """
        wlan_user_ip, ip_error = self._resolve_wlan_user_ip()
        if not wlan_user_ip:
            return AuthResult(False, ip_error)
        operator_error = ""
        try:
            ok, operator_msg = self._vlan_operator(username)
        except PortalHttpError as exc:
            if exc.http_status in (400, 404, 405):
                return AuthResult(
                    False, f"认证接口不可用（HTTP {exc.http_status}），请检查认证地址",
                    fatal_hint="config",
                )
            operator_error = str(exc)
        except PortalNetworkError as exc:
            return AuthResult(False, str(exc))
        except PortalError as exc:
            operator_error = str(exc)
        else:
            if not ok:
                return AuthResult(False, operator_msg or "门户拒绝了登录请求")

        params = {
            "login_method": "1",
            "user_account": f",0,{username}",
            "user_password": password,
            "wlan_user_ip": wlan_user_ip,
            "wlan_user_ipv6": "",
            "wlan_user_mac": self.wlan_user_mac,
            "wlan_ac_ip": self.wlan_ac_ip,
            "wlan_ac_name": self.wlan_ac_name,
            "terminal_type": "1",
            "lang": "zh-cn",
            "jsVersion": "4.0",
            "v": str(int(time.time() * 1000)),
        }
        login_msg = ""
        login_ok = False
        login_raw: Optional[dict[str, Any]] = None
        verify_needed = True
        try:
            login_raw = self._eportal_call("login", params)
            login_ok = _result_is_ok(login_raw.get("result"))
            login_msg = extract_message(login_raw)
        except PortalHttpError as exc:
            if exc.http_status in (400, 404, 405):
                return AuthResult(
                    False, f"认证接口不可用（HTTP {exc.http_status}），请检查认证地址",
                    fatal_hint="config",
                )
            login_msg = str(exc)
        except PortalProtocolError as exc:
            login_msg = str(exc)
        except PortalNetworkError as exc:
            login_msg = str(exc)
            if not exc.disconnected:
                verify_needed = False  # 超时/无法连接时不再浪费时间查询状态
        except PortalError as exc:
            login_msg = str(exc)

        if not login_msg and not login_ok and operator_error and not login_raw:
            login_msg = operator_error

        status: Optional[PortalStatus] = None
        status_error = ""
        if verify_needed:
            try:
                status = self.check_status()
            except PortalError as exc:
                status_error = str(exc)

        if status is not None and status.online:
            return AuthResult(True, "认证成功", raw=login_raw)
        if login_ok and status is None and not status_error:
            return AuthResult(True, "认证成功", raw=login_raw)
        if login_ok and status is None:
            # 登录接口明确返回成功但状态接口异常，按成功处理，后续定时检测会复核
            return AuthResult(True, "认证成功", raw=login_raw)
        if login_ok:
            return AuthResult(False, "认证接口返回成功，但状态仍为未认证", raw=login_raw)
        if not login_msg:
            if status_error:
                login_msg = f"认证后无法查询状态：{status_error}"
            else:
                login_msg = "门户未返回具体原因，请稍后重试"
        return AuthResult(False, login_msg, raw=login_raw)


# ---------------------------------------------------------------------------
# 错误分类
# ---------------------------------------------------------------------------

_AUTH_FATAL_RULES: list[tuple[str, tuple[str, ...]]] = [
    (
        "账号或密码错误",
        ("密码错误", "密码不正确", "密码有误", "密码失效", "密码过期", "密码不能为空",
         "password error", "wrong password", "invalid password", "password incorrect"),
    ),
    (
        "账号不存在",
        ("账号不存在", "用户不存在", "账户不存在", "用户名不存在", "未注册", "用户无效",
         "user not exist", "no such user", "account not exist", "invalid user"),
    ),
    (
        "账号状态异常",
        ("停机", "欠费", "余额不足", "已停用", "被停用", "被锁定", "锁定", "已过期",
         "disabled", "locked", "suspended", "arrears", "insufficient"),
    ),
    (
        "账号已在线",
        ("已在线", "超过最大", "达到最大", "同时在线", "重复登录", "already online",
         "max online", "maximum online", "max user"),
    ),
    (
        "终端绑定受限",
        ("绑定", "mac地址", "mac 地址", "mac绑定", "bound"),
    ),
]


def classify_auth_error(result: AuthResult) -> AuthErrorInfo:
    msg = (result.message or "认证失败").strip()
    if result.fatal_hint == "config":
        return AuthErrorInfo("配置有误", msg, "config")
    low = msg.lower()
    for short, keywords in _AUTH_FATAL_RULES:
        if any(keyword.lower() in low for keyword in keywords):
            return AuthErrorInfo(short, msg, "auth")
    if result.fatal_hint == "auth":
        return AuthErrorInfo("账号或密码错误", msg, "auth")
    return AuthErrorInfo("认证失败", msg, None)


# ---------------------------------------------------------------------------
# 认证服务
# ---------------------------------------------------------------------------

class PortalAuthService:
    """把 PortalClient 包装成监控线程使用的在线检测 + 认证服务。"""

    def __init__(self, client_factory: Callable[..., PortalClient] = PortalClient):
        self.client_factory = client_factory

    def _client(self, cfg: dict[str, Any]):
        return self.client_factory(cfg["portal_url"], float(cfg["request_timeout_seconds"]))

    def check_online(self, cfg: dict[str, Any]) -> StatusCheck:
        try:
            client = self._client(cfg)
            status = client.check_status()
            return StatusCheck(status.online, status.uid, "")
        except PortalError as exc:
            return StatusCheck(False, "", str(exc))
        except Exception as exc:
            logger.exception("检测认证状态时出现未预期错误")
            return StatusCheck(False, "", f"检测认证状态出错：{exc}")

    def authenticate(self, cfg: dict[str, Any], password: str) -> AuthResult:
        username = cfg.get("username") or ""
        if not username or not password:
            return AuthResult(False, "未填写校园网账号或密码", fatal_hint="auth")
        try:
            client = self._client(cfg)
            return client.authenticate(username, password)
        except PortalError as exc:
            return AuthResult(False, str(exc))
        except Exception as exc:
            logger.exception("认证请求出现未预期错误")
            return AuthResult(False, f"认证请求出错：{exc}")


# ---------------------------------------------------------------------------
# 自动重连状态机
# ---------------------------------------------------------------------------

def portal_label(cfg: dict[str, Any]) -> str:
    parsed = urlparse(cfg.get("portal_url", DEFAULT_PORTAL_URL))
    return parsed.netloc or cfg.get("portal_url", DEFAULT_PORTAL_URL)


def format_elapsed(seconds: float) -> str:
    if seconds < 1:
        return "不到 1 秒"
    if seconds < 60:
        return f"{seconds:.0f} 秒"
    total = int(round(seconds))
    minutes, secs = divmod(total, 60)
    if minutes >= 60:
        hours, minutes = divmod(minutes, 60)
        return f"{hours} 小时 {minutes} 分"
    return f"{minutes} 分 {secs} 秒" if secs else f"{minutes} 分钟"


def format_seconds(value: float) -> str:
    return f"{value:g}"


class Monitor(threading.Thread):
    """后台监控线程：检测认证状态、掉线自动认证、指数退避重试、暂停与恢复。

    emit 事件格式：
      ("status", state_key, label)
      ("toast", kind, title, message, duration_seconds, sound)
    """

    def __init__(
        self,
        service: Any,
        store: Any,
        emit: Callable[[tuple], None],
        stop_event: threading.Event,
        wake_event: threading.Event,
    ) -> None:
        super().__init__(name="AuthMonitor", daemon=True)
        self.service = service
        self.store = store
        self.emit = emit
        self.stop = stop_event
        self.wake = wake_event
        self._last_status: Optional[tuple[str, str]] = None

    def _emit_status(self, key: str, label: str) -> None:
        if self._last_status == (key, label):
            return
        self._last_status = (key, label)
        self.emit(("status", key, label))

    def _toast(self, cfg: dict[str, Any], kind: str, title: str, message: str) -> None:
        duration = float(cfg["toast_duration_seconds"])
        self.emit(("toast", kind, title, message, duration, bool(cfg["toast_sound"])))

    def _sleep(self, seconds: float) -> None:
        if seconds <= 0:
            return
        if self.wake.wait(seconds):
            self.wake.clear()

    def _wait_for_wake(self) -> bool:
        """暂停状态下等待唤醒；返回 False 表示收到退出信号。"""
        while not self.stop.is_set():
            if self.wake.wait(0.25):
                self.wake.clear()
                return True
        return False

    def _retry_delay(self, cfg: dict[str, Any], attempt: int) -> float:
        delays = cfg["retry_delays_seconds"]
        return float(delays[min(attempt - 1, len(delays) - 1)])

    def _handle_success(self, cfg: dict[str, Any], mode: Optional[str],
                        lost_at: Optional[float], attempt: int) -> None:
        label = portal_label(cfg)
        elapsed = max(0.0, time.monotonic() - lost_at) if lost_at is not None else 0.0
        elapsed_text = format_elapsed(elapsed)
        if mode == "startup":
            title = "自动认证成功"
            message = f"已通过 {label} 完成校园网认证"
            if elapsed >= 1 or attempt > 1:
                message += f" · 用时 {elapsed_text}"
                if attempt > 1:
                    message += f"（第 {attempt} 次尝试）"
        else:
            title = "网络已重新认证"
            message = f"校园网认证已恢复 · 重新认证用时 {elapsed_text}"
            if attempt > 1:
                message += f"（第 {attempt} 次尝试成功）"
        logger.info("认证成功：%s（%s，耗时 %.1f 秒，尝试 %d 次）", label, title, elapsed, attempt)
        self._emit_status("connected", f"{label}：已认证")
        self._toast(cfg, "success", title, message)

    def run(self) -> None:
        state = "starting"  # starting / connected / reconnecting / paused
        mode: Optional[str] = None  # startup / reconnect
        lost_at: Optional[float] = None
        attempt = 0
        last_fail_toast = 0.0

        try:
            cfg, _ = self.store.snapshot()
            self._emit_status("starting", f"{portal_label(cfg)}：正在检测认证状态…")
            logger.info(
                "自动认证监控已启动：地址=%s，账号=%s，检测间隔=%s 秒，重试间隔=%s",
                cfg["portal_url"], cfg["username"] or "<未设置>",
                format_seconds(cfg["check_interval_seconds"]),
                cfg["retry_delays_seconds"],
            )

            while not self.stop.is_set():
                cfg, password = self.store.snapshot()
                label = portal_label(cfg)
                status = self.service.check_online(cfg)

                if status.online:
                    if state in ("starting", "connected"):
                        self._emit_status("connected", f"{label}：已认证")
                        if state == "starting":
                            logger.info("启动时已处于认证状态（账号=%s）", status.uid or cfg["username"] or "<未知>")
                    else:
                        self._handle_success(cfg, mode, lost_at, attempt)
                    state = "connected"
                    mode = None
                    lost_at = None
                    attempt = 0
                    last_fail_toast = 0.0
                    self._sleep(float(cfg["check_interval_seconds"]))
                    continue

                # ---- 当前未认证/无法确认，决定进入哪种状态 ------------------
                if state == "connected":
                    state = "reconnecting"
                    mode = "reconnect"
                    lost_at = time.monotonic()
                    attempt = 0
                    last_fail_toast = 0.0
                    reason = f"（{status.error}）" if status.error else ""
                    logger.warning("校园网认证已失效%s，开始自动重新认证", reason)
                    self._emit_status("reconnecting", f"{label}：认证已失效，正在重新认证…")
                    self._toast(cfg, "warning", "校园网已断开", "校园网认证已失效，正在自动重新认证…")
                elif state == "starting":
                    state = "reconnecting"
                    mode = "startup"
                    lost_at = time.monotonic()
                    attempt = 0
                    last_fail_toast = 0.0
                    reason = f"（{status.error}）" if status.error else ""
                    logger.info("启动时未认证%s，开始自动认证", reason)
                    self._emit_status("reconnecting", f"{label}：未认证，正在自动认证…")
                    self._toast(cfg, "info", "正在自动认证", f"检测到校园网未认证，正在登录 {label}…")
                elif state == "paused":
                    if not self._wait_for_wake():
                        break
                    logger.info("收到重试信号，恢复自动认证")
                    state = "reconnecting"
                    mode = "reconnect"
                    lost_at = time.monotonic()
                    attempt = 0
                    last_fail_toast = 0.0
                    self._emit_status("reconnecting", f"{label}：正在重新认证…")
                    self._toast(cfg, "info", "正在重新认证", "正在重新登录校园网，请稍候…")
                    # 重新读取最新配置后再认证
                    continue

                # ---- 执行一次认证 -----------------------------------------
                attempt += 1
                self._emit_status("dialing", f"{label}：正在认证（第 {attempt} 次）…")
                logger.info(
                    "第 %d 次认证：地址=%s，账号=%s，密码=%s", attempt, cfg["portal_url"],
                    cfg["username"] or "<未设置>", "已设置" if password else "<未设置>",
                )
                result = self.service.authenticate(cfg, password)
                if result.ok:
                    self._handle_success(cfg, mode, lost_at, attempt)
                    state = "connected"
                    mode = None
                    lost_at = None
                    attempt = 0
                    last_fail_toast = 0.0
                    self._sleep(float(cfg["check_interval_seconds"]))
                    continue

                info = classify_auth_error(result)
                logger.warning(
                    "认证失败（第 %d 次）：fatal=%s，类型=%s，信息=%s",
                    attempt, info.fatal, info.short, info.message,
                )

                if info.fatal:
                    state = "paused"
                    self._emit_status("paused", f"{label}：{info.short}，已暂停自动认证")
                    if info.fatal == "auth":
                        hint = "请左键单击右下角闪电图标打开控制窗口检查账号密码"
                    else:
                        hint = "请打开控制窗口检查认证地址"
                    self._toast(
                        cfg, "error", "自动认证已暂停",
                        f"{info.message}。{hint}，然后点击“立即重试”。",
                    )
                    continue

                delay = self._retry_delay(cfg, attempt)
                self._emit_status(
                    "reconnecting",
                    f"{label}：第 {attempt} 次认证失败，{format_seconds(delay)} 秒后重试",
                )
                now = time.monotonic()
                if last_fail_toast == 0.0 or now - last_fail_toast >= 30.0:
                    self._toast(
                        cfg, "retry", "认证失败，正在重试",
                        f"{info.message}。{format_seconds(delay)} 秒后进行第 {attempt + 1} 次尝试。",
                    )
                    last_fail_toast = now
                self._sleep(delay)
        except Exception:
            logger.exception("监控线程发生未预期错误")
            self.emit((
                "toast", "error", "自动认证出现异常",
                "监控线程异常退出，请打开日志查看详情并重新启动程序。", 2.0, False,
            ))
            self._emit_status("paused", "自动认证异常，请查看日志")
        finally:
            logger.info("监控线程结束")
