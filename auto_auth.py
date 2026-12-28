"""GDUT 自动认证：右下角托盘显示闪电图标（不在任务栏显示运行窗口），通过 Dr.COM 网页认证自动登录并监控。

用法：
    双击 GDUT_AutoAuth.exe           静默启动，只在右下角显示闪电图标，不弹任何窗口
    GDUT_AutoAuth.exe --settings     启动并打开控制窗口（已在运行则唤起已有窗口）
    python auto_auth.py --check      检查当前校园网认证状态
    python auto_auth.py --test-notify [info|warning|retry|success|error|all]
"""
from __future__ import annotations

import argparse
import ctypes
import logging
import logging.handlers
import os
import queue
import sys
import threading
import time
import tkinter as tk
from ctypes import wintypes
from pathlib import Path
from tkinter import messagebox
import winreg

import portal as core

try:
    import pystray
    from PIL import Image, ImageDraw
except Exception:  # 缺少依赖时在 main 中给出提示
    pystray = None
    Image = None
    ImageDraw = None

try:
    import winsound
except Exception:  # 非 Windows 环境仅用于测试导入
    winsound = None

logger = logging.getLogger("autoauth")

_MUTEX_HANDLE = None
_SHOW_EVENT_HANDLE = None
EXE_NAME = "GDUT_AutoAuth.exe"
SHOW_EVENT_NAME = "Local\\GDUT_AutoAuth_ShowWindow"
EVENT_MODIFY_STATE = 0x0002


def app_base_dir() -> Path:
    """程序所在目录：源码运行时为脚本目录，打包成 exe 后为 exe 所在目录。"""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def resource_path(relative: str) -> Path | None:
    """查找随程序打包的资源（如 assets/gdut.ico），源码与 exe 模式都可用。"""
    candidates = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.append(Path(meipass) / relative)
    candidates.append(app_base_dir() / relative)
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return None


_DPI_AWARENESS_DONE = False


def enable_dpi_awareness() -> None:
    """在创建 Tk 窗口前启用 Per-Monitor DPI 感知，避免高分屏下界面被系统拉伸发虚。"""
    global _DPI_AWARENESS_DONE
    if _DPI_AWARENESS_DONE:
        return
    _DPI_AWARENESS_DONE = True
    try:
        user32 = ctypes.windll.user32
        fn = user32.SetProcessDpiAwarenessContext
        fn.argtypes = [ctypes.c_void_p]
        fn.restype = wintypes.BOOL
        if fn(ctypes.c_void_p(-4)):  # DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2
            return
    except Exception:
        pass
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
        return
    except Exception:
        pass
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass


def dpi_scale(widget: tk.Misc) -> float:
    try:
        return max(1.0, float(widget.winfo_fpixels("1i")) / 96.0)
    except Exception:
        return 1.0


# ---------------------------------------------------------------------------
# 日志、单实例、开机自启
# ---------------------------------------------------------------------------

def setup_logging(base_dir: Path, console: bool = False) -> None:
    log_dir = base_dir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    log_file = (log_dir / "auto_auth.log").resolve()
    has_file = any(
        isinstance(h, logging.handlers.RotatingFileHandler)
        and Path(getattr(h, "baseFilename", "")).resolve() == log_file
        for h in logger.handlers
    )
    if not has_file:
        file_handler = logging.handlers.RotatingFileHandler(
            log_file, maxBytes=1_000_000, backupCount=3, encoding="utf-8"
        )
        file_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        logger.addHandler(file_handler)
    if console and not any(type(h) is logging.StreamHandler for h in logger.handlers):
        stream_handler = logging.StreamHandler()
        stream_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        logger.addHandler(stream_handler)


def acquire_single_instance() -> bool:
    """使用命名互斥量保证同时只运行一个实例。返回 False 表示已有实例。"""
    global _MUTEX_HANDLE
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
        kernel32.CreateMutexW.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        ctypes.set_last_error(0)
        handle = kernel32.CreateMutexW(None, False, core.MUTEX_NAME)
        err = ctypes.get_last_error()
        if not handle:
            logger.warning("创建单实例互斥量失败，错误码 %s，将继续启动", err)
            return True
        if err == 183:  # ERROR_ALREADY_EXISTS
            kernel32.CloseHandle(handle)
            return False
        _MUTEX_HANDLE = handle
        return True
    except Exception:
        logger.exception("单实例检测异常，将继续启动")
        return True


def _kernel32():
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    k32.CreateEventW.restype = wintypes.HANDLE
    k32.OpenEventW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    k32.OpenEventW.restype = wintypes.HANDLE
    k32.SetEvent.argtypes = [wintypes.HANDLE]
    k32.SetEvent.restype = wintypes.BOOL
    k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    k32.WaitForSingleObject.restype = wintypes.DWORD
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    return k32


def create_show_event():
    """创建自动复位命名事件：再次启动 exe 时用它通知已运行实例打开控制窗口。"""
    global _SHOW_EVENT_HANDLE
    try:
        handle = _kernel32().CreateEventW(None, False, False, SHOW_EVENT_NAME)
        if handle:
            _SHOW_EVENT_HANDLE = handle
        return handle
    except Exception:
        logger.exception("创建唤起事件失败")
        return None


def signal_show_window() -> bool:
    """通知已在运行的实例打开控制窗口。"""
    try:
        k32 = _kernel32()
        handle = k32.OpenEventW(EVENT_MODIFY_STATE, False, SHOW_EVENT_NAME)
        if not handle:
            return False
        try:
            return bool(k32.SetEvent(handle))
        finally:
            k32.CloseHandle(handle)
    except Exception:
        return False


def consume_show_event() -> bool:
    """检查是否有“打开控制窗口”的请求（非阻塞）。"""
    if not _SHOW_EVENT_HANDLE:
        return False
    try:
        return _kernel32().WaitForSingleObject(_SHOW_EVENT_HANDLE, 0) == 0
    except Exception:
        return False


def _autostart_command() -> str:
    """开机自启命令：带 --autostart，登录时静默在后台运行、不弹窗口。"""
    if getattr(sys, "frozen", False):
        return f'"{Path(sys.executable).resolve()}" --autostart'
    exe_candidate = app_base_dir() / EXE_NAME
    if exe_candidate.exists():
        return f'"{exe_candidate}" --autostart'
    exe = Path(sys.executable).resolve()
    if exe.name.lower() == "python.exe":
        pythonw = exe.with_name("pythonw.exe")
        if pythonw.exists():
            exe = pythonw
    return f'"{exe}" "{Path(__file__).resolve()}" --autostart'


def is_autostart_enabled() -> bool:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, core.RUN_KEY_PATH) as key:
            value, _ = winreg.QueryValueEx(key, core.RUN_VALUE_NAME)
            return bool(value)
    except OSError:
        return False


def set_autostart(enabled: bool) -> None:
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, core.RUN_KEY_PATH, 0, winreg.KEY_SET_VALUE) as key:
        if enabled:
            winreg.SetValueEx(key, core.RUN_VALUE_NAME, 0, winreg.REG_SZ, _autostart_command())
        else:
            try:
                winreg.DeleteValue(key, core.RUN_VALUE_NAME)
            except FileNotFoundError:
                pass


def promote_tray_icon() -> bool:
    """把本程序的托盘图标设为在右下角通知区域直接显示（不折叠进 ^ 溢出区）。

    Windows 11 默认把新托盘图标收进 ^ 里，这里改写当前 exe 对应的
    NotifyIconSettings 条目（IsPromoted=1）；返回本次是否做了修改。
    """
    if not getattr(sys, "frozen", False):
        return False  # 源码运行的托盘条目属于 python.exe，不擅自修改
    base = r"Control Panel\NotifyIconSettings"
    try:
        target = str(Path(sys.executable).resolve()).casefold()
        root = winreg.OpenKey(winreg.HKEY_CURRENT_USER, base, 0, winreg.KEY_READ)
    except OSError:
        return False
    changed = False
    try:
        index = 0
        while True:
            try:
                sub = winreg.EnumKey(root, index)
                index += 1
            except OSError:
                break
            try:
                with winreg.OpenKey(root, sub) as key:
                    try:
                        exe_path, _ = winreg.QueryValueEx(key, "ExecutablePath")
                    except OSError:
                        continue
                    if str(exe_path).casefold() != target:
                        continue
                    try:
                        promoted, _ = winreg.QueryValueEx(key, "IsPromoted")
                    except OSError:
                        promoted = 0
                if promoted != 1:
                    with winreg.OpenKey(
                        winreg.HKEY_CURRENT_USER, base + "\\" + sub, 0, winreg.KEY_SET_VALUE
                    ) as write_key:
                        winreg.SetValueEx(write_key, "IsPromoted", 0, winreg.REG_DWORD, 1)
                    changed = True
            except OSError:
                continue
    finally:
        try:
            winreg.CloseKey(root)
        except OSError:
            pass
    return changed


# ---------------------------------------------------------------------------
# 右下角通知弹窗
# ---------------------------------------------------------------------------

TOAST_WIDTH = 388
TOAST_MARGIN = 18
TOAST_ALPHA = 0.97
TOAST_BG = "#1E232C"
TOAST_BORDER = "#3A4353"
TOAST_TITLE_FG = "#F8FAFC"
TOAST_BODY_FG = "#C0C8D6"
TOAST_MUTED_FG = "#7F8A9C"

# 图标里的白色闪电（64x64 坐标系），托盘图标、exe 图标与提示卡片角标共用这个造型
APP_ICON_BOLT = [(36, 9), (19, 35), (30, 35), (25, 55), (46, 27), (34, 27)]

TOAST_STYLES = {
    "success": {"accent": "#22C55E"},
    "warning": {"accent": "#F59E0B"},
    "retry": {"accent": "#FB923C"},
    "error": {"accent": "#EF4444"},
    "info": {"accent": "#3B82F6"},
}

TOAST_FONT_TITLE = ("Microsoft YaHei UI", 11, "bold")
TOAST_FONT_BODY = ("Microsoft YaHei UI", 9)
TOAST_FONT_SMALL = ("Microsoft YaHei UI", 8)


class _WorkRect(ctypes.Structure):
    _fields_ = [("left", wintypes.LONG), ("top", wintypes.LONG),
                ("right", wintypes.LONG), ("bottom", wintypes.LONG)]


def get_work_area(root: tk.Misc) -> tuple[int, int, int, int]:
    """返回主显示器工作区（不含任务栏），逻辑像素。"""
    try:
        rect = _WorkRect()
        if ctypes.windll.user32.SystemParametersInfoW(0x0030, 0, ctypes.byref(rect), 0):
            if rect.right > rect.left and rect.bottom > rect.top:
                return rect.left, rect.top, rect.right, rect.bottom
    except Exception:
        pass
    return 0, 0, root.winfo_screenwidth(), root.winfo_screenheight()


class ToastManager:
    """在主显示器右下角（任务栏上方）显示卡片式提示，自动消失，可点击关闭。"""

    def __init__(self, root: tk.Misc) -> None:
        self.root = root
        self.scale = dpi_scale(root)
        self.width = self.px(TOAST_WIDTH)
        self.margin = self.px(TOAST_MARGIN)
        self._bar_width = self.width - 2 * self.px(1)
        self.win: tk.Toplevel | None = None
        self._jobs: list[str] = []
        self._token = 0

    def px(self, value: float) -> int:
        return max(1, int(round(value * self.scale)))

    def _schedule(self, ms: int, func) -> None:
        self._jobs.append(self.root.after(ms, func))

    def _cancel_jobs(self) -> None:
        jobs, self._jobs = self._jobs, []
        for job in jobs:
            try:
                self.root.after_cancel(job)
            except (tk.TclError, ValueError):
                pass

    def dismiss(self) -> None:
        self._token += 1
        self._cancel_jobs()
        if self.win is not None:
            try:
                self.win.destroy()
            except tk.TclError:
                pass
            self.win = None

    def _auto_close(self, token: int) -> None:
        if token != self._token or self.win is None:
            return
        self._cancel_jobs()
        self._fade_out(token, steps=6)

    def _click_dismiss(self, _event=None) -> None:
        if self.win is None:
            return
        token = self._token
        self._cancel_jobs()
        self._fade_out(token, steps=4)

    def _fade_out(self, token: int, steps: int, step: int = 0) -> None:
        if token != self._token or self.win is None:
            return
        if step >= steps:
            self.dismiss()
            return
        alpha = TOAST_ALPHA * (1.0 - (step + 1) / steps)
        try:
            self.win.attributes("-alpha", max(alpha, 0.0))
        except tk.TclError:
            self.dismiss()
            return
        if step + 1 < steps:
            self._schedule(18, lambda: self._fade_out(token, steps, step + 1))
        else:
            self._schedule(18, lambda: self.dismiss())

    def _animate_progress(self, token: int, canvas: tk.Canvas, duration: float) -> None:
        start = time.monotonic()

        def tick() -> None:
            if token != self._token or self.win is None:
                return
            frac = 1.0 - min(1.0, (time.monotonic() - start) / max(duration, 0.01))
            try:
                canvas.coords("bar", 0, 0, self._bar_width * frac, self.px(3))
            except tk.TclError:
                return
            if frac > 0:
                self._schedule(40, tick)

        tick()

    def show(self, kind: str, title: str, message: str, duration: float = 6.0,
             sound: bool = False) -> None:
        self.dismiss()
        token = self._token
        if sound and winsound is not None:
            try:
                winsound.MessageBeep(0x00000040)
            except Exception:
                pass

        style = TOAST_STYLES.get(kind, TOAST_STYLES["info"])
        win = tk.Toplevel(self.root)
        win.withdraw()
        win.overrideredirect(True)
        win.configure(bg=TOAST_BORDER)
        try:
            win.attributes("-topmost", True)
        except tk.TclError:
            pass

        px = self.px
        card = tk.Frame(win, bg=TOAST_BG)
        card.pack(fill="both", expand=True, padx=px(1), pady=px(1))

        progress = tk.Canvas(card, height=px(3), bg=TOAST_BG, highlightthickness=0, bd=0)
        progress.pack(side="bottom", fill="x")

        body_row = tk.Frame(card, bg=TOAST_BG)
        body_row.pack(fill="both", expand=True)

        accent = tk.Frame(body_row, bg=style["accent"], width=px(5))
        accent.pack(side="left", fill="y")
        accent.pack_propagate(False)

        inner = tk.Frame(body_row, bg=TOAST_BG)
        inner.pack(side="left", fill="both", expand=True, padx=(px(13), px(14)), pady=(px(11), px(8)))

        head = tk.Frame(inner, bg=TOAST_BG)
        head.pack(fill="x")

        icon = tk.Canvas(head, width=px(30), height=px(30), bg=TOAST_BG, highlightthickness=0, bd=0)
        icon.pack(side="left")
        icon.create_oval(px(1), px(1), px(29), px(29), fill=style["accent"], outline="")
        icon.create_polygon(
            [(px(x * 30 / 64), px(y * 30 / 64)) for x, y in APP_ICON_BOLT],
            fill="#FFFFFF", outline="", joinstyle="round",
        )

        tk.Label(
            head, text=title, bg=TOAST_BG, fg=TOAST_TITLE_FG,
            font=TOAST_FONT_TITLE, anchor="w", justify="left",
        ).pack(side="left", padx=(px(9), 0), fill="x", expand=True)

        tk.Label(
            inner, text=message, bg=TOAST_BG, fg=TOAST_BODY_FG, font=TOAST_FONT_BODY,
            anchor="w", justify="left", wraplength=self.width - px(74),
        ).pack(fill="x", padx=(px(39), 0), pady=(px(4), 0))

        footer = tk.Frame(inner, bg=TOAST_BG)
        footer.pack(fill="x", padx=(px(39), 0), pady=(px(6), 0))
        tk.Label(footer, text=core.APP_TITLE, bg=TOAST_BG, fg=TOAST_MUTED_FG,
                 font=TOAST_FONT_SMALL).pack(side="left")
        tk.Label(footer, text="点击关闭", bg=TOAST_BG, fg=TOAST_MUTED_FG,
                 font=TOAST_FONT_SMALL).pack(side="right")

        progress.create_rectangle(
            0, 0, self._bar_width, px(3), fill=style["accent"], outline="", tags="bar"
        )

        def bind_click(widget: tk.Misc) -> None:
            widget.bind("<Button-1>", self._click_dismiss)
            for child in widget.winfo_children():
                bind_click(child)

        bind_click(win)

        win.update_idletasks()
        height = max(win.winfo_reqheight(), px(96))
        left, top, right, bottom = get_work_area(self.root)
        x = max(left, right - self.margin - self.width)
        y = max(top, bottom - self.margin - height)
        win.geometry(f"{self.width}x{height}+{x}+{y}")
        try:
            win.attributes("-alpha", 0.0)
        except tk.TclError:
            pass
        self.win = win
        win.deiconify()
        try:
            win.attributes("-topmost", True)
        except tk.TclError:
            pass
        win.lift()

        fade_steps = 7

        def fade_in(step: int) -> None:
            if token != self._token or self.win is None:
                return
            alpha = TOAST_ALPHA * (step + 1) / fade_steps
            try:
                self.win.attributes("-alpha", alpha)
            except tk.TclError:
                return
            if step + 1 < fade_steps:
                self._schedule(16, lambda: fade_in(step + 1))
            else:
                self._schedule(int(max(duration, 0.5) * 1000), lambda: self._auto_close(token))
                self._animate_progress(token, progress, duration)

        fade_in(0)


# ---------------------------------------------------------------------------
# 通知区域（右下角）托盘图标
# ---------------------------------------------------------------------------

TRAY_STATE_COLORS = {
    "connected": "#22C55E",
    "reconnecting": "#F59E0B",
    "dialing": "#F59E0B",
    "paused": "#EF4444",
    "starting": "#64748B",
}
_TRAY_ICONS: dict[str, object] = {}


def make_tray_image(state: str):
    """用 PIL 画一个带状态颜色和白色闪电的圆形托盘图标。"""
    if state in _TRAY_ICONS:
        return _TRAY_ICONS[state]
    color = TRAY_STATE_COLORS.get(state, "#64748B")
    scale = 4
    size = 64 * scale
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    draw.ellipse([2 * scale, 2 * scale, 62 * scale, 62 * scale], fill=color)
    draw.polygon([(x * scale, y * scale) for x, y in APP_ICON_BOLT], fill="#FFFFFF")
    icon = img.resize((64, 64), Image.LANCZOS)
    _TRAY_ICONS[state] = icon
    return icon


# ---------------------------------------------------------------------------
# 控制窗口（设置认证地址与账号密码、开机自启、立即认证、退出）
# ---------------------------------------------------------------------------

class SettingsWindow:
    BG = "#F5F7FA"
    CARD = "#FFFFFF"
    TEXT = "#0F172A"
    LABEL = "#334155"
    MUTED = "#64748B"
    BORDER = "#CBD5E1"
    ACCENT = "#2563EB"
    DANGER = "#DC2626"
    FONT_TITLE = ("Microsoft YaHei UI", 14, "bold")
    FONT_SUB = ("Microsoft YaHei UI", 9)
    FONT_LABEL = ("Microsoft YaHei UI", 9, "bold")
    FONT_ENTRY = ("Microsoft YaHei UI", 10)
    FONT_BTN = ("Microsoft YaHei UI", 9, "bold")
    FONT_SMALL = ("Microsoft YaHei UI", 8)
    STATUS_COLORS = {
        "connected": "#16A34A",
        "reconnecting": "#D97706",
        "dialing": "#D97706",
        "paused": "#DC2626",
        "starting": "#64748B",
    }

    def px(self, value: float) -> int:
        return max(1, int(round(value * self.scale)))

    def __init__(self, app: "AutoAuthApp") -> None:
        self.app = app
        self.scale = dpi_scale(app.root)
        px = self.px
        cfg, password = app.store.snapshot()

        self.win = tk.Toplevel(app.root)
        self.win.title("GDUT 自动认证")
        self.win.configure(bg=self.BG)
        self.win.resizable(False, False)
        self.win.protocol("WM_DELETE_WINDOW", self.close)
        # 工具窗口：不出现在任务栏和 Alt+Tab 中，保证本程序始终不在任务栏留下图标/按钮
        try:
            self.win.attributes("-toolwindow", True)
        except tk.TclError:
            pass

        self.conn_var = tk.StringVar(value=cfg["portal_url"])
        self.user_var = tk.StringVar(value=cfg["username"])
        self.pass_var = tk.StringVar(value=password)
        self.show_var = tk.BooleanVar(value=False)
        self.error_var = tk.StringVar(value="")
        self.autostart_var = tk.BooleanVar(value=is_autostart_enabled())

        outer = tk.Frame(self.win, bg=self.BG)
        outer.pack(fill="both", expand=True, padx=px(24), pady=px(20))

        tk.Label(outer, text="GDUT 自动认证 · 控制面板", bg=self.BG, fg=self.TEXT,
                 font=self.FONT_TITLE, anchor="w").pack(fill="x")
        tk.Label(
            outer,
            text="关闭本窗口后程序仍在后台监控认证状态，右下角闪电图标常驻；需要再次打开时\n"
                 "右键托盘闪电图标 →「打开控制面板（配置账号密码）」。登录前请先连接校园 Wi-Fi。",
            bg=self.BG, fg=self.MUTED, font=self.FONT_SUB, justify="left", anchor="w",
        ).pack(fill="x", pady=(px(6), px(10)))

        # 当前状态
        status_row = tk.Frame(outer, bg=self.BG)
        status_row.pack(fill="x", pady=(0, px(12)))
        self.status_dot = tk.Label(
            status_row, text="●", bg=self.BG, font=("Microsoft YaHei UI", 10),
            fg=self.STATUS_COLORS.get(app._status_state, "#64748B"),
        )
        self.status_dot.pack(side="left")
        self.status_label = tk.Label(
            status_row, text=f"当前状态：{app._status_label}", bg=self.BG, fg=self.LABEL,
            font=("Microsoft YaHei UI", 9, "bold"),
        )
        self.status_label.pack(side="left", padx=(px(5), 0))
        tk.Button(
            status_row, text="立即认证", command=self._reconnect_now,
            bg=self.BG, fg=self.ACCENT, activebackground=self.BG, activeforeground="#1D4ED8",
            relief="flat", bd=0, highlightthickness=0, font=self.FONT_SMALL, cursor="hand2",
        ).pack(side="right")

        form = tk.Frame(outer, bg=self.BG)
        form.pack(fill="x")

        # 认证地址
        tk.Label(form, text="认证地址", bg=self.BG, fg=self.LABEL,
                 font=self.FONT_LABEL, anchor="w").pack(fill="x")
        self.conn_entry = self._make_entry(form)
        self.conn_entry.pack(fill="x", pady=(4, 2))
        tk.Label(
            form,
            text="默认 http://10.0.3.6；也可直接粘贴浏览器打开的完整登录页地址（含 wlanuserip 等参数）。",
            bg=self.BG, fg=self.MUTED, font=self.FONT_SMALL, anchor="w", justify="left",
            wraplength=px(448),
        ).pack(fill="x", pady=(0, px(10)))

        # 校园网账号
        tk.Label(form, text="校园网账号", bg=self.BG, fg=self.LABEL,
                 font=self.FONT_LABEL, anchor="w").pack(fill="x")
        self.user_entry = self._make_entry(form, textvariable=self.user_var)
        self.user_entry.pack(fill="x", pady=(4, px(10)))

        # 校园网密码
        label_row = tk.Frame(form, bg=self.BG)
        label_row.pack(fill="x")
        tk.Label(label_row, text="校园网密码", bg=self.BG, fg=self.LABEL,
                 font=self.FONT_LABEL).pack(side="left")
        tk.Checkbutton(
            label_row, text="显示密码", variable=self.show_var, command=self._toggle_password,
            bg=self.BG, activebackground=self.BG, highlightthickness=0, bd=0,
            font=self.FONT_SMALL, fg=self.MUTED, selectcolor=self.BG, cursor="hand2",
        ).pack(side="right")
        self.pass_entry = self._make_entry(form, textvariable=self.pass_var, show="●")
        self.pass_entry.pack(fill="x", pady=(4, px(10)))

        # 开机自启
        options_row = tk.Frame(outer, bg=self.BG)
        options_row.pack(fill="x")
        tk.Checkbutton(
            options_row, text="开机自启（登录 Windows 后静默在后台运行）",
            variable=self.autostart_var,
            bg=self.BG, activebackground=self.BG, highlightthickness=0, bd=0,
            font=self.FONT_SMALL, fg=self.LABEL, selectcolor=self.BG, cursor="hand2",
        ).pack(side="left")
        tk.Label(
            outer,
            text="密码会使用 Windows DPAPI 加密后保存在 secret.bin（仅当前 Windows 用户可解密），config.json 中不会保留明文。",
            bg=self.BG, fg=self.MUTED, font=self.FONT_SMALL, justify="left",
            anchor="w", wraplength=px(460),
        ).pack(fill="x", pady=(px(8), px(4)))

        tk.Label(outer, textvariable=self.error_var, bg=self.BG, fg=self.DANGER,
                 font=self.FONT_SMALL, justify="left", anchor="w",
                 wraplength=px(460)).pack(fill="x")

        buttons = tk.Frame(outer, bg=self.BG)
        buttons.pack(fill="x", pady=(px(12), 0))

        tk.Button(
            buttons, text="退出程序", command=self._exit_app,
            bg=self.BG, fg=self.DANGER, activebackground=self.BG, activeforeground="#B91C1C",
            relief="flat", bd=0, highlightthickness=0, font=self.FONT_SMALL, cursor="hand2",
        ).pack(side="left")
        tk.Button(
            buttons, text="打开日志", command=self.app.open_logs,
            bg=self.BG, fg=self.ACCENT, activebackground=self.BG, activeforeground="#1D4ED8",
            relief="flat", bd=0, highlightthickness=0, font=self.FONT_SMALL, cursor="hand2",
        ).pack(side="left", padx=(px(12), 0))

        tk.Button(
            buttons, text="保存并认证", command=self._save,
            bg=self.ACCENT, fg="#FFFFFF", activebackground="#1D4ED8", activeforeground="#FFFFFF",
            relief="flat", bd=0, highlightthickness=0, font=self.FONT_BTN, cursor="hand2",
            padx=px(18), pady=px(7),
        ).pack(side="right")
        tk.Button(
            buttons, text="取消", command=self.close,
            bg="#E2E8F0", fg="#334155", activebackground="#CBD5E1", activeforeground="#334155",
            relief="flat", bd=0, highlightthickness=0, font=self.FONT_BTN, cursor="hand2",
            padx=px(16), pady=px(7),
        ).pack(side="right", padx=(0, px(10)))

        self.win.bind("<Return>", lambda _e: self._save())
        self.win.bind("<Escape>", lambda _e: self.close())

        self.win.update_idletasks()
        width = max(self.win.winfo_reqwidth(), px(520))
        height = self.win.winfo_reqheight()
        screen_w = self.win.winfo_screenwidth()
        screen_h = self.win.winfo_screenheight()
        x = max(0, (screen_w - width) // 2)
        y = max(0, (screen_h - height) // 3)
        self.win.geometry(f"{width}x{height}+{x}+{y}")
        self.win.deiconify()
        self.win.lift()
        try:
            self.win.attributes("-topmost", True)
            self.win.after(250, self._drop_topmost)
        except tk.TclError:
            pass
        self.win.focus_force()
        focus_target = self.user_entry if not self.user_var.get() else self.pass_entry
        focus_target.focus_set()
        focus_target.icursor("end")

    def update_status(self, state: str, label: str) -> None:
        """后台状态变化时刷新窗口顶部的状态文字。"""
        try:
            self.status_dot.configure(fg=self.STATUS_COLORS.get(state, "#64748B"))
            self.status_label.configure(text=f"当前状态：{label}")
        except tk.TclError:
            pass

    def _reconnect_now(self) -> None:
        self.error_var.set("")
        self.app.request_reconnect()

    def _exit_app(self) -> None:
        if not messagebox.askokcancel(
            "退出程序", "退出后将不再自动检测认证状态和重连校园网，确定退出吗？", parent=self.win
        ):
            return
        self.close()
        self.app.quit()

    def _drop_topmost(self) -> None:
        try:
            self.win.attributes("-topmost", False)
        except tk.TclError:
            pass

    def _make_entry(self, parent: tk.Misc, textvariable: tk.StringVar | None = None,
                    show: str | None = None) -> tk.Entry:
        entry = tk.Entry(
            parent, textvariable=textvariable, font=self.FONT_ENTRY, show=show or "",
            bg=self.CARD, fg=self.TEXT, insertbackground=self.TEXT,
            relief="flat", highlightthickness=1, highlightbackground=self.BORDER,
            highlightcolor=self.ACCENT,
        )
        if textvariable is None:
            entry.configure(textvariable=self.conn_var)
        return entry

    def _toggle_password(self) -> None:
        self.pass_entry.configure(show="" if self.show_var.get() else "●")

    def _save(self) -> None:
        entry = self.conn_var.get().strip()
        user = self.user_var.get().strip()
        pwd = self.pass_var.get()
        if not entry:
            self.error_var.set("请填写认证地址。")
            self.conn_entry.focus_set()
            return
        if not user:
            self.error_var.set("请填写校园网账号。")
            self.user_entry.focus_set()
            return
        if not pwd:
            self.error_var.set("请填写校园网密码。")
            self.pass_entry.focus_set()
            return
        try:
            self.app.apply_settings(entry, user, pwd, bool(self.autostart_var.get()))
        except ValueError as exc:
            self.error_var.set(str(exc))
            return
        except Exception as exc:
            logger.exception("保存设置失败")
            self.error_var.set(f"保存失败：{exc}")
            return
        self.close()

    def close(self) -> None:
        if self.app._settings_win is self:
            self.app._settings_win = None
        try:
            self.win.destroy()
        except tk.TclError:
            pass


# ---------------------------------------------------------------------------
# 主应用
# ---------------------------------------------------------------------------

class AutoAuthApp:
    def __init__(self, base_dir: Path, open_settings_on_start: bool = False) -> None:
        self.base_dir = base_dir
        self.open_settings_on_start = open_settings_on_start
        self.store = core.ConfigStore(base_dir)
        self.ui_queue: queue.Queue = queue.Queue()
        self.stop_event = threading.Event()
        self.wake_event = threading.Event()
        self._closing = False
        self._tray_ready = threading.Event()
        self._settings_win: SettingsWindow | None = None
        self._last_config_error = self.store.last_error
        self.icon = None
        self.tray_thread: threading.Thread | None = None
        self.monitor: core.Monitor | None = None

        enable_dpi_awareness()
        self.root = tk.Tk()
        self.root.withdraw()
        self.root.title(core.APP_TITLE)
        icon_file = resource_path("assets/gdut.ico")
        if icon_file is not None:
            try:
                self.root.iconbitmap(default=str(icon_file))
            except tk.TclError:
                pass
        self.toasts = ToastManager(self.root)

        cfg, _ = self.store.snapshot()
        self._status_state = "starting"
        self._status_label = f"{core.portal_label(cfg)}：正在检测认证状态…"
        self._status_dirty = True

    # -- 右下角通知区域图标 -----------------------------------------------

    def _build_menu(self):
        def send(name: str):
            return lambda _icon, _item: self.ui_queue.put(("cmd", name))

        return pystray.Menu(
            pystray.MenuItem(lambda _item: self._status_label, None, enabled=False),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("打开控制面板（配置账号密码）", send("settings"), default=True),
            pystray.MenuItem("立即认证", send("reconnect")),
            pystray.MenuItem(
                "开机自启", send("toggle_autostart"),
                checked=lambda _item: is_autostart_enabled(),
            ),
            pystray.MenuItem("打开日志文件夹", send("open_logs")),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("退出", send("quit")),
        )

    def _build_tray(self) -> None:
        if pystray is None or Image is None:
            logger.error("缺少 pystray 或 Pillow，无法创建托盘图标")
            return
        if promote_tray_icon():
            logger.info("已把托盘图标设置为在通知区域直接显示")
        self.icon = pystray.Icon(
            "gdut_auto_auth",
            make_tray_image("starting"),
            title=f"{core.APP_TITLE}\n{self._status_label}"[:120],
            menu=self._build_menu(),
        )
        self.tray_thread = threading.Thread(target=self._run_tray, name="TrayIcon", daemon=True)
        self.tray_thread.start()

    def _run_tray(self) -> None:
        try:
            self.icon.run(setup=self._tray_setup)
        except Exception:
            logger.exception("托盘图标线程异常退出")
            self.ui_queue.put(("tray_failed",))

    def _tray_setup(self, icon) -> None:
        try:
            icon.visible = True
        finally:
            if promote_tray_icon():
                logger.info("已把托盘图标设置为在通知区域直接显示（下次启动生效）")
            self._tray_ready.set()

    def _apply_status_to_tray(self) -> None:
        self._status_dirty = False
        if self.icon is None or not self._tray_ready.is_set():
            return
        try:
            self.icon.icon = make_tray_image(self._status_state)
            self.icon.title = f"{core.APP_TITLE}\n{self._status_label}"[:120]
            self.icon.update_menu()
        except Exception:
            logger.exception("更新托盘图标失败")

    # -- 事件循环 ---------------------------------------------------------

    def run(self) -> int:
        self._build_tray()
        self.monitor = core.Monitor(
            service=core.PortalAuthService(), store=self.store, emit=self.ui_queue.put,
            stop_event=self.stop_event, wake_event=self.wake_event,
        )
        self.monitor.start()

        if self.store.last_error:
            self.ui_queue.put((
                "toast", "error", "配置文件有误",
                f"{self.store.last_error}。本次已使用默认配置。", 2.0, False,
            ))
        if self.open_settings_on_start:
            self.root.after(250, self.open_settings)
        self.root.after(50, self._poll_queue)
        self.root.after(1000, self._watch_config)
        try:
            self.root.mainloop()
        except KeyboardInterrupt:
            self.quit()
        return 0

    def _poll_queue(self) -> None:
        if self._closing:
            return
        try:
            while True:
                self._handle_event(self.ui_queue.get_nowait())
        except queue.Empty:
            pass
        if self._closing:
            return
        if self._status_dirty and self._tray_ready.is_set():
            self._apply_status_to_tray()
        if consume_show_event():
            logger.info("收到再次启动请求，打开控制窗口")
            self.open_settings()
        self.root.after(50, self._poll_queue)

    def _handle_event(self, event: tuple) -> None:
        kind = event[0]
        if kind == "status":
            _, key, label = event
            self._status_state = key
            self._status_label = label
            self._status_dirty = True
            if self._settings_win is not None:
                self._settings_win.update_status(key, label)
        elif kind == "toast":
            _, toast_kind, title, message, duration, sound = event
            self.toasts.show(toast_kind, title, message, duration, sound)
        elif kind == "cmd":
            self._handle_command(event[1])
        elif kind == "tray_failed":
            self.toasts.show(
                "error", "托盘图标启动失败",
                "无法创建右下角托盘图标，仍可运行 --settings 打开控制面板。", 2.0, False,
            )

    def _handle_command(self, name: str) -> None:
        if name == "settings":
            self.open_settings()
        elif name == "reconnect":
            self.request_reconnect()
        elif name == "toggle_autostart":
            self._toggle_autostart_from_menu()
        elif name == "open_logs":
            self.open_logs()
        elif name == "quit":
            self.quit()

    def _toggle_autostart_from_menu(self) -> None:
        try:
            enable = not is_autostart_enabled()
            set_autostart(enable)
            logger.info("开机自启已%s", "开启" if enable else "关闭")
            if self._settings_win is not None:
                self._settings_win.autostart_var.set(enable)
            if self.icon is not None and self._tray_ready.is_set():
                try:
                    self.icon.update_menu()
                except Exception:
                    logger.exception("刷新托盘菜单失败")
            if enable:
                self.toasts.show(
                    "success", "开机自启已开启",
                    "下次登录 Windows 后会自动在后台静默运行并认证校园网。", 2.0, False,
                )
            else:
                self.toasts.show(
                    "info", "开机自启已关闭", "下次登录 Windows 时不会自动启动。", 2.0, False,
                )
        except OSError as exc:
            logger.exception("设置开机自启失败")
            self.toasts.show("error", "设置开机自启失败", str(exc), 2.0, False)

    def request_reconnect(self) -> None:
        """控制窗口点击“立即认证”：已认证时提示，否则唤醒监控线程立即重试。"""
        logger.info("用户请求立即认证")
        if self._status_state == "connected":
            cfg, _ = self.store.snapshot()
            self.toasts.show(
                "info", "当前已认证",
                f"校园网已通过 {core.portal_label(cfg)} 认证，无需重复认证。", 2.0, False,
            )
        else:
            self.wake_event.set()

    # -- 配置 / 设置 ------------------------------------------------------

    def open_settings(self) -> None:
        if self._closing:
            return
        if self._settings_win is not None:
            try:
                self._settings_win.win.deiconify()
                self._settings_win.win.lift()
                self._settings_win.win.focus_force()
                return
            except tk.TclError:
                self._settings_win = None
        self._settings_win = SettingsWindow(self)

    def apply_settings(self, entry: str, username: str, password: str,
                       autostart_enabled: bool = False) -> None:
        self.store.save_settings(entry, username, password)
        self._last_config_error = None
        logger.info(
            "账号设置已保存：认证地址=%s，账号=%s，密码=%s",
            entry, username or "<空>", "已设置" if password else "<空>",
        )
        try:
            set_autostart(autostart_enabled)
            logger.info("开机自启已%s", "开启" if autostart_enabled else "关闭")
        except OSError as exc:
            logger.exception("设置开机自启失败")
            raise ValueError(f"账号已保存，但设置开机自启失败：{exc}") from exc
        if self.icon is not None and self._tray_ready.is_set():
            try:
                self.icon.update_menu()
            except Exception:
                logger.exception("刷新托盘菜单失败")
        self.wake_event.set()
        if self._status_state == "connected":
            self.toasts.show(
                "success", "设置已保存", f"认证地址：{entry} · 账号：{username} · 密码已加密保存", 2.0, False,
            )

    def _watch_config(self) -> None:
        if self._closing:
            return
        changed, error = self.store.reload_if_changed()
        if changed:
            self.wake_event.set()
        if error and error != self._last_config_error:
            self._last_config_error = error
            self.toasts.show(
                "error", "config.json 格式有误",
                f"{error}。已继续使用上一份有效配置。", 2.0, False,
            )
        elif error is None:
            self._last_config_error = None
        self.root.after(1000, self._watch_config)

    def open_logs(self) -> None:
        log_dir = self.base_dir / "logs"
        try:
            log_dir.mkdir(parents=True, exist_ok=True)
            os.startfile(str(log_dir))
        except OSError:
            logger.exception("打开日志文件夹失败")

    def quit(self) -> None:
        if self._closing:
            return
        self._closing = True
        logger.info("正在退出自动认证程序")
        self.stop_event.set()
        self.wake_event.set()
        try:
            self.toasts.dismiss()
        except Exception:
            pass
        if self.icon is not None:
            try:
                self.icon.stop()
            except Exception:
                logger.exception("停止托盘图标失败")
        try:
            self.root.quit()
        except tk.TclError:
            pass
        try:
            self.root.destroy()
        except tk.TclError:
            pass


# ---------------------------------------------------------------------------
# 命令行入口
# ---------------------------------------------------------------------------

NOTIFY_SAMPLES = {
    "info": ("正在自动认证", "检测到校园网未认证，正在登录 10.0.3.6…"),
    "warning": ("校园网已断开", "校园网认证已失效，正在自动重新认证…"),
    "retry": ("认证失败，正在重试", "连接认证服务器超时。5 秒后进行第 2 次尝试。"),
    "success": ("网络已重新认证", "校园网认证已恢复 · 重新认证用时 4 秒"),
    "error": (
        "自动认证已暂停",
        "密码错误。请右键右下角闪电图标选择“打开控制面板（配置账号密码）”检查账号密码，然后点击“立即认证”。",
    ),
}


def run_test_notify(kind: str) -> int:
    enable_dpi_awareness()
    root = tk.Tk()
    root.withdraw()
    toasts = ToastManager(root)

    if kind == "all":
        plan = [("warning", 0), ("retry", 2300), ("success", 4600), ("error", 6900)]
        for sample_kind, delay in plan:
            title, message = NOTIFY_SAMPLES[sample_kind]
            root.after(
                delay,
                lambda k=sample_kind, t=title, m=message: toasts.show(k, t, m, 2.0, False),
            )
        total = 9500
    else:
        title, message = NOTIFY_SAMPLES[kind]
        root.after(120, lambda: toasts.show(kind, title, message, 2.0, False))
        total = 3000

    def finish() -> None:
        toasts.dismiss()
        root.quit()

    root.after(total, finish)
    try:
        root.mainloop()
    finally:
        try:
            root.destroy()
        except tk.TclError:
            pass
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GDUT 自动认证：校园网断线自动认证 + 右下角提示")
    parser.add_argument("--check", action="store_true", help="检查当前校园网认证状态后退出")
    parser.add_argument(
        "--test-notify", nargs="?", const="all",
        choices=["all", "info", "warning", "retry", "success", "error"],
        metavar="KIND", help="预览右下角提示（info/warning/retry/success/error/all）",
    )
    parser.add_argument("--settings", action="store_true", help="启动后打开控制窗口")
    parser.add_argument(
        "--autostart", action="store_true",
        help="开机自启时静默在后台运行，不打开控制窗口",
    )
    args = parser.parse_args(argv)
    base_dir = app_base_dir()

    if args.check:
        store = core.ConfigStore(base_dir)
        cfg, _ = store.snapshot()
        status = core.PortalAuthService().check_online(cfg)
        print(f"认证地址：{cfg['portal_url']}")
        print(f"校园网账号：{cfg['username'] or '<未设置>'}")
        if status.online:
            print(f"当前状态：已认证（账号 {status.uid or cfg['username']}）")
            code = 0
        elif status.error:
            print(f"当前状态：无法确认（{status.error}）")
            code = 2
        else:
            print("当前状态：未认证")
            code = 1
        if store.last_error:
            print(f"配置警告：{store.last_error}")
        return code

    if args.test_notify is not None:
        return run_test_notify(args.test_notify)

    console = bool(sys.stderr is not None and Path(sys.executable).name.lower() == "python.exe")
    setup_logging(base_dir, console=console)

    if not acquire_single_instance():
        if args.settings and signal_show_window():
            logger.info("检测到已有实例在运行，已通知其打开控制窗口")
        else:
            logger.info("检测到已有实例在运行，本次启动静默退出")
        return 0

    create_show_event()
    if pystray is None or Image is None or ImageDraw is None:
        logger.error("缺少依赖 pystray 或 Pillow，无法创建托盘图标")
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror(
            core.APP_TITLE,
            "缺少依赖 pystray 或 Pillow。\n\n请使用带 tkinter 的 Python 执行：\n"
            "python -m pip install -r requirements.txt",
        )
        try:
            root.destroy()
        except tk.TclError:
            pass
        return 1
    # 启动时一律不弹窗口：只在右下角显示默认闪电托盘图标；只有显式 --settings 才打开控制窗口
    open_on_start = bool(args.settings)
    app = AutoAuthApp(base_dir, open_settings_on_start=open_on_start)
    return app.run()


if __name__ == "__main__":
    sys.exit(main())
