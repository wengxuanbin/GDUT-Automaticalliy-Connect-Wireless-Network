"""一键打包为单文件 exe：使用 python build_exe.py（需要安装 pyinstaller）。

注意：本机的 Python 3.14 是 standalone 版本，Tcl/Tk 脚本库被压缩内嵌在
DLLs/tcl90.dll、DLLs/tcl9tk90.dll 的 zipfs 中，磁盘上没有 tcl/tk 数据目录。
PyInstaller 的 tkinter 运行时钩子需要 _tcl_data / _tk_data 目录，因此这里
在打包前从 zipfs 中提取 Tcl/Tk 库文件并随 exe 一起打包。
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ASSETS = ROOT / "assets"
ICON = ASSETS / "gdut.ico"
EXE_NAME = "GDUT_AutoAuth"
BUILD_DIR = ROOT / "build"
DATA_ROOT = BUILD_DIR / "tcl_tk_data"


def make_icon() -> None:
    from PIL import Image, ImageDraw

    ASSETS.mkdir(exist_ok=True)
    size = 256
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    draw.ellipse([8, 8, size - 8, size - 8], fill="#22C55E")
    bolt = [(144, 36), (76, 140), (120, 140), (100, 220), (184, 108), (136, 108)]
    draw.polygon(bolt, fill="#FFFFFF")
    img.save(
        ICON, format="ICO",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )


def _extract_prefix(dll_path: Path, prefix: str, target_dir: Path) -> int:
    """把 dll 内嵌 zipfs 中 prefix/ 下的文件解压到 target_dir（去掉 prefix）。"""
    count = 0
    with zipfile.ZipFile(dll_path) as archive:
        for info in archive.infolist():
            name = info.filename
            if not name.startswith(prefix) or name.endswith("/"):
                continue
            rel = name[len(prefix):]
            parts = Path(rel).parts
            if not parts or ".." in parts or Path(rel).is_absolute():
                continue
            dest = target_dir.joinpath(*parts)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(archive.read(info))
            count += 1
    return count


def collect_tcl_tk_data() -> list[str]:
    """提取 _tcl_data / _tk_data，返回 PyInstaller 的 --add-data 参数列表。"""
    dlls_dir = Path(sys.base_prefix) / "DLLs"
    if DATA_ROOT.exists():
        shutil.rmtree(DATA_ROOT)
    wanted = {"tcl_library/": DATA_ROOT / "_tcl_data", "tk_library/": DATA_ROOT / "_tk_data"}
    found: dict[str, tuple[str, int]] = {}
    for dll in sorted(dlls_dir.glob("tcl*.dll")):
        if not zipfile.is_zipfile(dll):
            continue
        with zipfile.ZipFile(dll) as archive:
            names = archive.namelist()
        for prefix, target in wanted.items():
            if prefix in found or not any(n.startswith(prefix) for n in names):
                continue
            count = _extract_prefix(dll, prefix, target)
            if count:
                found[prefix] = (dll.name, count)
    missing = [p for p in wanted if p not in found]
    if missing:
        raise RuntimeError(
            "无法从当前 Python 提取 Tcl/Tk 数据目录：缺少 " + ", ".join(missing)
            + "。请换用带 tkinter 的完整 Python（非 standalone/zipfs 版本）后重试。"
        )
    for prefix, (dll_name, count) in found.items():
        print(f"已从 {dll_name} 提取 {prefix}：{count} 个文件")
    add_data: list[str] = []
    for target in wanted.values():
        add_data.extend(["--add-data", f"{target}{os.pathsep}{target.name}"])
    return add_data


def make_version_file() -> Path:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    version_path = BUILD_DIR / "version_info.txt"
    version_path.write_text(
        """VSVersionInfo(
  ffi=FixedFileInfo(
    filevers=(1, 0, 0, 0),
    prodvers=(1, 0, 0, 0),
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo([
      StringTable(
        '080404b0',
        [StringStruct('CompanyName', 'GDUT AutoAuth'),
         StringStruct('FileDescription', 'GDUT 自动认证'),
         StringStruct('FileVersion', '1.0.0'),
         StringStruct('InternalName', 'GDUT_AutoAuth'),
         StringStruct('LegalCopyright', ''),
         StringStruct('OriginalFilename', 'GDUT_AutoAuth.exe'),
         StringStruct('ProductName', 'GDUT 自动认证'),
         StringStruct('ProductVersion', '1.0.0')])
    ]),
    VarFileInfo([VarStruct('Translation', [2052, 1200])])
  ]
)
""",
        encoding="utf-8",
    )
    return version_path


def main() -> int:
    make_icon()
    version_file = make_version_file()
    add_data = collect_tcl_tk_data()
    exe_path = ROOT / f"{EXE_NAME}.exe"
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean",
        "--onefile", "--windowed",
        "--name", EXE_NAME,
        "--icon", str(ICON),
        "--version-file", str(version_file),
        "--distpath", str(ROOT),
        "--workpath", str(BUILD_DIR),
        "--specpath", str(BUILD_DIR),
        "--hidden-import", "pystray._win32",
        "--exclude-module", "unittest",
        "--add-data", f"{ICON}{os.pathsep}assets",
        *add_data,
        str(ROOT / "auto_auth.py"),
    ]
    print("执行：", " ".join(cmd))
    result = subprocess.run(cmd, cwd=str(ROOT))
    if result.returncode != 0:
        print("打包失败，退出码：", result.returncode)
        return result.returncode
    if not exe_path.exists():
        print("未找到生成的 exe：", exe_path)
        return 1
    size_mb = exe_path.stat().st_size / 1024 / 1024
    print(f"打包完成：{exe_path}（{size_mb:.1f} MB）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
