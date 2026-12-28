# GDUT 无线校园网自动认证（Windows）

广东工业大学校园网 **Dr.COM 网页认证** 自动登录工具（适用于连接校园 Wi-Fi 后的网页认证）。后台常驻系统托盘，未认证自动登录、掉线自动重新认证，并在右下角弹出闪电角标提示（默认显示 2 秒）。

> 仓库不包含任何账号、密码、认证地址或本地配置文件。首次使用请在右下角托盘右键打开控制面板填写认证地址和账号密码。

## 功能特性

- **托盘常驻**：右下角通知区域显示圆形闪电图标（绿=已认证、橙=正在认证/重试、红=需要处理、灰=检测中），并固定显示在 `^` 旁。
- **自动认证 / 掉线重连**：每 3 秒检测认证状态；未认证自动登录，失败按 `3 → 5 → 10 → 20 → 30` 秒退避重试。
- **不占任务栏**：后台无窗口；控制面板为工具窗口，不出现在任务栏应用区或 `Alt+Tab`。
- **启动静默**：启动只显示托盘图标，不弹任何窗口。
- **密码安全**：密码经 Windows DPAPI 加密保存到 `secret.bin`（仅当前 Windows 用户可解密），`config.json` 不保存明文密码；两者均已加入 `.gitignore`。
- **开机自启**：可在控制面板或托盘右键菜单勾选，写入当前用户注册表启动项（无需管理员权限）。

## 快速开始

### 1. 下载 / 克隆

```powershell
git clone https://github.com/wengxuanbin/GDUT-Automaticalliy-Connect-Wireless-Network.git
cd GDUT-Automaticalliy-Connect-Wireless-Network
```

或直接在 GitHub 页面下载 `GDUT_AutoAuth.exe`（单文件，约 33.7 MB）到任意目录。

### 2. 先连接校园 Wi-Fi

本程序只负责网页认证，不负责连接/切换无线网络。请先手动连接校园 Wi-Fi。

### 3. 启动程序

双击 `GDUT_AutoAuth.exe`。程序静默进入后台，右下角通知区域出现**绿色/橙色/灰色圆形闪电图标**，不弹窗口；如果图标被折叠进 `^`，点开 `^` 即可看到。

### 4. 右键打开控制面板配置账号密码

1. 在右下角**右键**点击**闪电图标**；
2. 选择「**打开控制面板（配置账号密码）**」；
3. 填写：
   - **认证地址**：保持默认 `http://10.0.3.6` 即可。程序会自动读取当前已连接校园 Wi-Fi 网卡的 IPv4 地址作为 `wlanuserip`，并默认使用 `wlanacip=172.16.254.6`，**Wi-Fi IP 变化无需修改配置**；同时连接有线 PPP 时也不会误用 PPP 的 IP。也可粘贴浏览器完整登录页地址（形如 `http://10.0.3.6/a79.htm?wlanuserip=…&wlanacname=&wlanacip=…`）；若其中 `wlanuserip` 与当前 Wi-Fi 实际 IP 不一致，会自动改用当前检测到的 Wi-Fi IP；
   - **校园网账号**；
   - **校园网密码**；
4. 点击「**保存并认证**」；如需开机自动运行，勾选「开机自启」后保存。

> 也可以左键单击闪电图标，或运行 `GDUT_AutoAuth.exe --settings` 打开同样的控制面板。

### 5. 日常使用

- 控制面板顶部可查看实时认证状态，点「立即认证」可手动触发登录。
- 右键闪电图标可：查看状态、打开控制面板、立即认证、勾选/取消开机自启、打开日志文件夹、退出程序。
- 关闭控制面板后程序继续后台监控；需要彻底退出请点控制面板「退出程序」或右键菜单「退出」。

## 认证协议说明

依据门户登录页 `a79.htm` 及 `a41.js` / `a40.js`（`loadConfig` 返回 `login_method=1`、`is_vlan=1`、`account_prefix=1`、`check_online_method=0`）：

- **在线检测**：`GET http://10.0.3.6/drcom/chkstatus?callback=dr1003&...`，`result=1` 表示已认证。
- **VLAN 校验**：`GET http://10.0.3.6:801/eportal/portal/custom/operator?account=<账号>&r=0`；返回 `code=1` 才继续（新计费周期首次登录 `result=fail` 时自动改用 `r=1` 确认）。
- **登录**：`GET http://10.0.3.6:801/eportal/portal/login?...&login_method=1&user_account=,0,<账号>&user_password=<密码>&wlan_user_ip=<wlanuserip>&wlan_user_mac=<mac 或 000000000000>&wlan_ac_ip=<wlanacip>&wlan_ac_name=<wlanacname>&terminal_type=1&lang=zh-cn&jsVersion=4.0`，之后再用 `/drcom/chkstatus` 复核。
- **认证地址与 Wi-Fi IP 自动识别**：`portal_url` 只填 `http://10.0.3.6` 即可（也可填浏览器完整登录页地址）。登录前通过 Windows `GetAdaptersInfo` 枚举无线网卡并读取当前校园 Wi-Fi 的有效 IPv4 作为 `wlan_user_ip`（避免同时连接有线 PPP 时误用 PPP 的 IP），缺少 `wlanacip` 时默认 `172.16.254.6`；若配置里旧 `wlanuserip` 与当前 Wi-Fi IP 不一致会自动替换。检测不到有效 Wi-Fi IP 时提示先连接校园 Wi-Fi。
- **失败分类**：密码错误、账号不存在、停机欠费、已在线、终端绑定受限等暂停自动认证并提示；超时、断线、HTTP 5xx 等按临时故障退避重试。

## 文件与本地数据

| 文件 | 说明 |
| --- | --- |
| `GDUT_AutoAuth.exe` | 单文件可执行程序（约 33.7 MB） |
| `auto_auth.py` | 主程序：托盘、控制面板、右下角提示、单实例与开机自启 |
| `portal.py` | 核心模块：配置与 DPAPI、Dr.COM 门户客户端、错误分类、自动认证状态机 |
| `build_exe.py` | 一键重新打包 exe |
| `assets/gdut.ico` | 圆形闪电图标 |
| `start_auto_auth.bat` | 使用本机 Python 启动（调试用） |
| `requirements.txt` | 运行依赖：`pystray`、`Pillow`；打包需 `PyInstaller` |
| `tests/test_portal.py` | 单元测试（42 项，本地模拟门户，不访问真实网络） |
| `config.json` | **首次运行自动生成**（空白配置），已 `.gitignore`，不会上传 |
| `secret.bin` | **保存密码后生成**（DPAPI 加密），已 `.gitignore`，不会上传 |
| `logs/` | 运行日志（不含密码），已 `.gitignore` |

## 命令行

```powershell
# 静默后台运行（开机自启用）
GDUT_AutoAuth.exe --autostart

# 启动并打开控制面板（已运行时唤起已有窗口）
GDUT_AutoAuth.exe --settings

# 检查当前认证状态：0=已认证，1=未认证，2=无法连接/状态异常
GDUT_AutoAuth.exe --check

# 预览右下角提示
GDUT_AutoAuth.exe --test-notify success
GDUT_AutoAuth.exe --test-notify all
```

## 从源码运行与重新打包

需要 Windows 与带 tkinter 的 Python 3.10+。

```powershell
python -m pip install -r requirements.txt
python auto_auth.py --settings
python -m unittest discover -s tests -v

# 重新打包
python -m pip install pyinstaller
python build_exe.py
```

> 若使用 standalone 版 Python 3.14 且 Tcl/Tk 数据内嵌在 `DLLs\tcl90.dll`、`DLLs\tcl9tk90.dll`，`build_exe.py` 会自动提取 `_tcl_data` / `_tk_data` 并打进 exe。

## 配置项（`config.json`）

程序首次运行会自动生成 `config.json`；也可手动编辑，保存后约 1 秒内自动生效（密码请通过控制面板填写，不建议明文写入）。

| 键 | 默认值 | 说明 |
| --- | --- | --- |
| `portal_url` | `"http://10.0.3.6"` | 认证门户地址；支持根地址或完整登录页地址（含 `wlanuserip` / `wlanacname` / `wlanacip` 查询参数） |
| `username` | `""` | 校园网账号 |
| `password` | `""` | 明文输入位，读取后自动加密迁移到 `secret.bin` 并清空 |
| `check_interval_seconds` | `3` | 状态检测间隔（秒，1–600） |
| `retry_delays_seconds` | `[3, 5, 10, 20, 30]` | 认证失败退避等待列表（秒，每项 1–3600） |
| `request_timeout_seconds` | `8` | 单次 HTTP 请求超时（秒，1–120） |
| `toast_duration_seconds` | `2` | 右下角提示停留时间（秒，1–60） |
| `toast_sound` | `false` | 是否播放提示音 |

## 常见问题

- **右下角看不到闪电图标？** 确认 `GDUT_AutoAuth.exe` 正在运行；若被折叠进 `^`，点开 `^` 找到闪电图标即可，程序启动时也会自动尝试固定显示。
- **控制面板不出现？** 右键闪电图标选择「打开控制面板（配置账号密码）」，或运行 `GDUT_AutoAuth.exe --settings`。
- **提示“自动认证已暂停”？** 多为密码错误、账号停机欠费、账号已在其他设备在线或 MAC 绑定受限；右键打开控制面板核对账号密码后点「保存并认证」或「立即认证」恢复。
- **提示“未检测到已连接校园 Wi-Fi 的有效 IPv4 地址”？** 先连接校园 Wi-Fi（确认已获取 `10.x` 地址，而不是 `169.254.x`），连接后程序会自动重试；如果同时连接了有线，确保 Wi-Fi 网卡已连接校园 SSID。
- **提示认证失败或认证地址错误？** 确认已连接校园 Wi-Fi 且能打开 `http://10.0.3.6/`；认证地址保持 `http://10.0.3.6` 即可自动识别 Wi-Fi IP，也可在控制面板粘贴浏览器完整登录页地址。
- **与有线版同时使用？** 两个程序托盘图标相同，悬停提示或右键首行可区分；只连 Wi-Fi 时建议退出有线版并取消其开机自启。
- **换电脑/换 Windows 用户后需要重新输入密码？** DPAPI 密文绑定当前 Windows 用户，重新在控制面板填写一次密码即可。
