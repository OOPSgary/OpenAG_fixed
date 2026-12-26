# OpenAG Fixed

A version-agnostic patch utility for **Antigravity 2.x on Windows x64**, covering both the desktop app (`resources/bin/language_server.exe`) and the CLI / extension binary (`agy.exe`).

> 本项目仅供学习、研究与个人研究使用，请支持官方正版服务。

---

## 功能特性

- **跨版本自动定位**：不依赖写死的文件偏移或固定字节签名。通过解析 Go 的 `gopclntab`，按符号名定位 `authclient.(*PersonalAuthValidator).Validate`（以及 CLI 专属的 `backend.(*ServerBackend).handleAuthResult.func1`），并在函数内部按指令语义匹配目标校验门（寄存器、栈偏移无关）。
- **静态签名兜底**：内置旧版 OpenAG 兼容签名以及 2.41.3、2.43.1+ 布局的正则签名，当符号扫描不可用时自动回退。
- **自动探测安装路径**：桌面端依次检查 `PATH`、注册表卸载项、`%LOCALAPPDATA%\Programs`、`%PROGRAMFILES%`、`%ProgramData%`、`%APPDATA%`、Scoop 等常见位置；CLI 端自动查找 `%LOCALAPPDATA%\agy\bin\agy.exe`、`~/.gemini/bin/agy.exe` 以及 `PATH` 中的 `agy`，并同时处理所有找到的副本。
- **安全可靠**：修改前逐字节校验原始指令，修改后重新扫描验证；重复运行幂等（已打补丁会直接提示）。
- **自动备份**：首次打补丁时生成 `language_server.exe.agybak`，便于随时还原。
- **零第三方依赖**：脚本仅使用 Python 标准库，可打包为单文件可执行程序。

## 已验证版本

| Antigravity 版本 | 平台 | 状态 |
| --- | --- | --- |
| 2.41.3 | Windows x64 | 已验证 |
| 2.43.1 | Windows x64 | 已验证 |
| Antigravity CLI 1.6.4 (`agy.exe`) | Windows x64 | 已验证（Validate + CLI eligibility 双 gate） |

只要 `PersonalAuthValidator.Validate` 符号与校验门语义未变化，后续版本通常无需更新脚本即可自动适配。

## 使用方法

### 方式一：直接运行可执行文件（推荐）

1. **完全退出 Antigravity**（在任务管理器中确认 `Antigravity.exe` 与 `language_server.exe` 均未运行）。
2. 运行：

   ```powershell
   Fix_Antigravity2_Patch_Windows_x64.exe
   ```

   程序会自动探测本机 Antigravity 桌面端（`language_server.exe`）与 CLI（`agy.exe`）的所有副本并依次执行补丁；已打补丁或文件被占用的目标会单独提示。

3. 重新启动 Antigravity 即可生效。

### 方式二：手动指定路径

```powershell
# 指定安装目录
Fix_Antigravity2_Patch_Windows_x64.exe "C:\Users\<user>\AppData\Local\Programs\antigravity"

# 指定 language_server.exe
Fix_Antigravity2_Patch_Windows_x64.exe "C:\Users\<user>\AppData\Local\Programs\antigravity\resources\bin\language_server.exe"

# 指定 agy.exe
Fix_Antigravity2_Patch_Windows_x64.exe "C:\Users\<user>\.gemini\bin\agy.exe"

# 仅检测不写入
Fix_Antigravity2_Patch_Windows_x64.exe --dry-run
```

### 方式三：从源码运行

需要 Python 3.10 及以上版本：

```powershell
python fix_antigravity2_patch.py                  # 自动探测
python fix_antigravity2_patch.py <路径>            # 指定目录或文件
python fix_antigravity2_patch.py --dry-run        # 仅检测
```

## 工作原理

1. 定位目标（桌面端 `resources/bin/language_server.exe` 与/或 CLI `agy.exe`）并校验 PE 架构为 x64。桌面端使用 `authclient.(*PersonalAuthValidator).Validate` 校验门；CLI 还会额外处理本地 “Eligibility Check” 选择门 `backend.(*ServerBackend).handleAuthResult.func1`（把 `cmp byte [reg+8],0; jne eligible` 改写为 `test reg,reg; nop`），两个 gate 都会检测并打补丁。
2. 解析 PE 段表与 Go `gopclntab`，通过函数名查找 `authclient.(*PersonalAuthValidator).Validate`。
3. 在该函数机器码中匹配语义模式：

   ```asm
   cmp byte ptr [reg+8], 0
   je  short skip
   mov tmp, qword ptr [rsp+disp]
   mov qword ptr [reg+0x60], tmp
   ```

4. 将条件门改写为：

   ```asm
   mov byte ptr [reg+8], 1
   nop
   nop
   ```

   使校验直接走通过分支。
5. 写入前生成 `.agybak` 备份并校验原始字节，写入后重新扫描确认已打补丁。

## 还原方法

将同目录下的 `language_server.exe.agybak` 重命名覆盖 `language_server.exe` 即可；如备份不存在，重新安装 Antigravity 亦可还原。

## 构建

```powershell
pip install pyinstaller
python -m PyInstaller --noconfirm --clean --onefile --console --name Fix_Antigravity2_Patch_Windows_x64 fix_antigravity2_patch.py
```

产物位于 `dist/Fix_Antigravity2_Patch_Windows_x64.exe`。

## 仓库结构

```text
├── fix_antigravity2_patch.py               # 补丁脚本源码（支持 language_server.exe 与 agy.exe）
├── Fix_Antigravity2_Patch_Windows_x64.exe  # 预编译单文件可执行程序
├── LICENSE
└── README.md
```

## 注意事项

- 打补丁前必须关闭 Antigravity 及 `language_server.exe`；CLI 的 `agy.exe` 若正在运行同样需先退出，否则文件被占用会导致写入失败。
- CLI 只有一个 gate 被 patch 时（例如旧版工具）仍可能显示 `Eligibility check failed`，请使用本工具重新运行以补齐 `handleAuthResult.func1` 处的第二个 gate。
- 本工具直接修改本地程序文件，可能因 Antigravity 后续更新而失效；更新后重新运行即可。
- 请在遵守当地法律法规及软件许可条款的前提下使用。

## License

[MIT](LICENSE) © 2026 GaryLi
