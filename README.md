# dbx-plugin-ftp

面向 [DBX](https://github.com/t8y2/dbx) 的跨平台 **双栏 FTP / FTPS（显式 / 隐式 TLS）远程文件管理插件**。

- **插件 ID**：`io.github.wt107.ftp`
- **当前版本**：`v1.0.0`
- **架构**：纯 Go 静态后端（`CGO_ENABLED=0`）+ 零外部依赖离线双栏界面（支持亮/暗色主题自动适配）

---

## 一、核心功能一览

### 1. 自动协议探测与老旧服务器兼容
- **一键自动识别**：新建连接默认选择 `Auto detect`，首次连接自动按 `FTPS-Explicit → FTP → FTPS-Implicit`（990 端口优先 `FTPS-Implicit`）探测，并验证真实 `PWD` 与被动模式（`PASV` / `IgnorePASVIP`）。
- **连接画像缓存**：探测结果按逻辑地址 `host:port::username` 缓存到 `DBX_PLUGIN_DATA_DIR`，多账号与 DBX 隧道转发互不碰撞；后续直连秒开，也支持顶部「重测协议」随时重新探测。
- **中文与老旧 Windows FTP 全链路兼容**：
  - 默认关闭常导致 IIS / Serv-U 报 `500`/`550` 的 `MLSD`、`EPSV` 与 `LIST -a`。
  - 登录、`PWD`、`LIST`、`NLST` 及文件读写/改名/删除全链路支持 `UTF-8` ↔ `GB18030` / `GBK` 自动识别与回退，支持中文用户名和中文目录名。

### 2. 左右对等双栏文件浏览
- **左栏（本地电脑）+ 右栏（远程 FTP / FTPS）**，中间竖向分隔条可自由拖动（20%–75%）并自动记忆布局与上次打开的本地目录。
- 双栏均支持：**修改时间显示、点击表头排序、关键字筛选、隐藏文件开关、面包屑导航、前进/后退历史、常用目录书签（★）、新建目录、改名、删除**。
- **Windows 体验优化**：盘符 `C:\..Z:\` 并发探测并带超时保护（跳过 `A:\`/`B:\` 软驱与离线映射盘卡顿）；自动规范化裸盘符（如 `D:` → `D:\`），拦截相对盘符路径（如 `d:foo`）。
- **多选与快捷键**：支持复选框全选/多选批量上传、下载、删除；支持 `F5` 刷新、`F2` 改名、`Delete` 删除。
- **防误操作**：点击 `.xlsx`、`.xls`、`.pdf`、`.zip` 等二进制/办公文件会提示下载而非弹出乱码文本编辑器；小文本文件（≤ 1 MB）支持内置编辑器在线修改（支持 `UTF-8`/`GBK`/`GB18030` 切换，超 1 MB 自动只读保护）。

### 3. 递归文件夹传输与传输队列
- **直传无大小限制**：通过左侧本地栏直接流式上传/下载**单个文件或整个文件夹**（递归）。
- **拖拽 / 选文件上传**：右上角 `选文件(≤5M)` 或拖入远程列表区走内联上传通道（单文件 ≤ 5 MB，同样遵循冲突策略）。
- **独立传输队列面板**：实时进度条、传输速度（`KB/s`）、**取消正在进行的传输**、**一键重试失败项**、清理已完成项。
- **防丢文件保护**：下载先写入 `.part` 临时文件；若目标文件被 Excel/WPS 占用导致改名失败，自动保留临时文件并弹窗提示完整路径。

### 4. 智能同名冲突策略
顶部统一切换，支持 5 种策略：
- **覆盖**（`overwrite`）
- **跳过**（`skip`）
- **自动重命名**（`rename`，如 `报表 (1).xlsx`）
- **较新覆盖**（`newer`，源文件修改时间更新时才覆盖）
- **大小不同覆盖**（`diff_size`，文件大小不一致时才覆盖）

### 5. 批量分发（规则化自动归档）
- 支持按**路径 / 目录 / 文件名**进行 **包含 / 前缀 / 通配符 / 正则** 匹配，按规则顺序**首条命中生效**。
- 支持**规则上下调序**、**单规则冲突策略覆盖**、**保留子目录**、**干跑预览**、**执行前确认弹窗**、**结果复制**。
- 可选上传成功后自动移至 `_sent` 归档目录；若文件被占用导致归档失败，独立标记为「归档失败」并单独计数。

### 6. 诊断与操作日志
- **诊断 / 原始 FTP 报文**：弹窗内提供「连接诊断」（连接画像 + 目录命令实测）与「原始 FTP 报文」两个标签页（自动将 `PASS` 密码脱敏为 `PASS ***`）。
- **持久化操作日志**：采用追加式 JSONL（`operation-logs.jsonl`），支持**未读失败计数红点**、**仅看失败**筛选、一键复制与清空。

---

## 二、下载对应平台的安装包

DBX 的原生后端（Sidecar）插件需要针对不同操作系统与 CPU 架构分别编译，**以下 5 个包功能完全一致**，按你运行 DBX 的电脑直接点击下载对应安装包即可：

| 适用设备 / 系统 | 下载链接 | 说明 |
| :--- | :--- | :--- |
| **Windows 10 / 11（64 位 x86_64）** | [下载 Windows x64 版](https://github.com/wt107/dbx-plugin-ftp/releases/download/v1.0.0/io.github.wt107.ftp-1.0.0-windows-x64.dbxp) | 最常见的 Windows 台式机/笔记本（含内网办公机） |
| **macOS Apple Silicon（M1 / M2 / M3 / M4）** | [下载 macOS arm64 版](https://github.com/wt107/dbx-plugin-ftp/releases/download/v1.0.0/io.github.wt107.ftp-1.0.0-darwin-arm64.dbxp) | 2020 年底以后的新款 Mac |
| **macOS Intel（x86_64）** | [下载 macOS x64 版](https://github.com/wt107/dbx-plugin-ftp/releases/download/v1.0.0/io.github.wt107.ftp-1.0.0-darwin-x64.dbxp) | 早期 Intel 芯片的 Mac |
| **Linux x86_64（amd64）** | [下载 Linux x64 版](https://github.com/wt107/dbx-plugin-ftp/releases/download/v1.0.0/io.github.wt107.ftp-1.0.0-linux-x64.dbxp) | 常见 Ubuntu / Debian / CentOS 等桌面或服务器 |
| **Linux ARM64（aarch64）** | [下载 Linux arm64 版](https://github.com/wt107/dbx-plugin-ftp/releases/download/v1.0.0/io.github.wt107.ftp-1.0.0-linux-arm64.dbxp) | ARM64 架构 Linux 设备或虚拟机 |
| **SHA-256 校验文件（可选）** | [下载 SHA256SUMS.txt](https://github.com/wt107/dbx-plugin-ftp/releases/download/v1.0.0/SHA256SUMS.txt) | 用于核对下载的 `.dbxp` 文件完整性 |

全部版本列表：[GitHub Releases](https://github.com/wt107/dbx-plugin-ftp/releases)

> 怎么在 Windows 核对校验值？在 PowerShell 里执行：
> ```powershell
> Get-FileHash .\io.github.wt107.ftp-1.0.0-windows-x64.dbxp -Algorithm SHA256
> ```

---

## 三、安装方法

1. 从本仓库 **Releases** 页面下载对应系统架构的 `.dbxp` 文件。
2. 打开 **DBX** → **插件中心（Plugin Center）** → **设置（Settings）**。
3. 展开 **第三方与开发者选项（Third-party & Developer options）**，开启 **允许安装未签名开发包（Allow unsigned development packages）**。
4. 点击 **安装 `.dbxp`**，选择下载好的插件包完成安装。
5. 新建连接 → 选择 **FTP / FTPS Server** → 填写主机、用户名、密码（协议保持默认的 **Auto detect** 即可）。

---

## 四、从源码构建

需要 Go 1.22+ 与 Python 3：

```bash
# 运行全部单元测试
cd backend && go test -v ./...

# 一次性构建全部 5 个平台包（输出到 dist/）
./scripts/build.sh all

# 仅构建单个平台（示例：Windows x64）
./scripts/build.sh windows-x64
```

---

## 五、License

MIT
