# xmu-secure-link-proxy (`xmu_secure_link`)

厦门大学 SecureLink 的无驱动第三方客户端。通过 **OpenVPN3 用户态内存隧道** + **Rust `smoltcp` 协议栈** 在本地提供标准 **SOCKS5 代理**（默认 `127.0.0.1:10808`），并与 **Sparkle / Mihomo** 日常订阅无缝共存。

## 核心特性

- **零虚拟网卡驱动**：无需安装 TAP-Windows6 / ovpn-dco-win 驱动。
- **零管理员权限**：普通用户直接运行，不弹 UAC。
- **零系统路由修改**：不修改操作系统路由表或 DNS，强杀进程或直接删除软件绝不会破坏本机网络。
- **与日常代理无缝共存**：连接成功后自动导出服务端推送的全部校内 `app` 白名单网段，生成即用型 **Sparkle 覆写脚本**（含防回环 `DIRECT` 规则与离线自动回退组）。
- **便携化数据目录**：默认将登录会话与导出规则保存在程序同目录 `data/` 下，也支持 `--data-dir` 自定义。

## 工作原理

```mermaid
flowchart LR
    App["浏览器 / SSH / Git"] --> Sparkle["Sparkle / Mihomo 规则分流"]
    Sparkle -- "日常流量" --> Daily["日常订阅节点 / DIRECT"]
    Sparkle -- "命中校内 app 规则" --> Socks["本地 SOCKS5 (127.0.0.1:10808)"]
    Socks --> Stack["smoltcp 用户态 IPv4 + 校内 DNS"]
    Stack <--> Ovpn3["OpenVPN3 内存虚拟 TUN (ovpnffi)"]
    Ovpn3 <-- "TLS / OpenVPN 隧道" --> GW["厦大 SecureLink 网关"]
    GW --> Campus["厦大校内资源"]
```

关于 SecureLink 私有 `app` 白名单分流机制的详细背景，可参考 [docs/split-tunnel-routing.md](docs/split-tunnel-routing.md)。

## 快速开始

### 1. 下载或构建程序

从 [Releases](https://github.com/wusou/xmu-secure-link-proxy/releases) 下载对应平台的压缩包并解压到任意目录（保持 `xmu_secure_link.exe` 与同目录 `.dll` 在一起）。

### 2. 启动本地代理

直接双击 `xmu_secure_link.exe`，或在普通终端运行：

```powershell
.\xmu_secure_link.exe
```

- 首次使用或会话过期时，程序会自动打开浏览器完成厦大统一身份认证，将最终回调 URL（或 `code` 参数）粘贴回终端即可。
- 看到以下输出即表示隧道就绪：
  ```text
  >> Memory TUN up: 172.18.x.x/20 (gw 172.18.80.1, mtu 1500)
  >> Local SOCKS5 proxy listening on socks5h://127.0.0.1:10808
  [sparkle] Exported 95 campus CIDRs:
    - Override JS : ...\data\sparkle-override.js
  ```

### 3. 接入 Sparkle（仅需配置一次）

1. 打开 Sparkle → 左侧 **覆写（Overrides）→ ＋ → 打开本地覆写**，选择程序同目录 `data\sparkle-override.js`。
2. 启用该覆写（二选一）：
   - 在 **订阅管理** 中找到你的日常订阅 → **`⋯` → 编辑信息** → 勾选 `sparkle-override.js` → 保存；
   - 或直接在 **覆写** 页面将其设为 **全局覆写**。
3. 在浏览器访问 `https://ip.xmu.edu.cn/`，页面显示 IPv4 为 **`172.18.x.x`（在厦门大学校园网内）** 且日常代理出口正常，即配置成功。

> [!NOTE]
> 以后只需在需要访问校内网时运行 `xmu_secure_link.exe`，用完直接关闭即可。未运行时 `XMU 自动回退` 组会自动回落到 `DIRECT`，不影响正常上网。

## 命令行参考

```powershell
# 启动本地 SOCKS5 代理（默认子命令，可省略 proxy）
xmu_secure_link proxy --listen 127.0.0.1:10808

# 指定自定义数据目录（或设置环境变量 XMU_SECURE_LINK_DATA_DIR）
xmu_secure_link --data-dir D:\MyXmuData

# 强制重新浏览器登录
xmu_secure_link proxy --login

# 环境与状态自检（会话、端口、Sparkle 文件、旧版 TAP 残留路由）
xmu_secure_link doctor

# 清理旧版 TAP/DCO 客户端遗留的活动路由（仅 Windows）
xmu_secure_link cleanup

# 独立登录 / 清除本地会话
xmu_secure_link login
xmu_secure_link logout

# 保留：导出独立 Mihomo type: openvpn YAML 配置
xmu_secure_link export --domain ip.xmu.edu.cn
```

## 目录结构

| 路径 | 说明 |
| --- | --- |
| `src/main.rs` | CLI 入口（`proxy` / `export` / `doctor` / `cleanup` / `login` / `logout`） |
| `src/api.rs` | SecureLink SSO 登录、`refreshToken` 自动续期与 `2028` 会话恢复 |
| `src/crypto.rs` | SecureLink 协议加解密（AES-CBC / RSA / SHA1 签名 / JWT 解析） |
| `src/config.rs` | OpenVPN3 profile 与 Mihomo YAML 配置生成 |
| `src/ovpn3.rs` | OpenVPN3 C ABI 安全封装与数据包收发通道 |
| `src/netstack.rs` | 基于 `smoltcp` 的用户态 IPv4 TCP/IP 协议栈与隧道内 DNS 解析 |
| `src/proxy.rs` | 本地异步 SOCKS5 代理服务器 |
| `src/sparkle.rs` | `app` 网段解析与 Sparkle 覆写 / 规则集原子导出 |
| `src/state.rs` | 便携化与自定义数据目录解析 |
| `native/` | OpenVPN3 C++ 桥接层（`OPENVPN_EXTERNAL_TUN_FACTORY` 内存虚拟 TUN） |
| `vendor/openvpn3` | OpenVPN3 Core Git 子模块 |

## 从源码构建

先初始化 `vendor/openvpn3` 子模块：

```powershell
git submodule update --init --recursive --depth 1
```

- **Windows（MSYS2 UCRT64，推荐本地开发）**：安装 `mingw-w64-ucrt-x86_64-{cmake,ninja,gcc,asio,fmt,jsoncpp,lz4,openssl,xxhash}`，然后执行 `cargo build --release`（`build.rs` 自动检测 `MSYS2_UCRT64_ROOT` 或 `C:\Envir\msys64\ucrt64`）。
- **Windows / Linux / macOS（vcpkg）**：设置 `VCPKG_ROOT` 并安装 `asio fmt jsoncpp lz4 openssl xxhash pkgconf`，然后执行 `cargo build --release`。

## 隐私与安全提醒

- 登录令牌保存在 `data/session.json`（或 `--data-dir` 指定目录），**分享程序给他人时请只打包可执行文件与 `.dll`/`.so`/`.dylib`，切勿包含 `data/` 目录**。
- 能否访问具体校内 IP/端口由学校 SecureLink 网关侧的零信任白名单策略决定。

## 致谢

- 基于 [XMU-MoYu-Club/xmu_secure_link](https://github.com/XMU-MoYu-Club/xmu_secure_link) 与 [XMU-MoYu-Club/MySecureLink](https://github.com/XMU-MoYu-Club/MySecureLink) 的前期研究与实现。
- [OpenVPN 3](https://github.com/OpenVPN/openvpn3)、[smoltcp](https://github.com/smoltcp-rs/smoltcp)、[Mihomo](https://github.com/MetaCubeX/mihomo) 与 [Sparkle](https://github.com/xishang0128/sparkle)。

## 许可证

[GNU General Public License v3.0](LICENSE)
