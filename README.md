<div align="center">

<img src="assets/banner.jpg" alt="neu-ipgw — NEU Campus Network SSO CLI · Native Clash TUN Bypass" width="100%" />

# neu-ipgw

**东北大学校园网（`ipgw.neu.edu.cn`）统一身份认证 CLI · 原生绕过 macOS Clash TUN 与 Fake-IP**

[![macOS](https://img.shields.io/badge/macOS-Apple%20Silicon%20%2F%20Intel-0f172a?style=flat-square&logo=apple&logoColor=white)](https://www.apple.com/macos/)
[![Python](https://img.shields.io/badge/Python-3.9%2B-38bdf8?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/Dependencies-Zero-2dd4bf?style=flat-square)](pyproject.toml)
[![Clash TUN](https://img.shields.io/badge/Clash%20TUN-Native%20Bypass-6366f1?style=flat-square)](#四层代理与-tun-绕过机制)
[![License: MIT](https://img.shields.io/badge/License-MIT-94a3b8?style=flat-square)](LICENSE)
[![Co-built with Antigravity](https://img.shields.io/badge/Co--built%20with-%E7%8C%AB%E7%8C%AB%20(Antigravity)-38bdf8?style=flat-square)](#-致谢与共创)

</div>

---

## 为什么做这个工具？

在东北大学使用校园网（`ipgw.neu.edu.cn`，深澜 Srun4K + 智慧东大统一身份认证 `pass.neu.edu.cn`）时，如果你在 macOS 上常开 **Clash Verge Rev / Mihomo / Surge 的 TUN 模式**，普通脚本或浏览器往往会同时踩中四个坑：

1. **代理环境变量与系统代理拦截**：终端里的 `HTTP_PROXY` / `ALL_PROXY` 或 macOS 系统代理（`_scproxy`）会把内网网关请求导向本地代理端口（如 `127.0.0.1:7897`），断网状态下直接超时。
2. **TUN 虚拟网卡（`utun*`）与 Fake-IP 劫持**：即使关闭 HTTP 代理，TUN 仍会接管全部流量，且 `ipgw.neu.edu.cn` 可能被解析成 Fake-IP（`198.18.0.0/15`）。
3. **CERNET2 双栈 IPv6 干扰**：校内 IPv6 常免认证放行而 IPv4 断连，请求误走 IPv6 会导致 IPv4 漏认证、代理节点无法恢复连通。
4. **东大统一身份认证升级**：新版 `pass.neu.edu.cn` 已改用 **RSAES-PKCS1-v1_5 + Base64** 加密提交 `学号 + 密码`，导致许多早期明文拼接脚本失效。

**`neu-ipgw` 无需关闭 Clash、无需 `sudo`、无需任何第三方 Python 依赖**，一条命令即可在开着 Clash TUN 的情况下稳定完成校园网统一身份认证。

---

## 核心特性

- **原生绕过 Clash TUN & Fake-IP**：通过 macOS `IP_BOUND_IF` 将 Socket 绑定至活跃物理网卡（`en0` Wi-Fi / USB 有线网卡），并直查物理网卡 DHCP DNS 解析真实校内 IPv4。
- **零第三方依赖**：纯 Python 标准库实现 RFC 1035 UDP DNS 客户端、ASN.1 DER 公钥解析与 RSAES-PKCS1-v1_5 加密，安装轻量、长期稳定。
- **适配最新东大统一身份认证**：自动从 `login_neu_new.js` 动态提取最新 RSA 公钥（内置现网公钥兜底），完整走通 `/v1/srun_portal_sso` → `pass.neu.edu.cn` → `ticket` 回调 → `/cgi-bin/rad_user_info` 校验链路，默认 `ac_id=15` 并支持自动探测。
- **macOS 钥匙串加密存储**：密码仅存于系统 **Keychain**（服务名 `neu-ipgw`），本地配置 `~/.config/neu-ipgw/config.json` 绝不保存明文密码。
- **开箱即用的网络诊断**：内置 `doctor` 命令一键检测物理网卡、TUN 虚拟网卡、系统/环境变量代理、Fake-IP 命中情况与网关 TLS 直连状态。

---

## 四层代理与 TUN 绕过机制

<div align="center">
  <img src="assets/architecture.svg" alt="neu-ipgw 4-Layer Clash TUN & Fake-IP Bypass Architecture" width="100%" />
</div>

| 层级 | 问题场景 | `neu-ipgw` 对策 |
| :---: | :--- | :--- |
| **L1** | 终端 `HTTP_PROXY` / `ALL_PROXY` 与 macOS 系统代理 | 基于底层 `http.client` 构建 `DirectSession`，彻底忽略环境变量与 `_scproxy` |
| **L2** | Clash Fake-IP（`198.18.0.0/15`）污染域名解析 | 读取 `ipconfig` 获取物理网卡真实 DHCP DNS，发送绑定物理网卡的 UDP DNS A 记录查询并过滤 Fake-IP |
| **L3** | Clash TUN 虚拟网卡（`utun*`）接管全部 TCP 流量 | 调用 macOS `setsockopt(IPPROTO_IP, 25 /* IP_BOUND_IF */, if_idx)`（无需 `root`）将连接绑定到物理网卡，同时保留 `Host` 与 HTTPS TLS SNI |
| **L4** | CERNET2 IPv6 免认证导致 IPv4 漏认证 | 全程强制 `AF_INET`（IPv4）与 `ipgw.neu.edu.cn` / `pass.neu.edu.cn` 通信 |

---

## 快速安装

### 方式一：使用 `uv` 安装全局命令（推荐）

```bash
git clone https://github.com/Lappio/neu-ipgw.git
cd neu-ipgw
uv tool install -e .
```

### 方式二：使用 `pip` / `pipx` 安装

```bash
git clone https://github.com/Lappio/neu-ipgw.git
cd neu-ipgw
pipx install .
```

### 方式三：零安装直接运行（系统自带 Python 3.9+）

```bash
PYTHONPATH=./src python3 -m neu_ipgw --help
```

---

## 使用指南

### 1. 初始化配置（将密码存入 macOS 钥匙串）

```bash
neu-ipgw setup
```

按提示输入学号、统一身份认证密码（无回显，写入 macOS Keychain）以及默认 `ac_id`（默认 `15`）。

### 2. 日常命令

```bash
# 一键通过统一身份认证上线（开着 Clash TUN 直接运行）
neu-ipgw login

# 查看在线状态、IPv4/IPv6、已用流量、剩余免费额度与余额
neu-ipgw status

# 诊断物理网卡、Clash TUN、Fake-IP 与网关直连状态
neu-ipgw doctor

# 下线当前设备（加 --sso 可同时注销统一身份认证会话）
neu-ipgw logout

# 输出推荐的 Clash fake-ip-filter / DIRECT 分流规则
neu-ipgw clash-rules

# 从 macOS 钥匙串移除已保存的密码
neu-ipgw forget
```

### 终端输出示例

```text
$ neu-ipgw doctor
=== NEU Campus Network & Clash TUN 诊断 ===
配置文件       : ~/.config/neu-ipgw/config.json (已存在)
默认账号       : 20240001  |  默认 ac_id: 15
物理网卡       : en0
物理 IPv4      : 172.22.0.100
物理 IPv6      : 2001:da8:9000::1
TUN 虚拟网卡   : utun5
DHCP DNS       : 202.118.1.29, 202.118.1.53
系统代理       : {'http': '127.0.0.1:7897', 'https': '127.0.0.1:7897', 'socks': '127.0.0.1:7897'}

--- DNS 解析对比（检测 Fake-IP）---
  ipgw.neu.edu.cn    系统解析: 202.118.1.87  |  直连绕过: 202.118.1.87 (dhcp-dns(202.118.1.29))
  pass.neu.edu.cn    系统解析: 219.216.93.121  |  直连绕过: 219.216.93.121 (dhcp-dns(202.118.1.29))

--- 网关与统一认证直连探测（IPv4 + IP_BOUND_IF）---
  [OK] ipgw.neu.edu.cn 可直连 | 当前状态: 在线 (20240001, 172.22.0.100)
  [OK] pass.neu.edu.cn TLS 直连成功 (HTTP 200, IP=219.216.93.121)
```

```text
$ neu-ipgw status
状态      : 在线
账号      : 20240001
IPv4 地址 : 172.22.0.100
套餐/类型 : 学生账户
计费阶段  : 阶段1：下行0～10G，免费
已用流量  : 599.83 MB
剩余免费  : 9.41 GB
在线时长  : 29h 27m 23s
账户余额  : ¥3.58
在线设备  : 1
```

---

## 推荐 Clash 配置（可选）

`neu-ipgw` 本身不依赖任何 Clash 规则修改即可正常认证；为了让你日常使用浏览器访问教务处、一网通办等校内网站时也稳定直连，可运行 `neu-ipgw clash-rules` 并将以下规则加入 Clash Verge Rev / Mihomo 配置：

```yaml
dns:
  fake-ip-filter:
    - "*.neu.edu.cn"
    - "ipgw.neu.edu.cn"
    - "pass.neu.edu.cn"

rules:
  # 建议放在 rules 最顶部
  - DOMAIN-SUFFIX,neu.edu.cn,DIRECT
  - DOMAIN,ipgw.neu.edu.cn,DIRECT
  - DOMAIN,pass.neu.edu.cn,DIRECT
```

---

## 常见问题

<details>
<summary><strong>1. 登录提示触发了「手机二次认证」或「验证码」怎么办？</strong></summary>

智慧东大在首次于新环境或异常登录时可能要求短信二次认证。请先在浏览器中访问 `https://ipgw.neu.edu.cn` 完成一次认证并勾选「信任此设备」，之后即可继续使用 `neu-ipgw login`。

</details>

<details>
<summary><strong>2. 如果我有多个物理网卡（例如同时插了扩展坞有线网卡和 Wi-Fi）？</strong></summary>

可以通过 `-i` / `--interface` 指定物理网卡（例如 `neu-ipgw login -i en7`），或在 `neu-ipgw setup -i en7` 中将其写为默认网卡。

</details>

<details>
<summary><strong>3. 如何运行单元测试？</strong></summary>

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

</details>

---

## 项目结构

```text
neu-ipgw/
├── assets/
│   ├── banner.jpg           # README 顶部 Hero Banner
│   └── architecture.svg     # 四层 Clash TUN 绕过架构图
├── src/neu_ipgw/
│   ├── cli.py               # 命令行入口（setup / login / status / logout / doctor / clash-rules）
│   ├── gateway.py           # ipgw.neu.edu.cn + pass.neu.edu.cn SSO 认证全流程
│   ├── net_bypass.py        # 物理网卡识别、DHCP UDP DNS、Fake-IP 过滤与 IP_BOUND_IF 直连会话
│   ├── rsa_crypto.py        # 纯 Python X.509 公钥解析与 RSAES-PKCS1-v1_5 加密
│   ├── keychain.py          # macOS Keychain 凭据存取
│   └── config.py            # 非敏感本地配置与校内真实 IP 缓存
├── tests/                   # 单元测试（含 OpenSSL RSA 互操作与代理绕过测试）
├── LICENSE
└── pyproject.toml
```

---

## 🐾 致谢与共创

本项目由 **[Lappio](https://github.com/Lappio)** 与 **猫猫（Antigravity）** 共同设计、抓包分析并实现。

> *从现网深澜网关协议逆向、RSAES-PKCS1-v1_5 纯 Python 实现，到 macOS `IP_BOUND_IF` 无痛绕过 Clash TUN，一次实机点亮上线！* ✨

---

## License

本项目基于 [MIT License](LICENSE) 开源，仅供东北大学师生学习与个人日常便捷联网使用。
