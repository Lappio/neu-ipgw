"""Command-line interface for neu-ipgw."""

from __future__ import annotations

import argparse
import getpass
import json
import socket
import sys
from typing import List, Optional

from neu_ipgw import __version__
from neu_ipgw.config import AppConfig, DEFAULT_CONFIG_PATH, load_config, save_config
from neu_ipgw.gateway import (
    GATEWAY_HOST,
    SSO_HOST,
    GatewayClient,
    GatewayError,
    GatewayStatus,
)
from neu_ipgw.keychain import STORE_NAME, KeychainError, delete_password, get_password, set_password
from neu_ipgw.net_bypass import (
    DirectSession,
    NetworkBypassError,
    detect_network_snapshot,
    is_fake_ip,
)


def _format_bytes(num_bytes: int) -> str:
    value = float(max(num_bytes, 0))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0 or unit == "TB":
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{num_bytes} B"


def _format_duration(seconds: int) -> str:
    sec = max(int(seconds), 0)
    hours, rem = divmod(sec, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return f"{hours}h {minutes}m {secs}s"
    if minutes:
        return f"{minutes}m {secs}s"
    return f"{secs}s"


def _print_status(status: GatewayStatus) -> None:
    if not status.online:
        print("状态      : 离线")
        if status.error:
            print(f"网关返回  : {status.error}")
        return

    print("状态      : 在线")
    print(f"账号      : {status.username}")
    print(f"IPv4 地址 : {status.ip or '-'}")
    if status.ip6:
        print(f"IPv6 地址 : {status.ip6}")
    if status.products_name:
        print(f"套餐/类型 : {status.products_name}")
    if status.billing_name:
        print(f"计费阶段  : {status.billing_name}")
    print(f"已用流量  : {_format_bytes(status.sum_bytes)}")
    if status.remain_bytes:
        print(f"剩余免费  : {_format_bytes(status.remain_bytes)}")
    print(f"在线时长  : {_format_duration(status.sum_seconds)}")
    print(f"账户余额  : {status.balance:.2f} 元")
    if status.online_device_total:
        print(f"在线设备  : {status.online_device_total}")


def _make_session(cfg: AppConfig, interface_override: Optional[str] = None) -> DirectSession:
    iface = interface_override or cfg.interface
    snap = detect_network_snapshot(preferred_iface=iface)
    return DirectSession(
        iface=snap.bind_iface,
        dhcp_dns_servers=snap.dhcp_dns_servers,
        cached_ips=cfg.cached_ips,
    )


def _persist_resolved_ips(cfg: AppConfig, session: DirectSession) -> None:
    updated = dict(cfg.cached_ips)
    changed = False
    for host, ip in session.resolver.cached_ips.items():
        if not is_fake_ip(ip) and updated.get(host) != ip:
            updated[host] = ip
            changed = True
    if changed:
        cfg.cached_ips = updated
        save_config(cfg)


def cmd_setup(args: argparse.Namespace) -> int:
    cfg = load_config()
    default_user = args.username or cfg.username
    prompt_user = f"请输入学号/工资号 [{default_user}]: " if default_user else "请输入学号/工资号: "
    username = (args.username or input(prompt_user).strip() or default_user).strip()
    if not username:
        print("错误: 账号不能为空。", file=sys.stderr)
        return 1

    password = getpass.getpass("请输入统一身份认证密码（输入不可见）: ")
    if not password:
        print("错误: 密码不能为空。", file=sys.stderr)
        return 1

    default_ac = args.ac_id if args.ac_id is not None else cfg.ac_id
    ac_raw = input(f"默认 ac_id [{default_ac}]: ").strip() if args.ac_id is None else str(default_ac)
    try:
        ac_id = int(ac_raw) if ac_raw else default_ac
    except ValueError:
        print("错误: ac_id 必须为整数。", file=sys.stderr)
        return 1

    set_password(username, password)
    cfg.username = username
    cfg.ac_id = ac_id
    if args.interface:
        cfg.interface = args.interface
    save_config(cfg)

    print(f"配置已保存到 {DEFAULT_CONFIG_PATH}")
    print(f"密码已安全写入 {STORE_NAME}（服务名: neu-ipgw, 账号: {username}）")
    print("现在可以运行 `neu-ipgw login` 连接校园网，或运行 `neu-ipgw doctor` 检查代理/TUN 绕过状态。")
    return 0


def cmd_login(args: argparse.Namespace) -> int:
    cfg = load_config()
    username = args.username or cfg.username
    if not username:
        print("尚未配置账号，请先运行 `neu-ipgw setup`（或传入 `-u 学号`）。", file=sys.stderr)
        return 1

    password = get_password(username)
    if not password:
        if sys.stdin.isatty():
            password = getpass.getpass(f"{STORE_NAME}中未找到 {username} 的密码，请输入: ")
        if not password:
            print(f"未获取到密码，请先运行 `neu-ipgw setup` 将密码存入{STORE_NAME}。", file=sys.stderr)
            return 1

    session = _make_session(cfg, interface_override=args.interface)
    ac_id = args.ac_id if args.ac_id is not None else cfg.ac_id
    client = GatewayClient(session, ac_id=ac_id)

    print(f"正在通过物理网卡 ({session.iface or 'default'}) 直连校园网认证（绕过 Clash TUN / 代理）...")
    result = client.login_sso(username, password, ac_id=args.ac_id, force=args.force)
    _persist_resolved_ips(cfg, session)

    if result.already_online:
        print("当前校园网已在线，无需重复登录。\n")
    else:
        print(f"校园网登录成功！（ac_id={result.ac_id}）\n")
    _print_status(result.status)
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    cfg = load_config()
    session = _make_session(cfg, interface_override=args.interface)
    client = GatewayClient(session, ac_id=cfg.ac_id)
    status = client.get_status()
    _persist_resolved_ips(cfg, session)

    if args.json:
        print(json.dumps(status.raw or {"online": status.online, "error": status.error}, ensure_ascii=False, indent=2))
        return 0 if status.online else 1

    _print_status(status)
    return 0 if status.online else 1


def cmd_logout(args: argparse.Namespace) -> int:
    cfg = load_config()
    session = _make_session(cfg, interface_override=args.interface)
    ac_id = args.ac_id if args.ac_id is not None else cfg.ac_id
    client = GatewayClient(session, ac_id=ac_id)
    res = client.logout(username=args.username or None, ac_id=ac_id, logout_sso=args.sso)
    _persist_resolved_ips(cfg, session)

    err = res.get("error", "")
    msg = res.get("error_msg") or res.get("message") or err
    if err in ("ok", "not_online"):
        print(f"下线完成: {msg}")
        return 0
    print(f"下线返回: {res}")
    return 0


def cmd_forget(args: argparse.Namespace) -> int:
    cfg = load_config()
    username = args.username or cfg.username
    if not username:
        print("未指定要清除的账号，请使用 `neu-ipgw forget -u 学号`。", file=sys.stderr)
        return 1
    removed = delete_password(username)
    if removed:
        print(f"已从 {STORE_NAME}删除账号 {username} 的密码。")
    else:
        print(f"{STORE_NAME}中未找到账号 {username} 的记录。")
    return 0


def _proxy_endpoints(proxies: dict) -> dict:
    """Keep proxy credentials out of diagnostic output."""
    return {key: value.rsplit("@", 1)[-1] for key, value in proxies.items()}


def cmd_doctor(args: argparse.Namespace) -> int:
    cfg = load_config()
    snap = detect_network_snapshot(preferred_iface=args.interface or cfg.interface)

    print("=== NEU Campus Network & Clash TUN 诊断 ===")
    print(f"配置文件       : {DEFAULT_CONFIG_PATH} ({'已存在' if DEFAULT_CONFIG_PATH.exists() else '未初始化'})")
    print(f"默认账号       : {cfg.username or '(未配置)'}  |  默认 ac_id: {cfg.ac_id}")
    print(f"物理网卡       : {snap.physical_iface or '(未检测到)'}")
    if snap.interface_index is not None:
        print(f"接口索引       : {snap.interface_index}")
    print(f"物理 IPv4      : {snap.physical_ipv4 or '(无)'}")
    print(f"物理 IPv6      : {snap.physical_ipv6 or '(无)'}")
    print(f"虚拟网卡       : {', '.join(snap.tun_ifaces) if snap.tun_ifaces else '(未检测到)'}")
    print(f"网卡 DNS       : {', '.join(snap.dhcp_dns_servers) if snap.dhcp_dns_servers else '(未检测到)'}")
    print(f"系统代理       : {_proxy_endpoints(snap.system_proxies) or '(未开启)'}")
    print(f"环境变量代理   : {_proxy_endpoints(snap.env_proxies) or '(未设置)'}")

    session = DirectSession(
        iface=snap.bind_iface,
        dhcp_dns_servers=snap.dhcp_dns_servers,
        cached_ips=cfg.cached_ips,
    )

    print("\n--- DNS 解析对比（检测 Fake-IP）---")
    for host in (GATEWAY_HOST, SSO_HOST):
        try:
            sys_ip = socket.gethostbyname(host)
            sys_note = " [警告: 命中 Fake-IP!]" if is_fake_ip(sys_ip) else ""
        except OSError as exc:
            sys_ip = f"失败({exc})"
            sys_note = ""

        try:
            direct_res = session.resolver.resolve(host)
            direct_str = f"{direct_res.ip} ({direct_res.source})"
        except NetworkBypassError as exc:
            direct_str = f"失败({exc})"

        print(f"  {host:18s} 系统解析: {sys_ip}{sys_note}  |  直连绕过: {direct_str}")

    print("\n--- 网关与统一认证直连探测（IPv4 + 网卡绑定）---")
    client = GatewayClient(session, ac_id=cfg.ac_id)
    try:
        st = client.get_status()
        print(
            f"  [OK] {GATEWAY_HOST} 可直连 | 当前状态: "
            f"{'在线 (' + st.username + ', ' + st.ip + ')' if st.online else '离线 (' + st.error + ')'}"
        )
    except (NetworkBypassError, GatewayError) as exc:
        print(f"  [FAIL] {GATEWAY_HOST} 直连失败: {exc}")

    try:
        sso_resp = session.get(f"https://{SSO_HOST}/tpass/login", follow_redirects=False)
        print(f"  [OK] {SSO_HOST} TLS 直连成功 (HTTP {sso_resp.status}, IP={sso_resp.resolved_ip})")
    except NetworkBypassError as exc:
        print(f"  [FAIL] {SSO_HOST} TLS 直连失败: {exc}")

    _persist_resolved_ips(cfg, session)
    return 0


def cmd_clash_rules(_args: argparse.Namespace) -> int:
    print(
        """# 推荐添加到 Clash Verge Rev / Mihomo 配置中（让浏览器和其他校内应用也稳定直连校园网）

dns:
  fake-ip-filter:
    - "*.neu.edu.cn"
    - "ipgw.neu.edu.cn"
    - "pass.neu.edu.cn"

rules:
  # 放在 rules 列表最顶部
  - DOMAIN-SUFFIX,neu.edu.cn,DIRECT
  - DOMAIN,ipgw.neu.edu.cn,DIRECT
  - DOMAIN,pass.neu.edu.cn,DIRECT
"""
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="neu-ipgw",
        description="东北大学校园网 (ipgw.neu.edu.cn) 统一身份认证登录工具（原生绕过 Clash TUN 与代理）",
    )
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    p_setup = sub.add_parser("setup", help=f"初始化配置并将密码存入 {STORE_NAME}")
    p_setup.add_argument("-u", "--username", help="学号/工资号")
    p_setup.add_argument("--ac-id", type=int, default=None, help="默认 ac_id（默认 15）")
    p_setup.add_argument("-i", "--interface", help="指定物理网卡（如 WLAN、以太网、Windows 接口索引或 en0，默认自动识别）")
    p_setup.set_defaults(func=cmd_setup)

    p_login = sub.add_parser("login", help="通过统一身份认证登录校园网")
    p_login.add_argument("-u", "--username", help="覆盖配置中的账号")
    p_login.add_argument("--ac-id", type=int, default=None, help="指定 ac_id（默认自动探测，失败回退 15）")
    p_login.add_argument("-i", "--interface", help="指定物理网卡（如 WLAN、以太网、Windows 接口索引或 en0）")
    p_login.add_argument("-f", "--force", action="store_true", help="即使当前已在线也强制重新执行 SSO 登录")
    p_login.set_defaults(func=cmd_login)

    p_status = sub.add_parser("status", help="直连查询当前校园网在线状态与流量余额")
    p_status.add_argument("-i", "--interface", help="指定物理网卡（如 WLAN、以太网、Windows 接口索引或 en0）")
    p_status.add_argument("--json", action="store_true", help="以原始 JSON 输出")
    p_status.set_defaults(func=cmd_status)

    p_logout = sub.add_parser("logout", help="断开当前校园网连接")
    p_logout.add_argument("-u", "--username", help="指定要下线的账号（默认读取当前在线账号）")
    p_logout.add_argument("--ac-id", type=int, default=None, help="指定 ac_id（默认 15）")
    p_logout.add_argument("-i", "--interface", help="指定物理网卡（如 WLAN、以太网、Windows 接口索引或 en0）")
    p_logout.add_argument("--sso", action="store_true", help="同时注销统一身份认证会话")
    p_logout.set_defaults(func=cmd_logout)

    p_doctor = sub.add_parser("doctor", help="诊断物理网卡、Clash TUN、Fake-IP 与网关直连状态")
    p_doctor.add_argument("-i", "--interface", help="指定物理网卡（如 WLAN、以太网、Windows 接口索引或 en0）")
    p_doctor.set_defaults(func=cmd_doctor)

    p_rules = sub.add_parser("clash-rules", help="输出 Clash / Mihomo 校园网直连与 fake-ip-filter 建议配置")
    p_rules.set_defaults(func=cmd_clash_rules)

    p_forget = sub.add_parser("forget", help=f"从 {STORE_NAME}删除已保存的密码")
    p_forget.add_argument("-u", "--username", help="指定要删除密码的账号")
    p_forget.set_defaults(func=cmd_forget)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (GatewayError, NetworkBypassError, KeychainError) as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n已取消。", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
