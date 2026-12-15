"""Direct IPv4 transport using the selected macOS or Windows adapter for DNS and HTTP."""

from __future__ import annotations

import gzip
import http.client
import http.cookiejar
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

# Darwin <netinet/in.h>: #define IP_BOUND_IF 25
DARWIN_IP_BOUND_IF = 25
WINDOWS_IP_UNICAST_IF = 31

VIRTUAL_IFACE_PREFIXES = (
    "utun",
    "lo",
    "awdl",
    "llw",
    "bridge",
    "gif",
    "stf",
    "anpi",
    "ap",
    "ipsec",
    "ppp",
    "feth",
    "vmenet",
    "pktap",
)

FAKE_IP_NETWORKS = (
    ipaddress.IPv4Network("198.18.0.0/15"),  # RFC 2544: Clash / Mihomo / Surge Fake-IP
    ipaddress.IPv4Network("127.0.0.0/8"),    # Loopback hijack
    ipaddress.IPv4Network("0.0.0.0/8"),      # Invalid / sinkhole
)

# Verified NEU campus host fallback IPs (used only if both DHCP DNS and system DNS fail)
DEFAULT_FALLBACK_IPS: Dict[str, str] = {
    "ipgw.neu.edu.cn": "202.118.1.87",
    "pass.neu.edu.cn": "219.216.93.121",
}

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


class NetworkBypassError(RuntimeError):
    """Raised when direct physical-interface networking fails."""


def is_virtual_interface(iface: str) -> bool:
    return any(iface.startswith(prefix) for prefix in VIRTUAL_IFACE_PREFIXES)


def is_fake_ip(ip_str: str) -> bool:
    """Return True if ip_str falls into Clash/Surge Fake-IP or loopback ranges."""
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return True
    return any(addr in net for net in FAKE_IP_NETWORKS)


def is_ipv4_literal(host: str) -> bool:
    try:
        ipaddress.IPv4Address(host)
        return True
    except ValueError:
        return False


def _run_cmd(args: Sequence[str], timeout: float = 3.0) -> str:
    try:
        proc = subprocess.run(
            list(args),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


@dataclass
class NetworkSnapshot:
    physical_iface: Optional[str] = None
    physical_ipv4: Optional[str] = None
    physical_ipv6: Optional[str] = None
    tun_ifaces: List[str] = field(default_factory=list)
    dhcp_dns_servers: List[str] = field(default_factory=list)
    system_proxies: Dict[str, str] = field(default_factory=dict)
    env_proxies: Dict[str, str] = field(default_factory=dict)
    interface_index: Optional[int] = None

    @property
    def bind_iface(self) -> Optional[str]:
        # Windows display names are not Winsock interface names.
        return str(self.interface_index) if self.interface_index is not None else self.physical_iface


def parse_scutil_nwi(output: str) -> Tuple[List[Tuple[str, str]], List[Tuple[str, str]], List[str]]:
    """Parse `scutil --nwi` into (ipv4_ifaces, ipv6_ifaces, tun_ifaces)."""
    ipv4_ifaces: List[Tuple[str, str]] = []
    ipv6_ifaces: List[Tuple[str, str]] = []
    tun_ifaces: List[str] = []

    section: Optional[str] = None
    current_iface: Optional[str] = None

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if line.startswith("IPv4 network interface information"):
            section = "ipv4"
            current_iface = None
            continue
        if line.startswith("IPv6 network interface information"):
            section = "ipv6"
            current_iface = None
            continue
        if line.startswith("Network interfaces:"):
            section = None
            names = line.split(":", 1)[1].strip().split()
            for name in names:
                if name.startswith("utun"):
                    tun_ifaces.append(name)
            continue

        if section in ("ipv4", "ipv6"):
            m_iface = re.match(r"^([a-zA-Z0-9]+)\s*:\s*flags\s*:", line)
            if m_iface:
                current_iface = m_iface.group(1)
                continue
            m_addr = re.match(r"^address\s*:\s*(\S+)", line)
            if m_addr and current_iface:
                addr = m_addr.group(1)
                if section == "ipv4":
                    ipv4_ifaces.append((current_iface, addr))
                else:
                    ipv6_ifaces.append((current_iface, addr))
                current_iface = None

    return ipv4_ifaces, ipv6_ifaces, tun_ifaces


def get_dhcp_dns_servers(iface: str) -> List[str]:
    """Query real DHCP DNS servers assigned to the physical interface on macOS."""
    servers: List[str] = []

    if iface:
        # `ipconfig getpacket` lists all DNS servers if multiple exist
        pkt = _run_cmd(["/usr/sbin/ipconfig", "getpacket", iface])
        m_multi = re.search(r"domain_name_server\s*\([^)]*\)\s*:\s*\{([^}]+)\}", pkt)
        if m_multi:
            for item in m_multi.group(1).split(","):
                ip = item.strip()
                if is_ipv4_literal(ip) and not is_fake_ip(ip) and ip not in servers:
                    servers.append(ip)

        # `ipconfig getoption` returns the primary DHCP DNS server cleanly
        opt = _run_cmd(["/usr/sbin/ipconfig", "getoption", iface, "domain_name_server"]).strip()
        for token in re.split(r"[\s,]+", opt):
            if token and is_ipv4_literal(token) and not is_fake_ip(token) and token not in servers:
                servers.append(token)

    if not servers:
        # Fallback: parse `scutil --dns`, ignoring loopback & Fake-IP resolvers
        dns_out = _run_cmd(["/usr/sbin/scutil", "--dns"])
        for m in re.finditer(r"nameserver\[\d+\]\s*:\s*(\d+\.\d+\.\d+\.\d+)", dns_out):
            ip = m.group(1)
            if not is_fake_ip(ip) and ip not in servers:
                servers.append(ip)

    return servers


def get_system_proxies() -> Dict[str, str]:
    """Read system proxy configuration separately from environment variables."""
    if sys.platform == "win32":
        return getattr(urllib.request, "getproxies_registry", dict)()
    out = _run_cmd(["/usr/sbin/scutil", "--proxy"])
    kv: Dict[str, str] = {}
    for line in out.splitlines():
        m = re.match(r"^\s*([A-Za-z0-9_]+)\s*:\s*(.+?)\s*$", line)
        if m:
            kv[m.group(1)] = m.group(2)

    active: Dict[str, str] = {}
    if kv.get("HTTPEnable") == "1" and kv.get("HTTPProxy"):
        active["http"] = f"{kv['HTTPProxy']}:{kv.get('HTTPPort', '')}"
    if kv.get("HTTPSEnable") == "1" and kv.get("HTTPSProxy"):
        active["https"] = f"{kv['HTTPSProxy']}:{kv.get('HTTPSPort', '')}"
    if kv.get("SOCKSEnable") == "1" and kv.get("SOCKSProxy"):
        active["socks"] = f"{kv['SOCKSProxy']}:{kv.get('SOCKSPort', '')}"
    return active


def get_env_proxies() -> Dict[str, str]:
    keys = ("http_proxy", "https_proxy", "all_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
    return {k: os.environ[k] for k in keys if os.environ.get(k)}


def _windows_adapters() -> List[dict]:
    """Read live interfaces in one PowerShell invocation, without interpolating user input."""
    script = r"""
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$ErrorActionPreference = 'Stop'
$hardware = @{}
try {
    foreach ($a in Get-NetAdapter) { $hardware[[int]$a.ifIndex] = $a.HardwareInterface }
} catch {
    # CIM may be unavailable to restricted users. Fall back to .NET below.
}
$rows = foreach ($a in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
    if ($a.OperationalStatus -ne 'Up' -or $a.NetworkInterfaceType -eq 'Loopback' -or
        !$a.Supports([Net.NetworkInformation.NetworkInterfaceComponent]::IPv4)) { continue }
    $p = $a.GetIPProperties()
    $index = $p.GetIPv4Properties().Index
    $physical = $hardware[$index]
    if ($null -eq $physical) {
        $physical = $a.NetworkInterfaceType -in 'Ethernet','Wireless80211' -and
            "$($a.Name) $($a.Description)" -notmatch 'virtual|vethernet|vpn|wintun|tap-windows|tun(nel)?\b|clash|mihomo|tailscale|wireguard|zerotier|vmware'
    }
    [pscustomobject]@{
        name = $a.Name
        index = $index
        hardware = $physical
        gateway = @($p.GatewayAddresses | Where-Object { $_.Address.AddressFamily -eq 'InterNetwork' }).Count -gt 0
        ipv4 = @($p.UnicastAddresses | Where-Object { $_.Address.AddressFamily -eq 'InterNetwork' } | ForEach-Object { $_.Address.ToString() })
        ipv6 = @($p.UnicastAddresses | Where-Object { $_.Address.AddressFamily -eq 'InterNetworkV6' } | ForEach-Object { $_.Address.ToString() })
        dns = @($p.DnsAddresses | ForEach-Object { $_.ToString() })
    }
}
ConvertTo-Json -InputObject @($rows) -Compress -Depth 3
"""
    powershell = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                              "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    try:
        proc = subprocess.run(
            [powershell, "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True, encoding="utf-8-sig", timeout=12, check=True,
        )
        # Windows PowerShell can serialize @($null) as [null] when offline.
        return [row for row in json.loads(proc.stdout) if row is not None]
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        raise NetworkBypassError("读取 Windows 网卡失败，请检查 Windows PowerShell 是否可用") from exc


def _select_windows_adapter(snap: NetworkSnapshot, preferred: Optional[str]) -> None:
    candidates = []
    for adapter in _windows_adapters():
        name = adapter["name"]
        if not adapter["hardware"]:
            snap.tun_ifaces.append(name)
            continue
        if preferred and preferred.casefold() not in (name.casefold(), str(adapter["index"])):
            continue
        ipv4 = next((ip for ip in adapter["ipv4"]
                     if not is_fake_ip(ip) and not ip.startswith("169.254.")), None)
        if ipv4:
            candidates.append((adapter, ipv4))
    if not candidates:
        hint = f"（指定网卡 {preferred}）" if preferred else ""
        raise NetworkBypassError(f"未找到有可用 IPv4 的物理网卡{hint}，请连接校园网或用 -i 指定网卡")

    # Prefer an adapter with an IPv4 gateway, retaining Windows order for ties.
    adapter, snap.physical_ipv4 = max(candidates, key=lambda pair: bool(pair[0].get("gateway")))
    snap.physical_iface = adapter["name"]
    snap.interface_index = adapter["index"]
    snap.physical_ipv6 = next((ip for ip in adapter.get("ipv6", [])
                               if not ipaddress.IPv6Address(ip).is_link_local), None)
    snap.dhcp_dns_servers = [ip for ip in adapter["dns"] if not is_fake_ip(ip)]


def detect_network_snapshot(preferred_iface: Optional[str] = None) -> NetworkSnapshot:
    """Inspect active physical interface, TUN interfaces, DHCP DNS, and proxies."""
    snap = NetworkSnapshot(
        system_proxies=get_system_proxies(),
        env_proxies=get_env_proxies(),
    )

    if sys.platform == "win32":
        _select_windows_adapter(snap, preferred_iface)
        return snap

    nwi = _run_cmd(["/usr/sbin/scutil", "--nwi"])
    ipv4_ifaces, ipv6_ifaces, tun_ifaces = parse_scutil_nwi(nwi)
    snap.tun_ifaces = tun_ifaces

    # Filter out virtual interfaces
    phys_v4 = [(iface, ip) for iface, ip in ipv4_ifaces if not is_virtual_interface(iface)]

    chosen_iface: Optional[str] = None
    chosen_ipv4: Optional[str] = None

    if preferred_iface:
        chosen_iface = preferred_iface
        for iface, ip in phys_v4:
            if iface == preferred_iface:
                chosen_ipv4 = ip
                break
    elif phys_v4:
        chosen_iface, chosen_ipv4 = phys_v4[0]
    else:
        # Fallback: check `ifconfig` for an active en* interface with an IPv4 address
        ifcfg = _run_cmd(["/sbin/ifconfig"])
        cur = None
        for line in ifcfg.splitlines():
            m_head = re.match(r"^([a-zA-Z0-9]+):\s+flags=", line)
            if m_head:
                cur = m_head.group(1)
                continue
            if cur and not is_virtual_interface(cur):
                m_inet = re.search(r"^\s+inet\s+(\d+\.\d+\.\d+\.\d+)\s+", line)
                if m_inet and not is_fake_ip(m_inet.group(1)):
                    chosen_iface = cur
                    chosen_ipv4 = m_inet.group(1)
                    break

    snap.physical_iface = chosen_iface
    snap.physical_ipv4 = chosen_ipv4

    if chosen_iface:
        for iface, ip6 in ipv6_ifaces:
            if iface == chosen_iface:
                snap.physical_ipv6 = ip6
                break
        snap.dhcp_dns_servers = get_dhcp_dns_servers(chosen_iface)

    return snap


# ---------------------------------------------------------------------------
# Pure-Python RFC 1035 DNS A-record query over physical interface (IP_BOUND_IF)
# ---------------------------------------------------------------------------

def build_dns_a_query(hostname: str, txid: Optional[int] = None) -> Tuple[int, bytes]:
    """Build a minimal RFC 1035 UDP DNS query for an IPv4 A record."""
    if txid is None:
        txid = secrets.randbelow(65535)
    # Header: ID, Flags (0x0100 = standard query, recursion desired), QDCOUNT=1
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    labels = []
    for part in hostname.strip(".").split("."):
        encoded = part.encode("ascii")
        labels.append(bytes([len(encoded)]) + encoded)
    qname = b"".join(labels) + b"\x00"
    question = qname + struct.pack("!HH", 1, 1)  # QTYPE=A (1), QCLASS=IN (1)
    return txid, header + question


def _skip_dns_name(packet: bytes, offset: int) -> int:
    """Advance offset past a DNS name (handling RFC 1035 compression pointers)."""
    length = len(packet)
    while offset < length:
        label_len = packet[offset]
        if label_len == 0:
            return offset + 1
        if (label_len & 0xC0) == 0xC0:
            if offset + 2 > length:
                raise ValueError("Truncated DNS compression pointer")
            return offset + 2
        offset += 1 + label_len
    raise ValueError("Truncated DNS name")


def parse_dns_a_response(packet: bytes, expected_txid: int) -> List[str]:
    """Extract IPv4 A-record addresses from a raw DNS response packet."""
    if len(packet) < 12:
        return []
    txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if txid != expected_txid:
        return []
    rcode = flags & 0x000F
    if rcode != 0 or ancount == 0:
        return []

    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(packet, offset)
        offset += 4  # QTYPE + QCLASS

    results: List[str] = []
    for _ in range(ancount):
        if offset >= len(packet):
            break
        offset = _skip_dns_name(packet, offset)
        if offset + 10 > len(packet):
            break
        rtype, rclass, _ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(packet):
            break
        rdata = packet[offset : offset + rdlength]
        offset += rdlength
        if rtype == 1 and rclass == 1 and rdlength == 4:
            ip_str = socket.inet_ntoa(rdata)
            if not is_fake_ip(ip_str) and ip_str not in results:
                results.append(ip_str)

    return results


def bind_socket_to_interface(sock: socket.socket, iface: Optional[str]) -> None:
    """Select the outbound interface for an IPv4 TCP or UDP socket."""
    if not iface:
        return
    if sys.platform == "win32":
        # Winsock requires the IPv4 interface index in network byte order.
        if_idx = int(iface) if iface.isdecimal() else socket.if_nametoindex(iface)
        sock.setsockopt(socket.IPPROTO_IP, WINDOWS_IP_UNICAST_IF, struct.pack("!I", if_idx))
    elif sys.platform == "darwin":
        if_idx = socket.if_nametoindex(iface)
        sock.setsockopt(socket.IPPROTO_IP, DARWIN_IP_BOUND_IF, struct.pack("I", if_idx))


def query_dns_a_over_iface(
    hostname: str,
    dns_server: str,
    iface: Optional[str] = None,
    timeout: float = 2.5,
) -> List[str]:
    """Send a UDP DNS A-record query directly to dns_server via the physical interface."""
    txid, query = build_dns_a_query(hostname)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        bind_socket_to_interface(sock, iface)
        sock.sendto(query, (dns_server, 53))
        data, _ = sock.recvfrom(2048)
        return parse_dns_a_response(data, txid)
    except (OSError, ValueError):
        return []
    finally:
        sock.close()


@dataclass
class ResolutionResult:
    hostname: str
    ip: str
    source: str  # "literal" | "dhcp-dns" | "system-dns" | "cache" | "builtin-fallback"


class DirectResolver:
    """Resolve hostnames to real IPv4 addresses while bypassing Clash Fake-IP."""

    def __init__(
        self,
        iface: Optional[str],
        dhcp_dns_servers: Sequence[str],
        cached_ips: Optional[Dict[str, str]] = None,
        dns_timeout: float = 2.5,
    ) -> None:
        self.iface = iface
        self.dhcp_dns_servers = list(dhcp_dns_servers)
        self.cached_ips: Dict[str, str] = dict(cached_ips or {})
        self.dns_timeout = dns_timeout
        self._resolved: Dict[str, ResolutionResult] = {}

    def resolve(self, hostname: str) -> ResolutionResult:
        host = hostname.lower().strip()
        if host in self._resolved:
            return self._resolved[host]

        if is_ipv4_literal(host):
            res = ResolutionResult(hostname=host, ip=host, source="literal")
            self._resolved[host] = res
            return res

        # 1. Preferred: direct UDP DNS via physical interface DHCP DNS (immune to Clash TUN Fake-IP)
        for dns_server in self.dhcp_dns_servers:
            ips = query_dns_a_over_iface(host, dns_server, iface=self.iface, timeout=self.dns_timeout)
            if ips:
                res = ResolutionResult(hostname=host, ip=ips[0], source=f"dhcp-dns({dns_server})")
                self._resolved[host] = res
                self.cached_ips[host] = ips[0]
                return res

        # 2. System DNS (accepted only if NOT a Clash Fake-IP)
        try:
            infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
            for info in infos:
                ip = info[4][0]
                if not is_fake_ip(ip):
                    res = ResolutionResult(hostname=host, ip=ip, source="system-dns")
                    self._resolved[host] = res
                    self.cached_ips[host] = ip
                    return res
        except OSError:
            pass

        # 3. Persistent user cache
        if host in self.cached_ips and not is_fake_ip(self.cached_ips[host]):
            res = ResolutionResult(hostname=host, ip=self.cached_ips[host], source="cache")
            self._resolved[host] = res
            return res

        # 4. Built-in NEU campus IP fallback
        if host in DEFAULT_FALLBACK_IPS:
            res = ResolutionResult(hostname=host, ip=DEFAULT_FALLBACK_IPS[host], source="builtin-fallback")
            self._resolved[host] = res
            return res

        raise NetworkBypassError(
            f"无法解析 {host} 的真实 IPv4 地址（可能被 Clash Fake-IP 拦截且未找到物理网卡 DHCP DNS）"
        )


# ---------------------------------------------------------------------------
# Direct IPv4 + IP_BOUND_IF HTTP/HTTPS connections and session
# ---------------------------------------------------------------------------

def create_bound_ipv4_socket(ip: str, port: int, iface: Optional[str], timeout: float) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        bind_socket_to_interface(sock, iface)
        sock.connect((ip, port))
        return sock
    except Exception:
        sock.close()
        raise


class BoundHTTPConnection(http.client.HTTPConnection):
    """HTTP connection forced to IPv4 and bound to a physical interface."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        resolved_ip: str,
        iface: Optional[str],
        timeout: float = 8.0,
    ) -> None:
        super().__init__(host=host, port=port, timeout=timeout)
        self._resolved_ip = resolved_ip
        self._iface = iface

    def connect(self) -> None:
        self.sock = create_bound_ipv4_socket(self._resolved_ip, self.port, self._iface, self.timeout)


class BoundHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection forced to IPv4, bound to a physical interface, preserving TLS SNI."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        resolved_ip: str,
        iface: Optional[str],
        timeout: float = 8.0,
        context: Optional[ssl.SSLContext] = None,
    ) -> None:
        super().__init__(
            host=host,
            port=port,
            timeout=timeout,
            context=context or ssl.create_default_context(),
        )
        self._resolved_ip = resolved_ip
        self._iface = iface

    def connect(self) -> None:
        raw_sock = create_bound_ipv4_socket(self._resolved_ip, self.port, self._iface, self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            raw_sock.close()
            raise


class _CookieResponseAdapter:
    """Adapter exposing `.info()` for http.cookiejar.CookieJar.extract_cookies."""

    def __init__(self, msg: http.client.HTTPMessage) -> None:
        self._msg = msg

    def info(self) -> http.client.HTTPMessage:
        return self._msg


@dataclass
class DirectResponse:
    status: int
    url: str
    headers: Dict[str, str]
    raw_headers: List[Tuple[str, str]]
    body: bytes
    resolved_ip: str
    history: List[Tuple[int, str]] = field(default_factory=list)

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def get_header(self, name: str, default: str = "") -> str:
        target = name.lower()
        for k, v in self.raw_headers:
            if k.lower() == target:
                return v
        return default


class DirectSession:
    """Stateful HTTP/HTTPS session with cookie persistence and complete proxy/TUN bypass."""

    def __init__(
        self,
        *,
        iface: Optional[str] = None,
        dhcp_dns_servers: Optional[Sequence[str]] = None,
        cached_ips: Optional[Dict[str, str]] = None,
        timeout: float = 10.0,
        ssl_context: Optional[ssl.SSLContext] = None,
    ) -> None:
        if iface is None and dhcp_dns_servers is None:
            snap = detect_network_snapshot()
            self.iface = snap.bind_iface
            dns_servers = snap.dhcp_dns_servers
        else:
            self.iface = iface
            dns_servers = list(dhcp_dns_servers or [])

        self.resolver = DirectResolver(
            iface=self.iface,
            dhcp_dns_servers=dns_servers,
            cached_ips=cached_ips,
        )
        self.timeout = timeout
        self.ssl_context = ssl_context or ssl.create_default_context()
        self.cookies = http.cookiejar.CookieJar()

    def _decode_body(self, raw: bytes, content_encoding: str) -> bytes:
        enc = content_encoding.lower().strip()
        if not raw:
            return raw
        if enc == "gzip":
            try:
                return gzip.decompress(raw)
            except OSError:
                return raw
        if enc == "deflate":
            try:
                return zlib.decompress(raw)
            except zlib.error:
                try:
                    return zlib.decompress(raw, -zlib.MAX_WBITS)
                except zlib.error:
                    return raw
        return raw

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        data: Optional[bytes] = None,
        follow_redirects: bool = True,
        max_redirects: int = 10,
    ) -> DirectResponse:
        current_method = method.upper()
        current_url = url
        current_data = data
        history: List[Tuple[int, str]] = []

        for _ in range(max_redirects + 1):
            parsed = urllib.parse.urlsplit(current_url)
            scheme = parsed.scheme.lower()
            if scheme not in ("http", "https"):
                raise NetworkBypassError(f"不支持的协议: {scheme}")

            hostname = parsed.hostname
            if not hostname:
                raise NetworkBypassError(f"无效的 URL: {current_url}")
            port = parsed.port or (443 if scheme == "https" else 80)
            path = parsed.path or "/"
            if parsed.query:
                path = f"{path}?{parsed.query}"

            resolved = self.resolver.resolve(hostname)

            req_headers: Dict[str, str] = {
                "User-Agent": DEFAULT_USER_AGENT,
                "Accept": "*/*",
                "Accept-Encoding": "gzip, deflate",
                "Connection": "close",
            }
            if headers:
                req_headers.update(headers)

            # Attach cookies for current URL
            cookie_req = urllib.request.Request(current_url)
            self.cookies.add_cookie_header(cookie_req)
            cookie_header = cookie_req.get_header("Cookie")
            if cookie_header:
                req_headers["Cookie"] = cookie_header

            # Preserve explicit Host header (with non-default port if present)
            default_port = 443 if scheme == "https" else 80
            host_header = hostname if port == default_port else f"{hostname}:{port}"
            req_headers.setdefault("Host", host_header)

            if scheme == "https":
                conn: http.client.HTTPConnection = BoundHTTPSConnection(
                    hostname,
                    port,
                    resolved_ip=resolved.ip,
                    iface=self.iface,
                    timeout=self.timeout,
                    context=self.ssl_context,
                )
            else:
                conn = BoundHTTPConnection(
                    hostname,
                    port,
                    resolved_ip=resolved.ip,
                    iface=self.iface,
                    timeout=self.timeout,
                )

            try:
                conn.request(current_method, path, body=current_data, headers=req_headers)
                resp = conn.getresponse()
                raw_body = resp.read()
                status = resp.status
                raw_headers = resp.getheaders()
                msg = resp.msg
            except OSError as exc:
                raise NetworkBypassError(
                    f"直连 {hostname} ({resolved.ip}:{port}, 网卡={self.iface or 'default'}) 失败: {exc}"
                ) from exc
            finally:
                conn.close()

            # Persist any Set-Cookie headers
            self.cookies.extract_cookies(_CookieResponseAdapter(msg), cookie_req)

            hdr_dict = {k.lower(): v for k, v in raw_headers}
            decoded_body = self._decode_body(raw_body, hdr_dict.get("content-encoding", ""))

            location = hdr_dict.get("location")
            if follow_redirects and status in (301, 302, 303, 307, 308) and location:
                history.append((status, current_url))
                next_url = urllib.parse.urljoin(current_url, location)
                if status in (301, 302, 303) and current_method == "POST":
                    current_method = "GET"
                    current_data = None
                    if headers:
                        headers = {
                            k: v
                            for k, v in headers.items()
                            if k.lower() not in ("content-type", "content-length", "origin")
                        }
                current_url = next_url
                continue

            return DirectResponse(
                status=status,
                url=current_url,
                headers=hdr_dict,
                raw_headers=raw_headers,
                body=decoded_body,
                resolved_ip=resolved.ip,
                history=history,
            )

        raise NetworkBypassError(f"重定向次数超过上限 ({max_redirects}): {url}")

    def get(
        self,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        follow_redirects: bool = True,
    ) -> DirectResponse:
        return self.request("GET", url, headers=headers, follow_redirects=follow_redirects)

    def post_form(
        self,
        url: str,
        form_data: Dict[str, str],
        *,
        headers: Optional[Dict[str, str]] = None,
        follow_redirects: bool = False,
    ) -> DirectResponse:
        encoded = urllib.parse.urlencode(form_data).encode("utf-8")
        req_headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if headers:
            req_headers.update(headers)
        return self.request(
            "POST",
            url,
            headers=req_headers,
            data=encoded,
            follow_redirects=follow_redirects,
        )
