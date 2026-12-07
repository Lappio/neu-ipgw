"""NEU Campus Network (ipgw.neu.edu.cn) SSO gateway client.

Implements the exact Unified Identity Authentication (pass.neu.edu.cn) flow:
1. Check session status via `/cgi-bin/rad_user_info`.
2. Initiate SSO via `/v1/srun_portal_sso?ac_id=<ac_id>` and append `?ac_id=<ac_id>` to CAS service URL.
3. Fetch `pass.neu.edu.cn/tpass/login`, extract `lt` / `execution` / form action & live RSA public key.
4. Encrypt `username + password` via RSAES-PKCS1-v1_5 + Base64 and POST to CAS.
5. Follow the `ticket=ST-...` redirect and call `/v1/srun_portal_sso?ac_id=<ac_id>&ticket=...`.
6. Verify IPv4 online status via `/cgi-bin/rad_user_info`.
"""

from __future__ import annotations

import html
import json
import re
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any, Dict, Optional

from neu_ipgw.net_bypass import DirectSession, NetworkBypassError
from neu_ipgw.rsa_crypto import DEFAULT_NEU_RSA_PUBLIC_KEY, rsa_encrypt_pkcs1_v15_b64

DEFAULT_AC_ID = 15
GATEWAY_HOST = "ipgw.neu.edu.cn"
SSO_HOST = "pass.neu.edu.cn"


class GatewayError(RuntimeError):
    """Base error for campus gateway interactions."""


class GatewayAuthError(GatewayError):
    """Raised when Unified Identity Authentication rejects credentials or requires 2FA."""


@dataclass
class GatewayStatus:
    online: bool
    username: str = ""
    ip: str = ""
    ip6: str = ""
    sum_bytes: int = 0
    remain_bytes: int = 0
    sum_seconds: int = 0
    balance: float = 0.0
    billing_name: str = ""
    products_name: str = ""
    online_device_total: str = ""
    error: str = ""
    raw: Optional[Dict[str, Any]] = None


@dataclass
class LoginResult:
    already_online: bool
    ac_id: int
    status: GatewayStatus
    message: str = ""


def parse_jsonp(text: str) -> Dict[str, Any]:
    """Parse a Srun JSONP response like `cb({...})` or plain JSON `{...}`."""
    stripped = text.strip()
    if not stripped:
        raise GatewayError("网关返回空响应")
    if stripped.startswith("{"):
        return json.loads(stripped)
    m = re.match(r"^[A-Za-z0-9_$]+\((.*)\);?$", stripped, flags=re.DOTALL)
    if not m:
        raise GatewayError(f"无法解析网关 JSONP 响应: {stripped[:160]}")
    return json.loads(m.group(1))


def append_ac_id_to_sso_redirect(redirect_url: str, ac_id: int) -> str:
    """Replicate Portal.js `_checkSSO` behavior: attach `?ac_id=<ac_id>` inside CAS `service` param."""
    parsed = urllib.parse.urlsplit(redirect_url)
    query_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    updated_pairs = []
    replaced = False

    for key, val in query_pairs:
        if key == "service":
            svc_parsed = urllib.parse.urlsplit(val)
            svc_q = dict(urllib.parse.parse_qsl(svc_parsed.query, keep_blank_values=True))
            if "ac_id" not in svc_q:
                svc_q["ac_id"] = str(ac_id)
                new_svc_query = urllib.parse.urlencode(svc_q)
                val = urllib.parse.urlunsplit(
                    (svc_parsed.scheme, svc_parsed.netloc, svc_parsed.path, new_svc_query, svc_parsed.fragment)
                )
            replaced = True
        updated_pairs.append((key, val))

    if not replaced:
        return redirect_url

    new_query = urllib.parse.urlencode(updated_pairs)
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, new_query, parsed.fragment))


def parse_cas_login_form(page_html: str) -> Dict[str, str]:
    """Extract CAS form action, lt, execution, and _eventId from pass.neu.edu.cn HTML."""
    fields: Dict[str, str] = {}

    m_form = re.search(
        r'<form\b[^>]*\bid=["\']loginForm["\'][^>]*\baction=["\']([^"\']+)["\']',
        page_html,
        flags=re.IGNORECASE,
    )
    if not m_form:
        m_form = re.search(
            r'<form\b[^>]*\baction=["\']([^"\']+/tpass/login[^"\']*)["\']',
            page_html,
            flags=re.IGNORECASE,
        )
    if m_form:
        fields["action"] = html.unescape(m_form.group(1))

    for input_tag in re.findall(r"<input\b[^>]*>", page_html, flags=re.IGNORECASE):
        m_name = re.search(r'\bname=["\']([^"\']+)["\']', input_tag, flags=re.IGNORECASE)
        if not m_name:
            continue
        name = m_name.group(1)
        m_val = re.search(r'\bvalue=["\']([^"\']*)["\']', input_tag, flags=re.IGNORECASE)
        val = html.unescape(m_val.group(1)) if m_val else ""
        if name in ("lt", "execution", "_eventId"):
            fields[name] = val

    return fields


def extract_cas_error_message(page_html: str) -> str:
    """Extract visible error message or 2FA notice from pass.neu.edu.cn HTML."""
    for elem_id in ("errormsghide", "errormsg"):
        m = re.search(
            rf'id=["\']{elem_id}["\'][^>]*>(.*?)</',
            page_html,
            flags=re.IGNORECASE | re.DOTALL,
        )
        if m:
            msg = re.sub(r"<[^>]+>", "", html.unescape(m.group(1))).strip()
            # Ignore default hidden placeholder `账号不存在！` when style="display:none;"
            if msg and not (elem_id == "errormsg" and 'display:none' in m.group(0).replace(" ", "")):
                return msg

    if "二次认证" in page_html and 'id="template_phone"' in page_html and "phone(" in page_html:
        return "统一身份认证触发了手机二次认证，请先在浏览器访问 https://ipgw.neu.edu.cn 完成一次授信设备验证"
    if "验证码" in page_html and 'id="codeImage"' in page_html and "login_error" in page_html:
        return "统一身份认证要求输入图形验证码，请先在浏览器完成一次登录"
    return ""


def extract_rsa_public_key_from_js(js_text: str) -> Optional[str]:
    """Extract `publicKeyStr` constant from `login_neu_new.js`."""
    m = re.search(r'publicKeyStr\s*=\s*["\']([A-Za-z0-9+/=]{100,})["\']', js_text)
    if m:
        return m.group(1)
    return None


class GatewayClient:
    """Client for NEU Srun gateway + Unified Identity Authentication SSO."""

    def __init__(
        self,
        session: DirectSession,
        *,
        ac_id: int = DEFAULT_AC_ID,
        gateway_host: str = GATEWAY_HOST,
        sso_host: str = SSO_HOST,
    ) -> None:
        self.session = session
        self.default_ac_id = ac_id
        self.gateway_host = gateway_host
        self.sso_host = sso_host

    @property
    def gateway_base(self) -> str:
        return f"http://{self.gateway_host}"

    @property
    def sso_base(self) -> str:
        return f"https://{self.sso_host}"

    def get_status(self) -> GatewayStatus:
        """Query current IPv4 session status via `/cgi-bin/rad_user_info`."""
        cb = f"neu_ipgw_{int(time.time() * 1000)}"
        url = f"{self.gateway_base}/cgi-bin/rad_user_info?callback={cb}"
        resp = self.session.get(url, follow_redirects=False)
        if resp.status != 200:
            raise GatewayError(f"查询网关状态失败 (HTTP {resp.status})")
        data = parse_jsonp(resp.text)
        err = str(data.get("error", ""))
        online = err == "ok" and bool(data.get("online_ip") or data.get("user_name"))
        return GatewayStatus(
            online=online,
            username=str(data.get("user_name", "")),
            ip=str(data.get("online_ip", "")),
            ip6=str(data.get("online_ip6", "")),
            sum_bytes=int(data.get("sum_bytes", 0) or 0),
            remain_bytes=int(data.get("remain_bytes", 0) or 0),
            sum_seconds=int(data.get("sum_seconds", 0) or 0),
            balance=float(data.get("user_balance", 0.0) or 0.0),
            billing_name=str(data.get("billing_name", "")),
            products_name=str(data.get("products_name", "")),
            online_device_total=str(data.get("online_device_total", "")),
            error=err,
            raw=data,
        )

    def detect_ac_id(self, fallback: Optional[int] = None) -> int:
        """Probe gateway root redirect to detect dynamic ac_id, falling back cleanly."""
        target_fallback = fallback if fallback is not None else self.default_ac_id
        try:
            resp = self.session.get(f"{self.gateway_base}/", follow_redirects=False)
            candidates = [resp.get_header("location"), resp.text]
            for text in candidates:
                if not text:
                    continue
                m = re.search(r"[?&]ac_id=(\d+)", text)
                if m:
                    return int(m.group(1))
        except NetworkBypassError:
            pass
        return target_fallback

    def fetch_rsa_public_key(self) -> str:
        """Fetch live RSA public key from `login_neu_new.js`, falling back to built-in key."""
        try:
            resp = self.session.get(
                f"{self.sso_base}/tpass/comm/neu/js/login_neu_new.js",
                follow_redirects=True,
            )
            if resp.status == 200:
                extracted = extract_rsa_public_key_from_js(resp.text)
                if extracted:
                    return extracted
        except NetworkBypassError:
            pass
        return DEFAULT_NEU_RSA_PUBLIC_KEY

    def login_sso(
        self,
        username: str,
        password: str,
        *,
        ac_id: Optional[int] = None,
        force: bool = False,
    ) -> LoginResult:
        """Perform full NEU Unified Identity Authentication login through `ipgw.neu.edu.cn`."""
        current = self.get_status()
        resolved_ac_id = ac_id if ac_id is not None else self.detect_ac_id(self.default_ac_id)

        if current.online and not force:
            return LoginResult(
                already_online=True,
                ac_id=resolved_ac_id,
                status=current,
                message="当前校园网已在线",
            )

        # Step 1: Ask Srun gateway for the CAS SSO redirect URL
        init_url = f"{self.gateway_base}/v1/srun_portal_sso?ac_id={resolved_ac_id}"
        init_resp = self.session.get(init_url, follow_redirects=False)
        if init_resp.status != 200:
            raise GatewayError(f"初始化 SSO 登录失败 (HTTP {init_resp.status})")

        try:
            init_data = json.loads(init_resp.text)
        except json.JSONDecodeError as exc:
            raise GatewayError(f"SSO 初始化响应不是有效 JSON: {init_resp.text[:160]}") from exc

        redirect_raw = init_data.get("Redirect") or init_data.get("redirect") or ""
        if not redirect_raw:
            # Gateway may have already authorized the session directly
            after = self.get_status()
            if after.online:
                return LoginResult(
                    already_online=False,
                    ac_id=resolved_ac_id,
                    status=after,
                    message=str(init_data.get("message", "登录成功")),
                )
            raise GatewayError(f"网关未返回统一身份认证跳转地址: {init_data}")

        cas_login_url = append_ac_id_to_sso_redirect(redirect_raw, resolved_ac_id)

        # Step 2: Fetch CAS login page (follow redirects inside pass.neu.edu.cn; stop if ticket returned)
        cas_resp = self.session.get(cas_login_url, follow_redirects=False)
        ticket_callback_url, final_cas_resp = self._follow_until_ticket_or_form(cas_resp)

        # Step 3: If CAS didn't immediately return a ticket, submit RSA-encrypted credentials
        if ticket_callback_url is None:
            form_html = final_cas_resp.text
            form_url = final_cas_resp.url
            fields = parse_cas_login_form(form_html)
            if "lt" not in fields or "execution" not in fields:
                err_msg = extract_cas_error_message(form_html)
                raise GatewayAuthError(err_msg or "未能从统一身份认证页面解析到登录表单参数 (lt/execution)")

            public_key = self.fetch_rsa_public_key()
            rsa_cipher = rsa_encrypt_pkcs1_v15_b64(username + password, public_key)

            post_action = fields.get("action") or form_url
            post_url = urllib.parse.urljoin(form_url, post_action)

            form_payload = {
                "rsa": rsa_cipher,
                "ul": str(len(username)),
                "pl": str(len(password)),
                "lt": fields["lt"],
                "execution": fields["execution"],
                "_eventId": fields.get("_eventId", "submit") or "submit",
                "t_un": "",
                "t_pd": "",
                "t_c": "",
            }

            post_resp = self.session.post_form(
                post_url,
                form_payload,
                headers={
                    "Origin": self.sso_base,
                    "Referer": form_url,
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                },
                follow_redirects=False,
            )

            ticket_callback_url, final_post_resp = self._follow_until_ticket_or_form(post_resp)
            if ticket_callback_url is None:
                err_msg = extract_cas_error_message(final_post_resp.text)
                raise GatewayAuthError(
                    err_msg or f"统一身份认证登录失败（HTTP {final_post_resp.status}，请检查学号或密码是否正确）"
                )

        # Step 4: Exchange CAS ticket at Srun gateway `/v1/srun_portal_sso?<query>`
        parsed_cb = urllib.parse.urlsplit(ticket_callback_url)
        cb_query_dict = dict(urllib.parse.parse_qsl(parsed_cb.query, keep_blank_values=True))
        cb_query_dict.setdefault("ac_id", str(resolved_ac_id))
        exchange_query = urllib.parse.urlencode(cb_query_dict)
        exchange_url = f"{self.gateway_base}/v1/srun_portal_sso?{exchange_query}"

        exchange_resp = self.session.get(
            exchange_url,
            headers={"Referer": ticket_callback_url},
            follow_redirects=False,
        )
        exchange_msg = ""
        if exchange_resp.status == 200:
            try:
                ex_json = json.loads(exchange_resp.text)
                exchange_msg = str(ex_json.get("message") or ex_json.get("error") or "")
                code = ex_json.get("code")
                if code not in (0, "0", None) and ex_json.get("error") not in (None, "", "ok"):
                    raise GatewayError(f"网关票据校验失败 (code={code}): {exchange_msg or ex_json}")
            except json.JSONDecodeError:
                pass

        # Step 5: Verify final online status via rad_user_info (brief retry for gateway propagation)
        final_status = self.get_status()
        if not final_status.online:
            time.sleep(0.5)
            final_status = self.get_status()

        if not final_status.online:
            raise GatewayError(
                f"已完成统一身份认证回调，但网关状态仍为离线"
                f"（gateway_msg={exchange_msg or 'none'}, rad_error={final_status.error}）"
            )

        return LoginResult(
            already_online=False,
            ac_id=resolved_ac_id,
            status=final_status,
            message=exchange_msg or "登录成功",
        )

    def _follow_until_ticket_or_form(self, resp, max_hops: int = 8):
        """Follow CAS 30x redirects until a gateway callback URL with `ticket=` or a final response."""
        cur = resp
        for _ in range(max_hops):
            if "ticket=" in cur.url and self.gateway_host in cur.url:
                return cur.url, cur
            if cur.status not in (301, 302, 303, 307, 308):
                return None, cur
            loc = cur.get_header("location")
            if not loc:
                return None, cur
            next_url = urllib.parse.urljoin(cur.url, loc)
            if "ticket=" in next_url and self.gateway_host in next_url:
                return next_url, cur
            cur = self.session.get(next_url, follow_redirects=False)
        return None, cur

    def logout(
        self,
        *,
        username: Optional[str] = None,
        ip: Optional[str] = None,
        ac_id: Optional[int] = None,
        logout_sso: bool = False,
    ) -> Dict[str, Any]:
        """Disconnect current IPv4 session from Srun gateway."""
        status = self.get_status()
        if not status.online and not username:
            return {"error": "not_online", "message": "当前校园网未在线"}

        target_user = username or status.username
        target_ip = ip or status.ip
        target_ac_id = ac_id if ac_id is not None else self.default_ac_id

        cb = f"neu_ipgw_{int(time.time() * 1000)}"
        params = urllib.parse.urlencode(
            {
                "callback": cb,
                "action": "logout",
                "username": target_user,
                "ip": target_ip,
                "ac_id": str(target_ac_id),
            }
        )
        url = f"{self.gateway_base}/cgi-bin/srun_portal?{params}"
        resp = self.session.get(url, follow_redirects=False)
        result = parse_jsonp(resp.text)

        if logout_sso:
            try:
                self.session.get(
                    f"{self.sso_base}/tpass/logout?service=https://{self.gateway_host}",
                    follow_redirects=False,
                )
            except NetworkBypassError:
                pass

        return result
