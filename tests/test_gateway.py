"""Unit tests for NEU SSO gateway protocol parsing and end-to-end mock login flow."""

from __future__ import annotations

import json
import unittest
import urllib.parse

from neu_ipgw.gateway import (
    GatewayAuthError,
    GatewayClient,
    append_ac_id_to_sso_redirect,
    extract_cas_error_message,
    extract_rsa_public_key_from_js,
    parse_cas_login_form,
    parse_jsonp,
)
from neu_ipgw.net_bypass import DirectResponse
from neu_ipgw.rsa_crypto import DEFAULT_NEU_RSA_PUBLIC_KEY


class _FakeSession:
    """Deterministic fake DirectSession simulating ipgw.neu.edu.cn + pass.neu.edu.cn."""

    def __init__(self, *, fail_auth: bool = False) -> None:
        self.online = False
        self.fail_auth = fail_auth
        self.calls = []
        self.last_post_form = {}

    def get(self, url: str, *, headers=None, follow_redirects: bool = True) -> DirectResponse:
        self.calls.append(("GET", url))
        if "/cgi-bin/rad_user_info" in url:
            if self.online:
                payload = {
                    "error": "ok",
                    "online_ip": "172.22.0.100",
                    "user_name": "20240001",
                    "sum_bytes": 1048576,
                    "remain_bytes": 9000000000,
                    "sum_seconds": 3661,
                    "user_balance": 12.5,
                    "products_name": "学生账户",
                }
            else:
                payload = {"error": "not_online_error"}
            body = f"cb({json.dumps(payload)})".encode("utf-8")
            return DirectResponse(200, url, {}, [], body, "202.118.1.87")

        if url.endswith("ipgw.neu.edu.cn/"):
            return DirectResponse(
                302,
                url,
                {"location": "/srun_portal_pc?ac_id=15&theme=pro"},
                [("Location", "/srun_portal_pc?ac_id=15&theme=pro")],
                b"",
                "202.118.1.87",
            )

        if "/v1/srun_portal_sso" in url and "ticket=" not in url:
            data = {
                "code": 0,
                "message": "准备 301 重定向",
                "Redirect": "https://pass.neu.edu.cn/tpass/login?service=http%3A%2F%2Fipgw.neu.edu.cn%2Fsrun_portal_sso",
            }
            return DirectResponse(200, url, {}, [], json.dumps(data).encode("utf-8"), "202.118.1.87")

        if "/tpass/login" in url:
            html_body = (
                '<form id="loginForm" action="/tpass/login?service=http%3A%2F%2Fipgw.neu.edu.cn%2Fsrun_portal_sso%3Fac_id%3D15" method="post">'
                '<input type="hidden" id="lt" name="lt" value="LT-12345-tpass" />'
                '<input type="hidden" name="execution" value="e1s1" />'
                '<input type="hidden" name="_eventId" value="submit" />'
                "</form>"
            ).encode("utf-8")
            return DirectResponse(200, url, {}, [], html_body, "219.216.93.121")

        if "login_neu_new.js" in url:
            js = f'const publicKeyStr = "{DEFAULT_NEU_RSA_PUBLIC_KEY}";'.encode("utf-8")
            return DirectResponse(200, url, {}, [], js, "219.216.93.121")

        if "/v1/srun_portal_sso" in url and "ticket=ST-MOCK-999" in url:
            self.online = True
            return DirectResponse(200, url, {}, [], b'{"code":0,"message":"ok"}', "202.118.1.87")

        if "/cgi-bin/srun_portal" in url and "action=logout" in url:
            self.online = False
            return DirectResponse(200, url, {}, [], b'cb({"error":"ok","error_msg":"Logout ok"})', "202.118.1.87")

        raise AssertionError(f"Unexpected GET {url}")

    def post_form(self, url: str, form_data, *, headers=None, follow_redirects: bool = False) -> DirectResponse:
        self.calls.append(("POST", url))
        self.last_post_form = dict(form_data)
        if self.fail_auth:
            err_html = '<span id="errormsghide">用户名或密码错误</span>'.encode("utf-8")
            return DirectResponse(200, url, {}, [], err_html, "219.216.93.121")
        loc = "http://ipgw.neu.edu.cn/srun_portal_sso?ac_id=15&ticket=ST-MOCK-999"
        return DirectResponse(302, url, {"location": loc}, [("Location", loc)], b"", "219.216.93.121")


class TestGateway(unittest.TestCase):
    def test_append_ac_id_to_sso_redirect(self) -> None:
        raw = "https://pass.neu.edu.cn/tpass/login?service=http%3A%2F%2Fipgw.neu.edu.cn%2Fsrun_portal_sso"
        updated = append_ac_id_to_sso_redirect(raw, 15)
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(updated).query)
        self.assertEqual(qs["service"][0], "http://ipgw.neu.edu.cn/srun_portal_sso?ac_id=15")
        # Idempotent when called again
        self.assertEqual(append_ac_id_to_sso_redirect(updated, 15), updated)

    def test_parse_jsonp(self) -> None:
        data = parse_jsonp('cb({"error":"ok","online_ip":"172.22.0.100"})')
        self.assertEqual(data["error"], "ok")
        self.assertEqual(data["online_ip"], "172.22.0.100")

    def test_parse_cas_form_and_errors(self) -> None:
        sample = (
            '<form id="loginForm" action="/tpass/login?service=foo" method="post">'
            '<input type="hidden" name="lt" value="LT-abc" />'
            '<input type="hidden" name="execution" value="e2s1" />'
            '<input type="hidden" name="_eventId" value="submit" />'
            '<span class="errorMsgStyle" id="errormsg" style="display:none;">账号不存在！</span>'
            "</form>"
        )
        fields = parse_cas_login_form(sample)
        self.assertEqual(fields["lt"], "LT-abc")
        self.assertEqual(fields["execution"], "e2s1")
        self.assertEqual(fields["action"], "/tpass/login?service=foo")
        # Hidden placeholder must NOT be treated as a real error
        self.assertEqual(extract_cas_error_message(sample), "")

        err_sample = '<span id="errormsghide">密码错误，请重试</span>'
        self.assertEqual(extract_cas_error_message(err_sample), "密码错误，请重试")

    def test_extract_rsa_key_from_js(self) -> None:
        js = f'const publicKeyStr = "{DEFAULT_NEU_RSA_PUBLIC_KEY}";'
        self.assertEqual(extract_rsa_public_key_from_js(js), DEFAULT_NEU_RSA_PUBLIC_KEY)

    def test_full_sso_login_and_logout_flow(self) -> None:
        fake = _FakeSession()
        client = GatewayClient(fake, ac_id=15)  # type: ignore[arg-type]

        res = client.login_sso("20240001", "secret123")
        self.assertFalse(res.already_online)
        self.assertTrue(res.status.online)
        self.assertEqual(res.status.ip, "172.22.0.100")
        self.assertEqual(fake.last_post_form["ul"], "8")
        self.assertEqual(fake.last_post_form["pl"], "9")
        self.assertEqual(fake.last_post_form["lt"], "LT-12345-tpass")
        self.assertTrue(len(fake.last_post_form["rsa"]) > 100)

        # Calling login again while online short-circuits
        res2 = client.login_sso("20240001", "secret123")
        self.assertTrue(res2.already_online)

        # Logout succeeds
        out = client.logout()
        self.assertEqual(out["error"], "ok")
        self.assertFalse(client.get_status().online)

    def test_sso_login_bad_password_raises_auth_error(self) -> None:
        fake = _FakeSession(fail_auth=True)
        client = GatewayClient(fake, ac_id=15)  # type: ignore[arg-type]
        with self.assertRaises(GatewayAuthError) as ctx:
            client.login_sso("20240001", "wrong")
        self.assertIn("用户名或密码错误", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
