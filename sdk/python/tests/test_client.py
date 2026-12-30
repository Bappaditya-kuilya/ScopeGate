"""Behavior tests for the Python SDK client (mocked transport, no live gateway)."""

import io
import json
import sys
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from scopegate_sdk import ScopeGateClient, ScopeGateError, ScopeGateHTTPError  # noqa: E402
import scopegate_sdk as sdkmod  # noqa: E402

BASE = "http://localhost:8081"


class FakeResponse:
    def __init__(self, payload=None, status=200):
        self.status = status
        self._body = json.dumps(payload).encode() if payload is not None else b""
        self.headers = {"Content-Type": "application/json"}

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeOpener:
    def __init__(self, response=None, error=None):
        self.requests = []
        self.response = response
        self.error = error

    def open(self, req, timeout=None):
        self.requests.append(req)
        if self.error is not None:
            raise self.error
        return self.response


def patched_opener(fake):
    captured = {}

    def fake_build_opener(*handlers):
        captured["handlers"] = handlers
        return fake

    return mock.patch.object(urllib.request, "build_opener", fake_build_opener), captured


class UrlValidationTests(unittest.TestCase):
    def setUp(self):
        self.client = ScopeGateClient(base_url=BASE, token="t")

    def test_relative_path_resolves_against_base(self):
        self.assertEqual(self.client._url("/healthz"), f"{BASE}/healthz")
        self.assertEqual(self.client._url("healthz"), f"{BASE}/healthz")

    def test_same_origin_absolute_accepted(self):
        self.assertEqual(self.client._url(f"{BASE}/healthz"), f"{BASE}/healthz")

    def test_cross_origin_rejected(self):
        for bad in [
            "https://attacker.example/collect",
            "http://localhost:9999/healthz",
            "https://localhost:8081/healthz",  # scheme differs from base origin
        ]:
            with self.assertRaises(ScopeGateError, msg=bad):
                self.client._url(bad)

    def test_protocol_relative_credentialed_and_bad_schemes_rejected(self):
        for bad in [
            "//attacker.example/collect",
            "http://user:pass@localhost:8081/healthz",
            "ftp://localhost:8081/x",
            "http://localhost:badport/x",
        ]:
            with self.assertRaises(ScopeGateError, msg=bad):
                self.client._url(bad)

    def test_constructor_rejects_bad_base(self):
        with self.assertRaises(ScopeGateError):
            ScopeGateClient(base_url="ftp://localhost:8081")
        with self.assertRaises(ScopeGateError):
            ScopeGateClient(base_url="http://user:pass@localhost:8081")
        with self.assertRaises(ScopeGateError):
            ScopeGateClient(base_url="localhost:8081")


class RequestTests(unittest.TestCase):
    def test_relative_get_sends_bearer_and_uses_no_redirect_handler(self):
        fake = FakeOpener(response=FakeResponse({"ok": True}))
        patcher, captured = patched_opener(fake)
        client = ScopeGateClient(base_url=BASE, token="secret-token")
        with patcher:
            out = client.request("GET", "/healthz")
        self.assertEqual(out, {"ok": True})
        self.assertEqual(len(fake.requests), 1)
        req = fake.requests[0]
        self.assertEqual(req.full_url, f"{BASE}/healthz")
        self.assertEqual(req.get_header("Authorization"), "Bearer secret-token")
        self.assertIsInstance(captured["handlers"][0], sdkmod._NoRedirectHandler)

    def test_cross_origin_never_reaches_transport(self):
        fake = FakeOpener(response=FakeResponse({}))
        patcher, _ = patched_opener(fake)
        client = ScopeGateClient(base_url=BASE, token="t")
        with patcher:
            with self.assertRaises(ScopeGateError):
                client.request("GET", "https://attacker.example/collect")
        self.assertEqual(fake.requests, [])

    def test_redirect_handler_rejects_redirects(self):
        handler = sdkmod._NoRedirectHandler()
        req = urllib.request.Request(f"{BASE}/healthz")
        with self.assertRaises(urllib.error.URLError):
            handler.http_error_302(req, None, 302, "Found", {})

    def test_http_error_preserves_status_and_body(self):
        err = urllib.error.HTTPError(
            f"{BASE}/v1/tasks", 503, "busy", hdrs=None, fp=io.BytesIO(b'{"error":"busy"}')
        )
        fake = FakeOpener(error=err)
        patcher, _ = patched_opener(fake)
        client = ScopeGateClient(base_url=BASE, token="t")
        with patcher:
            with self.assertRaises(ScopeGateHTTPError) as cm:
                client.request("POST", "/v1/tasks", json_body={"a": 1})
        self.assertEqual(cm.exception.status, 503)
        self.assertEqual(cm.exception.body, {"error": "busy"})

    def test_query_params_encoded(self):
        fake = FakeOpener(response=FakeResponse([]))
        patcher, _ = patched_opener(fake)
        client = ScopeGateClient(base_url=BASE)
        with patcher:
            client.request("GET", "/v1/audit", params={"q": "a b", "skip": None})
        self.assertIn("q=a+b", fake.requests[0].full_url)
        self.assertNotIn("skip=", fake.requests[0].full_url)

    def test_endpoint_quotes_reserved_path_params(self):
        client = ScopeGateClient(base_url=BASE)
        self.assertEqual(
            client.endpoint("task", id="a/b?x=1#y z"),
            "/v1/tasks/a%2Fb%3Fx%3D1%23y%20z",
        )
        self.assertEqual(
            client.endpoint("task_revoke", id="task 1/2"),
            "/v1/tasks/task%201%2F2/revoke",
        )
        self.assertEqual(client.endpoint("task", id="plain-123"), "/v1/tasks/plain-123")
        self.assertEqual(client.endpoint("tasks"), "/v1/tasks")
        with self.assertRaises(ScopeGateError):
            client.endpoint("task")


if __name__ == "__main__":
    unittest.main()
