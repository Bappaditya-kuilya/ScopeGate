"""Behavior tests for the Python SDK client (mocked transport, no live gateway)."""

import http.client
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


class BrokenBodyResponse(FakeResponse):
    """A response whose body read fails the way a dropped connection does."""

    def __init__(self, error):
        super().__init__({"ok": True})
        self.error = error

    def read(self):
        raise self.error


class SequenceOpener:
    """An opener that answers with a scripted list of outcomes, in order."""

    def __init__(self, *outcomes):
        self.outcomes = list(outcomes)
        self.requests = []

    def open(self, req, timeout=None):
        self.requests.append(req)
        outcome = self.outcomes.pop(0) if len(self.outcomes) > 1 else self.outcomes[0]
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


def _http_error(path: str, status: int, reason: str = "busy") -> urllib.error.HTTPError:
    return urllib.error.HTTPError(f"{BASE}{path}", status, reason, hdrs=None, fp=io.BytesIO(b'{"error":"busy"}'))


class RetryTests(unittest.TestCase):
    """One retry, safe reads only, exactly as the TypeScript SDK does."""

    def _client(self, opener):
        patcher, _ = patched_opener(opener)
        client = ScopeGateClient(base_url=BASE, token="t")
        return patcher, client

    def test_get_retries_once_on_a_network_error(self):
        opener = SequenceOpener(urllib.error.URLError("connection reset"), FakeResponse({"ok": True}))
        patcher, client = self._client(opener)
        with patcher:
            self.assertEqual(client.request("GET", "/healthz"), {"ok": True})
        self.assertEqual(len(opener.requests), 2)

    def test_get_retries_once_on_a_gateway_5xx(self):
        for status in (502, 503, 504):
            opener = SequenceOpener(_http_error("/healthz", status), FakeResponse({"ok": True}))
            patcher, client = self._client(opener)
            with patcher:
                self.assertEqual(client.request("GET", "/healthz"), {"ok": True})
            self.assertEqual(len(opener.requests), 2, status)

    def test_head_retries_once_too(self):
        opener = SequenceOpener(urllib.error.URLError("reset"), FakeResponse({"ok": True}))
        patcher, client = self._client(opener)
        with patcher:
            client.request("HEAD", "/healthz")
        self.assertEqual(len(opener.requests), 2)

    def test_post_is_never_replayed_and_keeps_its_status(self):
        opener = SequenceOpener(_http_error("/v1/tasks", 503))
        patcher, client = self._client(opener)
        with patcher:
            with self.assertRaises(ScopeGateHTTPError) as cm:
                client.request("POST", "/v1/tasks", json_body={"a": 1})
        self.assertEqual(len(opener.requests), 1)
        self.assertEqual(cm.exception.status, 503)
        self.assertEqual(cm.exception.body, {"error": "busy"})

    def test_a_client_error_is_not_retried(self):
        for status in (400, 401, 404, 500):
            opener = SequenceOpener(_http_error("/healthz", status))
            patcher, client = self._client(opener)
            with patcher:
                with self.assertRaises(ScopeGateHTTPError) as cm:
                    client.request("GET", "/healthz")
            self.assertEqual(len(opener.requests), 1, status)
            self.assertEqual(cm.exception.status, status)

    def test_the_second_failure_is_what_the_caller_sees(self):
        opener = SequenceOpener(_http_error("/healthz", 503), _http_error("/healthz", 502, "still busy"))
        patcher, client = self._client(opener)
        with patcher:
            with self.assertRaises(ScopeGateHTTPError) as cm:
                client.request("GET", "/healthz")
        self.assertEqual(len(opener.requests), 2)
        self.assertEqual(cm.exception.status, 502)

    def test_a_transport_failure_while_reading_is_retried(self):
        for error in (
            ConnectionResetError("reset"),
            TimeoutError("timed out"),
            http.client.IncompleteRead(b"partial"),
            http.client.RemoteDisconnected("closed"),
        ):
            opener = SequenceOpener(BrokenBodyResponse(error), FakeResponse({"ok": True}))
            patcher, client = self._client(opener)
            with patcher:
                self.assertEqual(client.request("GET", "/healthz"), {"ok": True}, repr(error))
            self.assertEqual(len(opener.requests), 2, repr(error))

    def test_a_network_error_twice_stays_a_scope_gate_error(self):
        opener = SequenceOpener(urllib.error.URLError("reset"), urllib.error.URLError("reset"))
        patcher, client = self._client(opener)
        with patcher:
            with self.assertRaises(ScopeGateError):
                client.request("GET", "/healthz")
        self.assertEqual(len(opener.requests), 2)


class ToolCallTests(unittest.TestCase):
    """`tools.call` reads the gateway envelope and forwards the call context."""

    def _call(self, envelope, tool="echo", arguments=None, **kwargs):
        fake = FakeOpener(response=FakeResponse(envelope))
        patcher, _ = patched_opener(fake)
        client = ScopeGateClient(base_url=BASE, token="t")
        with patcher:
            result = client.tools.call(tool, arguments, **kwargs)
        body = json.loads(fake.requests[0].data.decode())
        params = json.loads(body["payload_json"])["params"]
        return result, params

    def test_success_reads_the_result_out_of_payload_json(self):
        envelope = {
            "ok": True,
            "payload_json": json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"content": [{"text": "hi"}]}}),
            "fail_closed": False,
        }
        result, params = self._call(envelope, "echo", {"q": "x"})
        self.assertTrue(result.ok)
        self.assertEqual(result.output, {"content": [{"text": "hi"}]})
        self.assertIsNone(result.error)
        self.assertEqual(params["name"], "echo")
        self.assertEqual(params["arguments"], {"q": "x"})

    def test_a_denial_inside_payload_json_becomes_the_error(self):
        envelope = {
            "ok": True,
            "payload_json": json.dumps(
                {"jsonrpc": "2.0", "id": 1, "error": {"code": -32001, "message": "denied by policy"}}
            ),
            "fail_closed": False,
        }
        result, _ = self._call(envelope)
        self.assertFalse(result.ok)
        self.assertEqual(result.error, "denied by policy")
        self.assertEqual(result.decision, "error")
        self.assertIsNone(result.output)

    def test_a_fail_closed_envelope_is_not_ok(self):
        envelope = {
            "ok": False,
            "payload_json": json.dumps({"jsonrpc": "2.0", "id": 1, "error": {"message": "upstream unavailable"}}),
            "fail_closed": True,
        }
        result, _ = self._call(envelope)
        self.assertFalse(result.ok)
        self.assertEqual(result.error, "upstream unavailable")

    def test_an_empty_fail_closed_envelope_is_not_ok_either(self):
        envelope = {"ok": False, "payload_json": json.dumps({"jsonrpc": "2.0", "id": 1}), "fail_closed": True}
        result, _ = self._call(envelope)
        self.assertFalse(result.ok)

    def test_the_call_context_is_forwarded(self):
        envelope = {"ok": True, "payload_json": json.dumps({"jsonrpc": "2.0", "id": 1, "result": {}}), "fail_closed": False}
        result, params = self._call(
            envelope, "echo", {}, task_id="task-1", trace_id="trace-1", approval_id="appr-1", metadata={"k": "v"}
        )
        self.assertEqual(params["task_id"], "task-1")
        self.assertEqual(params["trace_id"], "trace-1")
        self.assertEqual(params["approval_id"], "appr-1")
        self.assertEqual(params["metadata"], {"k": "v"})
        self.assertEqual(result.task_id, "task-1")

    def test_an_unsupported_keyword_raises_instead_of_being_dropped(self):
        fake = FakeOpener(response=FakeResponse({"ok": True, "payload_json": "{}"}))
        patcher, _ = patched_opener(fake)
        client = ScopeGateClient(base_url=BASE, token="t")
        with patcher:
            with self.assertRaises(ScopeGateError):
                client.tools.call("echo", {}, timeout_hint=5)
        self.assertEqual(fake.requests, [])


if __name__ == "__main__":
    unittest.main()
