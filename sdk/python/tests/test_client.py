"""Behavior tests for the Python SDK client (mocked transport, no live gateway)."""
import http.client
import io
import json
import re
import ssl
import sys
import unittest
import urllib.error
import urllib.request
from collections import UserDict
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import scopegate_sdk as sdkmod  # noqa: E402
from scopegate_sdk import ScopeGateClient, ScopeGateError, ScopeGateHTTPError  # noqa: E402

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



class RawResponse(FakeResponse):
    """Response with an arbitrary body and content type."""

    def __init__(self, body, content_type):
        super().__init__()
        self._body = body
        self.headers = {"Content-Type": content_type}


class ScriptedOpener:
    """Returns or raises the given outcomes in order; records requests and timeouts."""

    def __init__(self, *outcomes):
        self.outcomes = list(outcomes)
        self.requests = []
        self.timeouts = []

    def open(self, req, timeout=None):
        self.requests.append(req)
        self.timeouts.append(timeout)
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def http_error(status, body=b""):
    return urllib.error.HTTPError(f"{BASE}/x", status, "error", hdrs=None, fp=io.BytesIO(body))


def sent_json(req):
    return json.loads(req.data.decode("utf-8"))


class ScriptedTestCase(unittest.TestCase):
    def run_scripted(self, call, *outcomes, **client_kwargs):
        """Run call(client) against scripted outcomes; return (result, opener, handlers)."""
        opener = ScriptedOpener(*outcomes)
        patcher, captured = patched_opener(opener)
        client = ScopeGateClient(base_url=BASE, **client_kwargs)
        with patcher:
            result = call(client)
        return result, opener, captured["handlers"]


class ApiSurfaceTests(ScriptedTestCase):
    def test_methods_send_expected_route_and_body(self):
        cases = [
            ("health", lambda c: c.health(), "GET", "/healthz", None),
            ("ready", lambda c: c.ready(), "GET", "/readyz", None),
            ("metrics", lambda c: c.metrics(), "GET", "/metrics", None),
            ("create_task", lambda c: c.create_task({"task_id": "t1"}), "POST", "/v1/tasks", {"task_id": "t1"}),
            ("list_tasks", lambda c: c.list_tasks(), "GET", "/v1/tasks", None),
            ("get_task", lambda c: c.get_task("t1"), "GET", "/v1/tasks/t1", None),
            ("revoke_task", lambda c: c.revoke_task("t1"), "POST", "/v1/tasks/t1/revoke", None),
            (
                "revoke_task with payload",
                lambda c: c.revoke_task("t1", {"reason": "done"}),
                "POST",
                "/v1/tasks/t1/revoke",
                {"reason": "done"},
            ),
            ("list_policies", lambda c: c.list_policies(), "GET", "/v1/policies", None),
            ("upsert_policy", lambda c: c.upsert_policy({"id": "p1"}), "POST", "/v1/policies", {"id": "p1"}),
            ("approvals.list", lambda c: c.approvals.list(), "GET", "/v1/approvals", None),
            ("approvals.create", lambda c: c.approvals.create({"id": "a1"}), "POST", "/v1/approvals", {"id": "a1"}),
            ("audit.verify", lambda c: c.audit.verify(), "GET", "/v1/audit/verify", None),
            (
                "audit.query omits unset fields",
                lambda c: c.audit.query(sdkmod.AuditQuery(task_id="t1", offset=0)),
                "POST",
                "/v1/audit",
                {"task_id": "t1", "offset": 0},
            ),
        ]
        for name, call, method, path, body in cases:
            with self.subTest(name):
                _, opener, _ = self.run_scripted(call, FakeResponse({"status": "Ok"}))
                self.assertEqual(len(opener.requests), 1)
                req = opener.requests[0]
                self.assertEqual((req.get_method(), req.full_url), (method, BASE + path))
                if body is None:
                    self.assertIsNone(req.data)
                else:
                    self.assertEqual(sent_json(req), body)
                    self.assertEqual(req.get_header("Content-type"), "application/json")

    def test_endpoint_rejects_unknown_name_and_missing_parameter(self):
        client = ScopeGateClient(base_url=BASE)
        with self.assertRaises(ScopeGateError):
            client.endpoint("nope")
        with self.assertRaises(ScopeGateError):
            client.endpoint("task")

    def test_no_authorization_header_without_token(self):
        _, opener, _ = self.run_scripted(lambda c: c.health(), FakeResponse({}))
        self.assertFalse(opener.requests[0].has_header("Authorization"))


class ResponseHandlingTests(ScriptedTestCase):
    def test_success_bodies_decoded_by_content_type(self):
        cases = [
            ("text", RawResponse(b"up 1\n", "text/plain; version=0.0.4"), "up 1\n"),
            ("empty", RawResponse(b"", "application/json"), None),
            ("malformed json", RawResponse(b"{oops", "application/json"), "{oops"),
        ]
        for name, response, expected in cases:
            with self.subTest(name):
                out, _, _ = self.run_scripted(lambda c: c.request("GET", "/x"), response)
                self.assertEqual(out, expected)

    def test_http_error_with_non_json_or_empty_body(self):
        for raw, expected in [(b"upstream down", "upstream down"), (b"", None)]:
            with self.subTest(raw=raw):
                with self.assertRaises(ScopeGateHTTPError) as cm:
                    # A GET retries a 502 once, so the same failure is scripted twice.
                    self.run_scripted(lambda c: c.health(), http_error(502, raw), http_error(502, raw))
                self.assertEqual(cm.exception.status, 502)
                self.assertEqual(cm.exception.body, expected)

    def test_connection_failure_raises_sdk_error_without_status(self):
        for name, call in [("request", lambda c: c.health()), ("stream", lambda c: c.stream())]:
            with self.subTest(name):
                with self.assertRaises(ScopeGateError) as cm:
                    # A GET retries a network failure once; stream() does not retry.
                    self.run_scripted(call, urllib.error.URLError("refused"), urllib.error.URLError("refused"))
                self.assertNotIsInstance(cm.exception, ScopeGateHTTPError)


class McpTests(ScriptedTestCase):
    def test_mcp_wraps_jsonrpc_in_gateway_envelope(self):
        _, opener, _ = self.run_scripted(
            lambda c: c.mcp("tools/list", {"token": "biscuit"}, req_id=7, upstream="demo"), FakeResponse({})
        )
        body = sent_json(opener.requests[0])
        self.assertEqual(opener.requests[0].full_url, f"{BASE}/mcp")
        self.assertEqual(body["upstream"], "demo")
        self.assertEqual(
            json.loads(body["payload_json"]),
            {"jsonrpc": "2.0", "id": 7, "method": "tools/list", "params": {"token": "biscuit"}},
        )

    def test_mcp_omits_unset_params_and_upstream(self):
        _, opener, _ = self.run_scripted(lambda c: c.mcp("ping"), FakeResponse({}))
        body = sent_json(opener.requests[0])
        self.assertEqual(set(body), {"payload_json"})
        self.assertNotIn("params", json.loads(body["payload_json"]))

    def test_tool_call_sends_name_and_arguments_and_keeps_raw_envelope(self):
        envelope = {"ok": True, "payload_json": '{"jsonrpc":"2.0","id":1,"result":{}}', "fail_closed": False}
        result, opener, _ = self.run_scripted(
            lambda c: c.tools.call("demo.echo", {"text": "hi"}), FakeResponse(envelope)
        )
        rpc = json.loads(sent_json(opener.requests[0])["payload_json"])
        self.assertEqual(rpc["method"], "tools/call")
        self.assertEqual(rpc["params"], {"name": "demo.echo", "arguments": {"text": "hi"}})
        self.assertTrue(result.ok)
        self.assertEqual(result.raw, envelope)

    def test_tool_call_never_reports_failure_as_ok(self):
        failures = [
            {"ok": False, "payload_json": "{}", "fail_closed": True},
            {"jsonrpc": "2.0", "id": 1, "error": {"code": -32003, "message": "denied"}},
        ]
        for payload in failures:
            with self.subTest(payload=payload):
                result, _, _ = self.run_scripted(lambda c: c.tools.call("demo.echo"), FakeResponse(payload))
                self.assertFalse(result.ok)
        self.assertEqual(result.error, "denied")

    def test_tool_call_policy_denial_raises_with_envelope(self):
        denial = {"ok": False, "payload_json": "{}", "fail_closed": True}
        with self.assertRaises(ScopeGateHTTPError) as cm:
            self.run_scripted(lambda c: c.tools.call("demo.echo"), http_error(403, json.dumps(denial).encode()))
        self.assertEqual(cm.exception.status, 403)
        self.assertEqual(cm.exception.body, denial)


class ApprovalTests(ScriptedTestCase):
    def test_list_sends_filters_as_query_params(self):
        cases = [
            ({"task_id": "t 1&x"}, "?task_id=t+1%26x"),
            ({"status": "pending"}, "?status=pending"),
            ({"task_id": "t1", "status": "approved", "limit": 5}, "?task_id=t1&status=approved&limit=5"),
            ({"limit": 0}, "?limit=0"),
            ({}, ""),
        ]
        for filters, query in cases:
            with self.subTest(filters):
                _, opener, _ = self.run_scripted(lambda c: c.approvals.list(**filters), FakeResponse({"status": "Ok"}))
                req = opener.requests[0]
                self.assertEqual((req.get_method(), req.full_url), ("GET", f"{BASE}/v1/approvals{query}"))
                self.assertIsNone(req.data)

    def test_get_unwraps_record_and_quotes_id(self):
        payload = {"status": "Ok", "body": {"id": "a b?c", "status": "pending", "tool": "demo.echo"}}
        result, opener, _ = self.run_scripted(lambda c: c.approvals.get("a b?c"), FakeResponse(payload))
        self.assertEqual(opener.requests[0].full_url, f"{BASE}/v1/approvals/a%20b%3Fc")
        self.assertEqual((result.approval_id, result.status, result.tool), ("a b?c", "pending", "demo.echo"))
        self.assertEqual(result.raw, payload)

    def test_resolve_uses_path_endpoint(self):
        payload = {"status": "Ok", "body": {"id": "a1", "status": "denied"}}
        result, opener, _ = self.run_scripted(lambda c: c.approvals.resolve("a1", "deny"), FakeResponse(payload))
        self.assertEqual([r.full_url for r in opener.requests], [f"{BASE}/v1/approvals/a1/resolve"])
        self.assertEqual(sent_json(opener.requests[0]), {"action": "deny", "decision": "deny"})
        self.assertEqual(result.status, "denied")

    def test_resolve_falls_back_only_when_path_endpoint_is_unavailable(self):
        for status in (404, 405, 501):
            with self.subTest(status=status):
                _, opener, _ = self.run_scripted(
                    lambda c: c.approvals.resolve("a1", "approve", "ok"), http_error(status), FakeResponse({})
                )
                self.assertEqual(opener.requests[1].full_url, f"{BASE}/v1/approvals")
                self.assertEqual(
                    sent_json(opener.requests[1]),
                    {"id": "a1", "action": "approve", "decision": "approve", "reason": "ok"},
                )

    def test_resolve_does_not_retry_rejected_decisions(self):
        for status in (401, 403, 409, 503):
            with self.subTest(status=status):
                opener = ScriptedOpener(http_error(status), FakeResponse({}))
                patcher, _ = patched_opener(opener)
                with patcher, self.assertRaises(ScopeGateHTTPError) as cm:
                    ScopeGateClient(base_url=BASE).approvals.resolve("a1", "approve")
                self.assertEqual(cm.exception.status, status)
                self.assertEqual(len(opener.requests), 1)


class AuditQueryTests(ScriptedTestCase):
    def test_all_input_shapes_send_the_same_body(self):
        filters = {"task_id": "t1", "decision": "deny", "limit": 5, "offset": 0, "verify": False}
        cases = [
            ("keyword arguments", lambda c: c.audit.query(**filters)),
            ("dict", lambda c: c.audit.query(filters)),
            ("AuditQuery", lambda c: c.audit.query(sdkmod.AuditQuery(**filters))),
            ("UserDict", lambda c: c.audit.query(UserDict(filters))),
        ]
        for name, call in cases:
            with self.subTest(name):
                _, opener, _ = self.run_scripted(call, FakeResponse({"status": "Ok"}))
                req = opener.requests[0]
                self.assertEqual((req.get_method(), req.full_url), ("POST", f"{BASE}/v1/audit"))
                self.assertEqual(sent_json(req), filters)

    def test_unset_filters_are_omitted(self):
        for name, call in [
            ("nothing", lambda c: c.audit.query()),
            ("empty dict", lambda c: c.audit.query({})),
            ("None values", lambda c: c.audit.query({"task_id": None, "trace_id": None})),
        ]:
            with self.subTest(name):
                _, opener, _ = self.run_scripted(call, FakeResponse({"status": "Ok"}))
                self.assertEqual(sent_json(opener.requests[0]), {})

    def test_unsupported_input_raises_before_any_request(self):
        cases = [
            ("trace_id keyword", lambda c: c.audit.query(trace_id="tr1"), "trace_id"),
            ("cursor in dict", lambda c: c.audit.query({"task_id": "t1", "cursor": "c1"}), "cursor"),
            ("both named", lambda c: c.audit.query(trace_id="tr1", cursor="c1"), "cursor, trace_id"),
            ("typo", lambda c: c.audit.query({"taskid": "t1"}), "taskid"),
            ("query and keywords", lambda c: c.audit.query({"task_id": "t1"}, limit=5), "not both"),
            ("wrong type", lambda c: c.audit.query("t1"), "str"),
        ]
        for name, call, message in cases:
            with self.subTest(name):
                opener = ScriptedOpener(FakeResponse({}))
                patcher, _ = patched_opener(opener)
                with patcher, self.assertRaisesRegex(ScopeGateError, message):
                    call(ScopeGateClient(base_url=BASE))
                self.assertEqual(opener.requests, [])
        self.assertFalse({"trace_id", "cursor"} & set(sdkmod.AuditQuery.__dataclass_fields__))

    def test_readme_example_runs(self):
        readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
        blocks = [b for b in re.findall(r"```python\n(.*?)```", readme, re.S) if "client.audit.query(" in b]
        self.assertEqual(len(blocks), 1)
        opener = FakeOpener(FakeResponse({"status": "Ok", "body": None}))
        patcher, _ = patched_opener(opener)
        with patcher, mock.patch("builtins.print"):
            exec(compile(blocks[0], "README.md", "exec"), {})
        audit = [r for r in opener.requests if r.full_url.endswith("/v1/audit")]
        self.assertEqual([sent_json(r) for r in audit], [{"task_id": "task-demo-1", "limit": 20}])


class AuditVerifyTests(ScriptedTestCase):
    REPORT = {"ok": False, "checked_events": 7, "first_bad_seq": 5, "message": "hash mismatch"}

    def test_failed_verification_returns_report(self):
        envelope = {
            "status": "ServiceUnavailable",
            "body": self.REPORT,
            "fail_closed": True,
            "error": "audit chain verification failed (fail-closed)",
        }
        # audit.verify() is a GET, so the 503 is retried once before the report is read.
        result, _, _ = self.run_scripted(
            lambda c: c.audit.verify(),
            http_error(503, json.dumps(envelope).encode()),
            http_error(503, json.dumps(envelope).encode()),
        )
        self.assertEqual(result, self.REPORT)
        self.assertEqual(result["first_bad_seq"], 5)

    def test_successful_verification_keeps_envelope(self):
        envelope = {"status": "Ok", "body": {"ok": True, "checked_events": 7}, "fail_closed": False, "error": None}
        result, _, _ = self.run_scripted(lambda c: c.audit.verify(), FakeResponse(envelope))
        self.assertEqual(result, envelope)

    def test_errors_without_report_still_raise(self):
        cases = [
            ("store unavailable", 503, {"body": None, "fail_closed": True, "error": "store unavailable"}),
            ("body without ok", 503, {"body": {"message": "busy"}}),
            ("not an envelope", 503, ["busy"]),
            ("empty body", 503, None),
            ("other status", 401, {"body": self.REPORT}),
        ]
        for name, status, body in cases:
            with self.subTest(name):
                raw = b"" if body is None else json.dumps(body).encode()
                with self.assertRaises(ScopeGateHTTPError) as cm:
                    # The retryable statuses are attempted twice; the others once.
                    self.run_scripted(
                        lambda c: c.audit.verify(), http_error(status, raw), http_error(status, raw)
                    )
                self.assertEqual((cm.exception.status, cm.exception.body), (status, body))


class StreamAndTlsTests(ScriptedTestCase):
    def test_stream_returns_open_response_with_sse_headers(self):
        response = FakeResponse({})
        result, opener, handlers = self.run_scripted(lambda c: c.stream(), response, token="t", timeout_s=12)
        req = opener.requests[0]
        self.assertIs(result, response)
        self.assertEqual(req.full_url, f"{BASE}/v1/stream")
        self.assertTrue(req.get_header("Accept").startswith("text/event-stream"))
        self.assertEqual(req.get_header("Authorization"), "Bearer t")
        self.assertIsInstance(handlers[0], sdkmod._NoRedirectHandler)
        self.assertEqual(opener.timeouts, [12])

    def test_stream_timeout_override(self):
        _, opener, _ = self.run_scripted(lambda c: c.stream(timeout_s=60), FakeResponse({}), timeout_s=12)
        self.assertEqual(opener.timeouts, [60])

    def test_stream_http_error_preserves_status_and_body(self):
        with self.assertRaises(ScopeGateHTTPError) as cm:
            self.run_scripted(lambda c: c.stream(), http_error(401, b'{"fail_closed": true}'))
        self.assertEqual(cm.exception.status, 401)
        self.assertEqual(cm.exception.body, {"fail_closed": True})

    def test_stream_preserves_status_when_error_body_read_fails(self):
        for error in (
            ConnectionResetError("reset"),
            http.client.IncompleteRead(b"partial"),
        ):
            with self.subTest(error=type(error).__name__):
                failed = urllib.error.HTTPError(
                    f"{BASE}/v1/stream",
                    401,
                    "Unauthorized",
                    hdrs=None,
                    fp=BrokenBodyResponse(error),
                )

                with self.assertRaises(ScopeGateHTTPError) as cm:
                    self.run_scripted(lambda c: c.stream(), failed)

                self.assertEqual(cm.exception.status, 401)
                self.assertIsNone(cm.exception.body)

    def test_tls_verification_disabled_only_on_explicit_opt_out(self):
        for verify in (True, False):
            for name, call in [("request", lambda c: c.health()), ("stream", lambda c: c.stream())]:
                with self.subTest(verify=verify, call=name):
                    patcher, captured = patched_opener(ScriptedOpener(FakeResponse({})))
                    with patcher:
                        call(ScopeGateClient(base_url="https://localhost:8443", verify_tls=verify))
                    contexts = [
                        h._context for h in captured["handlers"] if isinstance(h, urllib.request.HTTPSHandler)
                    ]
                    # With no explicit HTTPS handler, urllib installs its own verifying default.
                    self.assertEqual([c.verify_mode for c in contexts], [] if verify else [ssl.CERT_NONE])

class BrokenBodyResponse(FakeResponse):
    """A response whose body read fails the way a dropped connection does."""

    def __init__(self, error):
        super().__init__({"ok": True})
        self.error = error

    def read(self):
        raise self.error

    def close(self):
        # urllib's HTTPError closes the file object it is given.
        return None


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

    def test_get_retries_when_reading_the_error_body_fails(self):
        for error in (
            ConnectionResetError("reset"),
            TimeoutError("timed out"),
            http.client.IncompleteRead(b"partial"),
            http.client.RemoteDisconnected("closed"),
        ):
            failed = urllib.error.HTTPError(
                f"{BASE}/healthz", 503, "busy", hdrs=None, fp=BrokenBodyResponse(error)
            )
            opener = SequenceOpener(failed, FakeResponse({"ok": True}))
            patcher, client = self._client(opener)
            with patcher:
                self.assertEqual(client.request("GET", "/healthz"), {"ok": True}, repr(error))
            self.assertEqual(len(opener.requests), 2, repr(error))

    def test_post_makes_one_attempt_when_reading_the_error_body_fails(self):
        failed = urllib.error.HTTPError(
            f"{BASE}/v1/tasks", 503, "busy", hdrs=None, fp=BrokenBodyResponse(ConnectionResetError("reset"))
        )
        opener = SequenceOpener(failed, FakeResponse({"ok": True}))
        patcher, client = self._client(opener)
        with patcher:
            with self.assertRaises(ScopeGateHTTPError) as cm:
                client.request("POST", "/v1/tasks", json_body={"a": 1})
        self.assertEqual(len(opener.requests), 1)
        self.assertEqual(cm.exception.status, 503)
        self.assertIsNone(cm.exception.body)

    def test_a_failed_error_body_read_keeps_a_status_that_is_not_retried(self):
        for status in (400, 401, 404, 500):
            failed = urllib.error.HTTPError(
                f"{BASE}/healthz",
                status,
                "nope",
                hdrs=None,
                fp=BrokenBodyResponse(ConnectionResetError("reset")),
            )
            opener = SequenceOpener(failed, FakeResponse({"ok": True}))
            patcher, client = self._client(opener)
            with patcher:
                with self.assertRaises(ScopeGateHTTPError) as cm:
                    client.request("GET", "/healthz")
            self.assertEqual(len(opener.requests), 1, status)
            self.assertEqual(cm.exception.status, status)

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

    def test_a_tool_result_that_reports_is_error_is_not_ok(self):
        tool_result = {"isError": True, "content": [{"type": "text", "text": "disk full"}]}
        envelope = {
            "ok": True,
            "payload_json": json.dumps({"jsonrpc": "2.0", "id": 1, "result": tool_result}),
            "fail_closed": False,
        }
        result, _ = self._call(envelope, "write", {})
        self.assertFalse(result.ok)
        self.assertEqual(result.decision, "error")
        self.assertEqual(result.output, tool_result)
        self.assertIsNone(result.error)

    def test_a_tool_result_without_is_error_stays_ok(self):
        tool_result = {"content": [{"type": "text", "text": "done"}]}
        envelope = {
            "ok": True,
            "payload_json": json.dumps({"jsonrpc": "2.0", "id": 1, "result": tool_result}),
            "fail_closed": False,
        }
        result, _ = self._call(envelope, "write", {})
        self.assertTrue(result.ok)
        self.assertIsNone(result.decision)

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

    def test_approvals_encode_slash_and_reject_empty_id(self):
        client = ScopeGateClient(base_url=BASE)
        fake_err = FakeOpener(response=FakeResponse({}))
        patcher_err, _ = patched_opener(fake_err)
        with patcher_err:
            for call in (
                lambda: client.approvals.get("   "),
                lambda: client.approvals.resolve("", "approve"),
                lambda: client.approvals.resolve("   ", "approve"),
            ):
                with self.assertRaisesRegex(ScopeGateError, "approval_id must be non-empty"):
                    call()
        self.assertEqual(fake_err.requests, [])

        fake = FakeOpener(response=FakeResponse({"body": {"id": "a/b", "status": "pending"}}))
        patcher, _ = patched_opener(fake)
        with patcher:
            client.approvals.get("a/b")
            client.approvals.resolve("a/b", "approve")
        self.assertEqual(fake.requests[0].full_url, f"{BASE}/v1/approvals/a%2Fb")
        self.assertEqual(fake.requests[1].full_url, f"{BASE}/v1/approvals/a%2Fb/resolve")

    def test_endpoint_rejects_none_and_blank_params(self):
        client = ScopeGateClient(base_url=BASE)
        for bad in (None, "", "   "):
            with self.assertRaisesRegex(ScopeGateError, "Endpoint parameter 'id' must be non-empty"):
                client.endpoint("task", id=bad)
        self.assertEqual(client.endpoint("task", id=" a/b "), "/v1/tasks/%20a%2Fb%20")


if __name__ == "__main__":
    unittest.main()
