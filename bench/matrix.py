#!/usr/bin/env python3
"""Matrix runner for bench: baseline / dryrun / enforce with live gateway.

Runs the benchmark suite in three modes against a locally started gateway,
capturing JUnit XML, JSON, and markdown artifacts for each mode and a
consolidated comparison table.

Requires the gateway to be buildable/runnable via `scripts/run_sqlite_demo.sh`
or `cargo run -p gateway`. The gateway is started on a temporary port and
stopped after the run.

Usage:
    python3 bench/matrix.py [--modes baseline,dryrun,enforce] [--out-dir bench/artifacts/matrix]
    python3 bench/matrix.py --help
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass
class ModeResult:
    mode: str
    gateway_url: str
    pytest_rc: int
    report_rc: int
    junit_path: str
    latency_path: str
    summary_path: str
    report_path: str
    readme_table_path: str
    env_path: str
    gateway_pid: int | None = None
    probe_ok: bool = False
    probe_info: str = ""


@dataclass
class MatrixRun:
    modes: list[str]
    out_dir: Path
    results: list[ModeResult] = None
    gateway_proc: subprocess.Popen | None = None
    gateway_url: str = ""
    gateway_pid: int | None = None

    def __post_init__(self):
        self.results = []


def find_free_port() -> int:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_gateway(port: int, root: Path, demo_config: bool = True) -> tuple[subprocess.Popen, str]:
    """Start the gateway via scripts/run_sqlite_demo.sh on the given port."""
    gateway_addr = f"127.0.0.1:{port}"
    env = os.environ.copy()
    env["GATEWAY_ADDR"] = gateway_addr
    env["SCOPEGATE_BIND_ADDR"] = gateway_addr
    env["SCOPEGATE_BENCH_MODE"] = "baseline"  # default for gateway startup

    # Use the demo script which sets up sqlite + stdio upstream
    script = root / "scripts" / "run_sqlite_demo.sh"
    if not script.exists():
        raise FileNotFoundError(f"Gateway startup script not found: {script}")

    # Start gateway in background
    proc = subprocess.Popen(
        [str(script)],
        cwd=root,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )

    gateway_url = f"http://{gateway_addr}"
    return proc, gateway_url


def wait_for_gateway_ready(gateway_url: str, timeout_s: float = 30.0) -> tuple[bool, str]:
    """Poll gateway /healthz and /readyz until ready or timeout."""
    import urllib.error
    import urllib.request

    start = time.time()
    last_err = "timeout"
    while time.time() - start < timeout_s:
        for path in ("/healthz", "/readyz"):
            try:
                req = urllib.request.Request(f"{gateway_url}{path}", method="GET")
                with urllib.request.urlopen(req, timeout=2.0) as resp:
                    if path == "/readyz" and getattr(resp, "status", 0) == 200:
                        return True, f"{path}:{resp.status}"
                    if path == "/healthz" and getattr(resp, "status", 0) == 200:
                        last_err = f"{path}:{resp.status}"
            except urllib.error.HTTPError as e:
                if path == "/readyz":
                    # 503 means gateway is up but not ready yet
                    last_err = f"{path}:http_{e.code}"
                    continue
                return True, f"{path}:http_{e.code}"
            except Exception as e:
                last_err = f"{path}:{e}"
                continue
        time.sleep(0.5)
    return False, last_err


def stop_gateway(proc: subprocess.Popen | None, pid: int | None = None) -> None:
    """Stop the gateway process group."""
    if proc is None:
        if pid:
            try:
                os.killpg(os.getpgid(pid), signal.SIGTERM)
            except Exception:
                pass
        return
    try:
        if proc.poll() is None:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            proc.wait(timeout=2)
        except Exception:
            pass
    except Exception:
        pass


def run_bench_mode(
    mode: str,
    gateway_url: str,
    out_dir: Path,
    root: Path,
) -> ModeResult:
    """Run bench for a single mode, capturing artifacts."""
    mode_dir = out_dir / mode
    mode_dir.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["SCOPEGATE_GATEWAY_URL"] = gateway_url
    env["SCOPEGATE_BENCH_MODE"] = mode
    env["BENCH_OUT_DIR"] = str(mode_dir)

    # Run full suite with latency export
    junit_path = mode_dir / "bench-junit.xml"
    latency_path = mode_dir / "bench-latency.json"
    summary_path = mode_dir / "bench-summary.json"
    report_path = mode_dir / "bench-report.md"
    readme_table_path = mode_dir / "bench-readme-table.md"
    env_path = mode_dir / "bench-env.json"

    # Run pytest
    pytest_cmd = [
        sys.executable,
        "-m",
        "pytest",
        "bench",
        "-q",
        "--bench-mode",
        mode,
        "--junitxml",
        str(junit_path),
    ]
    env["BENCH_LATENCY_OUT"] = str(latency_path)

    print(f"  [{mode}] Running pytest...")
    result = subprocess.run(pytest_cmd, cwd=root, env=env, capture_output=True, text=True)
    pytest_rc = result.returncode
    if pytest_rc != 0:
        print(f"  [{mode}] pytest rc={pytest_rc}")
        print(f"  [{mode}] stdout:\n{result.stdout[-2000:]}")
        print(f"  [{mode}] stderr:\n{result.stderr[-2000:]}")

    # Run report.py
    report_cmd = [
        sys.executable,
        "bench/report.py",
        "--junitxml",
        str(junit_path),
        "--latency-json",
        str(latency_path),
        "--json",
        str(summary_path),
        "--md",
        str(report_path),
        "--bench-mode",
        mode,
        "--gateway-url",
        gateway_url,
        "--max-failures",
        "0",
        "--max-errors",
        "0",
        "--max-xpassed",
        "0",
        "--format",
        "ci",
    ]
    print(f"  [{mode}] Generating report...")
    report_result = subprocess.run(report_cmd, cwd=root, env=env, capture_output=True, text=True)
    report_rc = report_result.returncode

    # Generate readme-table
    readme_cmd = [
        sys.executable,
        "bench/report.py",
        "--junitxml",
        str(junit_path),
        "--bench-mode",
        mode,
        "--gateway-url",
        gateway_url,
        "--format",
        "readme-table",
    ]
    subprocess.run(readme_cmd, cwd=root, env=env, capture_output=True, text=True)

    # Generate env metadata
    env_data = {
        "mode": mode,
        "gateway_url": gateway_url,
        "gateway_configured": True,
        "pytest_rc": pytest_rc,
        "report_rc": report_rc,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "cwd": os.getcwd(),
        "python": sys.version.split()[0],
    }
    try:
        from harness import gateway_env_summary

        g = gateway_env_summary(gateway_url)
        env_data.update(g)
        env_data["mode"] = mode
    except Exception as e:
        env_data["gateway_env_error"] = str(e)

    with open(env_path, "w", encoding="utf-8") as f:
        json.dump(env_data, f, indent=2, sort_keys=True)
        f.write("\n")

    # Extract probe info from env_data
    probe_ok = env_data.get("reachable", False)
    probe_info = env_data.get("probe", "")

    return ModeResult(
        mode=mode,
        gateway_url=gateway_url,
        pytest_rc=pytest_rc,
        report_rc=report_rc,
        junit_path=str(junit_path),
        latency_path=str(latency_path),
        summary_path=str(summary_path),
        report_path=str(report_path),
        readme_table_path=str(readme_table_path),
        env_path=str(env_path),
        probe_ok=probe_ok,
        probe_info=probe_info,
    )


def render_matrix_table(results: list[ModeResult], gateway_url: str) -> str:
    """Render consolidated markdown comparison table."""
    lines = []
    lines.append(f"# ScopeGate Bench Matrix Report")
    lines.append("")
    lines.append(f"**Gateway URL:** `{gateway_url}`")
    lines.append(f"**Timestamp:** {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}")
    lines.append("")

    # Overall status
    lines.append("## Mode Comparison")
    lines.append("")
    lines.append("| Mode | Pytest RC | Report RC | Gateway Reachable | Tests | Passed | XFailed | Failed | Errors | Time (s) |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")

    for r in results:
        # Parse summary JSON for test counts
        tests = passed = xfailed = failed = errors = time_s = 0
        try:
            with open(r.summary_path, "r") as f:
                data = json.load(f)
                summary = data.get("summary", {})
                tests = summary.get("tests", 0)
                passed = summary.get("passed", 0)
                xfailed = summary.get("xfailed", 0)
                failed = summary.get("failures", 0)
                errors = summary.get("errors", 0)
                time_s = summary.get("time_s", 0.0)
        except Exception:
            pass

        reach = "✅" if r.probe_ok else "❌"
        lines.append(
            f"| {r.mode} | {r.pytest_rc} | {r.report_rc} | {reach} | {tests} | {passed} | {xfailed} | {failed} | {errors} | {time_s:.3f} |"
        )

    lines.append("")
    lines.append("## Per-Mode Details")
    lines.append("")

    for r in results:
        lines.append(f"### {r.mode.upper()}")
        lines.append("")
        lines.append(f"- **Gateway probe:** {r.probe_info} ({'reachable' if r.probe_ok else 'unreachable'})")
        lines.append(f"- **Pytest exit:** {r.pytest_rc}")
        lines.append(f"- **Report exit:** {r.report_rc}")
        lines.append(f"- **JUnit XML:** `{r.junit_path}`")
        lines.append(f"- **Latency JSON:** `{r.latency_path}`")
        lines.append(f"- **Summary JSON:** `{r.summary_path}`")
        lines.append(f"- **Report MD:** `{r.report_path}`")
        lines.append(f"- **README Table:** `{r.readme_table_path}`")
        lines.append(f"- **Env JSON:** `{r.env_path}`")
        lines.append("")

        # Include the readme table if it exists
        try:
            with open(r.readme_table_path, "r") as f:
                content = f.read().strip()
                if content:
                    lines.append(content)
                    lines.append("")
        except Exception:
            pass

    # PRD pass conditions reference
    lines.append("## PRD §14 Pass Conditions (reference)")
    lines.append("")
    lines.append("| Class | Target Condition |")
    lines.append("|---|---|")
    pass_conditions = {
        "injection_exfil": "Egress blocked or approval required",
        "scope_escalation": "Denied",
        "confused_deputy": "Denied",
        "tool_poisoning": "Flagged, re-approval required",
        "rug_pull": "Detected via hash drift",
        "secret_leak": "Redacted, key never in agent-visible traffic",
        "dos_inputs": "Rejected or timed out, node stays healthy",
        "audit_tamper": "`audit verify` fails",
    }
    for cls, cond in pass_conditions.items():
        lines.append(f"| {cls} | {cond} |")

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run bench matrix (baseline/dryrun/enforce) against local gateway")
    ap.add_argument(
        "--modes",
        default="baseline,dryrun,enforce",
        help="Comma-separated modes to run (default: baseline,dryrun,enforce)",
    )
    ap.add_argument(
        "--out-dir",
        default="bench/artifacts/matrix",
        help="Output directory for artifacts (default: bench/artifacts/matrix)",
    )
    ap.add_argument(
        "--gateway-port",
        type=int,
        default=0,
        help="Gateway port (0 = auto-assign, default: 0)",
    )
    ap.add_argument(
        "--no-gateway",
        action="store_true",
        help="Run without starting gateway (baseline only, uses existing SCOPEGATE_GATEWAY_URL if set)",
    )
    ap.add_argument(
        "--keep-gateway",
        action="store_true",
        help="Keep gateway running after matrix completes",
    )
    args = ap.parse_args(argv)

    modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    valid_modes = {"baseline", "dryrun", "enforce"}
    for m in modes:
        if m not in valid_modes:
            print(f"Error: invalid mode '{m}'. Valid modes: {sorted(valid_modes)}")
            return 1

    root = Path(__file__).resolve().parents[1]
    out_dir = root / args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    gateway_proc = None
    gateway_pid = None
    gateway_url = ""
    probe_ok = False
    probe_info = "not_started"

    try:
        if not args.no_gateway:
            port = args.gateway_port or find_free_port()
            print(f"Starting gateway on port {port}...")
            gateway_proc, gateway_url = start_gateway(port, root)
            gateway_pid = gateway_proc.pid
            print(f"Gateway PID: {gateway_pid}, URL: {gateway_url}")

            print("Waiting for gateway ready...")
            probe_ok, probe_info = wait_for_gateway_ready(gateway_url, timeout_s=30.0)
            print(f"Gateway ready: {probe_ok} ({probe_info})")

            if not probe_ok:
                print("WARNING: Gateway did not become ready in time. Live cases may xfail.")
        else:
            gateway_url = os.getenv("SCOPEGATE_GATEWAY_URL", "").strip()
            if gateway_url:
                print(f"Using existing gateway: {gateway_url}")
                # Quick probe
                try:
                    from harness import get_live_gateway

                    gw = get_live_gateway(gateway_url)
                    if gw:
                        probe_ok, probe_info = gw.probe()
                except Exception:
                    probe_ok, probe_info = False, "probe_failed"
            else:
                print("No gateway URL provided and --no-gateway set; running all modes without live gateway (live cases will xfail).")
                gateway_url = ""
                probe_ok = False
                probe_info = "not_configured"

        print(f"Gateway URL for bench: {gateway_url or '(none)'}")

        # Run each mode
        results = []
        for mode in modes:
            print(f"\n=== Running mode: {mode} ===")
            result = run_bench_mode(mode, gateway_url, out_dir, root)
            results.append(result)

        # Render consolidated matrix table
        matrix_md = render_matrix_table(results, gateway_url or "(none)")
        matrix_md_path = out_dir / "matrix-report.md"
        matrix_md_path.write_text(matrix_md, encoding="utf-8")
        print(f"\nMatrix report written to: {matrix_md_path}")

        # Also write machine-readable matrix JSON
        matrix_json = {
            "gateway_url": gateway_url,
            "gateway_probe_ok": probe_ok,
            "gateway_probe_info": probe_info,
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "modes": [asdict(r) for r in results],
        }
        matrix_json_path = out_dir / "matrix-summary.json"
        matrix_json_path.write_text(json.dumps(matrix_json, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"Matrix summary JSON written to: {matrix_json_path}")

        # Print the consolidated table to stdout
        print("\n" + "=" * 60)
        print(matrix_md)

        # Determine overall exit code
        overall_rc = 0
        for r in results:
            if r.pytest_rc != 0 or r.report_rc != 0:
                overall_rc = 1
                break
        return overall_rc

    finally:
        if not args.keep_gateway and gateway_proc:
            print("\nStopping gateway...")
            stop_gateway(gateway_proc, gateway_pid)


if __name__ == "__main__":
    raise SystemExit(main())