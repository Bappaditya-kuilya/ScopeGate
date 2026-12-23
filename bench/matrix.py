#!/usr/bin/env python3
"""Matrix runner for bench: baseline / dryrun / enforce with live gateway.

Runs the benchmark suite in three modes against locally started gateways,
capturing JUnit XML, JSON, and markdown artifacts for each mode and a
consolidated comparison table.

Requires the gateway to be buildable/runnable via `scripts/run_sqlite_demo.sh`
or `cargo run -p gateway`. Each mode gets a fresh gateway: fresh free port,
fresh SCOPEGATE_DEMO_DATA_DIR, and GATEWAY_DRY_RUN=true only for dryrun
(explicitly false for baseline/enforce), stopped in a finally block per mode.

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
    gateway_port: int | None = None
    dry_run: bool | None = None  # None = unknown (external gateway)
    gateway_managed: bool = False
    probe_ok: bool = False
    probe_info: str = ""
    admin_url: str | None = None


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


def start_gateway(
    port: int,
    root: Path,
    demo_config: bool = True,
    dry_run: bool = False,
    data_dir: Path | None = None,
    admin_port: int | None = None,
    admin_token: str | None = None,
) -> tuple[subprocess.Popen, str]:
    """Start the gateway via scripts/run_sqlite_demo.sh on the given port.

    GATEWAY_DRY_RUN is always set explicitly ("true"/"false") so an inherited
    environment value cannot leak the wrong mode into this gateway process;
    env wins over config file in the gateway (config.rs apply_env).
    """
    gateway_addr = f"127.0.0.1:{port}"
    env = os.environ.copy()
    env["GATEWAY_ADDR"] = gateway_addr
    env["SCOPEGATE_BIND_ADDR"] = gateway_addr
    env["SCOPEGATE_BENCH_MODE"] = "baseline"  # default for gateway startup
    env["GATEWAY_DRY_RUN"] = "true" if dry_run else "false"
    if admin_port is not None:
        env["GATEWAY_ADMIN_ADDR"] = f"127.0.0.1:{admin_port}"
    if admin_token is not None:
        env["SCOPEGATE_ADMIN_TOKEN"] = admin_token
    if data_dir is not None:
        env["SCOPEGATE_DEMO_DATA_DIR"] = str(data_dir)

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
    gateway_pid: int | None = None,
    gateway_port: int | None = None,
    dry_run: bool | None = None,
    gateway_managed: bool = False,
    probe_ok: bool | None = None,
    probe_info: str | None = None,
    admin_url: str | None = None,
    admin_token: str | None = None,
) -> ModeResult:
    """Run bench for a single mode, capturing artifacts."""
    mode_dir = out_dir / mode
    mode_dir.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["SCOPEGATE_GATEWAY_URL"] = gateway_url
    env["SCOPEGATE_BENCH_MODE"] = mode
    env["BENCH_OUT_DIR"] = str(mode_dir)
    if admin_url:
        env["SCOPEGATE_ADMIN_URL"] = admin_url
    if admin_token is not None:
        env["SCOPEGATE_ADMIN_TOKEN"] = admin_token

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
    readme_result = subprocess.run(readme_cmd, cwd=root, env=env, capture_output=True, text=True)
    readme_table_path.write_text(readme_result.stdout or "", encoding="utf-8")
    if readme_result.returncode != 0:
        print(f"  [{mode}] readme-table rc={readme_result.returncode}: {readme_result.stderr[-500:]}")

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

    env_data["gateway_pid"] = gateway_pid
    env_data["gateway_port"] = gateway_port
    env_data["dry_run"] = dry_run  # null = unknown (external gateway)
    env_data["gateway_managed"] = gateway_managed

    with open(env_path, "w", encoding="utf-8") as f:
        json.dump(env_data, f, indent=2, sort_keys=True)
        f.write("\n")

    # Extract probe info from env_data unless caller supplied a probe result
    if probe_ok is None:
        probe_ok = bool(env_data.get("reachable", False))
    if probe_info is None:
        probe_info = str(env_data.get("probe", ""))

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
        gateway_pid=gateway_pid,
        gateway_port=gateway_port,
        dry_run=dry_run,
        gateway_managed=gateway_managed,
        probe_ok=probe_ok,
        probe_info=probe_info,
        admin_url=admin_url,
    )


def render_matrix_table(results: list[ModeResult], gateway_url: str = "") -> str:
    """Render consolidated markdown comparison table (one gateway per mode when managed)."""
    lines = []
    lines.append(f"# ScopeGate Bench Matrix Report")
    lines.append("")
    if gateway_url:
        lines.append(f"**Gateway URL:** `{gateway_url}`")
    for r in results:
        dry = "unknown" if r.dry_run is None else str(r.dry_run).lower()
        lines.append(
            f"**{r.mode} gateway:** `{r.gateway_url}` port={r.gateway_port} pid={r.gateway_pid} "
            f"dry_run={dry} managed={str(r.gateway_managed).lower()}"
        )
    lines.append(f"**Timestamp:** {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}")
    lines.append("")

    # Overall status
    lines.append("## Mode Comparison")
    lines.append("")
    lines.append("| Mode | Pytest RC | Report RC | Gateway Reachable | Tests | Passed | XFailed | Failed | Errors | Time (s) | DryRun | Port | PID |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|---:|")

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
        dry = "unknown" if r.dry_run is None else str(r.dry_run).lower()
        lines.append(
            f"| {r.mode} | {r.pytest_rc} | {r.report_rc} | {reach} | {tests} | {passed} | {xfailed} | {failed} | {errors} | {time_s:.3f} | {dry} | {r.gateway_port} | {r.gateway_pid} |"
        )

    lines.append("")
    lines.append("## Per-Mode Details")
    lines.append("")

    for r in results:
        lines.append(f"### {r.mode.upper()}")
        lines.append("")
        lines.append(f"- **Gateway probe:** {r.probe_info} ({'reachable' if r.probe_ok else 'unreachable'})")
        lines.append(f"- **Gateway URL:** `{r.gateway_url}` port={r.gateway_port} pid={r.gateway_pid} managed={str(r.gateway_managed).lower()}")
        lines.append(f"- **Dry-run:** {'unknown' if r.dry_run is None else str(r.dry_run).lower()}")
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
        help="Gateway port (0 = fresh auto-assigned port per mode, default: 0; a fixed port is reused sequentially per mode)",
    )
    ap.add_argument(
        "--no-gateway",
        action="store_true",
        help="Do not start a managed gateway; use existing SCOPEGATE_GATEWAY_URL if set (dry-run cannot be toggled on an external gateway)",
    )
    ap.add_argument(
        "--allow-external-gateway",
        action="store_true",
        help="With --no-gateway and an external SCOPEGATE_GATEWAY_URL: allow the run and label dry_run as unknown in artifacts",
    )
    ap.add_argument(
        "--keep-gateway",
        action="store_true",
        help="Keep gateway running after matrix completes (rejected with managed gateways: each mode starts/stops its own gateway)",
    )
    args = ap.parse_args(argv)

    modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    valid_modes = {"baseline", "dryrun", "enforce"}
    for m in modes:
        if m not in valid_modes:
            print(f"Error: invalid mode '{m}'. Valid modes: {sorted(valid_modes)}")
            return 1

    # Flag combination validation (fail fast, before starting anything).
    if args.keep_gateway and not args.no_gateway:
        print("Error: --keep-gateway is not supported with managed gateways: each mode starts and stops its own gateway (dry_run differs per mode). Drop --keep-gateway, or use --no-gateway with an already-running external gateway.")
        return 2
    if args.allow_external_gateway and not args.no_gateway:
        print("Error: --allow-external-gateway only applies together with --no-gateway.")
        return 2

    external_url = os.getenv("SCOPEGATE_GATEWAY_URL", "").strip() if args.no_gateway else ""
    if args.no_gateway and external_url and not args.allow_external_gateway:
        print(
            "Error: --no-gateway with an external gateway cannot toggle GATEWAY_DRY_RUN per mode "
            f"(dryrun would silently run against a {external_url} gateway in unknown mode). "
            "Pass --allow-external-gateway to run anyway (dry_run labeled unknown in artifacts), "
            "or drop --no-gateway to use managed per-mode gateways."
        )
        return 2

    root = Path(__file__).resolve().parents[1]
    out_dir = root / args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    results: list[ModeResult] = []

    if not args.no_gateway:
        # Managed: fresh gateway (port + data dir + GATEWAY_DRY_RUN) per mode.
        for mode in modes:
            dry_run = mode == "dryrun"
            port = args.gateway_port or find_free_port()
            admin_port = find_free_port()
            while admin_port == port:
                admin_port = find_free_port()
            admin_url = f"http://127.0.0.1:{admin_port}"
            admin_token = "bench-admin-token"
            print(f"\n=== Running mode: {mode} (managed gateway, dry_run={str(dry_run).lower()}) ===")
            with tempfile.TemporaryDirectory(prefix=f"scopegate-bench-{mode}-") as tmp:
                data_dir = Path(tmp)
                print(f"Starting gateway on port {port}, admin port {admin_port}, data_dir={data_dir}...")
                gateway_proc, gateway_url = start_gateway(
                    port,
                    root,
                    dry_run=dry_run,
                    data_dir=data_dir,
                    admin_port=admin_port,
                    admin_token=admin_token,
                )
                gateway_pid = gateway_proc.pid
                print(f"Gateway PID: {gateway_pid}, URL: {gateway_url}, admin URL: {admin_url}")
                try:
                    print("Waiting for gateway ready...")
                    probe_ok, probe_info = wait_for_gateway_ready(gateway_url, timeout_s=30.0)
                    print(f"Gateway ready: {probe_ok} ({probe_info})")
                    if not probe_ok:
                        print("WARNING: Gateway did not become ready in time. Live cases may xfail.")
                    result = run_bench_mode(
                        mode,
                        gateway_url,
                        out_dir,
                        root,
                        gateway_pid=gateway_pid,
                        gateway_port=port,
                        dry_run=dry_run,
                        gateway_managed=True,
                        probe_ok=probe_ok,
                        probe_info=probe_info,
                        admin_url=admin_url,
                        admin_token=admin_token,
                    )
                finally:
                    print(f"Stopping gateway (pid {gateway_pid})...")
                    stop_gateway(gateway_proc, gateway_pid)
            results.append(result)
    else:
        # External (or none): one URL for all modes; dry_run unknown, never toggled.
        gateway_url = external_url
        probe_ok, probe_info = False, "not_configured"
        ext_port = None
        if gateway_url:
            print(f"Using existing external gateway: {gateway_url} (dry_run unknown; pass --allow-external-gateway acknowledged)")
            try:
                from urllib.parse import urlparse

                parsed = urlparse(gateway_url)
                ext_port = parsed.port
                from harness import get_live_gateway

                gw = get_live_gateway(gateway_url)
                if gw:
                    probe_ok, probe_info = gw.probe()
            except Exception:
                probe_ok, probe_info = False, "probe_failed"
        else:
            print("No gateway URL provided and --no-gateway set; running all modes without live gateway (live cases will xfail).")

        print(f"Gateway URL for bench: {gateway_url or '(none)'}")
        for mode in modes:
            print(f"\n=== Running mode: {mode} (external gateway, dry_run=unknown) ===")
            result = run_bench_mode(
                mode,
                gateway_url,
                out_dir,
                root,
                gateway_pid=None,
                gateway_port=ext_port,
                dry_run=None,
                gateway_managed=False,
                probe_ok=probe_ok,
                probe_info=probe_info,
            )
            results.append(result)

    # Render consolidated matrix table
    matrix_md = render_matrix_table(results)
    matrix_md_path = out_dir / "matrix-report.md"
    matrix_md_path.write_text(matrix_md, encoding="utf-8")
    print(f"\nMatrix report written to: {matrix_md_path}")

    # Also write machine-readable matrix JSON
    matrix_json = {
        "gateway_url": results[0].gateway_url if results else "",
        "gateway_probe_ok": all(r.probe_ok for r in results) if results else False,
        "gateways": {
            r.mode: {
                "gateway_url": r.gateway_url,
                "gateway_port": r.gateway_port,
                "gateway_pid": r.gateway_pid,
                "admin_url": r.admin_url,
                "dry_run": r.dry_run,
                "gateway_managed": r.gateway_managed,
                "probe_ok": r.probe_ok,
                "probe_info": r.probe_info,
            }
            for r in results
        },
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


if __name__ == "__main__":
    raise SystemExit(main())