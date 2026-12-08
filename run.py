"""Single-command launcher for IntraSocial (FastAPI REST API + Streamlit LAN UI)."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import httpx

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from app.config import settings


def wait_for_api(url: str, timeout_seconds: float = 15.0) -> bool:
    """Poll the FastAPI health endpoint until it responds or timeout elapses."""
    deadline = time.monotonic() + timeout_seconds
    with httpx.Client(timeout=1.5, trust_env=False) as client:
        while time.monotonic() < deadline:
            try:
                resp = client.get(f"{url}/api/v1/health")
                if resp.status_code == 200:
                    return True
            except Exception:
                pass
            time.sleep(0.35)
    return False


def main() -> int:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(BASE_DIR)

    api_cmd = [
        sys.executable,
        "-m",
        "uvicorn",
        "app.api.server:app",
        "--host",
        settings.host,
        "--port",
        str(settings.api_port),
    ]
    ui_cmd = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        str(BASE_DIR / "app" / "ui" / "streamlit_app.py"),
        "--server.address",
        settings.host,
        "--server.port",
        str(settings.ui_port),
        "--server.headless",
        "true",
        "--browser.gatherUsageStats",
        "false",
    ]

    print("Starting IntraSocial REST API server...")
    api_proc = subprocess.Popen(api_cmd, cwd=str(BASE_DIR), env=env)

    local_api_url = f"http://127.0.0.1:{settings.api_port}"
    if not wait_for_api(local_api_url):
        print("Error: FastAPI backend failed to start within timeout.")
        api_proc.terminate()
        return 1

    print("Starting IntraSocial Streamlit web interface...")
    ui_proc = subprocess.Popen(ui_cmd, cwd=str(BASE_DIR), env=env)

    lan_ip = settings.lan_ip
    print("")
    print("=== IntraSocial is Running ===")
    print(f"Local Web UI:     http://localhost:{settings.ui_port}")
    print(f"LAN Web UI:       http://{lan_ip}:{settings.ui_port}")
    print(f"REST API Docs:    http://{lan_ip}:{settings.api_port}/docs")
    print("Press Ctrl+C to shut down both servers.")
    print("")

    def _shutdown(*_args: object) -> None:
        for proc in (ui_proc, api_proc):
            if proc.poll() is None:
                proc.terminate()

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    try:
        while True:
            if api_proc.poll() is not None or ui_proc.poll() is not None:
                break
            time.sleep(0.5)
    except KeyboardInterrupt:
        _shutdown()
    finally:
        for proc in (ui_proc, api_proc):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
