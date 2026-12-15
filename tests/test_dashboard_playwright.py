from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen

import pytest

playwright = pytest.importorskip("playwright.sync_api")
from playwright.sync_api import sync_playwright


@pytest.fixture
def dashboard_server(tmp_path):
    root = Path(__file__).resolve().parents[1]
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    env = os.environ.copy()
    env["SENTINEL_DATABASE"] = str(tmp_path / "dashboard.sqlite3")
    process = subprocess.Popen(
        [
            sys.executable, "-m", "uvicorn", "app.main:app",
            "--host", "127.0.0.1", "--port", str(port),
        ],
        cwd=root,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    base_url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(60):
            if process.poll() is not None:
                pytest.fail("The dashboard server stopped before it became ready.")
            try:
                with urlopen(f"{base_url}/health", timeout=1) as response:
                    if response.status == 200:
                        break
            except (OSError, URLError):
                time.sleep(0.25)
        else:
            pytest.fail("The dashboard server did not become ready.")
        yield base_url
    finally:
        process.terminate()
        process.wait(timeout=10)


def test_playwright_dashboard_assessment_workflow(dashboard_server):
    with sync_playwright() as playwright_api:
        try:
            browser = playwright_api.chromium.launch()
        except Exception as exc:
            pytest.skip(f"Install the Playwright Chromium browser to run this UI test: {exc}")
        page = browser.new_page()
        page.goto(dashboard_server, wait_until="networkidle")
        page.get_by_role("textbox", name="Name", exact=True).fill("Playwright local review")
        page.get_by_label("Exact authorized hostnames or IPs").fill("app.example.test")
        page.get_by_label("I confirm I am authorized to assess these exact hosts.").check()
        page.get_by_role("button", name="Create assessment").click()
        page.get_by_role("button", name="Playwright local review").wait_for()

        page.locator('input[name="host"]').fill("app.example.test")
        page.get_by_label("Asset type").fill("web-application")
        page.get_by_role("button", name="Add asset").click()
        page.get_by_text("app.example.test · web-application", exact=False).wait_for()

        page.get_by_label("Review area").select_option("manual_observation")
        page.get_by_label("Evidence (no secrets)").fill("Local dashboard E2E configuration review.")
        page.get_by_role("button", name="Add observation").click()
        page.get_by_role("heading", name="Review analyst observation").wait_for()
        page.get_by_text("Local dashboard E2E configuration review.").wait_for()
        browser.close()
