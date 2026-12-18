"""Chromium Owner flow against the real loopback gateway."""
import json
import os
import re
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from urllib.request import Request, urlopen
from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[2]


def main():
    with TemporaryDirectory() as temp, socket.socket() as reserve:
        work = Path(temp) / "work"
        work.mkdir()
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
        reserve.close()
        base = f"http://127.0.0.1:{port}"
        env = {**os.environ, "CLUSTER_OWNER_TOKEN": "owner-test-only-" * 3,
               "CLUSTER_AGENT_TOKEN": "agent-test-only-" * 3, "CLUSTER_ADMIN_TOKEN": "admin-test-only-" * 3}
        with subprocess.Popen([sys.executable, "-m", "cluster.service", "--trusted-local", "--state",
                               str(Path(temp) / "state"), "--port", str(port)], cwd=ROOT, env=env,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as gateway:
            try:
                run(base, work, env)
            finally:
                gateway.terminate()
                gateway.wait(timeout=5)


def run(base, work, env):
    for _ in range(50):
        try:
            with urlopen(base + "/health", timeout=0.2) as resp:
                assert json.load(resp)["status"] == "OK"
            break
        except OSError:
            time.sleep(0.1)
    else:
        raise RuntimeError("Gateway did not start")
    payload = {"root": "write", "father": "mount", "child": "work", "options": {"path": str(work)}}
    req = Request(base + "/api/v1/commands", json.dumps(payload).encode(),
                  {"Content-Type": "application/json", "Authorization": "Bearer " + env["CLUSTER_OWNER_TOKEN"]})
    with urlopen(req, timeout=2) as response:
        assert json.load(response)["status"] == "OK"

    with sync_playwright() as driver:
        browser = driver.chromium.launch(executable_path=os.environ.get("CHROMIUM_EXECUTABLE"))
        page = browser.new_page(accept_downloads=True)
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(base + "/owner")
        page.locator("#permissionNav").click()
        page.locator("#fileTarget").fill("work:/fixture.txt")
        page.locator("#fileRead").click()
        expect(page.locator("#fileStatus")).to_contain_text("Owner token")
        assert not (work / "fixture.txt").exists()
        page.once("dialog", lambda dialog: dialog.accept(env["CLUSTER_OWNER_TOKEN"]))
        page.get_by_role("button", name="Connect", exact=True).click()
        page.get_by_role("button", name="Connected", exact=True).wait_for()

        def choose(content):
            page.locator("#fileInput").set_input_files(
                {"name": "fixture.txt", "mimeType": "text/plain", "buffer": content})

        def read():
            page.locator("#fileRead").click()
            expect(page.locator("#fileStatus")).to_contain_text("SHA-256")
            expect(page.locator("#fileDownload")).to_be_enabled()

        choose(b"version one")
        page.locator("#fileCreate").click()
        expect(page.locator("#fileStatus")).to_have_text(re.compile(r"^OK"))
        assert (work / "fixture.txt").read_bytes() == b"version one"
        read()
        with page.expect_download() as capture:
            page.locator("#fileDownload").click()
        assert capture.value.path().read_bytes() == b"version one"
        choose(b"must not overwrite")
        (work / "fixture.txt").write_bytes(b"external edit")
        page.locator("#fileReplace").click()
        expect(page.locator("#fileStatus")).to_contain_text("VERSION_CONFLICT")
        assert (work / "fixture.txt").read_bytes() == b"external edit"
        assert page.locator("#fileReplace").is_disabled()
        read()
        choose(b"version two")
        page.locator("#fileReplace").click()
        expect(page.locator("#fileStatus")).to_have_text(re.compile(r"^OK"))
        assert (work / "fixture.txt").read_bytes() == b"version two"
        read()
        page.once("dialog", lambda dialog: dialog.dismiss())
        page.locator("#fileDelete").click()
        assert (work / "fixture.txt").exists()
        page.once("dialog", lambda dialog: dialog.accept())
        page.locator("#fileDelete").click()
        expect(page.locator("#fileStatus")).to_have_text("OK")
        assert not (work / "fixture.txt").exists()
        assert [item.read_bytes() for item in work.glob(".cluster-deleted-*")] == [b"version two"]
        page.locator("#logNav").click()
        page.locator("#rows").get_by_text("Mutation completed", exact=False).first.wait_for()
        page.goto(base + "/")
        page.locator('a[href="#guest"]').click()
        page.locator('[onclick="enterGuest()"]').click()
        page.wait_for_url(base + "/workspace")
        issued = page.request.post(base + "/api/v1/auth/agent-issue", data={},
                                   headers={"Origin": base})
        assert issued.ok and issued.json()["status"] == "OK"
        page.get_by_role("button", name="本機裝置", exact=True).click()
        device = page.locator('dialog[aria-labelledby="deviceTitle"]')
        expect(device).to_contain_text("device:")
        expect(device).not_to_contain_text(issued.json()["output"]["token"])
        page.once("dialog", lambda dialog: dialog.accept())
        device.get_by_role("button", name="撤銷", exact=True).click()
        expect(device.get_by_role("button", name="已撤銷", exact=True)).to_be_disabled()
        assert page.locator("#ownerFiles").is_hidden()
        denied = page.request.post(base + "/api/v1/commands", data={
            "root": "read", "father": "mount", "child": "ALL"
        }, headers={"Authorization": "Bearer " + issued.json()["output"]["token"]})
        assert denied.status == 401
        assert not errors, errors
        browser.close()


if __name__ == "__main__":
    main()
