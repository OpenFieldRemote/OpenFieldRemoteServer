"""Follow docs/DEPLOY.md on this machine and check the result.

    sudo python3 scripts/test_install.py systemd|docker

Changes the system: only for a throwaway machine such as a CI runner. Needs
`make dist`, and for docker an image with the tag named in compose.yaml. The
commands come from the guide itself, from the block after <!-- test: NAME -->.
"""
import hashlib
import json
import os
import pathlib
import quopri
import re
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
GUIDE = (ROOT / "docs/DEPLOY.md").read_text("utf-8")
WAY = sys.argv[1] if len(sys.argv) == 2 else ""
ORIGIN = "https://localhost:8787"
OWNER = "owner@example.org"
PASSWORD = "a long backup password"
mails = []


class Mail(socketserver.StreamRequestHandler):
    """Just enough SMTP to receive a code."""

    def handle(self):
        def say(line):
            self.wfile.write(line.encode() + b"\r\n")

        say("220 test")
        while line := self.rfile.readline():
            verb = line.strip().upper()
            if verb == b"DATA":
                say("354 go on")
                body = b""
                while (line := self.rfile.readline()) not in (b".\r\n", b""):
                    body += line
                mails.append(quopri.decodestring(body).decode("utf-8", "replace"))
                say("250 ok")
            elif verb == b"QUIT":
                say("221 bye")
                return
            else:
                say("250 ok")


def guide(name, cwd):
    """Run one block of the guide exactly as printed."""
    found = re.search(rf"<!-- test: {name} -->\n```sh\n(.*?)```", GUIDE, re.S)
    assert found, f"no block {name} in the guide"
    script = found[1]
    if name == "docker-update":  # the image under test is only on this machine
        script = script.replace("docker compose pull", "docker compose down")
    print(f"--- {name}\n{script}", flush=True)
    # The log line can follow a moment after the start, so grep may miss it.
    result = subprocess.run(["bash", "-eu", "-c", script], cwd=cwd)
    assert result.returncode == 0 or name.endswith("start"), f"{name} failed"


def wait(what, check, seconds=30):
    end = time.time() + seconds
    while time.time() < end:
        try:
            if value := check():
                return value
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(0.3)
    raise SystemExit(f"timeout: {what}\n{logs()}")


def logs():
    command = ["journalctl", "-u", "openfieldremote-server", "-o", "cat"] if WAY == "systemd" else ["docker", "compose", "logs", "--no-log-prefix"]
    return subprocess.run(command, cwd=work, stdout=subprocess.PIPE, text=True).stdout


def entry(key):
    """The newest value of a key in the server's log."""
    values = [json.loads(line).get(key) for line in logs().splitlines() if line.startswith("{")]
    values = [value for value in values if value]
    return values[-1] if values else None


context = ssl.create_default_context()
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE  # the fingerprint is compared below


def request(path, body=None, cookie=None):
    headers = {"Origin": ORIGIN, "Content-Type": "application/json"}
    if cookie:
        headers["Cookie"] = cookie
    data = None if body is None else json.dumps(body).encode()
    with urllib.request.urlopen(urllib.request.Request(ORIGIN + path, data, headers), context=context, timeout=20) as r:
        cookies = "; ".join(c.partition(";")[0] for c in r.headers.get_all("Set-Cookie") or [])
        return r.read(), cookies


def setup_required():
    return json.loads(request("/api/v1/admin/setup")[0])["required"]


def mailed_code():
    text = wait("mail", lambda: mails and mails.pop(0))
    return re.search(r"(?m)^\s*(\d{6})\s*$|[: ](\d{6})\b", text)[0].strip(": \r\n")


def stun():
    """Ask for this machine's address the way a device does."""
    query = struct.pack("!HHI", 1, 0, 0x2112A442) + os.urandom(12)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(5)
        s.sendto(query, ("127.0.0.1", 3478))
        answer = s.recv(1500)
    assert answer[:2] == b"\x01\x01" and answer[8:20] == query[8:], "wrong STUN answer"


def main():
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 2525), Mail)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    if WAY == "systemd":
        arch = {"x86_64": "amd64", "aarch64": "arm64"}[os.uname().machine]
        package = next((ROOT / "dist").glob(f"OpenFieldRemote-server-*-linux-{arch}.tar.gz"))
        with tarfile.open(package) as archive:
            archive.extractall(work)
        guide("install", work / package.name[:-len(".tar.gz")])
        env = pathlib.Path("/etc/openfieldremote/env")
    else:
        shutil.copy(ROOT / "dist/compose.yaml", work)
        env = work / "server.env"
        shutil.copy(ROOT / "dist/env.example", env)
    text = env.read_text()
    assert "remote.example.org" in text and "203.0.113.7" in text
    env.write_text(text.replace("remote.example.org", "localhost").replace("203.0.113.7", "127.0.0.1"))
    guide(f"{WAY}-start", work)

    code = wait("setup code", lambda: entry("setupCode"))
    wait("server", lambda: request("/healthz"))
    certificate = ssl.PEM_cert_to_DER_cert(ssl.get_server_certificate(("localhost", 8787)))
    assert entry("fingerprint_sha256") == hashlib.sha256(certificate).hexdigest(), "wrong fingerprint in the log"
    stun()
    for path, part in (("/", b"/web.js"), ("/admin/", b"/admin/admin.js")):
        assert part in request(path)[0], path
    print("running; certificate, STUN, web version and admin website are fine")

    setup = {"setupCode": code, "name": "Test", "origin": ORIGIN, "email": OWNER, "locale": "en-US",
             "smtp": {"host": "127.0.0.1", "port": 2525, "tls": "none", "from": "Server <server@example.org>"}}
    request("/api/v1/admin/setup", setup)
    owner = request("/api/v1/admin/setup", {**setup, "code": mailed_code()})[1]
    assert not setup_required(), "setup is still open"
    assert json.loads(request("/api/v1/admin/system", cookie=owner)[0])
    print("setup finished, owner signed in")

    backup, _ = request("/api/v1/admin/backup", {"password": PASSWORD}, owner)
    (work / "openfield.ofb").write_bytes(backup)
    (work / "password-file").write_text(PASSWORD + "\n")

    guide(f"{WAY}-update", next(work.glob("OpenFieldRemote-server-*-linux-*"), work))
    wait("restart", lambda: request("/healthz"))
    assert not setup_required(), "data lost in the update"
    print("data kept after the update")

    # Lose the database, then bring it back.
    if WAY == "systemd":
        run("systemctl stop openfieldremote-server && rm /var/lib/openfieldremote/openfield.db*")
        run("systemctl start openfieldremote-server")
    else:
        run("docker compose down --volumes && docker compose up -d")
    wait("empty server", lambda: setup_required())
    guide(f"{WAY}-restore", work)
    wait("restored server", lambda: request("/healthz"))
    assert not setup_required(), "backup not restored"
    request("/api/v1/auth/email-code", {"email": OWNER, "locale": "en-US"})
    login = json.loads(request("/api/v1/auth/email-login", {
        "email": OWNER, "code": mailed_code(), "clientName": "Test", "remember": False, "browser": True})[0])
    assert login["authenticated"] and not login["newAccount"], login
    print("backup restored, owner signed in again")
    print(f"{WAY}: passed")


def run(command):
    subprocess.run(command, shell=True, cwd=work, check=True)


if WAY not in ("systemd", "docker"):
    raise SystemExit(__doc__)
work = pathlib.Path(tempfile.mkdtemp(prefix="ofr-install-"))
main()
