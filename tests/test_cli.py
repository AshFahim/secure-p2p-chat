"""Runs the real console app as two separate processes and drives them through stdin."""

import os
import socket
import subprocess
import sys
import time


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class App:
    def __init__(self, tmp_path, name, port):
        self.log = tmp_path / f"{name}.log"
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "securechat.cli", "--name", name, "--port", str(port),
             "--keys-dir", str(tmp_path / name)],
            stdin=subprocess.PIPE, stdout=open(self.log, "w"), stderr=subprocess.STDOUT,
            text=True, env={**os.environ, "PYTHONUNBUFFERED": "1", "PYTHONIOENCODING": "utf-8"},
        )

    def type(self, line):
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()

    def output(self):
        return self.log.read_text(encoding="utf-8")

    def wait_for(self, text, timeout=10):
        end = time.time() + timeout
        while time.time() < end:
            if text in self.output():
                return
            time.sleep(0.05)
        raise AssertionError(f"{text!r} not found in output:\n{self.output()}")


def test_full_cli_session(tmp_path):
    bp, ap = free_port(), free_port()
    bob = App(tmp_path, "bob", bp)
    bob.wait_for("Peer IP to connect to")
    alice = App(tmp_path, "alice", ap)
    alice.wait_for("Peer IP to connect to")
    try:
        alice.type(f"127.0.0.1:{bp}")
        alice.wait_for("Peer says hello: bob")
        bob.wait_for("Peer says hello: alice")

        # bob never answered his startup prompt: his first line must still work as a message
        bob.type("hi alice")
        alice.wait_for("[bob] (plaintext) hi alice")
        alice.type("hello bob")
        bob.wait_for("[alice] (plaintext) hello bob")

        alice.type("/sendkey")
        bob.wait_for("Type /accept")
        bob.type("/accept")
        alice.wait_for("Type /accept")
        alice.type("/accept")
        bob.wait_for("verified and accepted your public key")

        alice.type("/keyx")
        bob.wait_for("Session key established")
        alice.wait_for("Session key established")
        assert "✘" not in bob.output() and "✘" not in alice.output()

        # the step-by-step protocol log is shown on both sides
        for text in ("TCP connection established", "-> SEND KEYX_INIT", "<- RECV KEYX_CHALLENGE",
                     "C = RSA-OAEP-SHA256", "sig = RSA-PSS-SHA256", "-> SEND KEYX_KEY"):
            assert text in alice.output(), text
        for text in ("TCP connection accepted", "<- RECV KEYX_INIT", "generated nonce N_B",
                     "<- RECV KEYX_KEY", "-> SEND KEYX_CONFIRM"):
            assert text in bob.output(), text

        alice.type("secret hello")
        bob.wait_for("[alice] (encrypted) secret hello")
        bob.type("secret reply")
        alice.wait_for("[bob] (encrypted) secret reply")
        alice.wait_for("AES-256-GCM decrypt: authentication tag valid")

        alice.type("/quit")
        bob.wait_for("Connection closed.")
        bob.type("/quit")
        assert alice.proc.wait(5) == 0 and bob.proc.wait(5) == 0
        assert "Traceback" not in alice.output() + bob.output()
    finally:
        for app in (alice, bob):
            if app.proc.poll() is None:
                app.proc.kill()
