"""Drives two GUI windows (in one process) through the whole demo. Skipped without a display."""

import time

import pytest

tk = pytest.importorskip("tkinter")

from securechat import gui  # noqa: E402


@pytest.fixture
def root():
    try:
        r = tk.Tk()
    except tk.TclError:
        pytest.skip("no display available")
    yield r
    r.destroy()


def pump(root, cond, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        root.update()
        if cond():
            return
        time.sleep(0.02)
    raise AssertionError("timed out")


def text(widget):
    return widget.get("1.0", "end")


def test_gui_full_flow(root, tmp_path, monkeypatch):
    monkeypatch.setattr(gui.messagebox, "askyesno", lambda *a, **k: True)  # user clicks "Yes"
    bob = gui.ChatGUI(tk.Toplevel(root), "bob", 0, str(tmp_path / "bob"), None)
    alice = gui.ChatGUI(tk.Toplevel(root), "alice", 0, str(tmp_path / "alice"), None)
    bob_port = bob.peer.server.getsockname()[1]
    try:
        assert str(alice.btn_keyx["state"]) == "disabled"

        alice.ip_var.set(f"127.0.0.1:{bob_port}")
        alice._connect()
        pump(root, lambda: alice.peer.peer_name == "bob" and bob.peer.peer_name == "alice")
        pump(root, lambda: "TCP connection accepted" in text(bob.log))
        assert "PLAINTEXT" in alice.mode["text"]

        alice.msg_var.set("hello bob")
        alice._send()
        pump(root, lambda: "[alice] (plaintext) hello bob" in text(bob.chat))
        assert "[me] (plaintext) hello bob" in text(alice.chat)

        alice._exchange_keys()
        pump(root, lambda: alice.peer.peer_pub is not None and bob.peer.peer_pub is not None
             and alice.peer.peer_accepted_me and bob.peer.peer_accepted_me)
        pump(root, lambda: alice.step_labels["keys"][0]["text"].startswith("[OK]"))

        alice._keyx()
        pump(root, lambda: alice.peer.encrypted and bob.peer.encrypted)
        pump(root, lambda: "ENCRYPTED" in bob.mode["text"])
        assert "[OK] RSA-PSS signature valid" in text(bob.chat)
        assert "-> SEND KEYX_KEY" in text(alice.log)

        bob.msg_var.set("secret reply")
        bob._send()
        pump(root, lambda: "[bob] (encrypted) secret reply" in text(alice.chat))
        assert "[FAIL]" not in text(alice.chat) + text(bob.chat)
    finally:
        alice.peer.close()
        bob.peer.close()
