"""Tkinter front-end: `uv run chat-gui --name alice`.

Shows the project steps as a checklist, a chat pane, and the protocol log side by side.
"""

import argparse
import getpass
import queue
import threading
import tkinter as tk
from tkinter import messagebox, scrolledtext

from . import crypto
from .cli import parse_addr
from .peer import Peer

GREEN, RED, GREY, BLUE = "#1a7f37", "#cf222e", "#6e7781", "#0969da"
MONO = ("Courier", 10)

STEPS = [
    ("identity", "1. Identity key (RSA-2048)"),
    ("connected", "2. Connected (TCP)"),
    ("keys", "3. Public keys verified (both sides)"),
    ("session", "4. Session key (AES-256)"),
]


class ChatGUI:
    def __init__(self, root: tk.Tk, name: str, port: int, keys_dir: str, peer_addr: str | None):
        self.root = root
        self.port = port
        self.q: queue.Queue[str] = queue.Queue()
        self.dialog_open = False
        self._build()
        self.peer = Peer(name, keys_dir, out=self.q.put)
        self.port = port = self.peer.listen(port)
        root.title(f"Secure P2P Chat: {name} (port {port})")
        self.fp_var.set(crypto.format_fp(self.peer.fp))
        if peer_addr:
            self.ip_var.set(peer_addr)
        self.q.put(f"Hi {name}. Listening on port {port}. Enter the peer's IP and press Connect, "
                   f"or wait for the peer to connect to you.")
        self._poll()

    # ------------------------------------------------------------------ layout

    def _build(self) -> None:
        r = self.root
        r.geometry("1250x720")
        r.minsize(900, 500)

        top = tk.Frame(r, padx=10, pady=8)
        top.pack(fill="x")
        tk.Label(top, text="My fingerprint:", font=("TkDefaultFont", 10, "bold")).pack(side="left")
        self.fp_var = tk.StringVar()
        tk.Entry(top, textvariable=self.fp_var, state="readonly", font=MONO, width=82,
                 relief="flat").pack(side="left", padx=6)
        tk.Button(top, text="Show fingerprint", command=self._show_fp).pack(side="left")

        steps = tk.Frame(r, padx=10)
        steps.pack(fill="x")
        self.step_labels = {}
        for key, text in STEPS:
            lbl = tk.Label(steps, text="[  ] " + text, fg=GREY, font=("TkDefaultFont", 10, "bold"), padx=8)
            lbl.pack(side="left")
            self.step_labels[key] = (lbl, text)
        self.mode = tk.Label(steps, font=("TkDefaultFont", 10, "bold"), padx=10, pady=2, fg="white")
        self.mode.pack(side="right")

        body = tk.PanedWindow(r, orient="horizontal", sashwidth=6)
        body.pack(fill="both", expand=True, padx=10, pady=8)

        # left: controls + chat
        left = tk.Frame(body)
        body.add(left, minsize=420, width=520)

        conn = tk.Frame(left)
        conn.pack(fill="x", pady=(0, 6))
        tk.Label(conn, text="Peer IP[:port]").pack(side="left")
        self.ip_var = tk.StringVar()
        self.ip_entry = tk.Entry(conn, textvariable=self.ip_var, width=22)
        self.ip_entry.pack(side="left", padx=6)
        self.ip_entry.bind("<Return>", lambda e: self._connect())
        self.btn_connect = tk.Button(conn, text="Connect", command=self._connect)
        self.btn_connect.pack(side="left")

        actions = tk.Frame(left)
        actions.pack(fill="x", pady=(0, 6))
        self.btn_keys = tk.Button(actions, text="Exchange public keys", command=self._exchange_keys)
        self.btn_keys.pack(side="left")
        self.btn_keyx = tk.Button(actions, text="Establish session key", command=self._keyx)
        self.btn_keyx.pack(side="left", padx=6)

        self.chat = scrolledtext.ScrolledText(left, wrap="word", state="disabled", height=10,
                                              font=("TkDefaultFont", 11))
        self.chat.pack(fill="both", expand=True)
        for tag, color in (("me", BLUE), ("peer", "black"), ("sys", GREY), ("ok", GREEN), ("fail", RED)):
            self.chat.tag_config(tag, foreground=color)

        send = tk.Frame(left)
        send.pack(fill="x", pady=(6, 0))
        self.msg_var = tk.StringVar()
        self.msg_entry = tk.Entry(send, textvariable=self.msg_var, font=("TkDefaultFont", 11))
        self.msg_entry.pack(side="left", fill="x", expand=True)
        self.msg_entry.bind("<Return>", lambda e: self._send())
        self.btn_send = tk.Button(send, text="Send", command=self._send, width=8)
        self.btn_send.pack(side="left", padx=(6, 0))

        # right: protocol log
        right = tk.Frame(body)
        body.add(right, minsize=350)
        head = tk.Frame(right)
        head.pack(fill="x")
        tk.Label(head, text="Protocol log", font=("TkDefaultFont", 10, "bold")).pack(side="left")
        tk.Button(head, text="Clear", command=self._clear_log).pack(side="right")
        self.log = scrolledtext.ScrolledText(right, wrap="word", state="disabled", font=MONO,
                                             bg="#f6f8fa")
        self.log.pack(fill="both", expand=True)
        for tag, color in (("send", BLUE), ("recv", "#8250df"), ("info", "#24292f"),
                           ("ok", GREEN), ("fail", RED), ("ts", GREY)):
            self.log.tag_config(tag, foreground=color)

    # ------------------------------------------------------------------ output

    @staticmethod
    def _append(widget: scrolledtext.ScrolledText, parts: list[tuple[str, str]]) -> None:
        widget.configure(state="normal")
        for text, tag in parts:
            widget.insert("end", text, tag)
        widget.insert("end", "\n")
        widget.configure(state="disabled")
        widget.see("end")

    def _route(self, msg: str) -> None:
        """Send log lines to the right pane, everything else to the chat pane."""
        # some Tk builds (e.g. uv's Python on Linux) use X core fonts without these glyphs
        msg = msg.replace("✔", "[OK]").replace("✘", "[FAIL]")
        if msg.startswith("[LOG "):
            ts, _, rest = msg.partition("] ")
            tag = "send" if rest.startswith("-> SEND") else "recv" if rest.startswith("<- RECV") else "info"
            self._append(self.log, [(ts[5:] + " ", "ts"), (rest, tag)])
            return
        for line in msg.split("\n"):
            stripped = line.strip()
            if stripped.startswith("[OK]"):
                tag = "ok"
            elif stripped.startswith("[FAIL]"):
                tag = "fail"
            elif line.startswith("["):
                tag = "peer"
            else:
                tag = "sys"
            self._append(self.chat, [(line, tag)])
            if tag in ("ok", "fail") and "Verifying" not in line:
                self._append(self.log, [(line, tag)])  # verification results also appear in the log

    def _poll(self) -> None:
        while True:
            try:
                self._route(self.q.get_nowait())
            except queue.Empty:
                break
        self._refresh()
        self.root.after(50, self._poll)
        if self.peer.pending_pub is not None and not self.dialog_open:
            self.dialog_open = True
            try:
                self._verify_dialog()
            finally:
                self.dialog_open = False

    def _refresh(self) -> None:
        p = self.peer
        done = {
            "identity": True,
            "connected": p.connected,
            "keys": p.peer_pub is not None and p.peer_accepted_me,
            "session": p.encrypted,
        }
        for key, (lbl, text) in self.step_labels.items():
            lbl.configure(text=("[OK] " if done[key] else "[  ] ") + text, fg=GREEN if done[key] else GREY)
        if p.encrypted:
            self.mode.configure(text="ENCRYPTED  (AES-256-GCM)", bg=GREEN)
        else:
            self.mode.configure(text="PLAINTEXT  (readable on the network)", bg=RED)
        state = lambda ok: "normal" if ok else "disabled"  # noqa: E731
        self.btn_connect.configure(state=state(not p.connected))
        self.ip_entry.configure(state=state(not p.connected))
        self.btn_keys.configure(state=state(p.connected and p.peer_pub is None))
        self.btn_keyx.configure(state=state(p.connected and p.peer_pub is not None))
        self.btn_send.configure(state=state(p.connected))

    # ----------------------------------------------------------------- actions

    def _run(self, action, *args) -> None:
        try:
            action(*args)
        except (OSError, RuntimeError, ValueError) as e:
            self.q.put(f"✘ {e}")

    def _connect(self) -> None:
        text = self.ip_var.get().strip()
        if not text:
            self.q.put("✘ Enter the peer's IP address first.")
            return
        try:
            host, port = parse_addr(text, self.port)
        except ValueError:
            self.q.put("✘ Invalid address. Use IP or IP:port.")
            return
        self.btn_connect.configure(state="disabled")
        # connecting can take a few seconds; don't freeze the window
        threading.Thread(target=self._run, args=(self.peer.connect, host, port), daemon=True).start()

    def _exchange_keys(self) -> None:
        self._run(self.peer.send_pubkey)

    def _keyx(self) -> None:
        self._run(self.peer.start_keyx)

    def _send(self) -> None:
        text = self.msg_var.get().strip()
        if not text or not self.peer.connected:
            return
        mode = "encrypted" if self.peer.encrypted else "plaintext"
        try:
            self.peer.send_message(text)
        except (OSError, RuntimeError) as e:
            self.q.put(f"✘ {e}")
            return
        self.msg_var.set("")
        self._append(self.chat, [(f"[me] ({mode}) {text}", "me")])

    def _verify_dialog(self) -> None:
        theirs = crypto.format_fp(crypto.fingerprint(self.peer.pending_pub))
        who = self.peer.peer_label
        ok = messagebox.askyesno(
            "Verify fingerprint",
            f"{who} sent you their public key.\n\n"
            f"Fingerprint received:\n{theirs}\n\n"
            f"Ask {who} to read out the fingerprint shown at the top of their window "
            f"(or compare screens).\n\nDoes it match exactly?",
            parent=self.root,
        )
        self._run(self.peer.accept_key if ok else self.peer.reject_key)

    def _show_fp(self) -> None:
        messagebox.showinfo("My fingerprint",
                            "SHA-256 of my RSA-2048 public key:\n\n" + crypto.format_fp(self.peer.fp),
                            parent=self.root)

    def _clear_log(self) -> None:
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")

    def close(self) -> None:
        self.peer.close()
        self.root.destroy()


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="Secure P2P chat, GUI (CSE722 Project 1)")
    ap.add_argument("--name", default=getpass.getuser(), help="display name (default: OS user)")
    ap.add_argument("--port", type=int, default=5000, help="port to listen on (default 5000)")
    ap.add_argument("--keys-dir", help="where the identity key is stored (default: keys/<name>)")
    ap.add_argument("--peer", help="pre-fill the peer IP[:port] field")
    args = ap.parse_args(argv)

    root = tk.Tk()
    try:
        app = ChatGUI(root, args.name, args.port, args.keys_dir or f"keys/{args.name}", args.peer)
    except OSError as e:
        root.withdraw()
        messagebox.showerror("Cannot start", f"Could not listen on port {args.port}: {e}")
        return
    root.protocol("WM_DELETE_WINDOW", app.close)
    root.mainloop()


if __name__ == "__main__":
    main()
