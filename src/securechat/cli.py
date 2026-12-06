"""Console front-end: `uv run chat --name alice`."""

import argparse
import getpass
import sys

from . import crypto
from .peer import Peer

HELP = """\
Commands:
  /fp                   show my identity key fingerprint
  /connect <ip> [port]  connect to the other client
  /sendkey              send my public key (peer verifies the fingerprint, then sends theirs)
  /accept | /reject     accept / reject the peer's public key after comparing fingerprints
  /keyx                 establish an AES-256 session key (authenticated key transport)
  /status               show connection and security state
  /log                  turn the step-by-step protocol log on/off
  /help                 show this help
  /quit                 exit
Anything else is sent as a chat message (plaintext until /keyx completes, encrypted after)."""


def parse_addr(text: str, default_port: int) -> tuple[str, int]:
    parts = text.replace(":", " ").split()
    host = parts[0]
    port = int(parts[1]) if len(parts) > 1 else default_port
    return host, port


def status(peer: Peer) -> str:
    lines = [
        f"Me:          {peer.name}  fp={crypto.format_fp(peer.fp)}",
        f"Connected:   {'yes, to ' + peer.peer_label if peer.connected else 'no'}",
        f"Peer key:    {'verified fp=' + crypto.format_fp(peer.peer_fp) if peer.peer_fp else 'not verified'}",
        f"Session key: {'established (AES-256-GCM)' if peer.encrypted else 'none (messages are PLAINTEXT)'}",
    ]
    return "\n".join(lines)


def run_command(peer: Peer, line: str, default_port: int) -> bool:
    """Handle one line of user input. Returns False when the user wants to quit."""
    cmd, _, arg = line.partition(" ")
    cmd = cmd.lower()
    if cmd in ("/quit", "/exit"):
        return False
    elif cmd == "/help":
        print(HELP)
    elif cmd == "/fp":
        print(f"My fingerprint (SHA-256 of RSA-2048 public key):\n  {crypto.format_fp(peer.fp)}")
    elif cmd == "/connect":
        if not arg.strip():
            print("usage: /connect <ip> [port]")
        else:
            peer.connect(*parse_addr(arg, default_port))
    elif cmd == "/sendkey":
        peer.send_pubkey()
    elif cmd == "/accept":
        peer.accept_key()
    elif cmd == "/reject":
        peer.reject_key()
    elif cmd == "/keyx":
        peer.start_keyx()
    elif cmd == "/status":
        print(status(peer))
    elif cmd == "/log":
        peer.show_log = not peer.show_log
        print(f"Protocol log {'ON' if peer.show_log else 'OFF'}")
    elif cmd.startswith("/"):
        print(f"Unknown command {cmd}. Type /help.")
    else:
        peer.send_message(line)
    return True


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description="Secure P2P chat (CSE722 Project 1)")
    ap.add_argument("--name", default=getpass.getuser(), help="display name (default: OS user)")
    ap.add_argument("--port", type=int, default=5000, help="port to listen on (default 5000)")
    ap.add_argument("--keys-dir", help="where the identity key is stored (default: keys/<name>)")
    ap.add_argument("--peer", help="peer IP[:port] to connect to; skips the startup prompt")
    ap.add_argument("--no-log", action="store_true", help="hide the step-by-step protocol log")
    args = ap.parse_args(argv)

    keys_dir = args.keys_dir or f"keys/{args.name}"
    peer = Peer(args.name, keys_dir, show_log=not args.no_log)
    port = peer.listen(args.port)
    print(f"Hi {args.name}. Listening on port {port}.")
    print(f"My fingerprint: {crypto.format_fp(peer.fp)}")
    print("Type /help for commands.\n")

    target = args.peer
    if target is None:
        try:
            target = input("Peer IP to connect to (blank = wait for the peer to connect to me): ").strip()
        except EOFError:
            target = ""
    def handle(line: str) -> bool:
        try:
            return run_command(peer, line, args.port)
        except (OSError, RuntimeError, ValueError) as e:
            print(f"Error: {e}")
            return True

    keep_going = True
    if target and (peer.connected or target.startswith("/")):
        # The peer connected to us while we sat at the prompt, or the user typed a
        # command: treat the input as a normal line instead of an address.
        keep_going = handle(target)
    elif target:
        try:
            peer.connect(*parse_addr(target, args.port))
        except (OSError, RuntimeError, ValueError) as e:
            print(f"Could not connect: {e}. Use /connect <ip> [port] to try again.")
    elif not peer.connected:
        print("Waiting for an incoming connection (or use /connect <ip> [port]).")

    try:
        if keep_going:
            for line in sys.stdin:
                line = line.strip()
                if line and not handle(line):
                    break
    except KeyboardInterrupt:
        pass
    finally:
        peer.close()
        print("Bye.")


if __name__ == "__main__":
    main()
