"""Chat peer: networking + the cryptographic protocol.

Protocol (A = initiator, B = responder, fp(X) = SHA-256 fingerprint of PK_X):

  Phase 1 - public key exchange (/sendkey), verified out of band
    A -> B : PUBKEY, PK_A          B compares fp(PK_A) out of band, /accept
    B -> A : PUBKEY, PK_B          A compares fp(PK_B) out of band, /accept

  Phase 2 - authenticated key transport (/keyx)
    A -> B : KEYX_INIT,      N_A
    B -> A : KEYX_CHALLENGE, N_A, N_B
    A -> B : KEYX_KEY,       fp(A), fp(B), N_A, N_B, C, sig
               C   = RSA-OAEP_{PK_B}(K)                               confidentiality
               sig = RSA-PSS_{SK_A}("KEYX"||fp(A)||fp(B)||N_A||N_B||C)  authenticity + integrity
    B -> A : KEYX_CONFIRM,   AES-GCM_K("KEY-CONFIRM"||N_A||N_B, AD = fp(A)||fp(B))

  Phase 3 - encrypted chat
    CHAT_ENC, seq, nonce, AES-GCM_K(text, AD = "CHAT"||fp(sender)||seq)
"""

import hashlib
import json
import os
import socket
import threading
import time
from typing import Callable

from . import crypto
from .net import b64d, b64e, recv_frame, send_frame

OK = "✔"
FAIL = "✘"


class Peer:
    def __init__(self, name: str, keys_dir: str, out: Callable[[str], None] = print,
                 show_log: bool = True):
        self.name = name
        self.out = out
        self.show_log = show_log
        self.key, created = crypto.load_or_create_identity(keys_dir)
        self.fp = crypto.fingerprint(self.key.public_key())
        if created:
            self.out(f"Generated new RSA-2048 identity key in {keys_dir}/")
        else:
            self.out(f"Loaded RSA-2048 identity key from {keys_dir}/")

        self.sock: socket.socket | None = None
        self.server: socket.socket | None = None
        self._send_lock = threading.Lock()
        self._reset_session()

    # -------------------------------------------------------------------- log

    def log(self, msg: str) -> None:
        """Step-by-step protocol log (toggle with /log or --no-log)."""
        if self.show_log:
            self.out(f"[LOG {time.strftime('%H:%M:%S')}] {msg}")

    @staticmethod
    def _summary(frame: dict) -> str:
        parts = []
        for k, v in frame.items():
            if k == "type":
                continue
            if k == "pem":
                v = f"<RSA public key PEM, {len(v)} chars>"
            elif isinstance(v, str) and len(v) > 24:
                v = v[:20] + f"...({len(v)} chars)"
            elif isinstance(v, str):
                v = repr(v)
            parts.append(f"{k}={v}")
        return " ".join(parts)

    @staticmethod
    def _short(data: bytes) -> str:
        return data.hex()[:16] + "..."

    # ------------------------------------------------------------------ state

    def _reset_session(self) -> None:
        self.peer_name: str | None = None
        self.peer_pub = None        # peer public key, only set once verified (/accept)
        self.peer_fp: bytes | None = None
        self.pending_pub = None     # received but not yet verified
        self.sent_pubkey = False
        self.peer_accepted_me = False  # peer verified MY key
        self.na: bytes | None = None
        self.nb: bytes | None = None
        self.pending_key: bytes | None = None  # initiator, waiting for KEYX_CONFIRM
        self.session_key: bytes | None = None
        self.send_seq = 0
        self.recv_seq = -1

    @property
    def connected(self) -> bool:
        return self.sock is not None

    @property
    def encrypted(self) -> bool:
        return self.session_key is not None

    # ------------------------------------------------------------- networking

    def listen(self, port: int, host: str = "0.0.0.0") -> int:
        """Start accepting incoming connections in the background. Returns the bound port."""
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(1)
        self.server = srv
        self.log(f"TCP socket bound to {host}:{srv.getsockname()[1]}, listening for connections")
        threading.Thread(target=self._accept_loop, daemon=True).start()
        return srv.getsockname()[1]

    def _accept_loop(self) -> None:
        while self.server is not None:
            try:
                conn, addr = self.server.accept()
            except OSError:
                return
            if self.sock is not None:
                conn.close()  # already chatting with someone
                continue
            self.log(f"TCP connection accepted from {addr[0]}:{addr[1]} (3-way handshake done)")
            self._attach(conn)

    def connect(self, host: str, port: int) -> None:
        if self.sock is not None:
            raise RuntimeError("already connected")
        self.log(f"TCP connecting to {host}:{port} ...")
        sock = socket.create_connection((host, port), timeout=5)
        sock.settimeout(None)
        local = sock.getsockname()
        self.log(f"TCP connection established {local[0]}:{local[1]} -> {host}:{port}")
        self._attach(sock)

    def _attach(self, sock: socket.socket) -> None:
        self._reset_session()
        self.sock = sock
        threading.Thread(target=self._reader, args=(sock,), daemon=True).start()
        self._send({"type": "HELLO", "name": self.name})

    def _reader(self, sock: socket.socket) -> None:
        try:
            while True:
                frame = recv_frame(sock)
                if frame is None:
                    break
                self.log(f"<- RECV {frame.get('type')} {self._summary(frame)}".rstrip())
                try:
                    self._handle(frame)
                except Exception as e:  # bad frame: report, keep the connection
                    self.out(f"{FAIL} Error handling {frame.get('type')!r} frame: {e}")
        except OSError:
            pass
        finally:
            if self.sock is sock:
                self.sock = None
                self._reset_session()
                self.log("TCP connection closed, session state cleared")
                self.out("Connection closed.")

    def _send(self, frame: dict) -> None:
        if self.sock is None:
            raise RuntimeError("not connected (use /connect <ip> [port])")
        size = len(json.dumps(frame).encode()) + 4
        with self._send_lock:
            send_frame(self.sock, frame)
        self.log(f"-> SEND {frame['type']} {self._summary(frame)} ({size} bytes)".replace("  ", " "))

    def close(self) -> None:
        sock, self.sock = self.sock, None  # so the reader thread exits quietly
        for s in (sock, self.server):
            if s is not None:
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                s.close()
        self.server = None

    @staticmethod
    def _key_id(key: bytes) -> str:
        """Short public hash of K so both sides can see they hold the same key (K itself is never shown)."""
        return hashlib.sha256(key).hexdigest()[:8]

    @property
    def peer_label(self) -> str:
        return self.peer_name or "peer"

    def _error(self, msg: str) -> None:
        self.out(f"{FAIL} {msg}")
        self._send({"type": "ERROR", "msg": msg})

    # ---------------------------------------------------------- user actions

    def send_message(self, text: str) -> None:
        """Plaintext before key exchange, AES-256-GCM afterwards."""
        if self.session_key is None:
            self.log("No session key yet: sending message as PLAINTEXT")
            self._send({"type": "CHAT_PLAIN", "text": text})
            return
        seq = self.send_seq
        self.send_seq += 1
        aad = b"CHAT" + self.fp + seq.to_bytes(8, "big")
        nonce, ct = crypto.aes_encrypt(self.session_key, text.encode(), aad)
        self.log(f"AES-256-GCM encrypt: seq={seq} nonce={nonce.hex()} AD=\"CHAT\"||fp(me)||seq, "
                 f"{len(text.encode())} bytes -> {len(ct)} bytes ciphertext+tag")
        self._send({"type": "CHAT_ENC", "seq": seq, "nonce": b64e(nonce), "ct": b64e(ct)})

    def send_pubkey(self) -> None:
        pem = crypto.public_pem(self.key.public_key()).decode()
        self.log("Phase 1: sending my RSA-2048 public key (PEM)")
        self._send({"type": "PUBKEY", "pem": pem})
        self.sent_pubkey = True
        self.out(f"Sent my public key (fingerprint {crypto.format_fp(self.fp)})")

    def accept_key(self) -> None:
        if self.pending_pub is None:
            raise RuntimeError("no public key waiting for verification")
        self.peer_pub = self.pending_pub
        self.peer_fp = crypto.fingerprint(self.peer_pub)
        self.pending_pub = None
        self.log(f"Pinned {self.peer_label}'s public key, fp={crypto.format_fp(self.peer_fp)}")
        self.out(f"{OK} Fingerprint verified out of band. {self.peer_label}'s key is now trusted.")
        self._send({"type": "PUBKEY_ACCEPTED"})
        if not self.sent_pubkey:
            self.send_pubkey()

    def reject_key(self) -> None:
        if self.pending_pub is None:
            raise RuntimeError("no public key waiting for verification")
        self.pending_pub = None
        self.out(f"{FAIL} Key rejected and discarded.")
        self._send({"type": "PUBKEY_REJECTED"})

    def start_keyx(self) -> None:
        if self.peer_pub is None:
            raise RuntimeError("exchange and verify public keys first (/sendkey)")
        self.na = os.urandom(16)
        self.pending_key = None
        self.log(f"Phase 2 (initiator): generated nonce N_A = {self.na.hex()}")
        self._send({"type": "KEYX_INIT", "na": b64e(self.na)})
        self.out("Key exchange started: sent KEYX_INIT with nonce N_A")

    # ------------------------------------------------------- frame handling

    def _handle(self, f: dict) -> None:
        handler = getattr(self, "_on_" + str(f.get("type")), None)
        if handler is None:
            self.out(f"{FAIL} Unknown frame type {f.get('type')!r}")
            return
        handler(f)

    def _on_HELLO(self, f: dict) -> None:
        self.peer_name = str(f.get("name", "peer"))
        self.out(f"Peer says hello: {self.peer_name}")

    def _on_ERROR(self, f: dict) -> None:
        self.out(f"{FAIL} {self.peer_label} reported an error: {f.get('msg')}")

    def _on_CHAT_PLAIN(self, f: dict) -> None:
        self.out(f"[{self.peer_label}] (plaintext) {f['text']}")

    def _on_PUBKEY(self, f: dict) -> None:
        self.pending_pub = crypto.load_public_pem(f["pem"].encode())
        self.log(f"Parsed RSA-{self.pending_pub.key_size} public key, computed SHA-256 fingerprint")
        fp = crypto.format_fp(crypto.fingerprint(self.pending_pub))
        self.out(
            f"Received {self.peer_label}'s public key.\n"
            f"  Fingerprint: {fp}\n"
            f"  Compare it with the fingerprint {self.peer_label} reads to you (/fp on their side).\n"
            f"  Type /accept if it matches, /reject if it does not."
        )

    def _on_PUBKEY_ACCEPTED(self, f: dict) -> None:
        self.peer_accepted_me = True
        self.out(f"{OK} {self.peer_label} verified and accepted your public key.")

    def _on_PUBKEY_REJECTED(self, f: dict) -> None:
        self.out(f"{FAIL} {self.peer_label} REJECTED your public key (fingerprint mismatch).")

    # Phase 2, responder side -------------------------------------------

    def _on_KEYX_INIT(self, f: dict) -> None:
        self.out(f"{self.peer_label} started a key exchange (KEYX_INIT).")
        if self.peer_pub is None:
            self._error("cannot do key exchange: peer public key not verified yet")
            return
        self.na = b64d(f["na"])
        self.nb = os.urandom(16)
        self.log(f"Phase 2 (responder): N_A = {self.na.hex()}, generated nonce N_B = {self.nb.hex()}")
        self._send({"type": "KEYX_CHALLENGE", "na": f["na"], "nb": b64e(self.nb)})
        self.out("Sent KEYX_CHALLENGE with fresh nonce N_B")

    def _on_KEYX_KEY(self, f: dict) -> None:
        self.out("Received KEYX_KEY. Verifying:")
        sender, recipient = b64d(f["from"]), b64d(f["to"])
        na, nb, c, sig = b64d(f["na"]), b64d(f["nb"]), b64d(f["c"]), b64d(f["sig"])

        def check(ok: bool, msg: str) -> bool:
            self.out(f"  {OK if ok else FAIL} {msg}")
            return ok

        steps = [
            lambda: check(
                self.peer_pub is not None and sender == self.peer_fp,
                f"Sender key is trusted (verified out of band), fp = "
                f"{crypto.format_fp(sender)[:19]}...",
            ),
            lambda: check(
                crypto.verify(self.peer_pub, sig, b"KEYX" + sender + recipient + na + nb + c),
                "RSA-PSS signature valid under sender's key -> authenticity + integrity",
            ),
            lambda: check(recipient == self.fp, "Signed recipient identity is me"),
            lambda: check(
                self.nb is not None and nb == self.nb and na == self.na,
                "Nonces N_A, N_B match this run -> fresh, not a replay",
            ),
        ]
        for step in steps:
            if not step():
                self._error("key exchange verification failed")
                return

        try:
            key = crypto.rsa_decrypt(self.key, c)
        except ValueError:
            key = b""
        if not check(len(key) == 32, "RSA-OAEP decryption with my private key -> AES-256 key (confidentiality)"):
            self._error("key exchange verification failed")
            return

        self.session_key = key
        self.send_seq, self.recv_seq = 0, -1
        self.nb = None  # a nonce is only valid once
        self.log(f"Session key K active (key-id {self._key_id(key)}), sequence numbers reset")
        nonce, ct = crypto.aes_encrypt(key, b"KEY-CONFIRM" + na + nb, sender + recipient)
        self.log("Key confirmation: AES-256-GCM(K, \"KEY-CONFIRM\"||N_A||N_B, AD=fp(A)||fp(B))")
        self._send({"type": "KEYX_CONFIRM", "nonce": b64e(nonce), "ct": b64e(ct)})
        self.out(f"{OK} Session key established. Messages are now encrypted with AES-256-GCM.")

    # Phase 2, initiator side -------------------------------------------

    def _on_KEYX_CHALLENGE(self, f: dict) -> None:
        na, nb = b64d(f["na"]), b64d(f["nb"])
        if self.na is None or na != self.na:
            self._error("KEYX_CHALLENGE does not echo my nonce N_A")
            return
        self.out(f"{OK} KEYX_CHALLENGE echoes my nonce N_A")
        self.log(f"Received N_B = {nb.hex()}")
        key = os.urandom(32)
        self.log(f"Generated AES-256 session key K (32 random bytes, key-id {self._key_id(key)})")
        c = crypto.rsa_encrypt(self.peer_pub, key)
        self.log(f"C = RSA-OAEP-SHA256(PK_{self.peer_label}, K) -> {len(c)} bytes {self._short(c)}")
        sig = crypto.sign(self.key, b"KEYX" + self.fp + self.peer_fp + na + nb + c)
        self.log(f"sig = RSA-PSS-SHA256(SK_me, \"KEYX\"||fp(me)||fp({self.peer_label})||N_A||N_B||C) "
                 f"-> {len(sig)} bytes {self._short(sig)}")
        self.pending_key = key
        self._send({
            "type": "KEYX_KEY",
            "from": b64e(self.fp), "to": b64e(self.peer_fp),
            "na": b64e(na), "nb": b64e(nb), "c": b64e(c), "sig": b64e(sig),
        })
        self.out("Generated AES-256 key, encrypted with RSA-OAEP, signed with RSA-PSS, sent KEYX_KEY")

    def _on_KEYX_CONFIRM(self, f: dict) -> None:
        if self.pending_key is None or self.na is None:
            self._error("unexpected KEYX_CONFIRM")
            return
        self.log("Decrypting KEYX_CONFIRM with K (AES-256-GCM), expecting \"KEY-CONFIRM\"||N_A||N_B")
        try:
            pt = crypto.aes_decrypt(
                self.pending_key, b64d(f["nonce"]), b64d(f["ct"]), self.fp + self.peer_fp
            )
            ok = pt.startswith(b"KEY-CONFIRM" + self.na)
        except crypto.InvalidTag:
            ok = False
        if not ok:
            self.pending_key = None
            self._error("key confirmation failed")
            return
        self.session_key, self.pending_key, self.na = self.pending_key, None, None
        self.send_seq, self.recv_seq = 0, -1
        self.log(f"Session key K active (key-id {self._key_id(self.session_key)}), sequence numbers reset")
        self.out(f"{OK} {self.peer_label} confirmed the key (KEYX_CONFIRM decrypted, nonces match).")
        self.out(f"{OK} Session key established. Messages are now encrypted with AES-256-GCM.")

    # Phase 3 -------------------------------------------------------------

    def _on_CHAT_ENC(self, f: dict) -> None:
        if self.session_key is None:
            self.out(f"{FAIL} Encrypted message received but no session key; dropped.")
            return
        seq = int(f["seq"])
        if seq <= self.recv_seq:
            self.out(f"{FAIL} Replayed message (seq {seq}); dropped.")
            return
        self.log(f"Sequence check: seq={seq} > last seen {self.recv_seq} -> not a replay")
        aad = b"CHAT" + self.peer_fp + seq.to_bytes(8, "big")
        try:
            text = crypto.aes_decrypt(self.session_key, b64d(f["nonce"]), b64d(f["ct"]), aad)
        except crypto.InvalidTag:
            self.out(f"{FAIL} Message failed GCM authentication (tampered); dropped.")
            return
        self.log("AES-256-GCM decrypt: authentication tag valid -> message is intact and from peer")
        self.recv_seq = seq
        self.out(f"[{self.peer_label}] (encrypted) {text.decode()}")
