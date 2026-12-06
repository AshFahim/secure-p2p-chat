"""End-to-end tests: two peers talking over real TCP sockets on localhost."""

import socket
import time

import pytest

from securechat import crypto
from securechat.net import b64d, b64e
from securechat.peer import Peer


class Log(list):
    def __call__(self, msg):
        self.append(msg)

    def has(self, text):
        return any(text in m for m in self)


def wait_for(cond, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return
        time.sleep(0.02)
    raise AssertionError("timed out waiting for condition")


@pytest.fixture
def pair(tmp_path):
    alice_log, bob_log = Log(), Log()
    alice = Peer("alice", str(tmp_path / "alice"), alice_log)
    bob = Peer("bob", str(tmp_path / "bob"), bob_log)
    bob_port = bob.listen(0, "127.0.0.1")
    alice.listen(0, "127.0.0.1")
    alice.connect("127.0.0.1", bob_port)
    wait_for(lambda: alice.peer_name == "bob" and bob.peer_name == "alice")
    yield alice, bob, alice_log, bob_log
    alice.close()
    bob.close()


def exchange_keys(alice, bob):
    alice.send_pubkey()
    wait_for(lambda: bob.pending_pub is not None)
    bob.accept_key()  # bob verified alice's fingerprint, sends his key back
    wait_for(lambda: alice.pending_pub is not None)
    alice.accept_key()
    wait_for(lambda: alice.peer_pub is not None and bob.peer_pub is not None)


def full_setup(alice, bob):
    exchange_keys(alice, bob)
    alice.start_keyx()
    wait_for(lambda: alice.encrypted and bob.encrypted)


def test_plaintext_chat(pair):
    alice, bob, alice_log, bob_log = pair
    alice.send_message("hello bob")
    wait_for(lambda: bob_log.has("(plaintext) hello bob"))
    bob.send_message("hi alice")
    wait_for(lambda: alice_log.has("(plaintext) hi alice"))


def test_public_key_exchange_pins_correct_keys(pair):
    alice, bob, alice_log, bob_log = pair
    exchange_keys(alice, bob)
    assert bob.peer_fp == alice.fp
    assert alice.peer_fp == bob.fp
    assert bob_log.has(crypto.format_fp(alice.fp))  # fingerprint shown for OOB check
    wait_for(lambda: alice_log.has("verified and accepted your public key"))


def test_reject_key(pair):
    alice, bob, alice_log, bob_log = pair
    alice.send_pubkey()
    wait_for(lambda: bob.pending_pub is not None)
    bob.reject_key()
    wait_for(lambda: alice_log.has("REJECTED"))
    assert bob.peer_pub is None
    with pytest.raises(RuntimeError):
        bob.start_keyx()


def test_keyx_requires_verified_keys(pair):
    alice, _, _, _ = pair
    with pytest.raises(RuntimeError):
        alice.start_keyx()


def test_key_exchange_and_encrypted_chat(pair):
    alice, bob, alice_log, bob_log = pair
    full_setup(alice, bob)
    assert alice.session_key == bob.session_key and len(alice.session_key) == 32
    for check in ("Sender key is trusted", "signature valid", "recipient identity is me",
                  "Nonces N_A, N_B match", "RSA-OAEP decryption"):
        assert bob_log.has("✔ " + check) or bob_log.has(check), check
    assert not bob_log.has("✘")

    alice.send_message("secret hello")
    wait_for(lambda: bob_log.has("(encrypted) secret hello"))
    bob.send_message("secret reply")
    wait_for(lambda: alice_log.has("(encrypted) secret reply"))


def test_encrypted_frames_hide_plaintext(pair):
    alice, bob, _, _ = pair
    full_setup(alice, bob)
    sent = []
    orig = alice._send
    alice._send = lambda f: (sent.append(f), orig(f))
    alice.send_message("top secret text")
    assert sent[0]["type"] == "CHAT_ENC"
    assert "top secret" not in str(sent[0])


def test_tampered_and_replayed_messages_are_dropped(pair):
    alice, bob, alice_log, bob_log = pair
    full_setup(alice, bob)
    sent = []
    orig = alice._send
    alice._send = lambda f: (sent.append(f), orig(f))
    alice.send_message("first")
    wait_for(lambda: bob_log.has("(encrypted) first"))
    frame = sent[0]

    # replay the exact same frame
    orig(frame)
    wait_for(lambda: bob_log.has("Replayed message"))

    # flip one ciphertext bit
    ct = bytearray(b64d(frame["ct"]))
    ct[0] ^= 1
    orig({**frame, "seq": 99, "ct": b64e(bytes(ct))})
    wait_for(lambda: bob_log.has("tampered"))
    assert sum("(encrypted) first" in m for m in bob_log) == 1


def test_forged_keyx_signature_rejected(pair, tmp_path):
    """Mallory (unverified key) tries to push her own session key to bob."""
    alice, bob, _, bob_log = pair
    exchange_keys(alice, bob)
    mallory_key, _ = crypto.load_or_create_identity(tmp_path / "mallory")

    sent = []
    orig = bob._send
    bob._send = lambda f: (sent.append(f), orig(f))
    alice.start_keyx()
    wait_for(lambda: alice.encrypted)  # honest run completes
    challenge = next(f for f in sent if f["type"] == "KEYX_CHALLENGE")

    # Replaying the old run must fail (bob's N_B was consumed).
    bob_log.clear()
    bob._on_KEYX_INIT({"na": challenge["na"]})
    nb_new = bob.nb
    k = b"\x00" * 32
    c = crypto.rsa_encrypt(bob.key.public_key(), k)
    na = b64d(challenge["na"])
    sig = crypto.sign(mallory_key, b"KEYX" + alice.fp + bob.fp + na + nb_new + c)
    bob._on_KEYX_KEY({"from": b64e(alice.fp), "to": b64e(bob.fp), "na": challenge["na"],
                      "nb": b64e(nb_new), "c": b64e(c), "sig": b64e(sig)})
    assert bob_log.has("✘ RSA-PSS signature valid")
    assert bob.session_key != k


def test_reconnect_resets_state(pair):
    alice, bob, alice_log, bob_log = pair
    full_setup(alice, bob)
    bob_port = bob.server.getsockname()[1]
    alice.sock.shutdown(socket.SHUT_RDWR)
    wait_for(lambda: not bob.connected and bob.session_key is None)
    wait_for(lambda: not alice.connected)
    alice.connect("127.0.0.1", bob_port)
    wait_for(lambda: bob.connected and bob.peer_name == "alice")
    assert not alice.encrypted and not bob.encrypted
