# secure-p2p-chat

Peer-to-peer encrypted chat over TCP for **CSE722 Applied Cryptography, Project 1**.

- **Identity:** RSA-2048 key pair, generated on first launch and stored locally. Its fingerprint is SHA-256 of the public key.
- **Public key exchange:** each side checks the other's fingerprint out of band (read aloud or compare screens) before trusting the key.
- **Session key:** the initiator generates an AES-256 key and sends it encrypted with **RSA-OAEP** and signed with **RSA-PSS**, using nonces for freshness. The receiver prints each verification step.
- **Messages:** plaintext before the key exchange, **AES-256-GCM** after it, with sequence numbers to block replays.

Python + [`cryptography`](https://cryptography.io). Has a console app (`chat`) and a simple GUI (`chat-gui`) that shows each step. The two interoperate, so one person can use the GUI and the other the console.

---

## 1. Requirements

- Linux, macOS or Windows
- [uv](https://docs.astral.sh/uv/) (it downloads a suitable Python ≥ 3.10 automatically if needed)

Install uv if you don't have it:

```bash
# Linux / macOS
curl -LsSf https://astral.sh/uv/install.sh | sh
# Windows (PowerShell)
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
```

## 2. Install

```bash
git clone <this-repo-url> secure-p2p-chat
cd secure-p2p-chat
uv sync
```

## 3. Run

### On two different machines (the real setup)

1. Find each machine's LAN IP (`ip addr` on Linux, `ipconfig` on Windows, `ipconfig getifaddr en0` on macOS).
2. Make sure TCP port **5000** is allowed through the firewall on both machines. For example `sudo ufw allow 5000/tcp` on Ubuntu; on Windows, click "Allow" when the firewall prompt appears.
3. Machine **B**:
   ```bash
   uv run chat --name bob
   ```
   Leave the "Peer IP" prompt blank and press Enter. B now waits for a connection.
4. Machine **A**:
   ```bash
   uv run chat --name alice
   ```
   Type B's IP address at the prompt (for example `192.168.1.20`).

### On one machine (for testing)

Use two terminals and two different ports:

```bash
# terminal 1
uv run chat --name bob --port 5001
#   -> press Enter at the prompt (wait for connection)

# terminal 2
uv run chat --name alice --port 5002
#   -> type 127.0.0.1:5001 at the prompt
```

### Options

| Option | Default | Meaning |
|---|---|---|
| `--name NAME` | OS username | Display name, also picks the key folder |
| `--port PORT` | `5000` | Port to listen on for incoming connections |
| `--keys-dir DIR` | `keys/<name>` | Where the identity key pair is stored |
| `--peer IP[:PORT]` | ask at startup | Connect straight away, skip the prompt |
| `--no-log` | log on | Hide the step-by-step protocol log |

### GUI

The GUI takes the same options as the console app:

```bash
uv run chat-gui --name alice            # two machines
uv run chat-gui --name bob --port 5001  # second window on the same machine
```

![GUI screenshot](docs/gui.png)

- **Top:** your fingerprint, plus a "Show fingerprint" button.
- **Step bar:** shows progress through `[OK] 1. Identity key`, `2. Connected`, `3. Public keys verified (both sides)` and `4. Session key`. The badge on the right shows whether messages are **PLAINTEXT** (red) or **ENCRYPTED** (green).
- **Left:** the peer IP box and **Connect** button, then **Exchange public keys** and **Establish session key**, then the chat. Buttons are only enabled once the previous step is done.
- **Fingerprint check:** when the peer's public key arrives, a Yes/No dialog shows its fingerprint. Compare it with the fingerprint at the top of the peer's window before clicking Yes.
- **Right:** the protocol log (every frame sent and received, nonces, RSA and AES operations, and the `[OK]` verification checks).

On Linux, if `uv run chat-gui` says tkinter is missing, your Python lacks Tk. uv's own Python includes it: run `uv python install` and then `uv sync`.

## 4. Commands

| Command | What it does |
|---|---|
| `/fp` | Show my identity key fingerprint |
| `/connect <ip> [port]` | Connect to the other client (if you skipped the startup prompt) |
| `/sendkey` | Send my public key. The peer checks the fingerprint, then sends theirs back automatically |
| `/accept` / `/reject` | Accept or reject the peer's public key after comparing fingerprints |
| `/keyx` | Establish the AES-256 session key (needs both keys accepted) |
| `/status` | Show connection, trusted key and encryption state |
| `/log` | Turn the step-by-step protocol log on or off |
| `/help` | List commands |
| `/quit` | Exit |
| *anything else* | Sent as a chat message |

## 5. Demo walkthrough (matches the project steps)

| Step | Alice (A) | Bob (B) |
|---|---|---|
| i. Launch | `uv run chat --name alice` | `uv run chat --name bob` |
| ii. Fingerprint | `/fp` | `/fp` |
| iii. Connect | type Bob's IP at the prompt | press Enter (wait) |
| iv. Plaintext chat | `hello bob` | `hi alice` |
| v. Exchange public keys | `/sendkey` | compare the fingerprint shown with Alice's `/fp`, then `/accept` |
| | compare the fingerprint shown with Bob's `/fp`, then `/accept` | |
| vi. Session key | `/keyx` | prints the verification checks (below) |
| vii. Encrypted chat | `secret hello` | `secret reply` |

What Bob sees during `/keyx` (the authenticity verification):

```
Received KEYX_KEY. Verifying:
  ✔ Sender key is trusted (verified out of band), fp = FF57 1B1E CAC0 F4DE...
  ✔ RSA-PSS signature valid under sender's key -> authenticity + integrity
  ✔ Signed recipient identity is me
  ✔ Nonces N_A, N_B match this run -> fresh, not a replay
  ✔ RSA-OAEP decryption with my private key -> AES-256 key (confidentiality)
✔ Session key established. Messages are now encrypted with AES-256-GCM.
```

Received messages are labelled `(plaintext)` or `(encrypted)` so you can see which mode is in use.

### Protocol log

Every step of the connection is also printed as a `[LOG]` line: the TCP connect/accept, every frame sent (`->`) and received (`<-`) with its fields and size, nonces, the RSA-OAEP and RSA-PSS operations, and AES-GCM encryption and decryption. Turn it off with `/log` or `--no-log`. Example from Alice during `/keyx`:

```
[LOG 15:03:53] Phase 2 (initiator): generated nonce N_A = d9915c7f6d43d9805676605ba3d16255
[LOG 15:03:53] -> SEND KEYX_INIT na='2ZFcf21D2YBWdmBbo9FiVQ==' (59 bytes)
[LOG 15:03:53] <- RECV KEYX_CHALLENGE na='2ZFcf21D2YBWdmBbo9FiVQ==' nb='PMCBsd3tIo2APb6f35rjZw=='
✔ KEYX_CHALLENGE echoes my nonce N_A
[LOG 15:03:53] Received N_B = 3cc081b1dded228d803dbe9fdf9ae367
[LOG 15:03:53] Generated AES-256 session key K (32 random bytes, key-id 6dca249c)
[LOG 15:03:53] C = RSA-OAEP-SHA256(PK_bob, K) -> 256 bytes 8623396fd153fd0b...
[LOG 15:03:53] sig = RSA-PSS-SHA256(SK_me, "KEYX"||fp(me)||fp(bob)||N_A||N_B||C) -> 256 bytes 1901f1845785d6d4...
[LOG 15:03:53] -> SEND KEYX_KEY from=/vHrvfBAa9QBlB0jsrxL...(44 chars) ... (910 bytes)
[LOG 15:03:53] <- RECV KEYX_CONFIRM nonce='Fuu54FtsdY57c92Z' ct=iaCOsdefspAVfGlKU119...(80 chars)
[LOG 15:03:53] Session key K active (key-id 6dca249c), sequence numbers reset
```

The session key itself is never printed. The `key-id` is the first 8 hex characters of SHA-256(K). It shows the same value on both sides, which proves both hold the same key without revealing it.

## 6. Capturing packets with Wireshark

1. Start Wireshark on one machine and capture on the LAN interface. For a single-machine test, capture on the loopback interface (`lo` / "Adapter for loopback traffic capture").
2. Display filter: `tcp.port == 5000` (or whichever port you used).
3. Send a message before `/keyx` and another after it.
4. Right-click a packet, choose **Follow → TCP Stream**.
   - Plaintext: `{"type": "CHAT_PLAIN", "text": "hello bob"}`, readable.
   - Encrypted: `{"type": "CHAT_ENC", "seq": 0, "nonce": "...", "ct": "q3J0..."}`, only base64 ciphertext.
   - The `KEYX_KEY` frame shows the wrapped AES key `c` as opaque RSA ciphertext.

## 7. Protocol

`A` = initiator, `B` = responder, `fp(X)` = SHA-256 of `X`'s public key, `N_A`, `N_B` = 128-bit random nonces, `K` = fresh 256-bit AES key.

```
Phase 1: public key exchange (/sendkey, /accept)
  A -> B : PUBKEY, PK_A            B compares fp(PK_A) out of band, accepts
  B -> A : PUBKEY, PK_B            A compares fp(PK_B) out of band, accepts

Phase 2: authenticated key transport (/keyx)
  A -> B : KEYX_INIT,      N_A
  B -> A : KEYX_CHALLENGE, N_A, N_B
  A -> B : KEYX_KEY,       fp(A), fp(B), N_A, N_B, C, sig
             C   = RSA-OAEP_PK_B(K)
             sig = RSA-PSS_SK_A("KEYX" || fp(A) || fp(B) || N_A || N_B || C)
  B -> A : KEYX_CONFIRM,   AES-GCM_K("KEY-CONFIRM" || N_A || N_B,  AD = fp(A) || fp(B))

Phase 3: encrypted chat
  X -> Y : CHAT_ENC, seq, nonce, AES-GCM_K(text,  AD = "CHAT" || fp(X) || seq)
```

| Element | Security property | What it stops |
|---|---|---|
| Out-of-band fingerprint check | Binds the key to the person | Man-in-the-middle during key exchange |
| RSA-OAEP under `PK_B` | Confidentiality of `K` | Eavesdropping |
| RSA-PSS signature by `SK_A` | Authenticity and integrity | Impersonation, modification |
| `fp(A)`, `fp(B)` inside the signature | Explicit identities | Key being forwarded to a third party |
| `N_B` chosen by B | Freshness for B | Replay of an old `KEYX_KEY` |
| `N_A` echoed back | Freshness for A | Replay of old challenge or confirm |
| `KEYX_CONFIRM` | Key confirmation | Both sides silently ending up with different keys |
| AES-GCM tag | Message integrity | Tampered messages are dropped |
| Sequence numbers in AD | Ordering | Replayed messages are dropped |

Wire format: every frame is a 4-byte big-endian length followed by UTF-8 JSON. Binary fields are base64.

> Strictly speaking this is **key transport** (A picks `K`), not key agreement. It has no forward secrecy: anyone who later steals `SK_B` can decrypt a recorded `KEYX_KEY`. An ephemeral Diffie-Hellman exchange (ECDHE, as in TLS 1.3 or Signal) would fix that.

## 8. Project layout

```
src/securechat/
  crypto.py   RSA keygen/storage, fingerprint, OAEP, PSS, AES-GCM
  net.py      length-prefixed JSON framing over TCP
  peer.py     connection handling + the protocol state machine
  cli.py      console interface and commands
  gui.py      Tkinter GUI (step bar, chat pane, protocol log)
tests/
  test_crypto.py   unit tests for the crypto helpers
  test_chat.py     two peers over real localhost TCP: full flow, tampering, replay, forged signature
  test_cli.py      runs the console app as two real processes through the whole demo
  test_gui.py      drives two GUI windows through the whole demo (skipped without a display)
keys/              created at runtime, holds identity keys (git-ignored)
```

## 9. Tests

```bash
uv run pytest -v
```

The tests start two peers on localhost and cover: plaintext chat, key exchange and rejection, the full key transport, encrypted chat both ways, tampered and replayed messages being dropped, a forged key-exchange signature being rejected, and reconnecting. `test_cli.py` also runs the console app itself as two processes and goes through the full demo. `test_gui.py` does the same with two GUI windows; it needs a display (on a headless Linux box run `xvfb-run -a uv run pytest`).

## 10. Troubleshooting

- **`Could not connect: [Errno 111] Connection refused`**: the other client isn't running yet, or you used the wrong port. Start it, then run `/connect <ip> [port]`.
- **Connection times out between two machines**: firewall or a different network. Check that both are on the same LAN and that port 5000/TCP is open. Some campus or guest Wi-Fi blocks traffic between clients, so try a phone hotspot.
- **`Address already in use`**: another instance is using the port. Pass `--port 5001`.
- **Start fresh with new identity keys**: delete the `keys/` folder.

## 11. Credits

- [pyca/cryptography](https://cryptography.io) for RSA-OAEP, RSA-PSS, and AES-GCM
- [uv](https://docs.astral.sh/uv/) for Python packaging
- Written with help from Claude (Anthropic), an LLM coding assistant
