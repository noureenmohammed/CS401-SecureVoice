# SecureVoice — CS401 Course Project (Fall 2026)

Full-duplex encrypted voice messages between two laptops, using **three cryptography
algorithms in sequential layers**:

```
voice (16 kHz PCM) → L1 Affine (mod 256) → L2 DES-CBC → L3 AES-256-CBC → HMAC-SHA256 + seq → TCP :12347
```

Key exchange is RSA-2048 (OAEP), the handshake is signed with RSA-PSS, and per-direction keys
come from HKDF-SHA256.

## Folder layout

| Path | What it is |
|---|---|
| `sender_app.py` | **Laptop A**: the Sender GUI (TCP client) |
| `receiver_app.py` | **Laptop B**: the Receiver GUI (TCP server, binds `0.0.0.0:12347`) |
| `mitm_app.py` | **Laptop C**: the MITM GUI (relay + passive/active attacks) |
| `securevoice/mitm.py`, `cryptanalysis.py` | MITM proxy and the attack/cryptanalysis tools |
| `securevoice/crypto_layers.py` | Affine, DES and AES layers, HMAC, HKDF, RSA |
| `securevoice/protocol.py` | Framing, signed handshake, voice-message format |
| `securevoice/peer.py` | Full-duplex network peer (receive thread + locked send) |
| `securevoice/gui_peer.py` | Tkinter GUI shared by the Sender and the Receiver |
| `tests/` | Unit tests (`test_unit.py`) and integration tests (`test_integration.py`) |
| `experiments/run_experiments.py` | Regenerates every chart and `results/metrics.json` |
| `docs/report/main.tex` | IEEE conference paper (upload `docs/SecureVoice_IEEE_report_overleaf.zip` to Overleaf) |
| `docs/SecureVoice_presentation.pptx` | 10-slide presentation (rebuild with `docs/build_slides.py`) |
| `keys/` | Each laptop's RSA identity key, created on first run. **Do not share the private key.** |
| `received/` | Decrypted voice messages saved as WAV files |

## 1. Install (on every laptop)

```powershell
cd SecureVoice
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
```

## 2. Network setup

1. Connect all laptops to the **same Wi-Fi or switch**.
2. On each laptop, find its IP address:
   ```powershell
   ipconfig
   ```
   Use the IPv4 address shown, e.g. `10.10.165.238`.
3. On the first run, Windows Firewall asks whether to allow Python. Choose **Allow** on *Private networks*.
   Otherwise, open TCP port 12347:
   ```powershell
   New-NetFirewallRule -DisplayName "SecureVoice 12347" -Direction Inbound -Protocol TCP -LocalPort 12347 -Action Allow
   ```
   (This command needs an administrator PowerShell.)

## 3. Run it

**Laptop B, the Receiver**
```powershell
.\.venv\Scripts\python receiver_app.py
```
1. Click **Copy** next to *My fingerprint* and send it to the Sender person (WhatsApp, or read it aloud).
2. *(Recommended)* Paste the Sender's fingerprint into *Peer fingerprint*.
3. Click **Start listening**.

**Laptop A, the Sender**
```powershell
.\.venv\Scripts\python sender_app.py
```
1. Type the Receiver's IP in *Receiver IP*. Keep the port at `12347`.
2. Paste the Receiver's fingerprint into *Peer fingerprint*. If the key that arrives doesn't match,
   the connection is refused, which protects against RSA key substitution.
3. Leave all 3 layers and HMAC ticked, then click **Connect**. Both windows should show **SECURE ✓**.

**Send a voice message (both directions)**
- Click **● Record**, speak for about 1 minute, then click **■ Stop**. Recording stops on its own at 60 s.
  You can also use **Load WAV...** instead.
- Click **🔒 Encrypt & Send**. The other side shows the message in *Received*; double-click it to play.
- Do the same from the Receiver back to the Sender, which shows the full-duplex direction.

## 4. User acceptance test with 3 laptops (Source, MITM, Destination)

| Laptop | Role | Runs |
|---|---|---|
| A | Source | `sender_app.py` |
| B | Destination | `receiver_app.py` |
| C | MITM | `mitm_app.py` |

**Wiring:** the Sender must aim at the **MITM laptop's IP**, and the MITM forwards to the **Receiver's IP**.

1. **Laptop B (Receiver):** run `receiver_app.py`, click **Start listening**.
2. **Laptop C (MITM):** run `mitm_app.py`. Set *Receiver IP* to Laptop B's IP, keep listen port `12347`,
   then click **Start intercepting**.
3. **Laptop A (Sender):** run `sender_app.py`. Set *Receiver IP* to **Laptop C's IP** (the MITM), then **Connect**.

**Passive hacking (2 marks):** send a voice message, then on the MITM click
*Analyze ciphertext* and *Attack Affine layer*.
- With all 3 layers ticked on the Sender, the attack **fails** (entropy ≈ 8).
- Untick DES and AES on the Sender (Affine only) and resend: the MITM **recovers the key** and
  reconstructs the voice into `mitm_captures/`.

**Active hacking (4 marks):** use the MITM buttons **TAMPER / DROP / REPLAY / INJECT** while a message
is sent. Watch the Receiver's security log: tampered, replayed and injected packets are **rejected**
(HMAC / sequence number), and dropped packets show up as a sequence gap.

**Key substitution:** tick *RSA key substitution* on the MITM. If both sides pinned fingerprints the
handshake is refused (detected); if nobody pinned, the MITM reads all plaintext — which is why you
should always pin the peer fingerprint.

**Cut the connection + impersonate the sender's voice (active attack):** with *RSA key substitution*
ON (so the MITM holds the key) and after the sender has sent at least one voice message (so its voice
is captured), press **CUT the Sender** to stop the real sender reaching the receiver, then
**CUT & IMPERSONATE** — the MITM sends the receiver a voice message *in the sender's own captured voice*,
which the receiver accepts as genuine. This is the "cut + AI/voice-clone impersonation" scenario; it
only works because the victims did not pin keys.

### Network-level interception (ARP spoofing) — real 3-laptop LAN only
To make the MITM intercept **transparently** (instead of pointing the Sender at it), run on Laptop C,
as Administrator, with [Npcap](https://npcap.com) installed and `pip install scapy`:
```powershell
.\.venv\Scripts\python arp_spoof.py --sender <A-IP> --receiver <B-IP> --sniff
```
This poisons the ARP tables so all traffic between A and B passes through C (the "breaks into the
network" step), and `--sniff` prints the intercepted packets (passive proof). It restores the ARP
tables on Ctrl+C. **Authorized lab use only.** Then run `mitm_app.py` for the passive/active attacks.

> The three-node run was also verified on one machine over localhost; see
> `results/figures/gui_mitm.png`. Record your own screenshots for the report's UAT section.

## 5. Tests

```powershell
.\.venv\Scripts\python -m pytest tests -v --junitxml=results/test_results.xml
```
There are 37 test cases: 20 unit (14 case studies), 9 integration (7 scenarios over real TCP),
and 8 MITM (`tests/test_mitm.py`, the full Sender→MITM→Receiver chain).

For a plain-language **User Acceptance Test** report (the full 3-node chain, 1-minute voice both
directions, passive + active attacks, PASS/FAIL), run:
```powershell
.\.venv\Scripts\python acceptance_test.py
```
It prints 11/11 checks and saves `results/acceptance_report.txt`. See also `docs/DEMO_CHEATSHEET.md`
for the live discussion steps and `docs/references.md` for the related articles.

## 6. Regenerate charts, screenshots and slides

```powershell
.\.venv\Scripts\python experiments\run_experiments.py
```
```powershell
.\.venv\Scripts\python experiments\capture_gui.py
```
```powershell
.\.venv\Scripts\python docs\build_slides.py
```
