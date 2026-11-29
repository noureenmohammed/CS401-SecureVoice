# SecureVoiceAES — CS401 Course Project (Fall 2026)

Full-duplex encrypted voice messages between two laptops, protected by a **single
algorithm: AES-256-GCM**.

```
voice (16 kHz PCM) → AES-256-GCM(seq, chunk) = seq || ciphertext || 128-bit tag → TCP :12357
```

AES-256-GCM gives, from one primitive: **confidentiality** (AES-256), **integrity +
authenticity** (the 128-bit GCM tag — no separate HMAC), and **replay protection** (the
packet sequence number is the GCM nonce). The session key comes from a **shared passphrase**
(PBKDF2) — no DES, no RSA.

## Folder layout
| Path | What it is |
|---|---|
| `sender_app.py` | **Laptop A**: Sender GUI (TCP client) |
| `receiver_app.py` | **Laptop B**: Receiver GUI (TCP server, binds `0.0.0.0:12357`) |
| `mitm_app.py` | **Laptop C**: MITM GUI (relay + passive/active attacks) |
| `run_local_demo.py` | opens all three on one laptop, auto-connected |
| `acceptance_test.py` | User Acceptance Test → `results/acceptance_report.txt` |
| `securevoice_aes/crypto.py` | AES-256-GCM, passphrase key derivation |
| `securevoice_aes/protocol.py` | framing, passphrase handshake, voice messages |
| `securevoice_aes/peer.py` | full-duplex TCP peer |
| `securevoice_aes/mitm.py`, `cryptanalysis.py` | attacker + analysis tools |
| `tests/` | 23 tests (unit, integration, MITM) |
| `docs/report/main.tex` | IEEE report (upload `docs/SecureVoiceAES_IEEE_report_overleaf.zip` to Overleaf) |
| `docs/SecureVoiceAES_presentation.pptx` | 10-slide deck |

## 1. Install (each laptop)
```powershell
cd SecureVoiceAES
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
```

## 2. Network setup
- All laptops on the same Wi-Fi. Find each IP with `ipconfig` (IPv4).
- Allow Python through the firewall (Private network), or open TCP 12357:
  ```powershell
  New-NetFirewallRule -DisplayName "SecureVoiceAES 12357" -Direction Inbound -Protocol TCP -LocalPort 12357 -Action Allow
  ```
- **Agree on one passphrase** and type the *same* text on the Sender and Receiver.

## 3. Run it
**Laptop B (Receiver):** `python receiver_app.py` → type the passphrase → **Start listening**.
**Laptop A (Sender):** `python sender_app.py` → Receiver IP = Laptop B's IP, type the same passphrase → **Connect**.
Both show **SECURE ✓**. Then **● Record** (~1 min) → **Stop** → **🔒 Encrypt & Send**; double-click the
message in the Receiver to play. Do it the other way too (full duplex).

## 4. User Acceptance Test with 3 laptops (Source, MITM, Destination)
| Laptop | Role | Runs |
|---|---|---|
| A | Source | `sender_app.py` (Receiver IP = **MITM's IP**) |
| B | Destination | `receiver_app.py` |
| C | MITM | `mitm_app.py` (Receiver IP = **B's IP**) |

**Passive (2 marks):** on the MITM click *Analyze ciphertext* (entropy ≈ 8) and
*Attack AES-256* (brute force ≈ 10⁶³ years → infeasible). The attacker reads nothing.

**Active (4 marks):** click **TAMPER / DROP / REPLAY / INJECT** then send a message. The Receiver
log shows `AUTHENTICATION CHECK FAILED` (tamper/inject), `REPLAY CHECK FAILED`, or a `SEQUENCE GAP`.

**Insider test:** type the passphrase in the MITM's *INSIDER* box and restart it — it can then read the
call. With a wrong/empty passphrase it cannot. This shows the passphrase must stay secret.

**Cut the connection + impersonate the sender's voice (active attack):** in *INSIDER* mode (MITM knows
the passphrase) and after the sender has sent one voice message, press **CUT the Sender** then
**CUT & IMPERSONATE** — the MITM sends the receiver a message *in the sender's own captured voice*,
which the receiver accepts as genuine. This is the "cut + voice-clone impersonation" scenario; it only
works because the attacker has the passphrase (an insider).

### Network-level interception (ARP spoofing) — real 3-laptop LAN only
To make the MITM intercept **transparently**, run on Laptop C as Administrator, with
[Npcap](https://npcap.com) installed and `pip install scapy`:
```powershell
.\.venv\Scripts\python arp_spoof.py --sender <A-IP> --receiver <B-IP> --sniff
```
This poisons the ARP tables so all A↔B traffic passes through C (the "breaks into the network" step);
`--sniff` prints the intercepted packets. It restores ARP on Ctrl+C. **Authorized lab use only.**

> Quick proof on one machine:
> ```powershell
> .\.venv\Scripts\python acceptance_test.py      # 11/11 PASSED
> .\.venv\Scripts\python -m pytest tests -q        # 23 passed
> .\.venv\Scripts\python run_local_demo.py         # opens all 3 windows
> ```

## 5. Rebuild figures / slides
```powershell
.\.venv\Scripts\python experiments\run_experiments.py
.\.venv\Scripts\python docs\build_slides.py
```

> Delete the `received/` and `mitm_captures/` folders before copying the project; they are just output.
