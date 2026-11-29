# Discussion Cheat-Sheet — SecureVoiceAES (AES-256-GCM only)

## A. Before (once, each laptop)
- `python -m venv .venv` then `.\.venv\Scripts\pip install -r requirements.txt`.
- All 3 laptops on the same Wi-Fi; `ipconfig` for each IPv4; allow Python through the firewall.
- **Agree on ONE passphrase** — type the same text on the Sender and the Receiver.

## B. Fast proof (any one laptop)
```
.\.venv\Scripts\python acceptance_test.py     ->  PASSED
.\.venv\Scripts\python -m pytest tests -q      ->  23 passed
```

## C. Live 3-laptop demo
| | Laptop B (Receiver) | Laptop C (MITM) | Laptop A (Sender) |
|---|---|---|---|
| run | `python receiver_app.py` | `python mitm_app.py` | `python sender_app.py` |
| set | Port 12357, passphrase | Receiver IP = **B's IP**, listen 12357 | Receiver IP = **C's IP**, Port 12357, same passphrase |
| go | **Start listening** | **Start intercepting** (empty passphrase) | **Connect** |

Both peers show **SECURE**.

## D. What to click
1. **Call:** Sender → Record (~1 min) → Stop → Encrypt & Send → double-click in Receiver to play. Repeat Receiver → Sender (full duplex).
2. **Passive:** MITM → *Analyze ciphertext* (entropy ≈ 8) → *Attack AES-256* (≈ 10⁶³ years → infeasible). "The one algorithm hides everything and can't be brute-forced."
3. **Active:** click **TAMPER**/**DROP**/**REPLAY**/**INJECT**, then immediately send a message. Receiver log shows `AUTHENTICATION CHECK FAILED`, `SEQUENCE GAP`, or `REPLAY CHECK FAILED`.
4. **Passphrase secrecy:** type the passphrase into the MITM *INSIDER* box, restart it → it reads the call. Empty/wrong passphrase → it can't. "Security rests on keeping the passphrase secret."

## E. One-line answers
- **Which algorithm?** Only **AES-256-GCM** — encryption + 128-bit authentication tag + replay protection (sequence = nonce).
- **Key exchange?** Shared **passphrase** → PBKDF2 (200k iters); per-direction keys separated with AES-ECB. No RSA, no DES, no separate HMAC.
- **Why GCM?** it is an *authenticated* mode, so one AES operation gives confidentiality AND integrity.
- **Transport?** TCP 12357, full duplex (receive thread + locked sender).
