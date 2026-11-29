# Discussion Cheat-Sheet (follow top to bottom)

## A. Before the discussion (once)
- On each of the 3 laptops: `python -m venv .venv` then `.\.venv\Scripts\pip install -r requirements.txt`.
- **Delete the `keys\` folder** on each laptop so every machine makes its own RSA key.
- All 3 laptops on the same Wi-Fi. Get each IP with `ipconfig` (IPv4). Allow Python through the firewall (Private network).

## B. Fast proof everything works (any one laptop)
```
.\.venv\Scripts\python acceptance_test.py      ->  11/11 PASSED
.\.venv\Scripts\python -m pytest tests -q       ->  37 passed
```

## C. Live 3-laptop demo
| Step | Laptop B (Receiver) | Laptop C (MITM) | Laptop A (Sender) |
|---|---|---|---|
| run | `python receiver_app.py` | `python mitm_app.py` | `python sender_app.py` |
| set | Port 12347 | Receiver IP = **B's IP**, listen 12347 | Receiver IP = **C's IP (the MITM)**, Port 12347 |
| pin | paste A's fingerprint | — | paste B's fingerprint |
| go | **Start listening** | **Start intercepting** | **Connect** |

All three show **SECURE**.

## D. What to click, in order
1. **Normal call:** Sender → **Record** (~1 min) → **Stop** → **Encrypt & Send**. On Receiver, double-click the message to play. Repeat from Receiver → Sender (shows full duplex).
2. **Passive attack fails (3 layers):** MITM → **Analyze ciphertext** (entropy ≈ 8) → **Attack Affine layer** (FAILS). Say: "the 3 layers hide everything."
3. **Passive attack succeeds (1 layer):** on Sender, untick **DES** and **AES** → send again → MITM **Attack Affine layer** = key RECOVERED, voice rebuilt in `mitm_captures\`. Say: "one classical cipher alone is broken in seconds."
4. **Active attacks:** re-tick all layers on Sender. For each: click the MITM button **then immediately send a message**:
   - **TAMPER** → Receiver log shows `INTEGRITY CHECK FAILED`.
   - **DROP** → Receiver shows a `SEQUENCE GAP`.
   - **REPLAY** / **INJECT** → Receiver shows `REPLAY` / `INTEGRITY` rejected.
5. **Key substitution:** tick **RSA key substitution** on MITM. With fingerprints pinned, the Sender shows `HANDSHAKE FAILED` (detected). Say: "always pin the peer fingerprint."

## E. One-line answers if asked
- **Which algorithms?** Affine (mod 256) → DES-CBC (56-bit) → AES-256-CBC, in sequence; RSA-2048 (OAEP) for key exchange, RSA-PSS signatures, HMAC-SHA256 + sequence numbers, HKDF-SHA256 for keys.
- **Why 3 layers?** defence in depth + it shows the course material (traditional vs modern); security rests on AES-256.
- **Transport?** TCP port 12347, full duplex (a receive thread + locked sender).
