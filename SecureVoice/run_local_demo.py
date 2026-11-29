"""One-click LOCAL demo: Receiver + MITM + Sender on this one laptop.

    python run_local_demo.py            # normal secure demo (fingerprints pinned)
    python run_local_demo.py insider    # INSIDER demo: key substitution succeeds,
                                        # so you can try CUT + voice impersonation

Wiring:  Sender --TCP :12348--> MITM --TCP :12347--> Receiver

Normal mode: fingerprints are pinned, so every MITM attack is rejected/detected.
Insider mode: NO pinning + the MITM runs key substitution, so after the sender
sends one voice message you can press 'CUT & IMPERSONATE' in the MITM window and
the receiver will accept a message spoken in the sender's own captured voice.
"""
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
RECEIVER_PORT = "12347"
MITM_PORT = "12348"
INSIDER = len(sys.argv) > 1 and sys.argv[1].lower() == "insider"


def launch(script, env_extra):
    env = dict(os.environ)
    env.pop("SV_AUTO", None)
    env.pop("SV_PIN", None)
    env.pop("SV_KEYSUB", None)
    env.update(env_extra)
    return subprocess.Popen([PY, os.path.join(ROOT, script)], cwd=ROOT, env=env)


def main():
    sys.path.insert(0, ROOT)
    from securevoice.crypto_layers import Identity
    keys = os.path.join(ROOT, "keys")
    rx_fp = Identity.load_or_create(os.path.join(keys, "receiver_rsa.pem")).fingerprint
    tx_fp = Identity.load_or_create(os.path.join(keys, "sender_rsa.pem")).fingerprint
    Identity.load_or_create(os.path.join(keys, "mitm_rsa.pem"))

    pin_rx = {} if INSIDER else {"SV_PIN": tx_fp}
    pin_tx = {} if INSIDER else {"SV_PIN": rx_fp}
    mitm_extra = {"SV_KEYSUB": "1"} if INSIDER else {}
    print(("INSIDER" if INSIDER else "NORMAL") + " demo starting ...")

    procs = []
    procs.append(launch("receiver_app.py", {"SV_PORT": RECEIVER_PORT, "SV_NAME": "Receiver",
                                            "SV_AUTO": "1", **pin_rx}))
    time.sleep(1.5)
    procs.append(launch("mitm_app.py", {"SV_LISTEN": MITM_PORT, "SV_TARGET": "127.0.0.1",
                                        "SV_TPORT": RECEIVER_PORT, "SV_AUTO": "1", **mitm_extra}))
    time.sleep(1.5)
    procs.append(launch("sender_app.py", {"SV_HOST": "127.0.0.1", "SV_PORT": MITM_PORT,
                                         "SV_NAME": "Sender", "SV_AUTO": "1", **pin_tx}))

    print("\nThree windows open and auto-connect (look for SECURE).")
    print("  Sender : Record / Load WAV -> Encrypt & Send. Double-click it in the Receiver to play.")
    print("  MITM   : Analyze ciphertext / Attack Affine layer / TAMPER / DROP / REPLAY / INJECT.")
    if INSIDER:
        print("  MITM   : the sender's voice is captured; then press 'CUT & IMPERSONATE' and watch the")
        print("           Receiver ACCEPT a message in the sender's own voice. (no pinning = insider wins)")
    else:
        print("  (normal mode: all attacks are rejected. Run with 'insider' to see impersonation succeed.)")
    print("\nClose any window to end.")
    try:
        while any(p.poll() is None for p in procs):
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    for p in procs:
        if p.poll() is None:
            p.terminate()


if __name__ == "__main__":
    main()
