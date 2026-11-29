"""One-click LOCAL demo for the AES-256-GCM project.

    python run_local_demo.py            # normal secure demo (MITM is relay-only)
    python run_local_demo.py insider    # INSIDER demo: MITM knows the passphrase,
                                        # so you can try CUT + voice impersonation

Wiring:  Sender --TCP :12358--> MITM --TCP :12357--> Receiver   (passphrase: demo-pass-123)

Normal mode: the MITM only relays; every attack is rejected by AES-GCM.
Insider mode: the MITM is given the passphrase, so after the sender sends a voice
message you can press 'CUT & IMPERSONATE' and the receiver accepts a message spoken
in the sender's own captured voice.
"""
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
RECEIVER_PORT = "12357"
MITM_PORT = "12358"
PASS = "demo-pass-123"
INSIDER = len(sys.argv) > 1 and sys.argv[1].lower() == "insider"


def launch(script, env_extra):
    env = dict(os.environ)
    env.pop("SV_AUTO", None)
    env.pop("SV_MITM_PASS", None)
    env.update(env_extra)
    return subprocess.Popen([PY, os.path.join(ROOT, script)], cwd=ROOT, env=env)


def main():
    mitm_extra = {"SV_MITM_PASS": PASS} if INSIDER else {}
    print(("INSIDER" if INSIDER else "NORMAL") + " demo starting (passphrase '%s') ..." % PASS)

    procs = []
    procs.append(launch("receiver_app.py", {"SV_PORT": RECEIVER_PORT, "SV_PASS": PASS,
                                            "SV_NAME": "Receiver", "SV_AUTO": "1"}))
    time.sleep(1.5)
    procs.append(launch("mitm_app.py", {"SV_LISTEN": MITM_PORT, "SV_TARGET": "127.0.0.1",
                                        "SV_TPORT": RECEIVER_PORT, "SV_AUTO": "1", **mitm_extra}))
    time.sleep(1.5)
    procs.append(launch("sender_app.py", {"SV_HOST": "127.0.0.1", "SV_PORT": MITM_PORT,
                                         "SV_PASS": PASS, "SV_NAME": "Sender", "SV_AUTO": "1"}))

    print("\nThree windows open and auto-connect (look for SECURE).")
    print("  Sender : Record / Load WAV -> Encrypt & Send. Double-click it in the Receiver to play.")
    print("  MITM   : Analyze ciphertext / Attack AES-256 / TAMPER / DROP / REPLAY / INJECT.")
    if INSIDER:
        print("  MITM   : press 'CUT & IMPERSONATE' after a voice message -> the Receiver ACCEPTS a")
        print("           message in the sender's own voice (the MITM has the passphrase).")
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
