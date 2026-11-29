"""User Acceptance Test (UAT) for SecureVoiceAES - runs the full
Sender -> MITM -> Receiver chain on this machine and prints a PASS/FAIL report.
Covers the one-minute voice both directions, passive analysis and active attacks.

    python acceptance_test.py
"""
from __future__ import annotations

import itertools
import os
import sys
import threading
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
from securevoice_aes.audio import synth_voice            # noqa: E402
from securevoice_aes.mitm import MitmProxy               # noqa: E402
from securevoice_aes.peer import Peer                    # noqa: E402

_ports = itertools.count(13300)
PASS = "team-secret-pass"
LINES: list[str] = []


def out(t=""):
    print(t); LINES.append(t)


class Ev:
    def __init__(self):
        self.ev, self.cv = [], threading.Condition()

    def __call__(self, k, d):
        with self.cv:
            self.ev.append((k, d)); self.cv.notify_all()

    def of(self, k):
        return [d for kk, d in self.ev if kk == k]

    def wait(self, k, n=1, timeout=40):
        end = time.time() + timeout
        with self.cv:
            while len(self.of(k)) < n:
                if end - time.time() <= 0:
                    return self.of(k)
                self.cv.wait(end - time.time())
        return self.of(k)


def chain(mitm_pass=None, tx_pass=PASS, out_root="results/uat"):
    p1, p2 = next(_ports), next(_ports)
    erx, etx, emi = Ev(), Ev(), Ev()
    rx = Peer("server", PASS, "Receiver", out_dir=os.path.join(ROOT, out_root, "rx"), on_event=erx)
    rx.listen("127.0.0.1", p2); time.sleep(0.1)
    mi = MitmProxy("127.0.0.1", p1, "127.0.0.1", p2, on_event=emi,
                   out_dir=os.path.join(ROOT, out_root, "steal"), passphrase=mitm_pass)
    mi.start(); time.sleep(0.1)
    tx = Peer("client", tx_pass, "Sender", out_dir=os.path.join(ROOT, out_root, "tx"), on_event=etx)
    tx.connect("127.0.0.1", p1)
    return rx, tx, mi, erx, etx, emi


results = []


def check(name, ok, detail=""):
    results.append(ok)
    out(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f"  -- {detail}" if detail else ""))


def main():
    out("=" * 74)
    out(" SecureVoiceAES - USER ACCEPTANCE TEST  (Sender -> MITM -> Receiver)")
    out(" Single algorithm: AES-256-GCM   |   " + time.strftime("%Y-%m-%d %H:%M:%S"))
    out("=" * 74)

    out("\nUAT-1  One-minute encrypted voice, both directions")
    rx, tx, mi, erx, etx, emi = chain()
    etx.wait("connected"); erx.wait("connected")
    check("Secure AES-256-GCM session via the MITM relay",
          bool(etx.of("connected")) and bool(erx.of("connected")),
          etx.of("connected")[0]["cipher"] if etx.of("connected") else "")
    a = threading.Thread(target=tx.send_voice, args=(synth_voice(60),), kwargs={"name": "A_to_B_60s"})
    b = threading.Thread(target=rx.send_voice, args=(synth_voice(60, seed=2),), kwargs={"name": "B_to_A_60s"})
    a.start(); b.start(); a.join(); b.join()
    erx_end = erx.wait("voice_end", timeout=40); etx_end = etx.wait("voice_end", timeout=40)
    check("A->B: 60 s voice delivered, integrity OK",
          bool(erx_end) and erx_end[0]["hash_ok"] and abs(erx_end[0]["seconds"] - 60) < 0.1,
          f"{erx_end[0]['seconds']:.1f}s, {erx_end[0]['chunks']} pkts" if erx_end else "no message")
    check("B->A: 60 s voice delivered (full duplex)", bool(etx_end) and etx_end[0]["hash_ok"])
    check("MITM capture is random and unreadable",
          mi.analyze_direction("c2s")["entropy"] > 7.9 and rx.stats["rejected"] == 0,
          f"entropy {mi.analyze_direction('c2s')['entropy']:.4f}")
    tx.close(); rx.close(); mi.stop()

    out("\nUAT-2  Passive cryptanalysis (MITM)")
    rx, tx, mi, erx, etx, emi = chain()
    etx.wait("connected")
    tx.send_voice(synth_voice(8), name="p"); erx.wait("voice_end"); time.sleep(0.2)
    res = mi.attack_aes("c2s")
    check("AES-256 brute force is infeasible (ciphertext leaks nothing)",
          res["estimate"]["years"] > 1e50 and res["analysis"]["looks_random"],
          f"~{res['estimate']['years']:.1e} years")
    tx.close(); rx.close(); mi.stop()

    out("\nUAT-3  Active attacks (MITM) - all must be rejected")
    rx, tx, mi, erx, etx, emi = chain()
    etx.wait("connected")
    mi.arm_tamper("c2s", 3); tx.send_voice(synth_voice(5), name="t"); erx.wait("alert")
    check("Tampered packets rejected by the GCM tag",
          "AUTHENTICATION" in " ".join(d.get("text", "") for d in erx.of("alert")) and rx.stats["rejected"] > 0,
          f"{rx.stats['rejected']} rejected")
    before = rx.stats["rejected"]; mi.replay("c2s"); time.sleep(0.4)
    check("Replayed packet rejected (sequence already seen)", rx.stats["rejected"] > before)
    before = rx.stats["rejected"]; mi.inject_text("c2s"); time.sleep(0.4)
    check("Injected forged packet rejected (GCM tag mismatch)", rx.stats["rejected"] > before)
    tx.close(); rx.close(); mi.stop()

    out("\nUAT-4  Passphrase secrecy")
    rx, tx, mi, erx, etx, emi = chain(mitm_pass="wrong-guess")
    emi.wait("attack")
    check("Key-less MITM (wrong passphrase) is DEFEATED",
          any("DEFEATED" in d.get("text", "") for d in emi.of("attack")) and emi.of("stolen") == [])
    tx.close(); rx.close(); mi.stop()
    rx, tx, mi, erx, etx, emi = chain(mitm_pass=PASS)
    etx.wait("connected"); tx.send_text("secret code 7788")
    stolen = emi.wait("stolen", timeout=10)
    check("INSIDER with the passphrase can read (why it must stay secret)",
          any("secret code" in s.get("text", "") for s in stolen))
    tx.close(); rx.close(); mi.stop()

    out("\n" + "=" * 74)
    p = sum(results)
    out(f" RESULT: {p}/{len(results)} acceptance checks PASSED")
    out(" OVERALL: " + ("ACCEPTED - system meets the requirements" if p == len(results)
                        else "NOT fully accepted - see failures above"))
    out("=" * 74)
    rpath = os.path.join(ROOT, "results", "acceptance_report.txt")
    os.makedirs(os.path.dirname(rpath), exist_ok=True)
    with open(rpath, "w", encoding="utf-8") as f:
        f.write("\n".join(LINES) + "\n")
    out(f"\nReport saved to {rpath}")
    return 0 if p == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
