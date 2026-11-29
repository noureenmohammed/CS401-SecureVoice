"""User Acceptance Test (UAT) - runs the full Sender -> MITM -> Receiver chain on
this machine (the real 3-laptop layout, over localhost) and prints a PASS/FAIL
report. It covers the one-minute voice message in both directions, passive
cryptanalysis and the active attacks, and saves the report to
results/acceptance_report.txt as evidence for the documentation.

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
from securevoice.audio import synth_voice                      # noqa: E402
from securevoice.crypto_layers import Identity, LayerConfig    # noqa: E402
from securevoice.mitm import MitmProxy                         # noqa: E402
from securevoice.peer import Peer                              # noqa: E402

_ports = itertools.count(13100)
LINES: list[str] = []


def out(text=""):
    print(text)
    LINES.append(text)


class Ev:
    def __init__(self):
        self.ev, self.cv = [], threading.Condition()

    def __call__(self, k, d):
        with self.cv:
            self.ev.append((k, d))
            self.cv.notify_all()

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


def chain(layers, key_sub=False, pin=True, out_root="results/uat"):
    rx_id, tx_id = Identity.generate(), Identity.generate()
    p1, p2 = next(_ports), next(_ports)
    erx, etx, emi = Ev(), Ev(), Ev()
    rx = Peer("server", rx_id, "Receiver", pin=(tx_id.fingerprint if pin else None),
              out_dir=os.path.join(ROOT, out_root, "rx"), on_event=erx)
    rx.listen("127.0.0.1", p2)
    time.sleep(0.1)
    mi = MitmProxy("127.0.0.1", p1, "127.0.0.1", p2, on_event=emi,
                   out_dir=os.path.join(ROOT, out_root, "steal"), key_substitution=key_sub)
    mi.start()
    time.sleep(0.1)
    tx = Peer("client", tx_id, "Sender", layers=layers, pin=(rx_id.fingerprint if pin else None),
              out_dir=os.path.join(ROOT, out_root, "tx"), on_event=etx)
    tx.connect("127.0.0.1", p1)
    return rx, tx, mi, erx, etx, emi


results = []


def check(name, ok, detail=""):
    results.append(ok)
    out(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f"  -- {detail}" if detail else ""))


def main():
    out("=" * 74)
    out(" SecureVoice - USER ACCEPTANCE TEST  (Sender -> MITM -> Receiver)")
    out(" " + time.strftime("%Y-%m-%d %H:%M:%S"))
    out("=" * 74)

    # ---- UAT-1: one-minute voice, both directions, through the MITM ----
    out("\nUAT-1  One-minute encrypted voice in both directions (3 layers)")
    rx, tx, mi, erx, etx, emi = chain(LayerConfig())
    etx.wait("connected"); erx.wait("connected")
    check("Secure session established via MITM relay",
          bool(etx.of("connected")) and bool(erx.of("connected")),
          etx.of("connected")[0]["layers"] if etx.of("connected") else "")
    a = threading.Thread(target=tx.send_voice, args=(synth_voice(60),), kwargs={"name": "A_to_B_60s"})
    b = threading.Thread(target=rx.send_voice, args=(synth_voice(60, seed=2),), kwargs={"name": "B_to_A_60s"})
    a.start(); b.start(); a.join(); b.join()
    e_rx = erx.wait("voice_end", timeout=40)
    e_tx = etx.wait("voice_end", timeout=40)
    check("A->B: 60 s voice delivered, integrity OK",
          bool(e_rx) and e_rx[0]["hash_ok"] and abs(e_rx[0]["seconds"] - 60) < 0.1,
          f"{e_rx[0]['seconds']:.1f}s, {e_rx[0]['chunks']} pkts" if e_rx else "no message")
    check("B->A: 60 s voice delivered, integrity OK (full duplex)",
          bool(e_tx) and e_tx[0]["hash_ok"], f"{e_tx[0]['seconds']:.1f}s" if e_tx else "no message")
    check("MITM captured the ciphertext but it is random (unreadable)",
          mi.analyze_direction("c2s")["entropy"] > 7.9 and rx.stats["rejected"] == 0,
          f"entropy {mi.analyze_direction('c2s')['entropy']:.4f} bits/byte")
    tx.close(); rx.close(); mi.stop()

    # ---- UAT-2: passive attack fails on 3 layers, succeeds on Affine-only ----
    out("\nUAT-2  Passive cryptanalysis (MITM)")
    rx, tx, mi, erx, etx, emi = chain(LayerConfig())
    etx.wait("connected")
    tx.send_voice(synth_voice(8), name="p3")
    erx.wait("voice_end")
    time.sleep(0.2)
    r3 = mi.attack_affine("c2s")
    check("Affine attack FAILS against Affine+DES+AES (confidentiality holds)",
          all(not r.success for r in r3))
    tx.close(); rx.close(); mi.stop()

    rx, tx, mi, erx, etx, emi = chain(LayerConfig(affine=True, des=False, aes=False, hmac=True))
    etx.wait("connected")
    tx.send_voice(synth_voice(6, seed=7), name="p1")
    erx.wait("voice_end")
    time.sleep(0.2)
    r1 = mi.attack_affine("c2s")
    check("Affine-only is broken: key recovered by brute/statistical/known-plaintext",
          any(r.success for r in r1), next((r.summary().split('|')[0].strip() for r in r1 if r.success), ""))
    tx.send_voice(synth_voice(4, seed=8), name="p1b")
    check("Recovered key lets the MITM reconstruct the live voice",
          bool(emi.wait("stolen", timeout=10)))
    tx.close(); rx.close(); mi.stop()

    # ---- UAT-3: active attacks are all detected ----
    out("\nUAT-3  Active attacks (MITM) - all must be rejected")
    rx, tx, mi, erx, etx, emi = chain(LayerConfig())
    etx.wait("connected")
    mi.arm_tamper("c2s", 3)
    tx.send_voice(synth_voice(5), name="tamper")
    erx.wait("alert")
    check("Tampered packets rejected by HMAC",
          "INTEGRITY" in " ".join(d.get("text", "") for d in erx.of("alert")) and rx.stats["rejected"] > 0,
          f"{rx.stats['rejected']} rejected")
    before = rx.stats["rejected"]
    mi.replay("c2s")
    time.sleep(0.4)
    check("Replayed packet rejected (sequence number already seen)", rx.stats["rejected"] > before)
    before = rx.stats["rejected"]
    mi.inject_text("c2s")
    time.sleep(0.4)
    check("Injected forged packet rejected (HMAC mismatch)", rx.stats["rejected"] > before)
    rx2, tx2, mi2, erx2, etx2, emi2 = chain(LayerConfig(), key_sub=True, pin=True)
    etx2.wait("alert")
    check("RSA key substitution DETECTED when fingerprints are pinned",
          "HANDSHAKE FAILED" in " ".join(d.get("text", "") for d in etx2.of("alert")))
    tx.close(); rx.close(); mi.stop(); tx2.close(); rx2.close(); mi2.stop()

    out("\n" + "=" * 74)
    passed = sum(results)
    out(f" RESULT: {passed}/{len(results)} acceptance checks PASSED")
    out(" OVERALL: " + ("ACCEPTED - system meets the requirements" if passed == len(results)
                        else "NOT fully accepted - see failures above"))
    out("=" * 74)

    rpath = os.path.join(ROOT, "results", "acceptance_report.txt")
    os.makedirs(os.path.dirname(rpath), exist_ok=True)
    with open(rpath, "w", encoding="utf-8") as f:
        f.write("\n".join(LINES) + "\n")
    out(f"\nReport saved to {rpath}")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
