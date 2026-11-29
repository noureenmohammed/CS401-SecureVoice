"""MITM tests: SENDER -> MITM -> RECEIVER on localhost (MT-01 .. MT-07)."""
import itertools
import threading
import time

import pytest

from securevoice_aes.audio import synth_voice
from securevoice_aes.mitm import MitmProxy
from securevoice_aes.peer import Peer

_ports = itertools.count(12900)
PASS = "team-pass-999"


class Events:
    def __init__(self):
        self.ev, self.cv = [], threading.Condition()

    def __call__(self, k, d):
        with self.cv:
            self.ev.append((k, d))
            self.cv.notify_all()

    def of(self, k):
        return [d for kk, d in self.ev if kk == k]

    def texts(self, k):
        return " || ".join(d.get("text", "") for d in self.of(k))

    def wait(self, k, n=1, timeout=20):
        end = time.time() + timeout
        with self.cv:
            while len(self.of(k)) < n:
                if end - time.time() <= 0:
                    raise AssertionError(f"timeout for {n}x {k}; last={self.ev[-6:]}")
                self.cv.wait(end - time.time())
        return self.of(k)


def chain(tmp_path, mitm_pass=None):
    p1, p2 = next(_ports), next(_ports)
    erx, etx, emi = Events(), Events(), Events()
    rx = Peer("server", PASS, "Receiver", out_dir=str(tmp_path / "rx"), on_event=erx)
    rx.listen("127.0.0.1", p2)
    time.sleep(0.05)
    mi = MitmProxy("127.0.0.1", p1, "127.0.0.1", p2, on_event=emi,
                   out_dir=str(tmp_path / "steal"), passphrase=mitm_pass)
    mi.start()
    time.sleep(0.05)
    tx = Peer("client", PASS, "Sender", out_dir=str(tmp_path / "tx"), on_event=etx)
    tx.connect("127.0.0.1", p1)
    return rx, tx, mi, erx, etx, emi


def test_MT01_relay_is_transparent(tmp_path):
    rx, tx, mi, erx, etx, emi = chain(tmp_path)
    etx.wait("connected")
    tx.send_voice(synth_voice(8), name="through")
    assert erx.wait("voice_end")[0]["hash_ok"]
    assert mi.stats["c2s"]["frames"] > 0
    tx.close(); rx.close(); mi.stop()


def test_MT02_passive_capture_is_random_and_unbreakable(tmp_path):
    rx, tx, mi, erx, etx, emi = chain(tmp_path)
    etx.wait("connected")
    tx.send_voice(synth_voice(8), name="v")
    erx.wait("voice_end")
    time.sleep(0.2)
    res = mi.attack_aes("c2s")
    assert res["analysis"]["entropy"] > 7.9 and res["analysis"]["looks_random"]
    assert res["estimate"]["years"] > 1e50                 # AES-256 brute force infeasible
    tx.close(); rx.close(); mi.stop()


def test_MT03_active_tamper_rejected_by_gcm(tmp_path):
    rx, tx, mi, erx, etx, emi = chain(tmp_path)
    etx.wait("connected")
    mi.arm_tamper("c2s", 3)
    tx.send_voice(synth_voice(5), name="t")
    erx.wait("alert")
    assert "AUTHENTICATION" in erx.texts("alert") and rx.stats["rejected"] > 0
    tx.close(); rx.close(); mi.stop()


def test_MT04_active_drop_causes_gap(tmp_path):
    rx, tx, mi, erx, etx, emi = chain(tmp_path)
    etx.wait("connected")
    mi.arm_drop("c2s", 2)
    tx.send_voice(synth_voice(6), name="d")
    erx.wait("voice_end", timeout=15)
    assert mi.stats["c2s"]["dropped"] == 2 and rx.stats["missing"] >= 2
    tx.close(); rx.close(); mi.stop()


def test_MT05_active_replay_rejected(tmp_path):
    rx, tx, mi, erx, etx, emi = chain(tmp_path)
    etx.wait("connected")
    tx.send_voice(synth_voice(4), name="r")
    erx.wait("voice_end")
    before = rx.stats["rejected"]
    assert mi.replay("c2s")
    time.sleep(0.4)
    assert rx.stats["rejected"] > before
    tx.close(); rx.close(); mi.stop()


def test_MT06_insider_with_passphrase_reads_everything(tmp_path):
    rx, tx, mi, erx, etx, emi = chain(tmp_path, mitm_pass=PASS)
    etx.wait("connected"); erx.wait("connected")
    tx.send_text("launch code is 42")
    stolen = emi.wait("stolen", timeout=10)
    assert any("launch code" in s["text"] for s in stolen)
    assert erx.wait("text")[0]["text"] == "launch code is 42"
    tx.close(); rx.close(); mi.stop()


def test_MT07_insider_with_wrong_passphrase_is_defeated(tmp_path):
    rx, tx, mi, erx, etx, emi = chain(tmp_path, mitm_pass="guessed-wrong")
    # MITM fails its handshake; the sender also fails (its peer used a different key)
    emi.wait("attack")
    assert any("DEFEATED" in d.get("text", "") for d in emi.of("attack"))
    assert emi.of("stolen") == []
    tx.close(); rx.close(); mi.stop()


def test_MT08_cut_and_impersonate_with_senders_own_voice(tmp_path):
    rx, tx, mi, erx, etx, emi = chain(tmp_path, mitm_pass=PASS)      # insider knows the passphrase
    etx.wait("connected"); erx.wait("connected")
    tx.send_voice(synth_voice(6, seed=11), name="real")             # sender's real voice captured
    erx.wait("voice_end")
    assert mi.can_impersonate()
    n = len(erx.of("voice_end"))
    assert mi.impersonate_sender()                                  # cut + speak as the sender
    imp = erx.wait("voice_end", n=n + 1, timeout=10)[-1]
    assert imp["hash_ok"] and rx.stats["rejected"] == 0            # receiver accepts the spoofed voice
    before = len(erx.of("voice_end"))
    tx.send_voice(synth_voice(3, seed=12), name="after_cut")
    time.sleep(1.5)
    assert len(erx.of("voice_end")) == before                     # real sender is now cut off
    tx.close(); rx.close(); mi.stop()
