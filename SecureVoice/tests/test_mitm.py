"""MITM integration tests: SENDER -> MITM -> RECEIVER on localhost (MT-01 .. MT-07)."""
import itertools
import threading
import time

import pytest

from securevoice.audio import synth_voice
from securevoice.crypto_layers import Identity, LayerConfig
from securevoice.mitm import MitmProxy
from securevoice.peer import Peer

_ports = itertools.count(12600)


class Events:
    def __init__(self):
        self.ev, self.cv = [], threading.Condition()

    def __call__(self, kind, data):
        with self.cv:
            self.ev.append((kind, data))
            self.cv.notify_all()

    def of(self, kind):
        return [d for k, d in self.ev if k == kind]

    def texts(self, kind):
        return " || ".join(d.get("text", "") for d in self.of(kind))

    def wait(self, kind, n=1, timeout=20):
        end = time.time() + timeout
        with self.cv:
            while len(self.of(kind)) < n:
                left = end - time.time()
                if left <= 0:
                    raise AssertionError(f"timeout for {n}x {kind}; last={self.ev[-6:]}")
                self.cv.wait(left)
        return self.of(kind)


@pytest.fixture(scope="module")
def ids():
    return Identity.generate(), Identity.generate()     # (receiver, sender)


def chain(ids, tmp_path, layers=None, key_sub=False, pin=True):
    rx_id, tx_id = ids
    pin_port, tgt_port = next(_ports), next(_ports)
    erx, etx, emi = Events(), Events(), Events()
    rx = Peer("server", rx_id, "Receiver", pin=(tx_id.fingerprint if pin else None),
              out_dir=str(tmp_path / "rx"), on_event=erx)
    rx.listen("127.0.0.1", tgt_port)
    time.sleep(0.05)
    mitm = MitmProxy("127.0.0.1", pin_port, "127.0.0.1", tgt_port, on_event=emi,
                     out_dir=str(tmp_path / "steal"), key_substitution=key_sub)
    mitm.start()
    time.sleep(0.05)
    tx = Peer("client", tx_id, "Sender", layers=layers or LayerConfig(),
              pin=(rx_id.fingerprint if pin else None), out_dir=str(tmp_path / "tx"), on_event=etx)
    tx.connect("127.0.0.1", pin_port)                   # sender aims at the MITM, not the receiver
    return rx, tx, mitm, erx, etx, emi


def teardown(rx, tx, mitm):
    tx.close(); rx.close(); mitm.stop()


# -- PASSIVE ---------------------------------------------------------------
def test_MT01_relay_is_transparent_when_fingerprints_pinned(ids, tmp_path):
    rx, tx, mitm, erx, etx, emi = chain(ids, tmp_path)
    etx.wait("connected"); erx.wait("connected")
    tx.send_voice(synth_voice(8), name="through_mitm")
    assert erx.wait("voice_end")[0]["hash_ok"]          # delivered intact: MITM only relays
    assert mitm.stats["c2s"]["frames"] > 0              # ...but it did capture the ciphertext
    teardown(rx, tx, mitm)


def test_MT02_passive_captured_ciphertext_looks_random_with_all_layers(ids, tmp_path):
    rx, tx, mitm, erx, etx, emi = chain(ids, tmp_path)
    etx.wait("connected")
    tx.send_voice(synth_voice(8), name="v")
    erx.wait("voice_end")
    time.sleep(0.2)
    an = mitm.analyze_direction("c2s")
    assert an["entropy"] > 7.9 and an["looks_random"]
    res = mitm.attack_affine("c2s")                     # 3 layers on -> Affine attack must FAIL
    assert all(not r.success for r in res)
    teardown(rx, tx, mitm)


def test_MT03_passive_breaks_affine_only_and_steals_voice(ids, tmp_path):
    rx, tx, mitm, erx, etx, emi = chain(ids, tmp_path, layers=LayerConfig(affine=True, des=False,
                                                                          aes=False, hmac=True))
    etx.wait("connected")
    tx.send_voice(synth_voice(6, seed=7), name="weak")
    erx.wait("voice_end")
    time.sleep(0.2)
    res = mitm.attack_affine("c2s")
    assert any(r.success for r in res)                  # brute force / statistical recovers the key
    assert "c2s" in mitm.cracked
    tx.send_voice(synth_voice(4, seed=8), name="weak2")  # live packets now decoded by the MITM
    stolen = emi.wait("stolen", timeout=10)
    assert any("voice" in s["text"] for s in stolen)
    teardown(rx, tx, mitm)


# -- ACTIVE ----------------------------------------------------------------
def test_MT04_active_tamper_is_rejected_by_hmac(ids, tmp_path):
    rx, tx, mitm, erx, etx, emi = chain(ids, tmp_path)
    etx.wait("connected")
    mitm.arm_tamper("c2s", 3)
    tx.send_voice(synth_voice(5), name="t")
    erx.wait("alert")
    assert "INTEGRITY" in erx.texts("alert") and rx.stats["rejected"] > 0
    assert mitm.stats["c2s"]["tampered"] >= 1
    teardown(rx, tx, mitm)


def test_MT05_active_drop_causes_sequence_gap(ids, tmp_path):
    rx, tx, mitm, erx, etx, emi = chain(ids, tmp_path)
    etx.wait("connected")
    mitm.arm_drop("c2s", 2)
    tx.send_voice(synth_voice(6), name="d")
    erx.wait("voice_end", timeout=15)
    assert mitm.stats["c2s"]["dropped"] == 2 and rx.stats["missing"] >= 2
    teardown(rx, tx, mitm)


def test_MT06_active_replay_is_rejected(ids, tmp_path):
    rx, tx, mitm, erx, etx, emi = chain(ids, tmp_path)
    etx.wait("connected")
    tx.send_voice(synth_voice(4), name="r")
    erx.wait("voice_end")
    before = rx.stats["rejected"]
    assert mitm.replay("c2s")
    time.sleep(0.4)
    assert rx.stats["rejected"] > before                # replayed seq already seen -> rejected
    teardown(rx, tx, mitm)


# -- RSA KEY SUBSTITUTION --------------------------------------------------
def test_MT07a_key_substitution_defeated_by_pinning(ids, tmp_path):
    rx, tx, mitm, erx, etx, emi = chain(ids, tmp_path, key_sub=True, pin=True)
    etx.wait("alert")
    assert "HANDSHAKE FAILED" in etx.texts("alert")     # sender detects the wrong key
    assert emi.of("stolen") == []
    teardown(rx, tx, mitm)


def test_MT07b_key_substitution_succeeds_without_pinning(ids, tmp_path):
    rx, tx, mitm, erx, etx, emi = chain(ids, tmp_path, key_sub=True, pin=False)
    etx.wait("connected"); erx.wait("connected")
    tx.send_text("secret meeting at 5pm")
    stolen = emi.wait("stolen", timeout=10)
    assert any("secret meeting" in s["text"] for s in stolen)   # MITM read the plaintext
    assert erx.wait("text")[0]["text"] == "secret meeting at 5pm"  # still delivered, undetected
    teardown(rx, tx, mitm)


def test_MT08_cut_and_impersonate_with_senders_own_voice(ids, tmp_path):
    rx, tx, mitm, erx, etx, emi = chain(ids, tmp_path, key_sub=True, pin=False)
    etx.wait("connected"); erx.wait("connected")
    tx.send_voice(synth_voice(6, seed=11), name="real")        # sender's real voice is captured
    erx.wait("voice_end")
    assert mitm.can_impersonate()
    n = len(erx.of("voice_end"))
    assert mitm.impersonate_sender()                            # cut + speak as the sender
    imp = erx.wait("voice_end", n=n + 1, timeout=10)[-1]
    assert imp["hash_ok"] and rx.stats["rejected"] == 0        # receiver accepts the spoofed voice
    before = len(erx.of("voice_end"))
    tx.send_voice(synth_voice(3, seed=12), name="after_cut")
    time.sleep(1.5)
    assert len(erx.of("voice_end")) == before                 # real sender is now cut off
    teardown(rx, tx, mitm)
