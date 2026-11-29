"""INTEGRATION TESTS - Sender and Receiver over real TCP sockets (IT-01 .. IT-06)."""
import itertools
import threading
import time

import pytest

from securevoice_aes.audio import synth_voice
from securevoice_aes.peer import Peer

_ports = itertools.count(12820)
PASS = "shared-secret-xyz"


class Events:
    def __init__(self):
        self.ev, self.cv = [], threading.Condition()

    def __call__(self, k, d):
        with self.cv:
            self.ev.append((k, d))
            self.cv.notify_all()

    def of(self, k):
        return [d for kk, d in self.ev if kk == k]

    def wait(self, k, n=1, timeout=20):
        end = time.time() + timeout
        with self.cv:
            while len(self.of(k)) < n:
                if end - time.time() <= 0:
                    raise AssertionError(f"timeout for {n}x {k}; last={self.ev[-5:]}")
                self.cv.wait(end - time.time())
        return self.of(k)


def pair(tmp_path, tx_pass=PASS):
    port = next(_ports)
    erx, etx = Events(), Events()
    rx = Peer("server", PASS, "Receiver", out_dir=str(tmp_path / "rx"), on_event=erx)
    tx = Peer("client", tx_pass, "Sender", out_dir=str(tmp_path / "tx"), on_event=etx)
    rx.listen("127.0.0.1", port)
    time.sleep(0.05)
    tx.connect("127.0.0.1", port)
    return rx, tx, erx, etx


def test_IT01_handshake_with_correct_passphrase(tmp_path):
    rx, tx, erx, etx = pair(tmp_path)
    assert etx.wait("connected")[0]["cipher"] == "AES-256-GCM"
    assert erx.wait("connected")
    tx.close(); rx.close()


def test_IT02_one_minute_voice_end_to_end(tmp_path):
    rx, tx, erx, etx = pair(tmp_path)
    etx.wait("connected")
    pcm = synth_voice(60)
    tx.send_voice(pcm, name="minute")
    end = erx.wait("voice_end", timeout=40)[0]
    assert end["hash_ok"] and end["missing"] == 0 and end["seconds"] == pytest.approx(60.0)
    with open(end["path"], "rb") as f:
        assert pcm in f.read()
    tx.close(); rx.close()


def test_IT03_full_duplex_both_directions(tmp_path):
    rx, tx, erx, etx = pair(tmp_path)
    etx.wait("connected"); erx.wait("connected")
    a = threading.Thread(target=tx.send_voice, args=(synth_voice(30, seed=1),), kwargs={"name": "A2B"})
    b = threading.Thread(target=rx.send_voice, args=(synth_voice(30, seed=2),), kwargs={"name": "B2A"})
    a.start(); b.start(); a.join(); b.join()
    assert erx.wait("voice_end", timeout=30)[0]["hash_ok"]
    assert etx.wait("voice_end", timeout=30)[0]["hash_ok"]
    tx.close(); rx.close()


def test_IT04_text_both_directions(tmp_path):
    rx, tx, erx, etx = pair(tmp_path)
    etx.wait("connected"); erx.wait("connected")
    tx.send_text("hello B"); rx.send_text("hello A")
    assert erx.wait("text")[0]["text"] == "hello B"
    assert etx.wait("text")[0]["text"] == "hello A"
    tx.close(); rx.close()


def test_IT05_wrong_passphrase_aborts(tmp_path):
    rx, tx, erx, etx = pair(tmp_path, tx_pass="the-wrong-password")
    alert = etx.wait("alert")[0]["text"]
    assert "PASSPHRASE" in alert.upper()
    assert not etx.of("connected")
    tx.close(); rx.close()


def test_IT06_several_messages_no_rejections(tmp_path):
    rx, tx, erx, etx = pair(tmp_path)
    etx.wait("connected")
    for i in range(5):
        tx.send_voice(synth_voice(4, seed=i), name=f"m{i}")
    ends = erx.wait("voice_end", n=5, timeout=30)
    assert all(e["hash_ok"] for e in ends) and rx.stats["rejected"] == 0
    tx.close(); rx.close()
