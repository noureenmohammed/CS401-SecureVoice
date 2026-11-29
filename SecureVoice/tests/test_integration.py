"""INTEGRATION TESTS - Sender and Receiver peers over real TCP sockets (IT-01 .. IT-07)."""
import itertools
import threading
import time

import pytest

from securevoice.audio import synth_voice
from securevoice.crypto_layers import Identity, LayerConfig
from securevoice.peer import Peer

_ports = itertools.count(12420)


class Events:
    def __init__(self):
        self.events, self.cv = [], threading.Condition()

    def __call__(self, kind, data):
        with self.cv:
            self.events.append((kind, data))
            self.cv.notify_all()

    def of(self, kind):
        return [d for k, d in self.events if k == kind]

    def wait(self, kind, n=1, timeout=20):
        end = time.time() + timeout
        with self.cv:
            while len(self.of(kind)) < n:
                left = end - time.time()
                if left <= 0:
                    raise AssertionError(f"timeout waiting for {n}x {kind}; last: {self.events[-5:]}")
                self.cv.wait(left)
        return self.of(kind)


@pytest.fixture(scope="module")
def ids():
    return Identity.generate(), Identity.generate()     # (receiver, sender)


def pair(ids, tmp_path, layers=None, tx_pin=None):
    rx_id, tx_id = ids
    port = next(_ports)
    erx, etx = Events(), Events()
    rx = Peer("server", rx_id, "Receiver", pin=tx_id.fingerprint,
              out_dir=str(tmp_path / "rx"), on_event=erx)
    tx = Peer("client", tx_id, "Sender", layers=layers or LayerConfig(),
              pin=tx_pin or rx_id.fingerprint, out_dir=str(tmp_path / "tx"), on_event=etx)
    rx.listen("127.0.0.1", port)
    time.sleep(0.05)
    tx.connect("127.0.0.1", port)
    return rx, tx, erx, etx


def test_IT01_handshake_with_pinned_fingerprints(ids, tmp_path):
    rx, tx, erx, etx = pair(ids, tmp_path)
    c_tx, c_rx = etx.wait("connected")[0], erx.wait("connected")[0]
    assert c_tx["peer_fp"] == ids[0].fingerprint and c_rx["peer_fp"] == ids[1].fingerprint
    assert c_rx["layers"] == "Affine -> DES -> AES-256 + HMAC-SHA256"
    tx.close(); rx.close()


def test_IT02_one_minute_voice_message_end_to_end(ids, tmp_path):
    rx, tx, erx, etx = pair(ids, tmp_path)
    etx.wait("connected")
    pcm = synth_voice(60)
    tx.send_voice(pcm, name="minute")
    end = erx.wait("voice_end", timeout=30)[0]
    assert end["hash_ok"] and end["missing"] == 0 and end["seconds"] == pytest.approx(60.0)
    with open(end["path"], "rb") as f:
        assert pcm in f.read()                                # decrypted WAV == original audio
    tx.close(); rx.close()


def test_IT03_full_duplex_simultaneous_both_directions(ids, tmp_path):
    rx, tx, erx, etx = pair(ids, tmp_path)
    etx.wait("connected"); erx.wait("connected")
    a = threading.Thread(target=tx.send_voice, args=(synth_voice(30, seed=1),), kwargs={"name": "A2B"})
    b = threading.Thread(target=rx.send_voice, args=(synth_voice(30, seed=2),), kwargs={"name": "B2A"})
    a.start(); b.start(); a.join(); b.join()
    assert erx.wait("voice_end", timeout=30)[0]["hash_ok"]
    assert etx.wait("voice_end", timeout=30)[0]["hash_ok"]
    tx.close(); rx.close()


def test_IT04_text_messages_both_directions(ids, tmp_path):
    rx, tx, erx, etx = pair(ids, tmp_path)
    etx.wait("connected"); erx.wait("connected")
    tx.send_text("hello from A")
    rx.send_text("hello from B")
    assert erx.wait("text")[0]["text"] == "hello from A"
    assert etx.wait("text")[0]["text"] == "hello from B"
    tx.close(); rx.close()


def test_IT05_wrong_pinned_fingerprint_aborts_handshake(ids, tmp_path):
    rx, tx, erx, etx = pair(ids, tmp_path, tx_pin="0000:0000:0000:0000:0000:0000:0000:0000")
    alert = etx.wait("alert")[0]["text"]
    assert "HANDSHAKE FAILED" in alert and "fingerprint" in alert
    assert not etx.of("connected")
    tx.close(); rx.close()


@pytest.mark.parametrize("cfg", [LayerConfig(True, False, False, True),
                                 LayerConfig(True, True, False, True),
                                 LayerConfig(False, False, True, True)])
def test_IT06_layer_configuration_is_negotiated(ids, tmp_path, cfg):
    rx, tx, erx, etx = pair(ids, tmp_path, layers=cfg)
    assert erx.wait("connected")[0]["layers"] == cfg.describe()
    tx.send_voice(synth_voice(3), name="cfg")
    assert erx.wait("voice_end")[0]["hash_ok"]
    tx.close(); rx.close()


def test_IT07_several_messages_in_sequence_no_rejections(ids, tmp_path):
    rx, tx, erx, etx = pair(ids, tmp_path)
    etx.wait("connected")
    for i in range(5):
        tx.send_voice(synth_voice(4, seed=i), name=f"m{i}")
    ends = erx.wait("voice_end", n=5, timeout=30)
    assert all(e["hash_ok"] for e in ends) and rx.stats["rejected"] == 0
    tx.close(); rx.close()
