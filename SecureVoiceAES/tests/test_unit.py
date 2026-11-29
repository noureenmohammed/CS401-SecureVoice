"""UNIT TESTS - the AES-256-GCM building blocks in isolation (UT-01 .. UT-10)."""
import os

import numpy as np
import pytest

from securevoice_aes.audio import synth_voice
from securevoice_aes.crypto import (AuthError, GcmCipher, KEY_LEN, ReplayError, SecureChannel,
                                    direction_key, master_key)
from securevoice_aes.gui_peer import to_mono16k
from securevoice_aes.protocol import TEXT, VoiceAssembler, inner_text, parse_inner


def entropy(b: bytes) -> float:
    p = np.bincount(np.frombuffer(b, np.uint8), minlength=256) / len(b)
    p = p[p > 0]
    return float(-(p * np.log2(p)).sum())


def test_UT01_gcm_roundtrip():
    c = GcmCipher(os.urandom(KEY_LEN))
    msg = b"voice payload" * 500
    assert c.open(7, c.seal(7, msg)) == msg


def test_UT02_gcm_detects_tampering():
    c = GcmCipher(os.urandom(KEY_LEN))
    body = bytearray(c.seal(1, b"secret audio"))
    body[3] ^= 0x01                                         # flip one bit of ciphertext
    with pytest.raises(AuthError):
        c.open(1, bytes(body))


def test_UT03_gcm_detects_wrong_nonce_or_seq():
    c = GcmCipher(os.urandom(KEY_LEN))
    sealed = c.seal(5, b"hello")
    with pytest.raises(AuthError):
        c.open(6, sealed)                                  # seq/nonce mismatch -> tag fails


def test_UT04_wrong_key_cannot_decrypt():
    msg = b"top secret"
    sealed = GcmCipher(os.urandom(KEY_LEN)).seal(1, msg)
    with pytest.raises(AuthError):
        GcmCipher(os.urandom(KEY_LEN)).open(1, sealed)


def test_UT05_only_aes256_keys_allowed():
    for bad in (16, 24, 31, 33):
        with pytest.raises(ValueError):
            GcmCipher(os.urandom(bad))
    GcmCipher(os.urandom(32))                              # 256-bit key OK


def test_UT06_passphrase_derivation_is_deterministic_and_salted():
    nc, ns = os.urandom(16), os.urandom(16)
    assert master_key("pw", nc, ns) == master_key("pw", nc, ns)
    assert master_key("pw", nc, ns) != master_key("pw2", nc, ns)
    assert master_key("pw", nc, ns) != master_key("pw", os.urandom(16), ns)


def test_UT07_direction_keys_are_independent():
    m = master_key("pw", os.urandom(16), os.urandom(16))
    kc, ks = direction_key(m, "c2s"), direction_key(m, "s2c")
    assert len(kc) == KEY_LEN and kc != ks


def test_UT08_ciphertext_entropy_is_near_8():
    pcm = synth_voice(5)
    c = GcmCipher(os.urandom(KEY_LEN))
    body = c.seal(1, pcm)
    assert entropy(pcm) < 7.5 and entropy(body) > 7.99


def test_UT09_channel_roundtrip_and_replay_protection():
    m = master_key("pw", os.urandom(16), os.urandom(16))
    tx, rx = SecureChannel(m, True), SecureChannel(m, False)
    pkt = tx.seal(b"once")
    assert rx.open(pkt) == b"once"
    with pytest.raises(ReplayError):
        rx.open(pkt)                                       # same packet again -> replay


def test_UT10_wav_conversion_and_inner_parsing():
    stereo44 = np.zeros((44100, 2), np.int16)
    stereo44[:, 0] = 1000
    out = to_mono16k(stereo44.tobytes(), 44100, 2, 2)
    assert len(out) == 16000 * 2 and abs(int(np.frombuffer(out, np.int16).mean()) - 500) <= 1
    assert parse_inner(inner_text("hi")) == (TEXT, "hi")
