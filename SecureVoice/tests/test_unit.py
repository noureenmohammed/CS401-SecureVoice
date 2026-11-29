"""UNIT TESTS - each cryptographic building block in isolation (case studies UT-01 .. UT-14)."""
import hashlib
import os

import numpy as np
import pytest

from securevoice.audio import synth_voice
from securevoice.crypto_layers import (AESLayer, AffineCipher, CipherSuite, DecryptionError, DESLayer,
                                       Identity, IntegrityError, LayerConfig, ReplayError,
                                       SecureChannel, derive_keys, fingerprint, rsa_encrypt,
                                       rsa_verify)
from securevoice.gui_peer import to_mono16k
from securevoice.protocol import TEXT, VoiceAssembler, inner_text, parse_inner

ALL_BYTES = bytes(range(256))


@pytest.fixture(scope="module")
def ids():
    return Identity.generate(), Identity.generate()


def entropy(b: bytes) -> float:
    p = np.bincount(np.frombuffer(b, np.uint8), minlength=256) / len(b)
    p = p[p > 0]
    return float(-(p * np.log2(p)).sum())


# ---- Layer 1: Affine ----------------------------------------------------
def test_UT01_affine_roundtrip_all_byte_values():
    c = AffineCipher(7, 13)
    assert c.decrypt(c.encrypt(ALL_BYTES)) == ALL_BYTES
    assert c.encrypt(bytes([0, 1])) == bytes([13, 20])          # E(x) = 7x + 13 mod 256


def test_UT02_affine_is_a_permutation_and_rejects_even_a():
    assert sorted(AffineCipher(201, 99).encrypt(ALL_BYTES)) == list(ALL_BYTES)
    with pytest.raises(ValueError):
        AffineCipher(4, 1)                                       # gcd(4,256) != 1 -> not invertible


# ---- Layer 2: DES ---------------------------------------------------------
def test_UT03_des_roundtrip_and_random_iv():
    d = DESLayer(os.urandom(8))
    msg = b"voice" * 1000
    c1, c2 = d.encrypt(msg), d.encrypt(msg)
    assert c1 != c2                                              # fresh IV each time
    assert d.decrypt(c1) == msg and len(c1) % 8 == 0


def test_UT04_des_wrong_key_does_not_recover_plaintext():
    ct = DESLayer(b"K" * 8).encrypt(b"secret audio")
    try:
        out = DESLayer(b"X" * 8).decrypt(ct)
    except DecryptionError:
        return
    assert out != b"secret audio"


# ---- Layer 3: AES ---------------------------------------------------------
@pytest.mark.parametrize("klen", [16, 24, 32])
def test_UT05_aes_roundtrip_all_key_sizes(klen):
    a = AESLayer(os.urandom(klen))
    msg = os.urandom(5000)
    assert a.decrypt(a.encrypt(msg)) == msg


def test_UT06_aes_rejects_malformed_length():
    with pytest.raises(DecryptionError):
        AESLayer(os.urandom(32)).decrypt(b"short")


# ---- Combined pipeline -----------------------------------------------------
@pytest.mark.parametrize("cfg", [
    LayerConfig(True, True, True, True), LayerConfig(True, False, False, True),
    LayerConfig(False, True, False, True), LayerConfig(False, False, True, False),
    LayerConfig(True, True, False, False)])
def test_UT07_three_layer_pipeline_roundtrip(cfg):
    s = CipherSuite(derive_keys(os.urandom(32), "c2s"), cfg)
    pcm = synth_voice(2)
    assert s.open(s.seal(1, pcm)) == (1, pcm)


def test_UT08_layers_raise_ciphertext_entropy():
    pcm = synth_voice(5)
    body = CipherSuite(derive_keys(os.urandom(32), "c2s"), LayerConfig()).encrypt_body(pcm)
    assert entropy(pcm) < 7.5 and entropy(body) > 7.99


def test_UT09_hmac_detects_modified_packet():
    tx = SecureChannel(b"m" * 32, LayerConfig(), True)
    rx = SecureChannel(b"m" * 32, LayerConfig(), False)
    pkt = bytearray(tx.seal(b"hello"))
    pkt[20] ^= 0x01                                              # single-bit transmission error
    with pytest.raises(IntegrityError):
        rx.open(bytes(pkt))


def test_UT10_sequence_numbers_reject_duplicates():
    tx = SecureChannel(b"m" * 32, LayerConfig(), True)
    rx = SecureChannel(b"m" * 32, LayerConfig(), False)
    pkt = tx.seal(b"once")
    assert rx.open(pkt) == b"once"
    with pytest.raises(ReplayError):
        rx.open(pkt)


def test_UT11_direction_keys_are_independent():
    m = os.urandom(32)
    k1, k2 = derive_keys(m, "c2s"), derive_keys(m, "s2c")
    assert k1.aes_key != k2.aes_key and k1.des_key != k2.des_key and k1.mac_key != k2.mac_key
    assert k1.affine_a % 2 == 1 and k2.affine_a % 2 == 1


# ---- RSA ----------------------------------------------------------------------
def test_UT12_rsa_oaep_key_transport_and_pss_signature(ids):
    a, b = ids
    secret = os.urandom(32)
    assert a.decrypt(rsa_encrypt(a.public_pem, secret)) == secret
    sig = b.sign(b"transcript")
    assert rsa_verify(b.public_pem, b"transcript", sig)
    assert not rsa_verify(b.public_pem, b"transcripT", sig)
    assert not rsa_verify(a.public_pem, b"transcript", sig)
    assert len(fingerprint(a.public_pem).replace(":", "")) == 32


# ---- protocol / audio helpers -------------------------------------------------
def test_UT13_voice_assembler_reorders_and_checks_hash(tmp_path):
    va = VoiceAssembler(str(tmp_path))
    pcm = synth_voice(1)
    parts = [pcm[i:i + 4096] for i in range(0, len(pcm), 4096)]
    va.start({"id": 1, "rate": 16000, "channels": 1, "width": 2, "name": "t"})
    for i in reversed(range(len(parts))):
        va.chunk(1, i, parts[i])
    info = va.end(1, hashlib.sha256(pcm).digest())
    assert info["hash_ok"] and info["missing"] == 0 and abs(info["seconds"] - 1.0) < 1e-6
    assert parse_inner(inner_text("hi")) == (TEXT, "hi")


def test_UT14_wav_conversion_to_16k_mono():
    stereo44 = np.zeros((44100, 2), np.int16)
    stereo44[:, 0] = 1000
    out = to_mono16k(stereo44.tobytes(), 44100, 2, 2)
    assert len(out) == 16000 * 2
    assert abs(int(np.frombuffer(out, np.int16).mean()) - 500) <= 1
