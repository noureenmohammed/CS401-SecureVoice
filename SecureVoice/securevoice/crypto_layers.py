"""Cryptographic core of SecureVoice.

Data path for every packet (sender side), applied in SEQUENTIAL LAYERS:

    plaintext --L1 Affine(Z_256)--> --L2 DES-CBC--> --L3 AES-256-CBC--> body
    tag = HMAC-SHA256(mac_key, "SV1" || seq || body)        (integrity + anti-replay)

Receiver applies the inverse in reverse order: verify HMAC, AES^-1, DES^-1, Affine^-1.

Key management:
    * every node owns a long-term RSA-2048 identity key pair
    * the client generates a random 32-byte master secret and sends it under
      RSA-OAEP(SHA-256) to the server; the handshake transcript is signed with
      RSA-PSS by both sides
    * per-direction layer keys are derived from the master secret with HKDF-SHA256
"""
from __future__ import annotations

import hashlib
import hmac as _hmac
import os
import struct
from dataclasses import dataclass, asdict

from Crypto.Cipher import AES, DES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import HKDF
from Crypto.PublicKey import RSA
from Crypto.Signature import pss
from Crypto.Util.Padding import pad, unpad


class IntegrityError(Exception):
    """HMAC verification failed: the packet was modified or forged."""


class ReplayError(Exception):
    """Sequence number not fresh: the packet is a replay or out of order."""


class DecryptionError(Exception):
    """A cipher layer failed to decrypt (bad padding / wrong key / tampering)."""


# --------------------------------------------------------------------------
# Layer 1 - Affine cipher over Z_256 (traditional cipher, Chapter 03)
#   E(x) = (a*x + b) mod 256      D(y) = a^-1 * (y - b) mod 256
#   a must be invertible mod 256  <=>  a is odd   -> 128 * 256 = 32 768 keys
# --------------------------------------------------------------------------
class AffineCipher:
    MOD = 256

    def __init__(self, a: int, b: int):
        a %= self.MOD
        b %= self.MOD
        if a % 2 == 0:
            raise ValueError(f"a={a} is not invertible mod 256 (must be odd)")
        self.a, self.b = a, b
        self.a_inv = pow(a, -1, self.MOD)
        self._enc = bytes((a * x + b) % self.MOD for x in range(self.MOD))
        self._dec = bytes((self.a_inv * (y - b)) % self.MOD for y in range(self.MOD))

    def encrypt(self, data: bytes) -> bytes:
        return data.translate(self._enc)

    def decrypt(self, data: bytes) -> bytes:
        return data.translate(self._dec)


# --------------------------------------------------------------------------
# Layer 2 - DES in CBC mode (Chapter 05).  Output = IV(8) || ciphertext
# --------------------------------------------------------------------------
class DESLayer:
    def __init__(self, key: bytes):
        if len(key) != 8:
            raise ValueError("DES key must be 8 bytes")
        self.key = key

    def encrypt(self, data: bytes) -> bytes:
        iv = os.urandom(8)
        return iv + DES.new(self.key, DES.MODE_CBC, iv).encrypt(pad(data, 8))

    def decrypt(self, data: bytes) -> bytes:
        if len(data) < 16 or len(data) % 8:
            raise DecryptionError("DES layer: malformed ciphertext length")
        iv, ct = data[:8], data[8:]
        try:
            return unpad(DES.new(self.key, DES.MODE_CBC, iv).decrypt(ct), 8)
        except ValueError as exc:
            raise DecryptionError(f"DES layer: {exc}") from exc


# --------------------------------------------------------------------------
# Layer 3 - AES-256 in CBC mode (Chapter 06).  Output = IV(16) || ciphertext
# --------------------------------------------------------------------------
class AESLayer:
    def __init__(self, key: bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError("AES key must be 16/24/32 bytes")
        self.key = key

    def encrypt(self, data: bytes) -> bytes:
        iv = os.urandom(16)
        return iv + AES.new(self.key, AES.MODE_CBC, iv).encrypt(pad(data, 16))

    def decrypt(self, data: bytes) -> bytes:
        if len(data) < 32 or len(data) % 16:
            raise DecryptionError("AES layer: malformed ciphertext length")
        iv, ct = data[:16], data[16:]
        try:
            return unpad(AES.new(self.key, AES.MODE_CBC, iv).decrypt(ct), 16)
        except ValueError as exc:
            raise DecryptionError(f"AES layer: {exc}") from exc


# --------------------------------------------------------------------------
# Layer configuration (lets the demo switch layers off to show cryptanalysis)
# --------------------------------------------------------------------------
@dataclass
class LayerConfig:
    affine: bool = True
    des: bool = True
    aes: bool = True
    hmac: bool = True

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "LayerConfig":
        return cls(**{k: bool(d.get(k, False)) for k in ("affine", "des", "aes", "hmac")})

    def describe(self) -> str:
        names = [n for n, on in (("Affine", self.affine), ("DES", self.des), ("AES-256", self.aes)) if on]
        s = " -> ".join(names) if names else "NO ENCRYPTION"
        return s + (" + HMAC-SHA256" if self.hmac else " (no integrity)")


@dataclass
class DirectionKeys:
    affine_a: int
    affine_b: int
    des_key: bytes
    aes_key: bytes
    mac_key: bytes


def derive_keys(master: bytes, direction: str) -> DirectionKeys:
    """HKDF-SHA256 expansion of the master secret into the per-layer keys."""
    material = HKDF(master, 2 + 8 + 32 + 32, salt=b"SecureVoice-v1",
                    hashmod=SHA256, context=direction.encode())
    a = material[0] | 1            # force odd -> invertible mod 256
    if a == 1:
        a = 3                      # avoid the (almost) identity multiplier
    return DirectionKeys(a, material[1], material[2:10], material[10:42], material[42:74])


class CipherSuite:
    """One direction of traffic: applies the enabled layers in sequence."""

    SEQ = struct.Struct(">Q")
    TAG_LEN = 32

    def __init__(self, keys: DirectionKeys, layers: LayerConfig):
        self.keys = keys
        self.layers = layers
        self.affine = AffineCipher(keys.affine_a, keys.affine_b)
        self.des = DESLayer(keys.des_key)
        self.aes = AESLayer(keys.aes_key)

    # ---- layered body ---------------------------------------------------
    def encrypt_body(self, plaintext: bytes) -> bytes:
        data = plaintext
        if self.layers.affine:
            data = self.affine.encrypt(data)
        if self.layers.des:
            data = self.des.encrypt(data)
        if self.layers.aes:
            data = self.aes.encrypt(data)
        return data

    def decrypt_body(self, body: bytes) -> bytes:
        data = body
        if self.layers.aes:
            data = self.aes.decrypt(data)
        if self.layers.des:
            data = self.des.decrypt(data)
        if self.layers.affine:
            data = self.affine.decrypt(data)
        return data

    # ---- packet = seq || body || tag -----------------------------------
    def _tag(self, seq_bytes: bytes, body: bytes) -> bytes:
        return _hmac.new(self.keys.mac_key, b"SV1" + seq_bytes + body, hashlib.sha256).digest()

    def seal(self, seq: int, plaintext: bytes) -> bytes:
        seq_bytes = self.SEQ.pack(seq)
        body = self.encrypt_body(plaintext)
        tag = self._tag(seq_bytes, body) if self.layers.hmac else b""
        return seq_bytes + body + tag

    def open(self, packet: bytes) -> tuple[int, bytes]:
        if len(packet) < 8:
            raise DecryptionError("packet too short")
        seq_bytes = packet[:8]
        if self.layers.hmac:
            if len(packet) < 8 + self.TAG_LEN:
                raise IntegrityError("packet too short for HMAC tag")
            body, tag = packet[8:-self.TAG_LEN], packet[-self.TAG_LEN:]
            if not _hmac.compare_digest(tag, self._tag(seq_bytes, body)):
                raise IntegrityError("HMAC mismatch - packet modified or forged")
        else:
            body = packet[8:]
        return self.SEQ.unpack(seq_bytes)[0], self.decrypt_body(body)


class SecureChannel:
    """Bidirectional session: separate keys + sequence counters per direction."""

    def __init__(self, master: bytes, layers: LayerConfig, is_client: bool):
        c2s = CipherSuite(derive_keys(master, "c2s"), layers)
        s2c = CipherSuite(derive_keys(master, "s2c"), layers)
        self.tx, self.rx = (c2s, s2c) if is_client else (s2c, c2s)
        self.layers = layers
        self.tx_seq = 0
        self.rx_last = 0
        self.last_gap = 0

    def seal(self, plaintext: bytes) -> bytes:
        self.tx_seq += 1
        return self.tx.seal(self.tx_seq, plaintext)

    def open(self, packet: bytes) -> bytes:
        seq, plaintext = self.rx.open(packet)
        if seq <= self.rx_last:
            raise ReplayError(f"sequence {seq} already seen (last={self.rx_last})")
        self.last_gap = seq - self.rx_last - 1     # >0 means packets were dropped
        self.rx_last = seq
        return plaintext


# --------------------------------------------------------------------------
# RSA identity, key transport and signatures
# --------------------------------------------------------------------------
def fingerprint(public_pem: bytes | str) -> str:
    if isinstance(public_pem, str):
        public_pem = public_pem.encode()
    der = RSA.import_key(public_pem).export_key("DER")
    h = hashlib.sha256(der).hexdigest().upper()[:32]
    return ":".join(h[i:i + 4] for i in range(0, 32, 4))


class Identity:
    """Long-term RSA-2048 key pair of a node."""

    def __init__(self, key: RSA.RsaKey):
        self.key = key
        self.public_pem = key.publickey().export_key().decode()
        self.fingerprint = fingerprint(self.public_pem)

    @classmethod
    def generate(cls, bits: int = 2048) -> "Identity":
        return cls(RSA.generate(bits))

    @classmethod
    def load_or_create(cls, path: str, bits: int = 2048) -> "Identity":
        if os.path.exists(path):
            with open(path, "rb") as f:
                return cls(RSA.import_key(f.read()))
        ident = cls.generate(bits)
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "wb") as f:
            f.write(ident.key.export_key())
        return ident

    def decrypt(self, ciphertext: bytes) -> bytes:
        return PKCS1_OAEP.new(self.key, hashAlgo=SHA256).decrypt(ciphertext)

    def sign(self, data: bytes) -> bytes:
        return pss.new(self.key).sign(SHA256.new(data))


def rsa_encrypt(public_pem: str, data: bytes) -> bytes:
    return PKCS1_OAEP.new(RSA.import_key(public_pem), hashAlgo=SHA256).encrypt(data)


def rsa_verify(public_pem: str, data: bytes, signature: bytes) -> bool:
    try:
        pss.new(RSA.import_key(public_pem)).verify(SHA256.new(data), signature)
        return True
    except (ValueError, TypeError):
        return False
