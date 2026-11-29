"""The single cryptographic algorithm of the project: AES-256-GCM.

Key setup (no second cipher):
    master = PBKDF2(passphrase, salt = nonce_client || nonce_server)   # passphrase stretch
    per-direction key = AES-256-ECB(master, label)                     # AES used to split keys
Message protection:
    packet = seq(8) || AES-256-GCM_seal(key_dir, nonce=seq, plaintext)
    the 128-bit GCM tag authenticates every packet; a strictly increasing seq
    (also the GCM nonce) stops replay and guarantees nonce uniqueness.
"""
from __future__ import annotations

import os
import struct

from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256

KEY_LEN = 32            # AES-256
TAG_LEN = 16            # GCM tag
SALT_LABEL = b"SecureVoiceAES-v1"
PBKDF2_ITERS = 200_000


class AuthError(Exception):
    """GCM tag verification failed: packet forged, modified, or wrong passphrase."""


class ReplayError(Exception):
    """Sequence number not fresh: replay or out-of-order packet."""


# --------------------------------------------------------------------------
# Key derivation - AES-256 is the only cipher; PBKDF2 only stretches the
# passphrase, and AES-ECB separates the per-direction keys.
# --------------------------------------------------------------------------
def master_key(passphrase: str, nonce_client: bytes, nonce_server: bytes) -> bytes:
    salt = SALT_LABEL + nonce_client + nonce_server
    return PBKDF2(passphrase.encode("utf-8"), salt, dkLen=KEY_LEN,
                  count=PBKDF2_ITERS, hmac_hash_module=SHA256)


def direction_key(master: bytes, direction: str) -> bytes:
    """Derive a 32-byte AES key for one direction using AES-256-ECB of two labels."""
    ecb = AES.new(master, AES.MODE_ECB)
    b0 = (b"SVAES|" + direction.encode() + b"|0").ljust(16, b"\x00")[:16]
    b1 = (b"SVAES|" + direction.encode() + b"|1").ljust(16, b"\x00")[:16]
    return ecb.encrypt(b0) + ecb.encrypt(b1)


# --------------------------------------------------------------------------
# AES-256-GCM authenticated encryption
# --------------------------------------------------------------------------
class GcmCipher:
    """One direction of traffic: AES-256-GCM with the sequence number as nonce."""

    SEQ = struct.Struct(">Q")

    def __init__(self, key: bytes):
        if len(key) != KEY_LEN:
            raise ValueError("AES-256 key must be 32 bytes")
        self.key = key

    def _nonce(self, seq: int) -> bytes:
        return b"\x00\x00\x00\x00" + self.SEQ.pack(seq)      # 12-byte GCM nonce, unique per seq

    def seal(self, seq: int, plaintext: bytes, aad: bytes = b"") -> bytes:
        c = AES.new(self.key, AES.MODE_GCM, nonce=self._nonce(seq))
        if aad:
            c.update(aad)
        ct, tag = c.encrypt_and_digest(plaintext)
        return ct + tag

    def open(self, seq: int, body: bytes, aad: bytes = b"") -> bytes:
        if len(body) < TAG_LEN:
            raise AuthError("packet too short for GCM tag")
        ct, tag = body[:-TAG_LEN], body[-TAG_LEN:]
        c = AES.new(self.key, AES.MODE_GCM, nonce=self._nonce(seq))
        if aad:
            c.update(aad)
        try:
            return c.decrypt_and_verify(ct, tag)
        except ValueError as exc:
            raise AuthError("AES-GCM tag mismatch - packet modified, forged or wrong key") from exc


class SecureChannel:
    """Bidirectional session: one AES-GCM key and one sequence counter per direction."""

    def __init__(self, master: bytes, is_client: bool):
        c2s = GcmCipher(direction_key(master, "c2s"))
        s2c = GcmCipher(direction_key(master, "s2c"))
        self.tx, self.rx = (c2s, s2c) if is_client else (s2c, c2s)
        self.tx_seq = 0
        self.rx_last = 0
        self.last_gap = 0

    def seal(self, plaintext: bytes) -> bytes:
        self.tx_seq += 1
        return GcmCipher.SEQ.pack(self.tx_seq) + self.tx.seal(self.tx_seq, plaintext)

    def open(self, packet: bytes) -> bytes:
        if len(packet) < 8:
            raise AuthError("packet too short")
        seq = GcmCipher.SEQ.unpack(packet[:8])[0]
        plaintext = self.rx.open(seq, packet[8:])          # verify tag first
        if seq <= self.rx_last:
            raise ReplayError(f"sequence {seq} already seen (last={self.rx_last})")
        self.last_gap = seq - self.rx_last - 1
        self.rx_last = seq
        return plaintext


def new_nonce() -> bytes:
    return os.urandom(16)
