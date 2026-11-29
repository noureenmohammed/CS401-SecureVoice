"""Cryptanalysis tools used by the MITM (passive hacking).

Attack classes (course taxonomy):
    * Ciphertext-only : brute force over the full Affine key space (32 768 keys)
                        statistical / frequency attack (2 most frequent bytes)
    * Known-plaintext : algebraic solution of the Affine key from 2 known bytes
    * Measurements    : byte histogram, Shannon entropy, chi-square uniformity
    * Feasibility     : estimated brute-force time for Affine / DES / AES
"""
from __future__ import annotations

import time
from dataclasses import dataclass

import numpy as np
from Crypto.Cipher import DES

from .protocol import TEXT, VOICE_CHUNK, VOICE_END, VOICE_START

PLAUSIBLE_SCORE = 4000.0   # mean |x[n]-x[n-1]| of decoded PCM below this => speech-like
RANDOM_SCORE = 65536 / 3   # expected value for uniformly random int16 samples
VALID_KINDS = (TEXT, VOICE_START, VOICE_CHUNK, VOICE_END)


# --------------------------------------------------------------------------
# statistics
# --------------------------------------------------------------------------
def byte_histogram(data: bytes) -> np.ndarray:
    return np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    p = byte_histogram(data) / len(data)
    p = p[p > 0]
    return float(-(p * np.log2(p)).sum())


def chi_square_uniform(data: bytes) -> float:
    if not data:
        return 0.0
    h = byte_histogram(data)
    exp = len(data) / 256
    return float(((h - exp) ** 2 / exp).sum())


def analyze(data: bytes) -> dict:
    h = byte_histogram(data)
    top = np.argsort(h)[::-1][:5]
    return {"bytes": len(data), "entropy": shannon_entropy(data),
            "chi2": chi_square_uniform(data),
            "top_bytes": [(int(b), int(h[b])) for b in top],
            "looks_random": shannon_entropy(data) > 7.9}


# --------------------------------------------------------------------------
# PCM plausibility score
# --------------------------------------------------------------------------
def _pcm_score_matrix(p: np.ndarray, offset: int = 9) -> np.ndarray:
    """p: (k, n) uint8 candidate plaintexts -> (k,) smoothness score of int16 LE PCM."""
    seg = p[:, offset:]
    m = (seg.shape[1] // 2) * 2
    lo = seg[:, 0:m:2].astype(np.int32)
    hi = seg[:, 1:m:2].astype(np.int32)
    v = lo + (hi << 8)
    v = np.where(v >= 32768, v - 65536, v)
    return np.abs(np.diff(v, axis=1)).mean(axis=1)


def pcm_score(plain: bytes, offset: int = 9) -> float:
    arr = np.frombuffer(plain, dtype=np.uint8)[None, :]
    return float(_pcm_score_matrix(arr, offset)[0])


def affine_decrypt(data: bytes, a: int, b: int) -> bytes:
    ainv = pow(a, -1, 256)
    table = bytes((ainv * (y - b)) % 256 for y in range(256))
    return data.translate(table)


@dataclass
class AttackResult:
    method: str
    success: bool
    key: tuple[int, int] | None
    score: float
    keys_tried: int
    seconds: float
    note: str = ""

    def summary(self) -> str:
        k = f"a={self.key[0]}, b={self.key[1]}" if self.key else "-"
        status = "SUCCESS" if self.success else "FAILED"
        return (f"[{self.method}] {status}: key {k} | score {self.score:.0f} "
                f"(speech<{PLAUSIBLE_SCORE:.0f}, random~{RANDOM_SCORE:.0f}) | "
                f"{self.keys_tried} keys in {self.seconds * 1000:.1f} ms. {self.note}")


# --------------------------------------------------------------------------
# Ciphertext-only #1: exhaustive key search
# --------------------------------------------------------------------------
def brute_force_affine(body: bytes) -> AttackResult:
    t0 = time.perf_counter()
    c = np.frombuffer(body, dtype=np.uint8).astype(np.int32)
    bs = np.arange(256, dtype=np.int32)[:, None]
    best = (float("inf"), None)
    tried = 0
    for a in range(1, 256, 2):
        ainv = pow(a, -1, 256)
        p = ((ainv * (c[None, :] - bs)) & 0xFF).astype(np.uint8)    # all 256 b's at once
        scores = _pcm_score_matrix(p)
        scores = np.where(np.isin(p[:, 0], VALID_KINDS), scores, np.inf)
        i = int(np.argmin(scores))
        tried += 256
        if scores[i] < best[0]:
            best = (float(scores[i]), (a, i))
    dt = time.perf_counter() - t0
    ok = best[0] < PLAUSIBLE_SCORE
    return AttackResult("Brute force (ciphertext-only)", ok, best[1] if ok else None,
                        best[0], tried, dt,
                        "" if ok else "no key gives speech-like audio -> stronger layers protect it")


# --------------------------------------------------------------------------
# Ciphertext-only #2: statistical / frequency attack
#   quiet speech -> high byte of int16 samples is mostly 0x00 or 0xFF
#   E(0x00) = b ,  E(0xFF) = b - a  (mod 256)  => 2 most frequent ciphertext bytes give the key
# --------------------------------------------------------------------------
def statistical_attack_affine(body: bytes, top_k: int = 6) -> AttackResult:
    t0 = time.perf_counter()
    h = byte_histogram(body)
    top = [int(x) for x in np.argsort(h)[::-1][:top_k]]
    best = (float("inf"), None)
    tried = 0
    for c0 in top:                     # candidate E(0x00)
        for cf in top:                 # candidate E(0xFF)
            if c0 == cf:
                continue
            a, b = (c0 - cf) % 256, c0
            if a % 2 == 0:
                continue
            tried += 1
            plain = affine_decrypt(body, a, b)
            if plain[0] not in VALID_KINDS:
                continue
            s = pcm_score(plain)
            if s < best[0]:
                best = (s, (a, b))
    dt = time.perf_counter() - t0
    ok = best[0] < PLAUSIBLE_SCORE
    return AttackResult("Statistical frequency attack", ok, best[1] if ok else None,
                        best[0], tried, dt,
                        f"most frequent ciphertext bytes: {top[:3]}" if ok else
                        "byte distribution is flat (entropy ~8) -> no statistical leakage")


# --------------------------------------------------------------------------
# Known-plaintext: two known (p, c) pairs with odd difference solve the key
#   c1 - c2 = a (p1 - p2)  (mod 256)
# --------------------------------------------------------------------------
def known_plaintext_affine(cipher: bytes, known_plain: bytes) -> AttackResult:
    t0 = time.perf_counter()
    for i in range(len(known_plain)):
        for j in range(i + 1, len(known_plain)):
            dp = (known_plain[i] - known_plain[j]) % 256
            if dp % 2 == 0:
                continue
            a = ((cipher[i] - cipher[j]) * pow(dp, -1, 256)) % 256
            b = (cipher[i] - a * known_plain[i]) % 256
            if a % 2 and affine_decrypt(cipher[:len(known_plain)], a, b) == known_plain:
                return AttackResult("Known-plaintext attack", True, (a, b), 0.0, 1,
                                    time.perf_counter() - t0,
                                    f"used known header bytes {known_plain!r}")
    return AttackResult("Known-plaintext attack", False, None, float("inf"), 0,
                        time.perf_counter() - t0, "known header does not match ciphertext")


VOICE_START_PREFIX = bytes([VOICE_START]) + b'{"id":'


# --------------------------------------------------------------------------
# brute-force feasibility
# --------------------------------------------------------------------------
def des_keys_per_second(n: int = 20000) -> float:
    block = b"\x00" * 8
    t0 = time.perf_counter()
    for k in range(n):
        DES.new(k.to_bytes(8, "big"), DES.MODE_ECB).decrypt(block)
    return n / (time.perf_counter() - t0)


def brute_force_estimates(keys_per_sec: float) -> list[dict]:
    year = 365.25 * 24 * 3600
    rows = []
    for name, bits in (("Affine (Z_256)", np.log2(128 * 256)), ("DES (56-bit)", 56),
                       ("Affine+DES", np.log2(128 * 256) + 56), ("AES-256", 256),
                       ("Affine+DES+AES (all 3 layers)", np.log2(128 * 256) + 56 + 256)):
        secs = 2 ** bits / 2 / keys_per_sec        # average = half the key space
        rows.append({"cipher": name, "bits": float(bits), "seconds": secs, "years": secs / year})
    return rows
