"""Cryptanalysis helpers for the MITM (passive hacking) against AES-256-GCM.

There is no cheap key to recover: AES-256 is computationally unbreakable by brute
force and GCM keeps the ciphertext statistically flat. These tools only *measure*
that fact (entropy / histogram / chi-square) and estimate the brute-force cost.
"""
from __future__ import annotations

import time

import numpy as np
from Crypto.Cipher import AES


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


def aes_keys_per_second(n: int = 20000) -> float:
    block = b"\x00" * 16
    key = b"\x00" * 32
    c = AES.new(key, AES.MODE_ECB)
    t0 = time.perf_counter()
    for _ in range(n):
        c.decrypt(block)
    return n / (time.perf_counter() - t0)


def brute_force_estimate(keys_per_sec: float) -> dict:
    year = 365.25 * 24 * 3600
    secs = 2 ** 256 / 2 / keys_per_sec
    return {"cipher": "AES-256", "bits": 256, "keys_per_sec": keys_per_sec,
            "seconds": secs, "years": secs / year}


def feasibility_rows(keys_per_sec: float) -> list[dict]:
    year = 365.25 * 24 * 3600
    rows = []
    for name, bits in (("AES-128", 128), ("AES-192", 192), ("AES-256 (this project)", 256)):
        secs = 2 ** bits / 2 / keys_per_sec
        rows.append({"cipher": name, "bits": bits, "years": secs / year})
    return rows
