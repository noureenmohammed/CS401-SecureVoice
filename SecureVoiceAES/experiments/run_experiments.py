"""Generates the figures + metrics for the AES-256-GCM report and slides."""
from __future__ import annotations

import json
import os
import sys
import time
import xml.etree.ElementTree as ET

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
import numpy as np
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from securevoice_aes.audio import synth_voice                      # noqa: E402
from securevoice_aes.crypto import GcmCipher, SecureChannel, direction_key, master_key  # noqa: E402
from securevoice_aes import cryptanalysis as ca                    # noqa: E402

FIG = os.path.join(ROOT, "results", "figures")
os.makedirs(FIG, exist_ok=True)
plt.rcParams.update({"font.size": 10, "font.family": "DejaVu Sans",
                     "axes.spines.top": False, "axes.spines.right": False})
AES = "#27ae60"
PLAIN = "#7f8c8d"


def entropy(b):
    p = np.bincount(np.frombuffer(b, np.uint8), minlength=256) / len(b)
    p = p[p > 0]
    return float(-(p * np.log2(p)).sum())


def timeit(fn, *a, n=5):
    ts = []
    for _ in range(n):
        t = time.perf_counter(); fn(*a); ts.append(time.perf_counter() - t)
    return float(np.median(ts))


def main():
    m = {}
    pcm = synth_voice(60)
    key = direction_key(master_key("demo", os.urandom(16), os.urandom(16)), "c2s")
    gcm = GcmCipher(key)
    body = gcm.seal(1, pcm)
    m["entropy"] = {"plaintext": round(entropy(pcm), 4), "ciphertext": round(entropy(body), 4)}
    m["overhead_bytes_per_packet"] = 8 + 16          # seq + GCM tag

    # Fig 1: histograms plaintext vs ciphertext
    fig, axs = plt.subplots(1, 2, figsize=(8, 3))
    for ax, (n, d, c) in zip(axs, [("Plaintext voice (PCM)", pcm, PLAIN),
                                   ("AES-256-GCM ciphertext", body, AES)]):
        h = np.bincount(np.frombuffer(d, np.uint8), minlength=256)
        ax.bar(range(256), h / len(d), width=1.0, color=c)
        ax.set_title(f"{n}\nH = {entropy(d):.4f} bits/byte", fontsize=9)
        ax.set_xlabel("Byte value"); ax.set_xlim(0, 255)
    axs[0].set_ylabel("Relative frequency")
    fig.tight_layout(); fig.savefig(os.path.join(FIG, "fig_histograms.png"), dpi=200); plt.close(fig)

    # Fig 2: timing - handshake (PBKDF2) vs per-packet GCM
    nc, ns = os.urandom(16), os.urandom(16)
    t_hs = timeit(master_key, "pw", nc, ns, n=3) * 1000
    chunk = pcm[:4096]
    t_seal = timeit(gcm.seal, 2, chunk, n=50) * 1e6
    t_open = timeit(lambda: gcm.open(2, gcm.seal(2, chunk)), n=50) * 1e6
    suite = SecureChannel(master_key("pw", nc, ns), True)
    t_full = timeit(suite.seal, pcm, n=5) * 1000
    m["timing"] = {"handshake_pbkdf2_ms": round(t_hs, 1), "seal_per_4k_chunk_us": round(t_seal, 1),
                   "open_per_4k_chunk_us": round(t_open, 1), "encrypt_60s_ms": round(t_full, 1)}
    fig, ax = plt.subplots(figsize=(5.5, 3))
    labels = ["Handshake\n(PBKDF2, once)", "Seal 1 chunk\n(4 KB)", "Open 1 chunk\n(4 KB)"]
    vals = [t_hs, t_seal / 1000, t_open / 1000]
    ax.bar(labels, vals, color=["#2c3e50", AES, "#1b7f3b"])
    for i, v in enumerate(vals):
        ax.text(i, v, f"{v:.2f} ms", ha="center", va="bottom", fontsize=8)
    ax.set_ylabel("Time (ms)")
    fig.tight_layout(); fig.savefig(os.path.join(FIG, "fig_timing.png"), dpi=200); plt.close(fig)

    # Fig 3: scaling
    lens = [5, 10, 20, 30, 45, 60]
    rt = [timeit(suite.seal, synth_voice(L), n=3) * 1000 for L in lens]
    m["encrypt_ms_by_length"] = dict(zip(lens, [round(v, 2) for v in rt]))
    fig, ax = plt.subplots(figsize=(5, 3))
    ax.plot(lens, rt, "o-", color=AES)
    ax.set_xlabel("Voice message length (s)"); ax.set_ylabel("Encryption time (ms)"); ax.grid(alpha=0.3)
    fig.tight_layout(); fig.savefig(os.path.join(FIG, "fig_scaling.png"), dpi=200); plt.close(fig)

    # Fig 4: waveforms
    dec = suite_roundtrip(nc, ns, pcm)
    m["decrypted_identical"] = dec == pcm
    sl = slice(16000 * 2, 16000 * 2 + 8000)
    fig, axs = plt.subplots(3, 1, figsize=(7, 4.2), sharex=True)
    for ax, (lab, data, c) in zip(axs, [("Original voice", pcm, PLAIN),
                                        ("AES-256-GCM ciphertext as audio", body[16:], "#2980b9"),
                                        ("Decrypted at receiver", dec, AES)]):
        arr = np.frombuffer(data[: len(data) // 2 * 2], np.int16)[sl]
        ax.plot(np.arange(arr.size) / 16000, arr, lw=0.5, color=c)
        ax.set_title(lab, fontsize=9, loc="left"); ax.set_ylim(-33000, 33000)
    axs[-1].set_xlabel("Time (s)")
    fig.tight_layout(); fig.savefig(os.path.join(FIG, "fig_waveforms.png"), dpi=200); plt.close(fig)

    # Fig 5: AES key-space brute force
    kps = ca.aes_keys_per_second()
    rows = ca.feasibility_rows(kps)
    m["keyspace"] = {r["cipher"]: r["years"] for r in rows}
    m["aes_keys_per_sec"] = kps
    fig, ax = plt.subplots(figsize=(6, 2.8))
    names = [r["cipher"] for r in rows]
    ax.barh(names, [r["bits"] for r in rows], color=["#95a5a6", "#7f8c8d", AES])
    for i, r in enumerate(rows):
        ax.text(r["bits"] + 3, i, f"{r['bits']} bits  (~{r['years']:.1e} yr)", va="center", fontsize=8)
    ax.set_xlabel("Key length (bits)"); ax.set_xlim(0, 360)
    fig.tight_layout(); fig.savefig(os.path.join(FIG, "fig_keyspace.png"), dpi=200); plt.close(fig)

    # Fig 6: tests
    tree = ET.parse(os.path.join(ROOT, "results", "test_results.xml"))
    res = {"Unit": [0, 0], "Integration": [0, 0], "MITM": [0, 0]}
    for c in tree.getroot().iter("testcase"):
        cn = c.get("classname", "")
        kind = "Unit" if "test_unit" in cn else ("MITM" if "test_mitm" in cn else "Integration")
        res[kind][1 if any(ch.tag in ("failure", "error") for ch in c) else 0] += 1
    m["tests"] = res
    fig, ax = plt.subplots(figsize=(5, 2.6))
    ax.bar(list(res), [v[0] for v in res.values()], color=AES, label="Passed")
    ax.bar(list(res), [v[1] for v in res.values()], bottom=[v[0] for v in res.values()],
           color="#c0392b", label="Failed")
    for i, v in enumerate(res.values()):
        ax.text(i, v[0] + 0.3, f"{v[0]}/{sum(v)}", ha="center")
    ax.set_ylabel("Test cases"); ax.legend(frameon=False)
    fig.tight_layout(); fig.savefig(os.path.join(FIG, "fig_tests.png"), dpi=200); plt.close(fig)

    architecture_figure()
    pipeline_gif()
    with open(os.path.join(ROOT, "results", "metrics.json"), "w") as f:
        json.dump(m, f, indent=2, default=str)
    print(json.dumps(m, indent=2, default=str))


def suite_roundtrip(nc, ns, pcm):
    master = master_key("pw", nc, ns)
    tx, rx = SecureChannel(master, True), SecureChannel(master, False)
    return rx.open(tx.seal(pcm))


def _box(ax, x, y, w, h, text, col, fs=9):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.08",
                                fc=col, ec="k", lw=0.8))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs, color="white",
            fontweight="bold")


def architecture_figure():
    fig, ax = plt.subplots(figsize=(10, 3))
    ax.set_xlim(0, 10); ax.set_ylim(0, 3); ax.axis("off")
    ax.text(1.0, 2.75, "SENDER (Laptop A)", ha="center", fontweight="bold")
    ax.text(9.0, 2.75, "RECEIVER (Laptop B)", ha="center", fontweight="bold")
    _box(ax, 0.3, 1.9, 1.5, 0.6, "Mic / WAV\n16 kHz PCM", PLAIN)
    _box(ax, 2.1, 1.9, 2.0, 0.6, "AES-256-GCM\nseal(seq, pcm)", AES)
    for x0, x1 in [(1.8, 2.1)]:
        ax.annotate("", (x1, 2.2), (x0, 2.2), arrowprops=dict(arrowstyle="->"))
    ax.annotate("", (7.9, 1.1), (4.1, 2.2), arrowprops=dict(arrowstyle="->", lw=1.5))
    ax.text(5.6, 1.9, "TCP :12357  (seq || ciphertext || 128-bit tag)", fontsize=8)
    _box(ax, 5.9, 0.3, 2.0, 0.6, "AES-256-GCM\nopen + verify tag", AES)
    _box(ax, 8.2, 0.3, 1.5, 0.6, "Speaker /\nsaved WAV", PLAIN)
    ax.annotate("", (8.2, 0.6), (7.9, 0.6), arrowprops=dict(arrowstyle="->"))
    ax.text(5.0, 1.35, "Key = PBKDF2(shared passphrase, nonce_c || nonce_s); per-direction keys via AES-ECB.\n"
                       "GCM tag = integrity + authenticity; sequence number = nonce = replay protection.\n"
                       "Full duplex: the same AES-GCM channel runs B -> A with an independent key.",
            ha="center", fontsize=8, style="italic")
    fig.tight_layout(); fig.savefig(os.path.join(FIG, "fig_architecture.png"), dpi=220); plt.close(fig)


def pipeline_gif():
    W, H = 820, 240
    try:
        font = ImageFont.truetype("arialbd.ttf", 18); small = ImageFont.truetype("arial.ttf", 14)
    except OSError:
        font = small = ImageFont.load_default()
    boxes = [("Voice PCM", PLAIN), ("AES-256-GCM", AES), ("seq||ct||tag", "#2980b9"), ("Network", "#2c3e50")]
    bx = [30 + i * 200 for i in range(len(boxes))]
    rng = np.random.default_rng(0)
    frames = []
    steps = 50
    for f in range(steps):
        img = Image.new("RGB", (W, H), "white"); d = ImageDraw.Draw(img)
        d.text((W // 2, 24), "One algorithm: AES-256-GCM", fill="black", font=font, anchor="mm")
        for x, (t, col) in zip(bx, boxes):
            d.rounded_rectangle((x, 90, x + 170, 150), 12, fill=col)
            d.text((x + 85, 120), t, fill="white", font=font, anchor="mm")
        for x in bx[:-1]:
            d.line((x + 170, 120, x + 200, 120), fill="black", width=3)
        pos = f / (steps - 1) * (bx[-1] - bx[0]); px = bx[0] + 85 + pos
        stage = min(int(pos // 200), len(boxes) - 1)
        d.ellipse((px - 13, 180, px + 13, 206), fill=boxes[stage][1])
        sample = "PCM 00 01 FF FE ..." if stage == 0 else "CT " + " ".join(f"{v:02X}" for v in rng.integers(0, 256, 6))
        d.text((W // 2, 225), sample, fill=boxes[stage][1], font=small, anchor="mm")
        frames.append(img)
    frames[0].save(os.path.join(FIG, "pipeline.gif"), save_all=True, append_images=frames[1:],
                   duration=80, loop=0)


if __name__ == "__main__":
    main()
