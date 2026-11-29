"""Generates every figure + metrics table used in the IEEE report and the slides.

    python experiments/run_experiments.py      ->  results/figures/*.png, results/metrics.json
"""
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
from securevoice.audio import synth_voice  # noqa: E402
from securevoice.crypto_layers import (AESLayer, AffineCipher, CipherSuite, DESLayer,  # noqa: E402
                                       LayerConfig, derive_keys)

FIG = os.path.join(ROOT, "results", "figures")
os.makedirs(FIG, exist_ok=True)
plt.rcParams.update({"font.size": 10, "font.family": "DejaVu Sans", "axes.spines.top": False,
                     "axes.spines.right": False})
C = {"plain": "#7f8c8d", "affine": "#e67e22", "des": "#2980b9", "aes": "#27ae60", "hmac": "#8e44ad"}


def entropy(b: bytes) -> float:
    p = np.bincount(np.frombuffer(b, np.uint8), minlength=256) / len(b)
    p = p[p > 0]
    return float(-(p * np.log2(p)).sum())


def timeit(fn, *a, n=5):
    ts = []
    for _ in range(n):
        t = time.perf_counter()
        fn(*a)
        ts.append(time.perf_counter() - t)
    return float(np.median(ts))


def main():
    metrics = {}
    pcm = synth_voice(60)                               # 60 s, 16 kHz mono int16 = 1.92 MB
    keys = derive_keys(os.urandom(32), "c2s")
    aff, des, aes = AffineCipher(keys.affine_a, keys.affine_b), DESLayer(keys.des_key), AESLayer(keys.aes_key)

    # ---------------- stage outputs
    s1 = aff.encrypt(pcm)
    s2 = des.encrypt(s1)
    s3 = aes.encrypt(s2)
    stages = [("Plaintext PCM", pcm, C["plain"]), ("After L1 Affine", s1, C["affine"]),
              ("After L2 DES", s2, C["des"]), ("After L3 AES-256", s3, C["aes"])]
    metrics["entropy"] = {n: round(entropy(d), 4) for n, d, _ in stages}
    metrics["sizes"] = {n: len(d) for n, d, _ in stages}

    # Fig 1: byte histograms per stage
    fig, axs = plt.subplots(1, 4, figsize=(12, 2.8), sharey=False)
    for ax, (n, d, col) in zip(axs, stages):
        h = np.bincount(np.frombuffer(d, np.uint8), minlength=256)
        ax.bar(range(256), h / len(d), width=1.0, color=col)
        ax.set_title(f"{n}\nH = {entropy(d):.3f} bits/byte", fontsize=9)
        ax.set_xlabel("Byte value")
        ax.set_xlim(0, 255)
    axs[0].set_ylabel("Relative frequency")
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "fig_histograms.png"), dpi=200)
    plt.close(fig)

    # Fig 2: entropy bar
    fig, ax = plt.subplots(figsize=(5, 3))
    names = ["Plain", "L1 Affine", "L2 DES", "L3 AES"]
    vals = [entropy(d) for _, d, _ in stages]
    bars = ax.bar(names, vals, color=[s[2] for s in stages])
    ax.axhline(8, ls="--", c="k", lw=0.8)
    ax.text(3.45, 8.03, "max = 8", ha="right", fontsize=8)
    for b, v in zip(bars, vals):
        ax.text(b.get_x() + b.get_width() / 2, v + 0.05, f"{v:.3f}", ha="center", fontsize=8)
    ax.set_ylim(0, 8.6)
    ax.set_ylabel("Shannon entropy (bits/byte)")
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "fig_entropy.png"), dpi=200)
    plt.close(fig)

    # ---------------- timing per layer (60 s message)
    t = {
        "L1 Affine": (timeit(aff.encrypt, pcm), timeit(aff.decrypt, s1)),
        "L2 DES": (timeit(des.encrypt, s1), timeit(des.decrypt, s2)),
        "L3 AES-256": (timeit(aes.encrypt, s2), timeit(aes.decrypt, s3)),
    }
    suite = CipherSuite(keys, LayerConfig())
    pkt = suite.seal(1, pcm)
    t["Full pipeline + HMAC"] = (timeit(suite.seal, 1, pcm), timeit(suite.open, pkt))
    metrics["timing_ms_60s"] = {k: [round(v[0] * 1000, 2), round(v[1] * 1000, 2)] for k, v in t.items()}
    fig, ax = plt.subplots(figsize=(6, 3))
    x = np.arange(len(t))
    ax.bar(x - 0.2, [v[0] * 1000 for v in t.values()], 0.4, label="Encrypt", color="#34495e")
    ax.bar(x + 0.2, [v[1] * 1000 for v in t.values()], 0.4, label="Decrypt", color="#95a5a6")
    ax.set_xticks(x, list(t.keys()), fontsize=8)
    ax.set_ylabel("Time (ms) for 60 s of audio")
    ax.legend(frameon=False)
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "fig_timing.png"), dpi=200)
    plt.close(fig)

    # ---------------- real-time factor vs message length
    lens = [5, 10, 20, 30, 45, 60]
    rt = []
    for L in lens:
        p = synth_voice(L)
        rt.append(timeit(suite.seal, 1, p, n=3) * 1000)
    metrics["seal_ms_by_length"] = dict(zip(lens, [round(v, 2) for v in rt]))
    fig, ax = plt.subplots(figsize=(5, 3))
    ax.plot(lens, rt, "o-", color=C["aes"])
    ax.set_xlabel("Voice message length (s)")
    ax.set_ylabel("Encryption time (ms)")
    ax.grid(alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "fig_scaling.png"), dpi=200)
    plt.close(fig)

    # ---------------- waveform: original vs ciphertext vs decrypted
    dec = suite.open(pkt)[1]
    metrics["decrypted_identical"] = dec == pcm
    sl = slice(16000 * 2, 16000 * 2 + 8000)
    fig, axs = plt.subplots(3, 1, figsize=(7, 4.2), sharex=True)
    for ax, (lab, data, col) in zip(axs, [("Original voice", pcm, C["plain"]),
                                          ("Ciphertext (3 layers) read as audio", s3[16:], C["des"]),
                                          ("Decrypted at receiver", dec, C["aes"])]):
        arr = np.frombuffer(data[: len(data) // 2 * 2], np.int16)[sl]
        ax.plot(np.arange(arr.size) / 16000, arr, lw=0.5, color=col)
        ax.set_title(lab, fontsize=9, loc="left")
        ax.set_ylim(-33000, 33000)
    axs[-1].set_xlabel("Time (s)")
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "fig_waveforms.png"), dpi=200)
    plt.close(fig)

    # ---------------- key space per layer
    ks = [("Affine", np.log2(128 * 256)), ("DES", 56), ("AES-256", 256),
          ("RSA-2048\n(~112-bit sec.)", 112), ("Combined key\nmaterial", np.log2(128 * 256) + 56 + 256)]
    metrics["keyspace_bits"] = {n.replace("\n", " "): round(float(b), 1) for n, b in ks}
    fig, ax = plt.subplots(figsize=(6, 3))
    bars = ax.barh([k[0] for k in ks], [k[1] for k in ks],
                   color=[C["affine"], C["des"], C["aes"], C["hmac"], "#2c3e50"])
    for b, (_, v) in zip(bars, ks):
        ax.text(v + 3, b.get_y() + b.get_height() / 2, f"{v:.0f} bits", va="center", fontsize=8)
    ax.set_xlabel("Effective key length (bits)")
    ax.set_xlim(0, 360)
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "fig_keyspace.png"), dpi=200)
    plt.close(fig)

    # ---------------- test results
    tree = ET.parse(os.path.join(ROOT, "results", "test_results.xml"))
    cases = tree.getroot().iter("testcase")
    res = {"Unit": [0, 0], "Integration": [0, 0], "MITM": [0, 0]}
    for c in cases:
        cn = c.get("classname", "")
        kind = "Unit" if "test_unit" in cn else ("MITM" if "test_mitm" in cn else "Integration")
        failed = any(ch.tag in ("failure", "error") for ch in c)
        res[kind][1 if failed else 0] += 1
    metrics["tests"] = res
    fig, ax = plt.subplots(figsize=(5.2, 2.6))
    ax.bar(list(res), [v[0] for v in res.values()], color="#27ae60", label="Passed")
    ax.bar(list(res), [v[1] for v in res.values()], bottom=[v[0] for v in res.values()],
           color="#c0392b", label="Failed")
    for i, v in enumerate(res.values()):
        ax.text(i, v[0] + 0.3, f"{v[0]}/{sum(v)}", ha="center")
    ax.set_ylabel("Test cases")
    ax.legend(frameon=False)
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "fig_tests.png"), dpi=200)
    plt.close(fig)

    cryptanalysis_figure(metrics, pcm, keys)
    architecture_figure()
    pipeline_gif()
    with open(os.path.join(ROOT, "results", "metrics.json"), "w") as f:
        json.dump(metrics, f, indent=2, default=str)
    print(json.dumps(metrics, indent=2, default=str))


def cryptanalysis_figure(metrics, pcm, keys):
    """MITM passive attack on the Affine layer: works alone, fails behind DES+AES."""
    from securevoice.crypto_layers import CipherSuite, LayerConfig
    from securevoice import cryptanalysis as ca
    # one voice chunk as the sender would send it: kind(1)||id(4)||idx(4)||pcm
    inner = bytes([3]) + (12345).to_bytes(4, "big") + (0).to_bytes(4, "big") + pcm[:20000]
    affine_only = CipherSuite(keys, LayerConfig(True, False, False, False)).encrypt_body(inner)
    three_layer = CipherSuite(keys, LayerConfig(True, True, True, False)).encrypt_body(inner)
    out = {}
    for label, body in (("Affine only", affine_only), ("Affine+DES+AES", three_layer)):
        bf = ca.brute_force_affine(body)
        stat = ca.statistical_attack_affine(body)
        out[label] = {"entropy": round(entropy(body), 4),
                      "brute_force_success": bf.success, "brute_ms": round(bf.seconds * 1000, 1),
                      "statistical_success": stat.success}
    metrics["cryptanalysis"] = out

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9, 3.2))
    labs = list(out)
    ax1.bar(labs, [out[l]["entropy"] for l in labs], color=[C["affine"], "#2c3e50"])
    ax1.axhline(8, ls="--", c="k", lw=0.8)
    ax1.set_ylim(0, 8.6)
    ax1.set_ylabel("Ciphertext entropy (bits/byte)")
    ax1.set_title("Statistical leakage", fontsize=10)
    for i, l in enumerate(labs):
        ax1.text(i, out[l]["entropy"] + 0.1, f"{out[l]['entropy']:.2f}", ha="center", fontsize=9)
    colors = ["#c0392b" if out[l]["brute_force_success"] else "#1b7f3b" for l in labs]
    ax2.bar(labs, [1, 1], color=colors)
    ax2.set_yticks([])
    ax2.set_title("MITM brute-force attack on Affine key", fontsize=10)
    for i, l in enumerate(labs):
        txt = ("KEY RECOVERED\n%.0f ms" % out[l]["brute_ms"]) if out[l]["brute_force_success"] else \
              "ATTACK FAILED\n(speech hidden)"
        ax2.text(i, 0.5, txt, ha="center", va="center", color="white", fontweight="bold", fontsize=10)
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "fig_cryptanalysis.png"), dpi=200)
    plt.close(fig)


def _box(ax, x, y, w, h, text, col, fs=8):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.08",
                                fc=col, ec="k", lw=0.8))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs, color="white",
            fontweight="bold")


def architecture_figure():
    fig, ax = plt.subplots(figsize=(10, 3.6))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 3.6)
    ax.axis("off")
    ax.text(0.9, 3.35, "SENDER (Laptop A)", ha="center", fontweight="bold")
    ax.text(9.1, 3.35, "RECEIVER (Laptop B)", ha="center", fontweight="bold")
    _box(ax, 0.2, 2.5, 1.4, 0.6, "Mic / WAV\n16 kHz PCM", "#7f8c8d")
    xs = [1.9, 3.2, 4.5]
    for x, (t, c) in zip(xs, [("L1 Affine\n(a,b) mod 256", C["affine"]), ("L2 DES-CBC\n56-bit", C["des"]),
                              ("L3 AES-256\nCBC", C["aes"])]):
        _box(ax, x, 2.5, 1.15, 0.6, t, c)
    _box(ax, 5.8, 2.5, 1.2, 0.6, "HMAC-SHA256\n+ seq no.", C["hmac"])
    for x0, x1 in [(1.6, 1.9), (3.05, 3.2), (4.35, 4.5), (5.65, 5.8)]:
        ax.annotate("", (x1, 2.8), (x0, 2.8), arrowprops=dict(arrowstyle="->"))
    ax.annotate("", (8.0, 0.98), (7.0, 2.75), arrowprops=dict(arrowstyle="->", lw=1.5))
    ax.text(7.75, 1.9, "TCP :12347\n(ciphertext only)", fontsize=8)
    # receive chain
    _box(ax, 7.3, 0.35, 1.2, 0.6, "Verify HMAC\n+ seq", C["hmac"])
    for x, (t, c) in zip([6.0, 4.7, 3.4], [("AES$^{-1}$", C["aes"]), ("DES$^{-1}$", C["des"]),
                                           ("Affine$^{-1}$", C["affine"])]):
        _box(ax, x, 0.35, 1.15, 0.6, t, c)
    _box(ax, 1.9, 0.35, 1.3, 0.6, "Speaker /\nsaved WAV", "#7f8c8d")
    for x0, x1 in [(7.3, 7.15), (6.0, 5.85), (4.7, 4.55), (3.4, 3.2)]:
        ax.annotate("", (x1, 0.65), (x0, 0.65), arrowprops=dict(arrowstyle="->"))
    _box(ax, 8.55, 2.5, 1.35, 0.6, "RSA-2048\nkey exchange", "#2c3e50")
    ax.text(4.3, 1.6, "Handshake: RSA-OAEP master secret + RSA-PSS signed transcript\n"
                    "HKDF-SHA256 -> per-direction keys (Affine, DES, AES, MAC)\n"
                    "Full-duplex: the same chain runs B -> A with independent keys",
            ha="center", fontsize=8, style="italic")
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "fig_architecture.png"), dpi=220)
    plt.close(fig)


def pipeline_gif():
    """Animated GIF for the slides: a packet travelling through the three layers."""
    W, H = 900, 260
    try:
        font = ImageFont.truetype("arialbd.ttf", 18)
        small = ImageFont.truetype("arial.ttf", 14)
    except OSError:
        font = small = ImageFont.load_default()
    boxes = [("Voice", "#7f8c8d"), ("Affine", C["affine"]), ("DES", C["des"]),
             ("AES-256", C["aes"]), ("HMAC", C["hmac"]), ("Network", "#2c3e50")]
    bx = [30 + i * 145 for i in range(len(boxes))]
    rng = np.random.default_rng(0)
    frames = []
    steps = 60
    for f in range(steps):
        img = Image.new("RGB", (W, H), "white")
        d = ImageDraw.Draw(img)
        d.text((W // 2, 22), "SecureVoice: 3 sequential encryption layers", fill="black", font=font,
               anchor="mm")
        for x, (t, col) in zip(bx, boxes):
            d.rounded_rectangle((x, 90, x + 120, 150), 12, fill=col)
            d.text((x + 60, 120), t, fill="white", font=font, anchor="mm")
        for x in bx[:-1]:
            d.line((x + 120, 120, x + 145, 120), fill="black", width=3)
        pos = f / (steps - 1) * (bx[-1] - bx[0])
        stage = min(int(pos // 145), len(boxes) - 1)
        px = bx[0] + 60 + pos
        col = boxes[stage][1]
        d.ellipse((px - 14, 180, px + 14, 208), fill=col)
        if stage == 0:
            sample = "PCM: 00 01 FF FE 00 02 ..."
        else:
            sample = "CT:  " + " ".join(f"{v:02X}" for v in rng.integers(0, 256, 7)) + " ..."
        d.text((W // 2, 235), sample, fill=col, font=small, anchor="mm")
        frames.append(img)
    frames[0].save(os.path.join(FIG, "pipeline.gif"), save_all=True, append_images=frames[1:],
                   duration=70, loop=0)


if __name__ == "__main__":
    main()
