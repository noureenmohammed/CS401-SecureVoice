"""Builds docs/SecureVoiceAES_presentation.pptx (10 slides, 16:9)."""
import json
import os

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN
from pptx.util import Inches, Pt

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIG = os.path.join(ROOT, "results", "figures")
M = json.load(open(os.path.join(ROOT, "results", "metrics.json")))

NAVY = RGBColor(0x15, 0x3A, 0x2B)
ACCENT = RGBColor(0x27, 0xAE, 0x60)
GREY = RGBColor(0x55, 0x5F, 0x6B)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)

prs = Presentation()
prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)
BLANK = prs.slide_layouts[6]
W, H = prs.slide_width, prs.slide_height


def rect(s, x, y, w, h, color):
    sh = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, x, y, w, h)
    sh.fill.solid(); sh.fill.fore_color.rgb = color; sh.line.fill.background()
    return sh


def text(s, x, y, w, h, lines, size=18, color=NAVY, bold=False, align=PP_ALIGN.LEFT):
    tf = s.shapes.add_textbox(x, y, w, h).text_frame
    tf.word_wrap = True
    if isinstance(lines, str):
        lines = [lines]
    for i, ln in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        b = bold
        if isinstance(ln, tuple):
            ln, b = ln
        p.text = ln; p.alignment = align; p.space_after = Pt(6)
        for r in p.runs:
            r.font.size, r.font.color.rgb, r.font.bold, r.font.name = Pt(size), color, b, "Calibri"


def header(s, title, n):
    rect(s, 0, 0, W, Inches(1.0), NAVY)
    rect(s, 0, Inches(1.0), W, Inches(0.06), ACCENT)
    text(s, Inches(0.5), Inches(0.18), Inches(11), Inches(0.7), title, 30, WHITE, True)
    text(s, Inches(12.2), Inches(7.0), Inches(1), Inches(0.4), f"{n}/10", 12, GREY, align=PP_ALIGN.RIGHT)
    text(s, Inches(0.5), Inches(7.0), Inches(9), Inches(0.4),
         "CS401 Computer Security  |  MSA University  |  Fall 2026", 12, GREY)


def pic(s, name, x, y, w=None, h=None):
    return s.shapes.add_picture(os.path.join(FIG, name), x, y, w, h)


# 1 title
s = prs.slides.add_slide(BLANK)
rect(s, 0, 0, W, H, NAVY)
rect(s, 0, Inches(4.55), W, Inches(0.08), ACCENT)
text(s, Inches(0.8), Inches(1.3), Inches(11.7), Inches(1.6), "SecureVoiceAES", 52, WHITE, True)
text(s, Inches(0.8), Inches(2.5), Inches(11.7), Inches(1.6),
     "Full-Duplex Voice Messaging Secured by a Single Algorithm: AES-256-GCM", 24,
     RGBColor(0xCF, 0xEC, 0xDB))
text(s, Inches(0.8), Inches(4.9), Inches(11.7), Inches(2.2), [
    "Noureen Mohammed  ·  ID 246173",
    "Ahmed Salah  ·  ID 247841",
    "Faculty of Computer Science, October University for Modern Sciences and Arts (MSA)",
    "CS401 Computer Security — Course Project, Fall 2026"], 18, WHITE)

# 2 problem + contents
s = prs.slides.add_slide(BLANK); header(s, "Problem & Contents", 2)
text(s, Inches(0.6), Inches(1.4), Inches(6.2), Inches(5.3), [
    ("Problem", True),
    "• Voice crosses shared networks in the clear",
    "• A Man-in-the-Middle can LISTEN or MODIFY / REPLAY / INJECT",
    ("Goal", True),
    "• Protect ~1-minute voice both ways using ONE algorithm",
    "• That one algorithm must give confidentiality AND integrity AND replay protection"], 18)
text(s, Inches(7.2), Inches(1.4), Inches(5.6), Inches(5.3), [
    ("Contents", True), "1. Why AES-256-GCM alone", "2. Construction & key setup",
    "3. Architecture", "4. Implementation & GUI", "5. Testing (23 tests)",
    "6. Results & performance", "7. MITM: passive & active", "8. Conclusion & references"], 18)

# 3 why GCM
s = prs.slides.add_slide(BLANK); header(s, "Why AES-256-GCM Alone", 3)
text(s, Inches(0.6), Inches(1.4), Inches(7.0), Inches(5.4), [
    "AES-256-GCM is an AUTHENTICATED mode — from ONE primitive:",
    "• Confidentiality — AES-256 counter-mode core",
    "• Integrity + authenticity — 128-bit GCM tag (no separate HMAC)",
    "• Replay protection — packet sequence number used as the GCM nonce",
    "",
    "So no DES, no RSA, no extra MAC are needed.",
    "Key: PBKDF2(passphrase) — a password hash for key setup only,",
    "not a second message cipher."], 18)
pic(s, "pipeline.gif", Inches(7.8), Inches(2.3), w=Inches(5.2))
text(s, Inches(7.8), Inches(4.3), Inches(5.2), Inches(0.5), "Animated: voice → AES-256-GCM → network",
     12, GREY, align=PP_ALIGN.CENTER)

# 4 construction
s = prs.slides.add_slide(BLANK); header(s, "Construction & Key Setup", 4)
text(s, Inches(0.6), Inches(1.35), Inches(12.2), Inches(5.5), [
    ("Per-packet protection:", True),
    "    nonce N = 0³² ‖ seq      (C, T) = AES-256-GCM-Enc(K, N, chunk)",
    "    packet = seq(8) ‖ ciphertext C ‖ tag T(16)",
    "    accept only if the 128-bit tag T verifies AND seq > last seq",
    ("Key establishment (no RSA):", True),
    "    both send a 16-byte nonce;  M = PBKDF2(passphrase, nonce_c ‖ nonce_s, 200k, SHA-256)",
    "    per-direction key K_d = AES-ECB_M(label0) ‖ AES-ECB_M(label1)   (AES used to split keys)",
    "    CONFIRM = AES-GCM(fixed token)  →  both prove they know the passphrase;",
    "    a wrong passphrase fails the tag → handshake aborts (MITM without the key is blocked)."], 19)

# 5 architecture
s = prs.slides.add_slide(BLANK); header(s, "System Architecture", 5)
pic(s, "fig_architecture.png", Inches(0.5), Inches(1.4), w=Inches(12.3))
text(s, Inches(0.6), Inches(5.6), Inches(12.2), Inches(1.0),
     "Receiver binds 0.0.0.0:12357 · Sender connects to receiver IP · audio chunk = 4096 bytes · "
     "full duplex with an independent AES-GCM key per direction", 15, GREY)

# 6 GUI
s = prs.slides.add_slide(BLANK); header(s, "Implementation & GUI", 6)
pic(s, "gui_sender.png", Inches(0.4), Inches(1.4), w=Inches(7.6))
text(s, Inches(8.3), Inches(1.4), Inches(4.7), Inches(5.4), [
    ("Stack", True), "Python 3 · socket · threading · PyCryptodome (AES-GCM, PBKDF2) · sounddevice · Tkinter",
    ("GUI", True), "• shared passphrase (same on both)", "• record / load / preview / send",
    "• received list with SHA-256 status", "• colour-coded security log", "• live packet counters"], 16)

# 7 tests
s = prs.slides.add_slide(BLANK); header(s, "Testing", 7)
u, it, mt = M["tests"]["Unit"], M["tests"]["Integration"], M["tests"]["MITM"]
pic(s, "fig_tests.png", Inches(0.5), Inches(1.5), w=Inches(5.0))
text(s, Inches(5.8), Inches(1.35), Inches(7.2), Inches(5.6), [
    (f"All {u[0]+it[0]+mt[0]}/{sum(u)+sum(it)+sum(mt)} automated tests pass", True),
    (f"Unit: {u[0]}/{sum(u)}", True),
    "GCM round trip · tamper detected · wrong key/nonce · key-size enforced · passphrase KDF · entropy · replay",
    (f"Integration: {it[0]}/{sum(it)} (real TCP)", True),
    "handshake · 60-s bit-exact · full duplex · text · wrong passphrase aborts · 5 messages, 0 rejections",
    (f"MITM: {mt[0]}/{sum(mt)}", True),
    "relay · capture random · AES-256 infeasible · tamper/replay/inject rejected · insider vs wrong-passphrase",
    ("UAT: 3 laptops — Source, MITM, Destination, 1-min voice, both directions", True)], 15)

# 8 results
s = prs.slides.add_slide(BLANK); header(s, "Results & Performance", 8)
pic(s, "fig_histograms.png", Inches(0.4), Inches(1.3), w=Inches(7.2))
pic(s, "fig_timing.png", Inches(0.6), Inches(4.8), w=Inches(4.6))
e, t = M["entropy"], M["timing"]
text(s, Inches(7.9), Inches(1.5), Inches(5.1), Inches(5.0), [
    (f"Entropy: {e['plaintext']:.2f} → {e['ciphertext']:.4f} bits/byte", True),
    "ciphertext is statistically flat — nothing leaks",
    (f"60-s message encrypted in {t['encrypt_60s_ms']:.1f} ms", True),
    f"seal a 4 KB chunk ≈ {t['seal_per_4k_chunk_us']:.0f} µs",
    f"handshake (PBKDF2) ≈ {t['handshake_pbkdf2_ms']:.0f} ms, once",
    ("Overhead: 24 bytes/packet (seq+tag) ≈ 0.6 %", True),
    "decrypted audio identical to the original"], 15)

# 9 MITM
s = prs.slides.add_slide(BLANK); header(s, "MITM: Passive & Active", 9)
rows = [("Attack (MITM)", "Stopped by", "Evidence"),
        ("Eavesdropping", "AES-256 confidentiality", "MT-02"),
        ("Brute force", "256-bit key space", "~10⁶³ yr"),
        ("Modify packet", "GCM 128-bit tag", "UT-02, MT-03"),
        ("Inject forged", "GCM tag (no key)", "MT-03"),
        ("Replay", "sequence = nonce", "UT-09, MT-05"),
        ("Drop", "detected as a gap", "MT-04"),
        ("Key-less MITM", "AES-GCM confirmation", "MT-07")]
tbl = s.shapes.add_table(len(rows), 3, Inches(0.5), Inches(1.4), Inches(8.0), Inches(4.6)).table
for r, row in enumerate(rows):
    for c, val in enumerate(row):
        cell = tbl.cell(r, c); cell.text = val
        for p in cell.text_frame.paragraphs:
            for run in p.runs:
                run.font.size = Pt(14); run.font.bold = r == 0
                run.font.color.rgb = WHITE if r == 0 else NAVY
        cell.fill.solid(); cell.fill.fore_color.rgb = NAVY if r == 0 else (RGBColor(0xED, 0xF5, 0xEF) if r % 2 else WHITE)
tbl.columns[0].width, tbl.columns[1].width, tbl.columns[2].width = Inches(2.8), Inches(3.2), Inches(2.0)
pic(s, "fig_keyspace.png", Inches(8.8), Inches(1.6), w=Inches(4.3))
text(s, Inches(8.8), Inches(4.0), Inches(4.3), Inches(2.8), [
    ("Verified live (3 nodes)", True),
    "• ciphertext random (entropy ≈ 8)",
    "• tamper / replay / inject: all rejected",
    "• only an INSIDER (passphrase) can read",
    "• insider: CUT + impersonate sender's voice",
    "• ARP spoofing to intercept the LAN"], 12, GREY)

# 10 conclusion
s = prs.slides.add_slide(BLANK); header(s, "Conclusion · References", 10)
text(s, Inches(0.5), Inches(1.3), Inches(6.2), Inches(5.6), [
    ("Conclusion", True),
    "• One algorithm, AES-256-GCM, gives confidentiality + integrity + authenticity + replay resistance",
    "• 23/23 tests pass; ~2.5 ms per minute of audio",
    "• An authenticated mode removes the need for a separate MAC or a second cipher",
    ("Future work", True),
    "• ephemeral key agreement (forward secrecy)",
    "• AES-GCM-SIV (nonce-misuse resistance) · UDP streaming",
    ("Acknowledgment", True),
    "Thanks to the CS401 instructor and TAs, MSA University."], 16)
text(s, Inches(6.9), Inches(1.3), Inches(6.0), Inches(5.6), [
    ("References", True),
    "[1] NIST FIPS 197 (AES), 2001",
    "[2] NIST SP 800-38D (GCM/GMAC), 2007",
    "[3] Bellare & Namprempre, Authenticated encryption, ASIACRYPT 2000",
    "[4] RFC 8018 (PKCS #5, PBKDF2), 2017",
    "[5] McGrew & Viega, Security & performance of GCM, INDOCRYPT 2004",
    "[6] W. Stallings, Cryptography and Network Security, 8th ed., 2020",
    "[7] B. A. Forouzan, Cryptography and Network Security, 2008"], 13)

out = os.path.join(ROOT, "docs", "SecureVoiceAES_presentation.pptx")
prs.save(out)
print("saved", out)
