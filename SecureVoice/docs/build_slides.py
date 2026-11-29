"""Builds docs/SecureVoice_presentation.pptx (10 slides, 16:9) from results/figures."""
import json
import os

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN
from pptx.util import Emu, Inches, Pt

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIG = os.path.join(ROOT, "results", "figures")
M = json.load(open(os.path.join(ROOT, "results", "metrics.json")))

NAVY = RGBColor(0x1F, 0x2A, 0x44)
ACCENT = RGBColor(0x27, 0xAE, 0x60)
GREY = RGBColor(0x55, 0x5F, 0x6B)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)

prs = Presentation()
prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)
BLANK = prs.slide_layouts[6]
W, H = prs.slide_width, prs.slide_height


def rect(slide, x, y, w, h, color):
    s = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, x, y, w, h)
    s.fill.solid()
    s.fill.fore_color.rgb = color
    s.line.fill.background()
    return s


def text(slide, x, y, w, h, lines, size=18, color=NAVY, bold=False, align=PP_ALIGN.LEFT):
    tb = slide.shapes.add_textbox(x, y, w, h)
    tf = tb.text_frame
    tf.word_wrap = True
    if isinstance(lines, str):
        lines = [lines]
    for i, ln in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        b = bold
        if isinstance(ln, tuple):
            ln, b = ln
        p.text = ln
        p.alignment = align
        p.space_after = Pt(6)
        for r in p.runs:
            r.font.size, r.font.color.rgb, r.font.bold, r.font.name = Pt(size), color, b, "Calibri"
    return tb


def header(slide, title, n):
    rect(slide, 0, 0, W, Inches(1.0), NAVY)
    rect(slide, 0, Inches(1.0), W, Inches(0.06), ACCENT)
    text(slide, Inches(0.5), Inches(0.18), Inches(11), Inches(0.7), title, 30, WHITE, True)
    text(slide, Inches(12.2), Inches(7.0), Inches(1), Inches(0.4), f"{n}/10", 12, GREY,
         align=PP_ALIGN.RIGHT)
    text(slide, Inches(0.5), Inches(7.0), Inches(8), Inches(0.4),
         "CS401 Computer Security  |  MSA University  |  Fall 2026", 12, GREY)


def pic(slide, name, x, y, w=None, h=None):
    return slide.shapes.add_picture(os.path.join(FIG, name), x, y, w, h)


# 1 ---------------------------------------------------------------- title
s = prs.slides.add_slide(BLANK)
rect(s, 0, 0, W, H, NAVY)
rect(s, 0, Inches(4.55), W, Inches(0.08), ACCENT)
text(s, Inches(0.8), Inches(1.3), Inches(11.7), Inches(1.8),
     "SecureVoice", 54, WHITE, True)
text(s, Inches(0.8), Inches(2.45), Inches(11.7), Inches(1.6),
     "Full-Duplex Voice Messaging Protected by Three Sequential Cipher Layers "
     "(Affine → DES → AES-256) with RSA Key Exchange", 24, RGBColor(0xD6, 0xEA, 0xF8))
text(s, Inches(0.8), Inches(4.9), Inches(11.7), Inches(2.2), [
    "Noureen Mohammed  ·  ID 246173",
    "Ahmed Salah  ·  ID 247841",
    "Faculty of Computer Science, October University for Modern Sciences and Arts (MSA)",
    "CS401 Computer Security — Course Project, Fall 2026"], 18, WHITE)

# 2 ---------------------------------------------------------------- problem + contents
s = prs.slides.add_slide(BLANK)
header(s, "Problem & Contents", 2)
text(s, Inches(0.6), Inches(1.4), Inches(6.2), Inches(5.3), [
    ("Problem identification", True),
    "• Voice messages cross shared LAN / Wi-Fi networks in the clear",
    "• A Man-in-the-Middle can LISTEN (passive) or MODIFY / REPLAY / INJECT (active)",
    "• A single classical cipher keeps the statistics of speech visible",
    ("Goal", True),
    "• Protect ~1-minute voice messages in BOTH directions with 3 algorithms in sequential layers, "
    "authenticated key exchange and per-packet integrity"], 18)
text(s, Inches(7.2), Inches(1.4), Inches(5.6), Inches(5.3), [
    ("Contents", True), "1. Introduction & objectives", "2. Mathematical model",
    "3. System architecture", "4. Implementation & GUI", "5. Testing (unit / integration / UAT)",
    "6. Results", "7. MITM threats & defences", "8. Conclusion, future work, references"], 18)

# 3 ---------------------------------------------------------------- intro
s = prs.slides.add_slide(BLANK)
header(s, "Introduction & Objectives", 3)
text(s, Inches(0.6), Inches(1.4), Inches(7.0), Inches(5.4), [
    "• Python 3 application: SENDER (Laptop A) ↔ RECEIVER (Laptop B) over TCP port 12347",
    "• Record (mic) or load a WAV voice message, up to 60 s, 16 kHz mono",
    "• Layer 1 — Affine cipher over Z₂₅₆ (traditional cipher)",
    "• Layer 2 — DES-CBC, 56-bit key (modern symmetric)",
    "• Layer 3 — AES-256-CBC (modern symmetric)",
    "• RSA-2048 OAEP key transport + RSA-PSS signatures",
    "• HMAC-SHA256 + sequence numbers on every packet",
    "• Full duplex: both sides send and receive at the same time"], 18)
pic(s, "pipeline.gif", Inches(7.7), Inches(2.2), w=Inches(5.3))
text(s, Inches(7.7), Inches(4.3), Inches(5.3), Inches(0.5), "Animated: a packet passing the layers", 12,
     GREY, align=PP_ALIGN.CENTER)

# 4 ---------------------------------------------------------------- math model
s = prs.slides.add_slide(BLANK)
header(s, "Mathematical Model", 4)
text(s, Inches(0.6), Inches(1.35), Inches(12.2), Inches(5.5), [
    ("L1  Affine:", True), "    cᵢ = (a·pᵢ + b) mod 256,   pᵢ = a⁻¹(cᵢ − b) mod 256,   gcd(a,256)=1  →  128×256 = 32 768 keys",
    ("L2  DES-CBC:", True), "    Cⱼ = DES_KD( L1ⱼ ⊕ Cⱼ₋₁ ),   C₀ = random IV (64 bit)",
    ("L3  AES-256-CBC:", True), "    Cⱼ = AES_KA( L2ⱼ ⊕ Cⱼ₋₁ ),   C₀ = random IV (128 bit)",
    ("Integrity:", True), "    T = HMAC-SHA256( K_M , \"SV1\" ‖ seq ‖ C )      packet = seq ‖ C ‖ T",
    ("Key establishment:", True),
    "    M ← random 256 bit;  send RSA-OAEP_pkB(M) + RSA-PSS signature over transcript",
    "    (a, b, K_D, K_A, K_M) = HKDF-SHA256(M, direction)   — independent keys per direction"], 19)

# 5 ---------------------------------------------------------------- architecture
s = prs.slides.add_slide(BLANK)
header(s, "System Architecture", 5)
pic(s, "fig_architecture.png", Inches(0.4), Inches(1.3), w=Inches(12.5))
text(s, Inches(0.6), Inches(5.95), Inches(12.2), Inches(1.0),
     "Receiver binds 0.0.0.0:12347 · Sender connects to receiver IP · frames: length(4) ‖ type(1) ‖ payload "
     "· audio chunk = 4096 bytes (128 ms)", 15, GREY)

# 6 ---------------------------------------------------------------- GUI
s = prs.slides.add_slide(BLANK)
header(s, "Implementation & GUI", 6)
pic(s, "gui_sender.png", Inches(0.4), Inches(1.4), w=Inches(7.6))
text(s, Inches(8.3), Inches(1.4), Inches(4.7), Inches(5.4), [
    ("Stack", True), "Python 3 · socket · threading · PyCryptodome · sounddevice · Tkinter",
    ("GUI features", True), "• own RSA fingerprint + peer pinning", "• choose layers (sender)",
    "• record / load / preview / send", "• received list with SHA-256 status", "• colour-coded security log",
    "• live packet counters"], 16)

# 7 ---------------------------------------------------------------- tests
s = prs.slides.add_slide(BLANK)
header(s, "Testing", 7)
u, it, mt = M["tests"]["Unit"], M["tests"]["Integration"], M["tests"]["MITM"]
tot = sum(u) + sum(it) + sum(mt)
pic(s, "fig_tests.png", Inches(0.5), Inches(1.5), w=Inches(5.0))
text(s, Inches(5.8), Inches(1.35), Inches(7.2), Inches(5.6), [
    (f"All {u[0] + it[0] + mt[0]}/{tot} automated tests pass (pytest)", True),
    (f"Unit: {u[0]}/{sum(u)} (14 case studies)", True),
    "Affine / DES / AES round trips · wrong key · entropy · HMAC detects 1 flipped bit · replay rejected · "
    "RSA OAEP + PSS",
    (f"Integration: {it[0]}/{sum(it)} (7 scenarios, real TCP)", True),
    "60-s message bit-exact · full duplex 30+30 s · wrong fingerprint aborts · 5 messages, 0 rejections",
    (f"MITM: {mt[0]}/{sum(mt)} (Sender→MITM→Receiver)", True),
    "transparent relay · affine cracked + voice stolen · tamper/replay/inject rejected · key substitution",
    ("Errors found & fixed", True),
    "socket close race · GUI update from worker thread · incomplete MITM module completed",
    ("UAT: 3 laptops — Source, MITM, Destination, 1-min voice, both directions", True)], 15)

# 8 ---------------------------------------------------------------- results
s = prs.slides.add_slide(BLANK)
header(s, "Results", 8)
pic(s, "fig_histograms.png", Inches(0.3), Inches(1.25), w=Inches(12.7))
pic(s, "fig_timing.png", Inches(0.5), Inches(4.75), h=Inches(2.2))
e, t = M["entropy"], M["timing_ms_60s"]["Full pipeline + HMAC"]
text(s, Inches(5.2), Inches(4.85), Inches(7.8), Inches(2.1), [
    f"• Entropy: plain {e['Plaintext PCM']:.3f} → Affine {e['After L1 Affine']:.3f} → DES "
    f"{e['After L2 DES']:.4f} → AES {e['After L3 AES-256']:.4f} bits/byte",
    "• Affine alone keeps speech statistics (frequency-analysis risk); DES/AES flatten them",
    f"• 60-s message: encrypt {t[0]:.0f} ms, decrypt {t[1]:.0f} ms (≈0.16 % of audio time)",
    "• Overhead ≈ 2 % per 4096-byte chunk · decrypted audio identical to original"], 15)

# 9 ---------------------------------------------------------------- MITM
s = prs.slides.add_slide(BLANK)
header(s, "MITM: Threats & Defences", 9)
rows = [("Attack (MITM laptop)", "Defence", "Evidence"),
        ("Passive: eavesdropping", "3 layers, entropy ≈ 8", "UT-08, MT-02"),
        ("Passive: frequency analysis", "DES/AES hide statistics", "MT-02/03"),
        ("Passive: brute force", "AES-256 key space", "Key-space chart"),
        ("Active: modify packet", "HMAC-SHA256", "UT-09, MT-04"),
        ("Active: replay", "Sequence numbers", "UT-10, MT-06"),
        ("Active: reflect to sender", "Per-direction keys", "UT-11"),
        ("Active: key substitution", "Fingerprint pin + signed transcript", "MT-07")]
tbl = s.shapes.add_table(len(rows), 3, Inches(0.5), Inches(1.4), Inches(8.2), Inches(4.6)).table
for r, row in enumerate(rows):
    for c, val in enumerate(row):
        cell = tbl.cell(r, c)
        cell.text = val
        for p in cell.text_frame.paragraphs:
            for run in p.runs:
                run.font.size = Pt(14)
                run.font.bold = r == 0
                run.font.color.rgb = WHITE if r == 0 else NAVY
        cell.fill.solid()
        cell.fill.fore_color.rgb = NAVY if r == 0 else (RGBColor(0xEE, 0xF2, 0xF7) if r % 2 else WHITE)
tbl.columns[0].width, tbl.columns[1].width, tbl.columns[2].width = Inches(3.0), Inches(3.4), Inches(1.8)
pic(s, "fig_cryptanalysis.png", Inches(8.85), Inches(1.5), w=Inches(4.3))
text(s, Inches(8.85), Inches(3.5), Inches(4.3), Inches(3.3), [
    ("Verified live (3 nodes)", True),
    "• Affine alone: key recovered, voice stolen",
    "• 3 layers: attack fails, entropy ≈ 8",
    "• Tamper / replay / inject: all rejected",
    "• Key substitution: blocked by pinning",
    "• Insider: CUT + impersonate sender's voice",
    "• ARP spoofing to intercept the LAN"], 12, GREY)

# 10 --------------------------------------------------------------- conclusion
s = prs.slides.add_slide(BLANK)
header(s, "Conclusion · Future Work · References", 10)
text(s, Inches(0.5), Inches(1.3), Inches(6.2), Inches(5.6), [
    ("Conclusion", True),
    "• Affine → DES → AES-256 cascade + RSA + HMAC protects 1-min voice in both directions",
    "• 29/29 automated tests pass; ~93 ms per minute of audio",
    ("Future work", True),
    "• AES-GCM (AEAD) · ephemeral Diffie-Hellman (forward secrecy)",
    "• live UDP streaming with jitter buffer · one-to-many broadcast",
    ("Acknowledgment", True),
    "Thanks to the CS401 instructor and TAs, MSA University."], 16)
text(s, Inches(6.9), Inches(1.3), Inches(6.0), Inches(5.6), [
    ("References", True),
    "[1] W. Stallings, Cryptography and Network Security, 8th ed., 2020",
    "[2] B. A. Forouzan, Cryptography and Network Security, 2008",
    "[3] NIST FIPS 46-3 (DES), 1999;  FIPS 197 (AES), 2001",
    "[4] Maurer & Massey, Cascade ciphers, J. Cryptology, 1993",
    "[5] Merkle & Hellman, On the security of multiple encryption, CACM, 1981",
    "[6] Rivest, Shamir, Adleman, CACM, 1978;  RFC 8017 (PKCS #1)",
    "[7] RFC 2104 (HMAC);  RFC 5869 (HKDF);  RFC 3711 (SRTP)",
    "[8] C. E. Shannon, Bell Syst. Tech. J., 1949"], 13)

out = os.path.join(ROOT, "docs", "SecureVoice_presentation.pptx")
prs.save(out)
print("saved", out)
