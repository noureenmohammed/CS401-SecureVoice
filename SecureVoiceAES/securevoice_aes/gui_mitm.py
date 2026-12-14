"""Tkinter GUI for the MAN-IN-THE-MIDDLE laptop (AES-256-GCM project).

    SENDER  --TCP-->  MITM :12357  --TCP-->  RECEIVER

The sender is pointed at this laptop. The MITM relays frames and can run passive
analysis and active attacks. If the operator types the shared passphrase, the
"insider" attack reads everything; without it, AES-GCM blocks all attacks.
"""
from __future__ import annotations

import os
import queue
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk

from . import CHANNELS, DEFAULT_PORT, SAMPLE_RATE, SAMPLE_WIDTH
from .audio import Player, Recorder, audio_available, play_pcm
from .bruteforce import (CHARSETS, WIFI_SECONDS_PER_TRY, PassphraseCracker, WifiCracker,
                         count_all, estimate_label, iter_all, scan_wifi_networks)
from .gui_peer import to_mono16k
from .mitm import DIR_LABEL, MitmProxy
from .protocol import load_wav

if os.name == "nt":
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class MitmApp:
    def __init__(self):
        self.events: queue.Queue = queue.Queue()
        self.proxy: MitmProxy | None = None
        self.player = Player()          # insider: live playback of the intercepted voice
        self._rx_playing = False
        self._static_playing = False    # relay (no key): playing raw ciphertext as static
        self.root = tk.Tk()
        self.root.title("SecureVoiceAES - MITM (attacker laptop)")
        self.root.geometry("1180x920")
        self.root.minsize(1000, 640)
        self._build()
        self.root.after(100, self._poll)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._apply_env()

    def _apply_env(self):
        e = os.environ
        for key, var in (("SV_LISTEN", "listen"), ("SV_TARGET", "target"), ("SV_TPORT", "tport")):
            if e.get(key):
                self.vars[var].set(e[key])
        if e.get("SV_MITM_PASS"):
            self.pass_var.set(e["SV_MITM_PASS"])
        if e.get("SV_AUTO") == "1":
            self.root.after(400, self._start)

    def _build(self):
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("T.TLabel", font=("Segoe UI", 15, "bold"))

        top = ttk.Frame(self.root, padding=8)
        top.pack(fill="x")
        ttk.Label(top, text="SecureVoiceAES  |  MITM (attacker laptop)", style="T.TLabel").pack(side="left")
        self.status = ttk.Label(top, text="STOPPED", foreground="#b00020", font=("Segoe UI", 10, "bold"))
        self.status.pack(side="right")

        body = ttk.Frame(self.root, padding=(8, 0, 8, 8))
        body.pack(fill="both", expand=True)

        # --- scrollable left column (so every section is reachable on short screens) ---
        left_container = ttk.Frame(body)
        left_container.pack(side="left", fill="y")
        left_canvas = tk.Canvas(left_container, width=420, highlightthickness=0, borderwidth=0)
        left_scroll = ttk.Scrollbar(left_container, orient="vertical", command=left_canvas.yview)
        left_canvas.configure(yscrollcommand=left_scroll.set)
        left_scroll.pack(side="right", fill="y")
        left_canvas.pack(side="left", fill="y", expand=False)
        left = ttk.Frame(left_canvas)
        left_window = left_canvas.create_window((0, 0), window=left, anchor="nw")

        def _on_left_config(_e=None):
            left_canvas.configure(scrollregion=left_canvas.bbox("all"))
            w = left.winfo_reqwidth()
            if w > 1:
                left_canvas.configure(width=w)
                left_canvas.itemconfigure(left_window, width=w)
        left.bind("<Configure>", _on_left_config)

        def _on_wheel(event):
            left_canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")
        left_canvas.bind("<Enter>", lambda e: left_canvas.bind_all("<MouseWheel>", _on_wheel))
        left_canvas.bind("<Leave>", lambda e: left_canvas.unbind_all("<MouseWheel>"))

        right = ttk.Frame(body)
        right.pack(side="left", fill="both", expand=True, padx=(8, 0))

        cfg = ttk.LabelFrame(left, text="1. Proxy", padding=8)
        cfg.pack(fill="x")
        rows = [("Listen port (sender connects here)", "listen", str(DEFAULT_PORT)),
                ("Receiver IP (real destination)", "target", "127.0.0.1"),
                ("Receiver port", "tport", str(DEFAULT_PORT))]
        self.vars = {}
        for i, (lab, key, val) in enumerate(rows):
            ttk.Label(cfg, text=lab).grid(row=i, column=0, sticky="w")
            self.vars[key] = tk.StringVar(self.root, value=val)
            ttk.Entry(cfg, textvariable=self.vars[key], width=18).grid(row=i, column=1, sticky="we")
        ttk.Label(cfg, text="Passphrase (INSIDER only)").grid(row=3, column=0, sticky="w")
        self.pass_var = tk.StringVar(self.root)
        ttk.Entry(cfg, textvariable=self.pass_var, width=18, show="*").grid(row=3, column=1, sticky="we")
        ttk.Label(cfg, text="(empty = relay only; GCM blocks attacks)",
                  foreground="#777").grid(row=4, column=0, columnspan=2, sticky="w")
        self.start_btn = ttk.Button(cfg, text="Start intercepting", command=self._start)
        self.start_btn.grid(row=5, column=0, columnspan=2, sticky="we", pady=(4, 0))
        ttk.Button(cfg, text="Stop", command=self._stop).grid(row=6, column=0, columnspan=2, sticky="we",
                                                              pady=(4, 0))

        passive = ttk.LabelFrame(left, text="2. Passive hacking (eavesdrop)", padding=8)
        passive.pack(fill="x", pady=(8, 0))
        ttk.Label(passive, text="Direction").pack(anchor="w")
        self.dir_var = tk.StringVar(self.root, value="c2s")
        for d in ("c2s", "s2c"):
            ttk.Radiobutton(passive, text=DIR_LABEL[d], variable=self.dir_var, value=d).pack(anchor="w")
        ttk.Button(passive, text="Analyze ciphertext (entropy/histogram)",
                   command=self._analyze).pack(fill="x", pady=(4, 0))
        ttk.Button(passive, text="Attack AES-256 (brute-force feasibility)",
                   command=self._attack_aes).pack(fill="x", pady=2)

        active = ttk.LabelFrame(left, text="3. Active hacking", padding=8)
        active.pack(fill="x", pady=(8, 0))
        ttk.Button(active, text="TAMPER next 3 packets", command=lambda: self._do("tamper")).pack(fill="x")
        ttk.Button(active, text="DROP next 3 packets", command=lambda: self._do("drop")).pack(fill="x", pady=2)
        ttk.Button(active, text="REPLAY last packet", command=lambda: self._do("replay")).pack(fill="x")
        ttk.Label(active, text="Forged text to inject:").pack(anchor="w", pady=(4, 0))
        self.inject_var = tk.StringVar(self.root, value="INJECTED BY MITM")
        ttk.Entry(active, textvariable=self.inject_var).pack(fill="x")
        ttk.Button(active, text="INJECT this text", command=lambda: self._do("inject")).pack(fill="x", pady=2)

        # ---- live ON/OFF state of each active attack (for the selected direction) ----
        state = ttk.LabelFrame(left, text="Active attack state (selected direction)", padding=8)
        state.pack(fill="x", pady=(8, 0))
        self.ind = {}
        self._fired = {"replay": 0.0, "inject": 0.0}
        for key, lab in (("tamper", "TAMPER"), ("drop", "DROP"),
                         ("replay", "REPLAY"), ("inject", "INJECT"), ("cut", "CUT")):
            row = ttk.Frame(state)
            row.pack(fill="x")
            dot = tk.Label(row, text="●", fg="#888", font=("Segoe UI", 12))
            dot.pack(side="left")
            txt = ttk.Label(row, text=f"{lab}: off")
            txt.pack(side="left", padx=(4, 0))
            self.ind[key] = (dot, txt, lab)

        hij = ttk.LabelFrame(left, text="4. Hijack + voice impersonation", padding=8)
        hij.pack(fill="x", pady=(8, 0))
        ttk.Label(hij, text="(needs INSIDER passphrase + captured voice)",
                  foreground="#777").pack(anchor="w")
        # insider wiretap: hear the sender's real voice live as it is intercepted
        self.listen_var = tk.BooleanVar(self.root, value=True)
        self.listen_cb = ttk.Checkbutton(
            hij, text="🎧 Listen to the Sender's voice LIVE (wiretap)", variable=self.listen_var)
        self.listen_cb.pack(anchor="w", pady=(2, 0))
        self.listen_lbl = ttk.Label(hij, text="with key → clear voice  |  no key → only static",
                                    foreground="#555", font=("Consolas", 8))
        self.listen_lbl.pack(anchor="w")
        if not audio_available():
            self.listen_cb.configure(state="disabled")
        self.cut_btn = ttk.Button(hij, text="CUT the Sender", command=lambda: self._do("cut"))
        self.cut_btn.pack(fill="x", pady=(4, 0))

        # ---- choose the fake voice that will be sent to the receiver ----
        self._fake_pcm: bytes = b""
        self.fake_recorder: Recorder | None = None
        self.fake_buf = bytearray()
        fv = ttk.Frame(hij)
        fv.pack(fill="x", pady=(4, 0))
        ttk.Label(fv, text="Fake voice:").pack(side="left")
        self.fake_rec_btn = ttk.Button(fv, text="● Record", width=9, command=self._toggle_fake_rec)
        self.fake_rec_btn.pack(side="left", padx=2)
        ttk.Button(fv, text="Load WAV...", width=10, command=self._load_fake).pack(side="left", padx=2)
        ttk.Button(fv, text="▶", width=3, command=self._preview_fake).pack(side="left")
        self.fake_lbl = ttk.Label(hij, text="using the SENDER's captured voice (default)",
                                  foreground="#555")
        self.fake_lbl.pack(anchor="w")
        if not audio_available():
            self.fake_rec_btn.configure(state="disabled")
        ttk.Button(hij, text="CUT & IMPERSONATE",
                   command=lambda: self._do("impersonate")).pack(fill="x", pady=(4, 2))

        statf = ttk.LabelFrame(right, text="Captured traffic", padding=8)
        statf.pack(fill="x")
        self.stat_lbl = ttk.Label(statf, text="no session yet", font=("Consolas", 9))
        self.stat_lbl.pack(anchor="w")

        # ---- 5. Brute-force the passphrase (offline, from the captured handshake) ----
        self.cracker = None
        crackf = ttk.LabelFrame(right, text="5. Brute-force the passphrase (offline)", padding=8)
        crackf.pack(fill="x", pady=(8, 0))
        crow = ttk.Frame(crackf)
        crow.pack(fill="x")
        self.crack_btn = ttk.Button(crow, text="Start brute force", command=self._toggle_crack)
        self.crack_btn.pack(side="left")
        ttk.Label(crow, text="tries the handshake the sender already sent",
                  foreground="#777").pack(side="left", padx=6)
        self.crack_prog = ttk.Progressbar(crackf, mode="indeterminate")
        self.crack_prog.pack(fill="x", pady=(4, 2))
        self.crack_lbl = ttk.Label(crackf, text="idle", font=("Consolas", 9))
        self.crack_lbl.pack(anchor="w")

        # ---- 6. Brute-force the Wi-Fi (online, netsh) - AUTHORIZED networks only ----
        self.wifi_cracker = None
        self.wifi_wordlist_path = None
        self.wifi_file_count = 0
        wifif = ttk.LabelFrame(right, text="6. Brute-force the Wi-Fi  (your own hotspot only)", padding=8)
        wifif.pack(fill="x", pady=(8, 0))

        # SSID picker: Scan the air and choose, so a typo can't ruin the run
        wrow = ttk.Frame(wifif)
        wrow.pack(fill="x")
        ttk.Label(wrow, text="Network:").pack(side="left")
        self.wifi_ssid_var = tk.StringVar(self.root)
        self.wifi_ssid_cb = ttk.Combobox(wrow, textvariable=self.wifi_ssid_var, width=22, values=[])
        self.wifi_ssid_cb.pack(side="left", padx=4)
        self.wifi_scan_btn = ttk.Button(wrow, text="🔍 Scan", width=8, command=self._scan_wifi)
        self.wifi_scan_btn.pack(side="left")

        # Wordlist mode: (1) digits only - you pick the length, (2) your wordlist file,
        # (3) ALL combinations of a chosen charset.
        mrow = ttk.Frame(wifif)
        mrow.pack(fill="x", pady=(4, 0))
        ttk.Label(mrow, text="Try:").pack(side="left")
        self.wifi_mode_var = tk.StringVar(self.root, value="digits")
        for val, txt in (("digits", "Digits (0-9)"), ("file", "Wordlist file"), ("all", "ALL combos")):
            ttk.Radiobutton(mrow, text=txt, value=val, variable=self.wifi_mode_var,
                            command=self._wifi_mode_changed).pack(side="left", padx=2)
        self.wifi_file_btn = ttk.Button(mrow, text="Load…", width=7, command=self._load_wifi_wordlist)
        self.wifi_file_btn.pack(side="left", padx=2)

        # length (used by Digits + ALL) and charset (used by ALL only)
        arow = ttk.Frame(wifif)
        arow.pack(fill="x", pady=(4, 0))
        ttk.Label(arow, text="len").pack(side="left")
        self.wifi_minlen_var = tk.IntVar(self.root, value=8)
        self.wifi_maxlen_var = tk.IntVar(self.root, value=8)
        tk.Spinbox(arow, from_=8, to=63, width=3, textvariable=self.wifi_minlen_var,
                   command=self._wifi_update_estimate).pack(side="left", padx=2)
        ttk.Label(arow, text="-").pack(side="left")
        tk.Spinbox(arow, from_=8, to=63, width=3, textvariable=self.wifi_maxlen_var,
                   command=self._wifi_update_estimate).pack(side="left", padx=2)
        ttk.Label(arow, text="   charset (ALL):").pack(side="left")
        self.wifi_charset_var = tk.StringVar(self.root, value="letters + digits")
        self.wifi_charset_cb = ttk.Combobox(arow, textvariable=self.wifi_charset_var, width=16,
                                            state="disabled", values=list(CHARSETS.keys()))
        self.wifi_charset_cb.pack(side="left", padx=4)
        self.wifi_charset_cb.bind("<<ComboboxSelected>>", lambda _e: self._wifi_update_estimate())

        # estimated time banner (the "you'll be here forever" line)
        self.wifi_est_lbl = ttk.Label(wifif, text="", font=("Consolas", 9, "bold"), foreground="#b26a00")
        self.wifi_est_lbl.pack(anchor="w", pady=(4, 0))

        self.wifi_btn = ttk.Button(wifif, text="Start Wi-Fi brute force", command=self._toggle_wifi)
        self.wifi_btn.pack(fill="x", pady=(4, 2))
        self.wifi_prog = ttk.Progressbar(wifif, mode="indeterminate")
        self.wifi_prog.pack(fill="x", pady=(0, 2))
        self.wifi_lbl = ttk.Label(wifif, text="idle (needs Windows + your own hotspot)", font=("Consolas", 9))
        self.wifi_lbl.pack(anchor="w")
        self._wifi_update_estimate()

        logf = ttk.LabelFrame(right, text="Attack log", padding=8)
        logf.pack(fill="both", expand=True, pady=(8, 0))
        self.log = scrolledtext.ScrolledText(logf, height=28, font=("Consolas", 9), state="disabled")
        self.log.pack(fill="both", expand=True)
        for tag, col in (("atk", "#b00020"), ("steal", "#8e44ad"), ("ok", "#1b7f3b"), ("info", "#0b5394")):
            self.log.tag_config(tag, foreground=col,
                                font=("Consolas", 9, "bold") if tag in ("atk", "steal") else ("Consolas", 9))
        self._log("Single algorithm under attack: AES-256-GCM.", "info")

    def _log(self, text, tag=""):
        self.log.configure(state="normal")
        self.log.insert("end", time.strftime("[%H:%M:%S] ") + text + "\n", tag)
        self.log.see("end")
        self.log.configure(state="disabled")

    def _on_event(self, kind, data=None, **kw):
        # proxy calls on_event(kind, {dict}); the crackers call on_event(kind, key=val, ...)
        self.events.put((kind, data if data is not None else kw))

    def _poll(self):
        try:
            while True:
                kind, d = self.events.get_nowait()
                if kind == "log":
                    self._log(d["text"])
                elif kind == "handshake":
                    self._log("⇄ " + d["text"], "info")
                elif kind == "attack":
                    self._log("⚔ " + d["text"], "atk")
                elif kind == "stolen":
                    self._log("👁 " + d["text"], "steal")
                elif kind == "error":
                    self._log("✖ " + d["text"], "atk")
                elif kind == "session_end":
                    self._log("session ended.", "info")
                # ---- passphrase brute force ----
                elif kind == "crack":
                    self._log("🔓 " + d["text"], "atk")
                elif kind == "crack_progress":
                    self.crack_lbl.configure(
                        text=f"trying '{d['guess']}'   |  {d['tried']} tried   |  {d['rate']:.0f}/s")
                elif kind == "crack_done":
                    self.crack_prog.stop()
                    self.crack_btn.configure(text="Start brute force")
                    if d.get("found"):
                        msg = f"✓ PASSPHRASE FOUND: '{d['found']}'  ({d['tried']} tries, {d['elapsed']:.1f}s)"
                        self.crack_lbl.configure(text=msg, foreground="#0a7f27")
                        self._log("🔓 " + msg, "steal")
                    elif d.get("stopped"):
                        self.crack_lbl.configure(text=f"stopped after {d['tried']} tries", foreground="#000")
                        self._log(f"🔓 passphrase brute force stopped ({d['tried']} tries)", "atk")
                    else:
                        self.crack_lbl.configure(text=f"not found ({d['tried']} tried)", foreground="#000")
                        self._log(f"🔓 passphrase not in wordlist ({d['tried']} tried)", "atk")
                # ---- Wi-Fi brute force ----
                elif kind == "wifi_scan":
                    nets = d["networks"]
                    self.wifi_ssid_cb.configure(values=nets)
                    self.wifi_scan_btn.configure(state="normal", text="🔍 Scan")
                    if nets:
                        if not self.wifi_ssid_var.get():
                            self.wifi_ssid_var.set(nets[0])
                        self._log(f"📶 found {len(nets)} network(s): {', '.join(nets)}", "atk")
                    else:
                        self._log("📶 no networks found (Wi-Fi off? needs Windows + Wi-Fi adapter)", "atk")
                elif kind == "wifi":
                    self._log("📶 " + d["text"], "atk")
                elif kind == "wifi_try":
                    tot = f"/{d['total']:,}" if d.get("total") else ""
                    self._log(f"📶 [{d['tried']:,}{tot}] trying key: {d['key']!r}", "atk")
                    if self.wifi_prog["mode"] == "determinate":
                        self.wifi_prog["value"] = d["tried"]
                elif kind == "wifi_progress":
                    tot = f" / {d['total']:,}" if d.get("total") else ""
                    self.wifi_lbl.configure(
                        text=f"trying '{d['key']}'  |  {d['tried']:,}{tot} tried  |  {d['rate']:.2f}/s")
                elif kind == "wifi_done":
                    if self.wifi_prog["mode"] == "indeterminate":
                        self.wifi_prog.stop()
                    self.wifi_btn.configure(text="Start Wi-Fi brute force")
                    if d.get("error"):
                        self.wifi_lbl.configure(text=d["error"], foreground="#b00020")
                        self._log("📶 " + d["error"], "atk")
                    elif d.get("found"):
                        msg = f"✓ WI-FI KEY FOUND: '{d['found']}'  ({d['tried']:,} tries, {d['elapsed']:.1f}s)"
                        self.wifi_lbl.configure(text=msg, foreground="#0a7f27")
                        self._log("📶 " + msg, "steal")
                    elif d.get("stopped"):
                        self.wifi_lbl.configure(text=f"stopped after {d['tried']:,} tries", foreground="#000")
                        self._log(f"📶 Wi-Fi brute force stopped ({d['tried']:,} tries)", "atk")
                    else:
                        self.wifi_lbl.configure(text=f"not found ({d['tried']:,} tried)", foreground="#000")
                        self._log(f"📶 Wi-Fi key not in this wordlist ({d['tried']:,} tried)", "atk")
                # ---- insider wiretap: hear the intercepted sender voice live ----
                elif kind == "voice_rx_start":
                    if d.get("dir") == "c2s" and self.listen_var.get():
                        try:
                            self.player.start(d.get("rate", SAMPLE_RATE), d.get("channels", CHANNELS))
                            self._rx_playing = True
                            self.listen_lbl.configure(
                                text=f"🎧 LISTENING live to the sender ('{d.get('name')}')",
                                foreground="#b00020")
                        except Exception as exc:
                            self._rx_playing = False
                            self._log(f"live wiretap unavailable: {exc}", "atk")
                elif kind == "voice_rx_chunk":
                    if self._rx_playing and d.get("dir") == "c2s" and self.listen_var.get():
                        self.player.feed(d["pcm"])
                elif kind == "voice_rx_end":
                    if self._rx_playing and d.get("dir") == "c2s":
                        self.player.finish()
                        self._rx_playing = False
                        self.listen_lbl.configure(text="with key → clear voice  |  no key → only static",
                                                 foreground="#555")
                # ---- relay mode (no key): raw ciphertext -> STATIC ----
                elif kind == "cipher_audio":
                    insider = bool(self.proxy and self.proxy.passphrase)
                    if self.listen_var.get() and not insider:
                        if not self._static_playing:
                            try:
                                self.player.start(SAMPLE_RATE, 1)
                                self._static_playing = True
                                self.listen_lbl.configure(
                                    text="🎧 NO KEY → only STATIC (AES is protecting the voice)",
                                    foreground="#b00020")
                            except Exception:
                                self._static_playing = False
                        if self._static_playing:
                            raw = d["data"]
                            raw = raw[: len(raw) // 2 * 2]   # int16 needs an even byte count
                            if raw:
                                self.player.feed(raw)
        except queue.Empty:
            pass
        # stop the static if the operator unticks the box
        if self._static_playing and not self.listen_var.get():
            try:
                self.player.stop()
            except Exception:
                pass
            self._static_playing = False
            self.listen_lbl.configure(text="with key → clear voice  |  no key → only static", foreground="#555")
        if self.proxy:
            s = self.proxy.stats
            self.stat_lbl.configure(text=(
                f"Sender->Receiver : {s['c2s']['frames']:5d} frames  {s['c2s']['bytes']:>9d} B  | "
                f"tampered {s['c2s']['tampered']} dropped {s['c2s']['dropped']} "
                f"replayed {s['c2s']['replayed']} injected {s['c2s']['injected']} "
                f"decrypted {s['c2s']['decrypted']}\n"
                f"Receiver->Sender : {s['s2c']['frames']:5d} frames  {s['s2c']['bytes']:>9d} B  | "
                f"tampered {s['s2c']['tampered']} dropped {s['s2c']['dropped']} "
                f"replayed {s['s2c']['replayed']} injected {s['s2c']['injected']} "
                f"decrypted {s['s2c']['decrypted']}"))
        self._update_indicators()
        if self.fake_recorder is not None:
            secs = len(self.fake_buf) / (SAMPLE_RATE * SAMPLE_WIDTH)
            self.fake_lbl.configure(text=f"recording fake voice... {secs:4.1f} s", foreground="#b00020")
        self.root.after(100, self._poll)

    def _set_ind(self, key, on, text, colour):
        dot, txt, _lab = self.ind[key]
        dot.configure(fg=colour if on else "#888")
        txt.configure(text=text)

    def _update_indicators(self):
        """Light up each active-attack indicator from the proxy's live state."""
        d = self.dir_var.get()
        if not self.proxy:
            for key, (_dot, _txt, lab) in self.ind.items():
                self._set_ind(key, False, f"{lab}: off", "#888")
            return
        t = self.proxy.tamper.get(d, 0)
        self._set_ind("tamper", t > 0, f"TAMPER: ARMED ({t} left)" if t > 0 else "TAMPER: off", "#e67e22")
        dr = self.proxy.drop.get(d, 0)
        self._set_ind("drop", dr > 0, f"DROP: ARMED ({dr} left)" if dr > 0 else "DROP: off", "#e67e22")
        now = time.time()
        rf = now - self._fired["replay"] < 2.5
        self._set_ind("replay", rf, "REPLAY: FIRED" if rf else "REPLAY: idle", "#b00020")
        jf = now - self._fired["inject"] < 2.5
        self._set_ind("inject", jf, "INJECT: FIRED" if jf else "INJECT: idle", "#b00020")
        cut = bool(getattr(self.proxy, "hijacked", False))
        self._set_ind("cut", cut, "CUT: ON (sender blocked)" if cut else "CUT: off", "#b00020")
        if hasattr(self, "cut_btn"):
            self.cut_btn.configure(text="RESTORE the Sender" if cut else "CUT the Sender")

    def _start(self):
        self._stop()
        try:
            lp, tp = int(self.vars["listen"].get()), int(self.vars["tport"].get())
        except ValueError:
            self._log("ports must be numbers", "atk")
            return
        self.proxy = MitmProxy("0.0.0.0", lp, self.vars["target"].get().strip(), tp,
                               on_event=self._on_event, out_dir=os.path.join(BASE_DIR, "mitm_captures"),
                               passphrase=self.pass_var.get() or None)
        try:
            self.proxy.start()
        except OSError as exc:
            self._log(f"cannot listen: {exc}", "atk")
            self.proxy = None
            return
        self.status.configure(text="INTERCEPTING", foreground="#1b7f3b")
        self.start_btn.configure(state="disabled")

    def _stop(self):
        if self.proxy:
            self.proxy.stop()
            self.proxy = None
        if self._rx_playing or self._static_playing:
            try:
                self.player.stop()
            except Exception:
                pass
            self._rx_playing = False
            self._static_playing = False
        self.status.configure(text="STOPPED", foreground="#b00020")
        self.start_btn.configure(state="normal")

    def _need(self):
        if not self.proxy:
            self._log("start the proxy first", "atk")
            return False
        return True

    def _analyze(self):
        if not self._need():
            return
        d = self.dir_var.get()
        a = self.proxy.analyze_direction(d)
        self._log(f"[{DIR_LABEL[d]}] {a['bytes']} B | entropy {a['entropy']:.4f} bits/byte | "
                  f"chi2 {a['chi2']:.0f} | looks_random={a['looks_random']} | top {a['top_bytes'][:3]}")

    def _attack_aes(self):
        if self._need():
            self.proxy.attack_aes(self.dir_var.get())
            for r in self.proxy.feasibility():
                self._log(f"  {r['cipher']:<24} {r['bits']:4d} bits  ~{r['years']:.3e} years to brute force")

    def _do(self, action):
        if not self._need():
            return
        d = self.dir_var.get()
        if action == "tamper":
            self.proxy.arm_tamper(d, 3)
        elif action == "drop":
            self.proxy.arm_drop(d, 3)
        elif action == "replay":
            self._fired["replay"] = time.time()
            self.proxy.replay(d)
        elif action == "inject":
            self._fired["inject"] = time.time()
            text = self.inject_var.get().strip() or "INJECTED BY MITM"
            self.proxy.inject_text(d, text=text)
        elif action == "cut":
            if getattr(self.proxy, "hijacked", False):
                self.proxy.restore_connection()
            else:
                self.proxy.cut_connection()
        elif action == "impersonate":
            self.proxy.impersonate_sender(pcm=self._fake_pcm or None)

    # ------------------------------------------------------------------
    # Fake voice for CUT & IMPERSONATE (what the receiver will hear)
    # ------------------------------------------------------------------
    def _set_fake(self, pcm: bytes, source: str):
        self._fake_pcm = pcm
        secs = len(pcm) / (SAMPLE_RATE * SAMPLE_WIDTH)
        self.fake_lbl.configure(text=f"fake voice loaded: {source} ({secs:.1f}s) - will be sent",
                                foreground="#8e44ad")

    def _toggle_fake_rec(self):
        if self.fake_recorder is None:
            self.fake_buf = bytearray()
            self.fake_recorder = Recorder(self.fake_buf.extend)
            try:
                self.fake_recorder.start()
            except Exception as exc:
                self.fake_recorder = None
                messagebox.showerror("Microphone", str(exc))
                return
            self.fake_rec_btn.configure(text="■ Stop")
            self.fake_lbl.configure(text="recording fake voice...", foreground="#b00020")
        else:
            self.fake_recorder.stop()
            self.fake_recorder = None
            self.fake_rec_btn.configure(text="● Record")
            self._set_fake(bytes(self.fake_buf), "recorded")

    def _load_fake(self):
        path = filedialog.askopenfilename(filetypes=[("WAV audio", "*.wav")])
        if not path:
            return
        try:
            pcm, rate, ch, width = load_wav(path)
            pcm = to_mono16k(pcm, rate, ch, width)
        except Exception as exc:
            messagebox.showerror("WAV", f"Cannot read {path}: {exc}")
            return
        self._set_fake(pcm, os.path.basename(path))

    def _preview_fake(self):
        if self._fake_pcm:
            play_pcm(self._fake_pcm, SAMPLE_RATE, 1)
        else:
            messagebox.showinfo("Fake voice",
                                "No fake voice loaded. CUT & IMPERSONATE will use the sender's captured voice.")

    # ------------------------------------------------------------------
    # Brute-force the passphrase (offline, from the captured handshake)
    # ------------------------------------------------------------------
    def _toggle_crack(self):
        if self.cracker and self.cracker.is_alive():
            self.cracker.stop()
            self.crack_btn.configure(text="Start brute force")
            return
        if not self.proxy:
            self._log("start intercepting first", "atk")
            return
        material = self.proxy.handshake_material()
        if material is None:
            self._log("no handshake captured yet - let the SENDER connect through the MITM first", "atk")
            self.crack_lbl.configure(text="no handshake captured yet (let the sender connect)")
            return
        nonce_c, nonce_s, confirm = material
        self.cracker = PassphraseCracker(nonce_c, nonce_s, confirm, self._on_event)
        self.cracker.start()
        self.crack_prog.start(12)
        self.crack_btn.configure(text="Stop")
        self.crack_lbl.configure(text="running...")

    # ------------------------------------------------------------------
    # Brute-force the Wi-Fi (online, netsh) - authorized networks only
    # ------------------------------------------------------------------
    def _scan_wifi(self):
        self.wifi_scan_btn.configure(state="disabled", text="…")
        self._log("📶 scanning for nearby Wi-Fi networks (netsh)…", "atk")

        def work():
            self.events.put(("wifi_scan", {"networks": scan_wifi_networks()}))
        threading.Thread(target=work, daemon=True).start()

    def _wifi_lens(self):
        try:
            mn = max(8, min(63, int(self.wifi_minlen_var.get())))
            mx = max(mn, min(63, int(self.wifi_maxlen_var.get())))
        except (tk.TclError, ValueError):
            mn, mx = 8, 8
        return mn, mx

    def _wifi_mode_changed(self):
        # charset dropdown only applies to ALL combos
        self.wifi_charset_cb.configure(state="readonly" if self.wifi_mode_var.get() == "all" else "disabled")
        self._wifi_update_estimate()

    def _wifi_total(self) -> int:
        mode = self.wifi_mode_var.get()
        if mode == "file":
            return self.wifi_file_count if self.wifi_wordlist_path else 0
        mn, mx = self._wifi_lens()
        cs = CHARSETS["digits (0-9)"] if mode == "digits" else CHARSETS[self.wifi_charset_var.get()]
        return count_all(cs, mn, mx)

    def _wifi_update_estimate(self):
        if self.wifi_mode_var.get() == "file" and not self.wifi_wordlist_path:
            self.wifi_est_lbl.configure(text="⏱ load a wordlist file first")
            return
        self.wifi_est_lbl.configure(text="⏱ " + estimate_label(self._wifi_total(), WIFI_SECONDS_PER_TRY))

    def _load_wifi_wordlist(self):
        path = filedialog.askopenfilename(filetypes=[("Wordlist", "*.txt"), ("All files", "*.*")])
        if not path:
            return
        try:
            n = 0
            with open(path, encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if 8 <= len(line.rstrip("\r\n")) <= 63:
                        n += 1
        except OSError as exc:
            messagebox.showerror("Wordlist", str(exc))
            return
        self.wifi_wordlist_path = path
        self.wifi_file_count = n
        self.wifi_mode_var.set("file")
        self._log(f"📶 loaded wordlist: {os.path.basename(path)} ({n:,} usable keys, 8–63 chars)", "atk")
        self._wifi_update_estimate()

    def _wifi_candidates(self):
        """(iterable | 'NO_FILE', total, description) for the selected mode."""
        mode = self.wifi_mode_var.get()
        if mode == "file":
            if not self.wifi_wordlist_path:
                return "NO_FILE", 0, "no file"
            path = self.wifi_wordlist_path

            def gen():
                with open(path, encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        yield line.rstrip("\r\n")
            return gen(), self.wifi_file_count, f"wordlist file ({self.wifi_file_count:,})"
        mn, mx = self._wifi_lens()
        label = "digits (0-9)" if mode == "digits" else self.wifi_charset_var.get()
        cs = CHARSETS[label]
        return iter_all(cs, mn, mx), count_all(cs, mn, mx), f"{label} len {mn}-{mx}"

    def _toggle_wifi(self):
        if self.wifi_cracker and self.wifi_cracker.is_alive():
            self.wifi_cracker.stop()
            self.wifi_btn.configure(text="Start Wi-Fi brute force")
            return
        ssid = self.wifi_ssid_var.get().strip()
        if not ssid:
            self._log("pick the target network (🔍 Scan) - your own hotspot", "atk")
            self.wifi_lbl.configure(text="pick a network first (🔍 Scan)")
            return
        cands, total, desc = self._wifi_candidates()
        if cands == "NO_FILE":
            self._log("load a wordlist file first, or choose Common / ALL combos", "atk")
            self.wifi_lbl.configure(text="no wordlist file loaded")
            return
        self.wifi_cracker = WifiCracker(ssid, self._on_event, candidates=cands, total=total)
        self.wifi_cracker.start()
        if total and total <= 100000:
            self.wifi_prog.configure(mode="determinate", maximum=total, value=0)
        else:
            self.wifi_prog.configure(mode="indeterminate")
            self.wifi_prog.start(12)
        self.wifi_btn.configure(text="Stop")
        est = estimate_label(total, WIFI_SECONDS_PER_TRY) if total else "unknown time"
        self.wifi_lbl.configure(text=f"running against '{ssid}'  —  {est}")
        self._log(f"📶 starting on '{ssid}' using {desc}  |  estimate: {est}", "atk")

    def _on_close(self):
        if self.fake_recorder:
            self.fake_recorder.stop()
        if self.cracker:
            self.cracker.stop()
        if self.wifi_cracker:
            self.wifi_cracker.stop()
        self._stop()
        self.root.destroy()

    def run(self):
        self.root.mainloop()
