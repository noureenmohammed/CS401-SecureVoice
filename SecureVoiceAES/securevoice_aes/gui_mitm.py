"""Tkinter GUI for the MAN-IN-THE-MIDDLE laptop (AES-256-GCM project).

    SENDER  --TCP-->  MITM :12357  --TCP-->  RECEIVER

The sender is pointed at this laptop. The MITM relays frames and can run passive
analysis and active attacks. If the operator types the shared passphrase, the
"insider" attack reads everything; without it, AES-GCM blocks all attacks.
"""
from __future__ import annotations

import os
import queue
import time
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk

from . import DEFAULT_PORT, SAMPLE_RATE, SAMPLE_WIDTH
from .audio import Recorder, audio_available, play_pcm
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

    def _on_event(self, kind, data):
        self.events.put((kind, data))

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
        except queue.Empty:
            pass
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

    def _on_close(self):
        if self.fake_recorder:
            self.fake_recorder.stop()
        self._stop()
        self.root.destroy()

    def run(self):
        self.root.mainloop()
