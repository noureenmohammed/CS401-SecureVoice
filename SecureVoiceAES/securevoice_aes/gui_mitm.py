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
from tkinter import scrolledtext, ttk

from . import DEFAULT_PORT
from .mitm import DIR_LABEL, MitmProxy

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
        left = ttk.Frame(body)
        left.pack(side="left", fill="y")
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
        ttk.Button(active, text="INJECT forged text", command=lambda: self._do("inject")).pack(fill="x", pady=2)

        hij = ttk.LabelFrame(left, text="4. Hijack + voice impersonation", padding=8)
        hij.pack(fill="x", pady=(8, 0))
        ttk.Label(hij, text="(needs INSIDER passphrase + captured voice)",
                  foreground="#777").pack(anchor="w")
        ttk.Button(hij, text="CUT the Sender", command=lambda: self._do("cut")).pack(fill="x", pady=(4, 0))
        ttk.Button(hij, text="CUT & IMPERSONATE (sender's own voice)",
                   command=lambda: self._do("impersonate")).pack(fill="x", pady=2)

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
        self.root.after(100, self._poll)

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
            self.proxy.replay(d)
        elif action == "inject":
            self.proxy.inject_text(d)
        elif action == "cut":
            self.proxy.cut_connection()
        elif action == "impersonate":
            self.proxy.impersonate_sender()

    def _on_close(self):
        self._stop()
        self.root.destroy()

    def run(self):
        self.root.mainloop()
