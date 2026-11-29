"""Tkinter GUI shared by the SENDER (TCP client) and RECEIVER (TCP server) apps.

Both ends are full duplex: after the secure handshake each side can record /
load a voice message (~1 minute), encrypt it through the three layers
(Affine -> DES -> AES-256, + HMAC-SHA256) and send it, while still receiving.
"""
from __future__ import annotations

import os
import queue
import socket
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk

import numpy as np

from . import CHANNELS, DEFAULT_PORT, SAMPLE_RATE, SAMPLE_WIDTH
from .audio import Recorder, audio_available, play_pcm, stop_playback
from .crypto_layers import Identity, LayerConfig
from .peer import Peer
from .protocol import load_wav

if os.name == "nt":                         # crisp text + correct sizes on scaled Windows displays
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass

MAX_SECONDS = 60
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))          # no packet is sent; just picks the LAN interface
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "127.0.0.1"


def to_mono16k(pcm: bytes, rate: int, channels: int, width: int) -> bytes:
    """Convert any PCM WAV to 16 kHz / mono / int16 (the project's audio format)."""
    if width == 1:
        arr = (np.frombuffer(pcm, np.uint8).astype(np.int16) - 128) << 8
    elif width == 2:
        arr = np.frombuffer(pcm, np.int16)
    elif width == 4:
        arr = (np.frombuffer(pcm, np.int32) >> 16).astype(np.int16)
    else:
        raise ValueError(f"unsupported sample width {width}")
    if channels > 1:
        arr = arr.reshape(-1, channels).mean(axis=1)
    if rate != SAMPLE_RATE and len(arr):
        n = int(len(arr) * SAMPLE_RATE / rate)
        arr = np.interp(np.linspace(0, len(arr) - 1, n), np.arange(len(arr)), arr)
    return np.clip(arr, -32768, 32767).astype(np.int16).tobytes()


class PeerApp:
    def __init__(self, role: str):
        assert role in ("client", "server")
        self.role = role
        self.title = "SENDER (client)" if role == "client" else "RECEIVER (server)"
        key_path = os.path.join(BASE_DIR, "keys", f"{'sender' if role == 'client' else 'receiver'}_rsa.pem")
        self.identity = Identity.load_or_create(key_path)
        self.out_dir = os.path.join(BASE_DIR, "received", "sender" if role == "client" else "receiver")
        self.events: queue.Queue = queue.Queue()
        self.peer: Peer | None = None
        self.recorder: Recorder | None = None
        self.rec_buf = bytearray()
        self.rec_start = 0.0
        self.pending_pcm: bytes | None = None
        self.received: list[dict] = []

        self.root = tk.Tk()
        self.root.title(f"SecureVoice - {self.title}")
        self.root.geometry("1150x800")
        self.root.minsize(860, 600)
        self._build()
        self.root.after(100, self._poll)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._apply_env()

    def _apply_env(self):
        """Pre-fill fields (and optionally auto-connect) from env vars, used by run_local_demo."""
        e = os.environ
        if e.get("SV_PORT"):
            self.port_var.set(e["SV_PORT"])
        if e.get("SV_PIN"):
            self.pin_var.set(e["SV_PIN"])
        if e.get("SV_NAME"):
            self.name_var.set(e["SV_NAME"])
        if e.get("SV_HOST") and hasattr(self, "host_var"):
            self.host_var.set(e["SV_HOST"])
        if e.get("SV_AUTO") == "1":
            self.root.after(700, self._connect)         # give the listener time to come up first

    # ------------------------------------------------------------------ UI
    def _build(self):
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("Title.TLabel", font=("Segoe UI", 15, "bold"))
        style.configure("Status.TLabel", font=("Segoe UI", 10, "bold"))

        top = ttk.Frame(self.root, padding=8)
        top.pack(fill="x")
        ttk.Label(top, text=f"SecureVoice  |  {self.title}", style="Title.TLabel").pack(side="left")
        self.status = ttk.Label(top, text="DISCONNECTED", foreground="#b00020", style="Status.TLabel")
        self.status.pack(side="right")

        body = ttk.Frame(self.root, padding=(8, 0, 8, 8))
        body.pack(fill="both", expand=True)
        left = ttk.Frame(body)
        left.pack(side="left", fill="y")
        right = ttk.Frame(body)
        right.pack(side="left", fill="both", expand=True, padx=(8, 0))

        # --- connection
        conn = ttk.LabelFrame(left, text="1. Connection", padding=8)
        conn.pack(fill="x")
        ttk.Label(conn, text="My name").grid(row=0, column=0, sticky="w")
        self.name_var = tk.StringVar(self.root, value="Sender" if self.role == "client" else "Receiver")
        ttk.Entry(conn, textvariable=self.name_var, width=24).grid(row=0, column=1, sticky="we")
        if self.role == "client":
            ttk.Label(conn, text="Receiver IP").grid(row=1, column=0, sticky="w")
            self.host_var = tk.StringVar(self.root, value="127.0.0.1")
            ttk.Entry(conn, textvariable=self.host_var, width=24).grid(row=1, column=1, sticky="we")
        else:
            ttk.Label(conn, text="My IP").grid(row=1, column=0, sticky="w")
            ttk.Label(conn, text=f"{local_ip()}  (bind 0.0.0.0)").grid(row=1, column=1, sticky="w")
        ttk.Label(conn, text="Port").grid(row=2, column=0, sticky="w")
        self.port_var = tk.StringVar(self.root, value=str(DEFAULT_PORT))
        ttk.Entry(conn, textvariable=self.port_var, width=8).grid(row=2, column=1, sticky="w")
        ttk.Label(conn, text="Peer fingerprint\n(pinned, optional)").grid(row=3, column=0, sticky="w")
        self.pin_var = tk.StringVar(self.root)
        ttk.Entry(conn, textvariable=self.pin_var, width=24).grid(row=3, column=1, sticky="we")
        ttk.Label(conn, text="My fingerprint").grid(row=4, column=0, sticky="w", pady=(6, 0))
        fp = ttk.Entry(conn, width=24)
        fp.insert(0, self.identity.fingerprint)
        fp.configure(state="readonly")
        fp.grid(row=4, column=1, sticky="we", pady=(6, 0))
        ttk.Button(conn, text="Copy", command=self._copy_fp).grid(row=5, column=1, sticky="e")
        self.conn_btn = ttk.Button(conn, text="Connect" if self.role == "client" else "Start listening",
                                   command=self._connect)
        self.conn_btn.grid(row=6, column=0, columnspan=2, sticky="we", pady=(6, 0))
        ttk.Button(conn, text="Disconnect", command=self._disconnect).grid(
            row=7, column=0, columnspan=2, sticky="we", pady=(4, 0))

        # --- layers
        lay = ttk.LabelFrame(left, text="2. Cryptography layers", padding=8)
        lay.pack(fill="x", pady=(8, 0))
        self.layer_vars = {k: tk.BooleanVar(self.root, value=True) for k in ("affine", "des", "aes", "hmac")}
        labels = {"affine": "L1  Affine cipher  (Z_256)", "des": "L2  DES-CBC  (56-bit)",
                  "aes": "L3  AES-256-CBC", "hmac": "HMAC-SHA256 integrity + seq"}
        for k in ("affine", "des", "aes", "hmac"):
            cb = ttk.Checkbutton(lay, text=labels[k], variable=self.layer_vars[k])
            cb.pack(anchor="w")
            if self.role == "server":
                cb.configure(state="disabled")
        ttk.Label(lay, text="Key exchange: RSA-2048 OAEP\nAuthentication: RSA-PSS signatures",
                  foreground="#555").pack(anchor="w", pady=(4, 0))
        if self.role == "server":
            ttk.Label(lay, text="(layers are chosen by the Sender)", foreground="#777").pack(anchor="w")
        self.layers_lbl = ttk.Label(lay, text="Session: -", foreground="#0b5394", wraplength=260)
        self.layers_lbl.pack(anchor="w", pady=(4, 0))

        # --- voice
        voice = ttk.LabelFrame(right, text="3. Voice message (up to 60 s)", padding=8)
        voice.pack(fill="x")
        row = ttk.Frame(voice)
        row.pack(fill="x")
        self.rec_btn = ttk.Button(row, text="● Record", command=self._toggle_record)
        self.rec_btn.pack(side="left")
        ttk.Button(row, text="Load WAV...", command=self._load_wav).pack(side="left", padx=4)
        ttk.Button(row, text="▶ Preview", command=self._preview).pack(side="left")
        self.send_btn = ttk.Button(row, text="🔒 Encrypt & Send", command=self._send_voice)
        self.send_btn.pack(side="left", padx=4)
        self.rec_lbl = ttk.Label(row, text="no message")
        self.rec_lbl.pack(side="left", padx=8)
        self.progress = ttk.Progressbar(voice, maximum=1.0)
        self.progress.pack(fill="x", pady=(6, 0))
        if not audio_available():
            self.rec_btn.configure(state="disabled")
            self.rec_lbl.configure(text="no audio device - use Load WAV")

        txt = ttk.Frame(voice)
        txt.pack(fill="x", pady=(6, 0))
        ttk.Label(txt, text="Text:").pack(side="left")
        self.text_var = tk.StringVar(self.root)
        e = ttk.Entry(txt, textvariable=self.text_var)
        e.pack(side="left", fill="x", expand=True, padx=4)
        e.bind("<Return>", lambda _e: self._send_text())
        ttk.Button(txt, text="Send text", command=self._send_text).pack(side="left")

        # --- received
        rec = ttk.LabelFrame(right, text="4. Received (decrypted) messages - double-click to play", padding=8)
        rec.pack(fill="x", pady=(8, 0))
        cols = ("from", "seconds", "chunks", "integrity", "file")
        self.tree = ttk.Treeview(rec, columns=cols, show="headings", height=5)
        for c, w in zip(cols, (90, 70, 60, 110, 330)):
            self.tree.heading(c, text=c)
            self.tree.column(c, width=w, anchor="w")
        self.tree.pack(fill="x")
        self.tree.bind("<Double-1>", self._play_selected)

        # --- log
        logf = ttk.LabelFrame(right, text="5. Security log", padding=8)
        logf.pack(fill="both", expand=True, pady=(8, 0))
        self.log = scrolledtext.ScrolledText(logf, height=10, font=("Consolas", 9), state="disabled")
        self.log.pack(fill="both", expand=True)
        self.log.tag_config("alert", foreground="#b00020", font=("Consolas", 9, "bold"))
        self.log.tag_config("ok", foreground="#1b7f3b")
        self.log.tag_config("info", foreground="#0b5394")
        self.stats_lbl = ttk.Label(right, text="sent 0 | received 0 | rejected 0")
        self.stats_lbl.pack(anchor="e")

        self._log(f"Identity loaded. My RSA fingerprint: {self.identity.fingerprint}", "info")

    # ------------------------------------------------------------------ helpers
    def _log(self, text: str, tag: str = ""):
        self.log.configure(state="normal")
        self.log.insert("end", time.strftime("[%H:%M:%S] ") + text + "\n", tag)
        self.log.see("end")
        self.log.configure(state="disabled")

    def _copy_fp(self):
        self.root.clipboard_clear()
        self.root.clipboard_append(self.identity.fingerprint)
        self._log("Fingerprint copied - give it to your peer to pin.", "info")

    def _on_event(self, kind, data):        # network thread -> GUI queue
        self.events.put((kind, data))

    def _poll(self):
        try:
            while True:
                kind, data = self.events.get_nowait()
                self._handle(kind, data)
        except queue.Empty:
            pass
        if self.recorder is not None:
            secs = len(self.rec_buf) / (SAMPLE_RATE * SAMPLE_WIDTH)
            self.rec_lbl.configure(text=f"recording... {secs:4.1f} s / {MAX_SECONDS}")
            self.progress["value"] = secs / MAX_SECONDS
            if secs >= MAX_SECONDS:
                self._toggle_record()
        if self.peer:
            s = self.peer.stats
            self.stats_lbl.configure(text=f"packets sent {s['sent']} | received {s['received']} | "
                                          f"rejected {s['rejected']} | missing {s['missing']}")
        self.root.after(100, self._poll)

    def _handle(self, kind, d):
        if kind == "log":
            self._log(d["text"])
        elif kind == "alert":
            self._log("⚠ " + d["text"], "alert")
        elif kind == "error":
            self._log("✖ " + d["text"], "alert")
            self.conn_btn.configure(state="normal")
        elif kind == "connected":
            self.status.configure(text=f"SECURE ✓  peer: {d['peer']}", foreground="#1b7f3b")
            self.layers_lbl.configure(text="Session: " + d["layers"])
            self._log(f"Secure session with '{d['peer']}' established.", "ok")
            self._log(f"Peer fingerprint: {d['peer_fp']}" +
                      ("  (matches pinned value)" if self.pin_var.get().strip() else
                       "  (NOT pinned - verify it with your peer!)"),
                      "ok" if self.pin_var.get().strip() else "alert")
            self._log(f"Layers: {d['layers']}", "info")
        elif kind == "disconnected":
            self.status.configure(text="DISCONNECTED", foreground="#b00020")
            self._log("Connection closed.")
            if self.role == "client":
                self.conn_btn.configure(state="normal")
        elif kind == "text":
            self._log(f"💬 peer: {d['text']}", "ok")
        elif kind == "text_sent":
            self._log(f"💬 me: {d['text']}")
        elif kind == "voice_start":
            self._log(f"Incoming voice message '{d['meta'].get('name')}' ...", "info")
        elif kind == "voice_end":
            ok = d["hash_ok"] and d["missing"] == 0
            self.received.append(d)
            self.tree.insert("", "end", values=(d["meta"].get("name"), f"{d['seconds']:.1f}", d["chunks"],
                                                "OK (SHA-256)" if ok else "INCOMPLETE",
                                                os.path.basename(d["path"])))
            self._log(f"Voice message decrypted: {d['seconds']:.1f} s, {d['chunks']} packets, "
                      f"end-to-end hash {'OK' if d['hash_ok'] else 'MISMATCH'} -> {d['path']}",
                      "ok" if ok else "alert")
        elif kind == "voice_sent":
            self._log(f"Voice message sent: {d['chunks']} encrypted packets, {d['bytes']} bytes.", "ok")
        elif kind == "progress":
            self.progress["value"] = d["value"]
        elif kind == "send_done":
            self.send_btn.configure(state="normal")
            self.progress["value"] = 1.0
            self._log(f"Encrypt+send time {d['elapsed']:.2f} s", "info")

    # ------------------------------------------------------------------ connection
    def _layers(self) -> LayerConfig:
        return LayerConfig(**{k: v.get() for k, v in self.layer_vars.items()})

    def _connect(self):
        try:
            port = int(self.port_var.get())
        except ValueError:
            messagebox.showerror("Port", "Port must be a number")
            return
        self._disconnect(quiet=True)
        os.makedirs(self.out_dir, exist_ok=True)
        self.peer = Peer(self.role, self.identity, self.name_var.get().strip() or self.role,
                         layers=self._layers(), pin=self.pin_var.get().strip() or None,
                         out_dir=self.out_dir, on_event=self._on_event)
        self.conn_btn.configure(state="disabled")
        if self.role == "client":
            self.peer.connect(self.host_var.get().strip(), port)
            self.status.configure(text="CONNECTING...", foreground="#b26a00")
        else:
            try:
                self.peer.listen("0.0.0.0", port)
            except OSError as exc:
                messagebox.showerror("Listen", f"Cannot listen on port {port}: {exc}")
                self.conn_btn.configure(state="normal")
                return
            self.status.configure(text=f"LISTENING :{port}", foreground="#b26a00")

    def _disconnect(self, quiet=False):
        if self.peer:
            self.peer.close()
            self.peer = None
            if not quiet:
                self._log("Disconnected by user.")
        self.conn_btn.configure(state="normal")
        self.status.configure(text="DISCONNECTED", foreground="#b00020")

    def _require_conn(self) -> bool:
        if not self.peer or not self.peer.connected.is_set():
            messagebox.showwarning("Not connected", "Establish a secure session first.")
            return False
        return True

    # ------------------------------------------------------------------ voice
    def _toggle_record(self):
        if self.recorder is None:
            self.rec_buf = bytearray()
            self.recorder = Recorder(self.rec_buf.extend)
            try:
                self.recorder.start()
            except Exception as exc:
                self.recorder = None
                messagebox.showerror("Microphone", str(exc))
                return
            self.rec_btn.configure(text="■ Stop")
        else:
            self.recorder.stop()
            self.recorder = None
            self.rec_btn.configure(text="● Record")
            self.pending_pcm = bytes(self.rec_buf)
            secs = len(self.pending_pcm) / (SAMPLE_RATE * SAMPLE_WIDTH)
            self.rec_lbl.configure(text=f"recorded {secs:.1f} s - ready to send")
            self.progress["value"] = 0

    def _load_wav(self):
        path = filedialog.askopenfilename(filetypes=[("WAV audio", "*.wav")])
        if not path:
            return
        try:
            pcm, rate, ch, width = load_wav(path)
            pcm = to_mono16k(pcm, rate, ch, width)
        except Exception as exc:
            messagebox.showerror("WAV", f"Cannot read {path}: {exc}")
            return
        max_bytes = MAX_SECONDS * SAMPLE_RATE * SAMPLE_WIDTH
        if len(pcm) > max_bytes:
            pcm = pcm[:max_bytes]
            self._log(f"WAV trimmed to {MAX_SECONDS} s.")
        self.pending_pcm = pcm
        self.pending_name = os.path.splitext(os.path.basename(path))[0]
        self.rec_lbl.configure(text=f"{self.pending_name}: {len(pcm) / (SAMPLE_RATE * 2):.1f} s - ready")

    def _preview(self):
        if self.pending_pcm:
            play_pcm(self.pending_pcm, SAMPLE_RATE, CHANNELS)

    def _send_voice(self):
        if not self.pending_pcm:
            messagebox.showinfo("Voice", "Record or load a voice message first.")
            return
        if not self._require_conn():
            return
        pcm, peer = self.pending_pcm, self.peer
        name = getattr(self, "pending_name", None) or f"{self.name_var.get()}_{time.strftime('%H%M%S')}"
        self.pending_name = None
        self.send_btn.configure(state="disabled")
        self.progress["value"] = 0

        def work():
            try:
                r = peer.send_voice(pcm, name=name,
                                    progress=lambda f: self.events.put(("progress", {"value": f})))
                self.events.put(("send_done", r))
            except Exception as exc:
                self.events.put(("error", {"text": f"send failed: {exc}"}))
                self.events.put(("send_done", {"elapsed": 0}))
        threading.Thread(target=work, daemon=True).start()

    def _send_text(self):
        text = self.text_var.get().strip()
        if not text or not self._require_conn():
            return
        try:
            self.peer.send_text(text)
            self.text_var.set("")
        except Exception as exc:
            self._log(f"send failed: {exc}", "alert")

    def _play_selected(self, _e=None):
        sel = self.tree.selection()
        if not sel:
            return
        d = self.received[self.tree.index(sel[0])]
        stop_playback()
        pcm, rate, ch, _w = load_wav(d["path"])
        play_pcm(pcm, rate, ch)

    def _on_close(self):
        if self.recorder:
            self.recorder.stop()
        self._disconnect(quiet=True)
        self.root.destroy()

    def run(self):
        self.root.mainloop()
