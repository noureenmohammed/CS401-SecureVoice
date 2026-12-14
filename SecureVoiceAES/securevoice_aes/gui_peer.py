"""Tkinter GUI shared by the SENDER (TCP client) and RECEIVER (TCP server) apps.

Single algorithm: AES-256-GCM. Both sides enter the same passphrase; the session
key is derived from it, and every packet is encrypted AND authenticated by AES-GCM.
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

from . import CHANNELS, CHUNK_BYTES, DEFAULT_PORT, SAMPLE_RATE, SAMPLE_WIDTH
from .audio import Player, Recorder, audio_available, play_pcm, stop_playback
from .peer import Peer
from .protocol import load_wav

if os.name == "nt":
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass

MAX_SECONDS = 60
MIC_GAIN = 6.0          # visual sensitivity: amplify the displayed level/waveform so quiet speech shows
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def local_ip() -> str:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "127.0.0.1"


def to_mono16k(pcm: bytes, rate: int, channels: int, width: int) -> bytes:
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
        self.out_dir = os.path.join(BASE_DIR, "received", "sender" if role == "client" else "receiver")
        self.events: queue.Queue = queue.Queue()
        self.peer: Peer | None = None
        self.recorder: Recorder | None = None
        self.rec_buf = bytearray()
        self.pending_pcm: bytes | None = None
        # --- live call (real-time streaming, phone-like) ---
        self.call_recorder: Recorder | None = None   # sender: mic -> stream
        self.call_stream = None                       # sender: the open VoiceStream
        self.call_chunks = 0
        self.player = Player()                        # receiver: live playback of incoming voice
        self._live_rx = False                         # receiver: a live stream is playing
        self.received: list[dict] = []
        self._wave_cols: list[float] = []   # live waveform column heights (0..1)
        self._rec_drawn = 0                 # bytes of rec_buf already turned into a column
        self._clip_peak = 0.0               # peak level (0..1) of the last recorded/loaded clip

        self.root = tk.Tk()
        self.root.title(f"SecureVoiceAES - {self.title}")
        self.root.geometry("1120x780")
        self.root.minsize(860, 600)
        self._build()
        self.root.after(100, self._poll)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._apply_env()

    def _apply_env(self):
        e = os.environ
        if e.get("SV_PORT"):
            self.port_var.set(e["SV_PORT"])
        if e.get("SV_PASS"):
            self.pass_var.set(e["SV_PASS"])
        if e.get("SV_NAME"):
            self.name_var.set(e["SV_NAME"])
        if e.get("SV_HOST") and hasattr(self, "host_var"):
            self.host_var.set(e["SV_HOST"])
        if e.get("SV_AUTO") == "1":
            self.root.after(700, self._connect)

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
        ttk.Label(top, text=f"SecureVoiceAES  |  {self.title}", style="Title.TLabel").pack(side="left")
        self.status = ttk.Label(top, text="DISCONNECTED", foreground="#b00020", style="Status.TLabel")
        self.status.pack(side="right")

        body = ttk.Frame(self.root, padding=(8, 0, 8, 8))
        body.pack(fill="both", expand=True)
        left = ttk.Frame(body)
        left.pack(side="left", fill="y")
        right = ttk.Frame(body)
        right.pack(side="left", fill="both", expand=True, padx=(8, 0))

        conn = ttk.LabelFrame(left, text="1. Connection", padding=8)
        conn.pack(fill="x")
        ttk.Label(conn, text="My name").grid(row=0, column=0, sticky="w")
        self.name_var = tk.StringVar(self.root, value="Sender" if self.role == "client" else "Receiver")
        ttk.Entry(conn, textvariable=self.name_var, width=26).grid(row=0, column=1, sticky="we")
        if self.role == "client":
            ttk.Label(conn, text="Receiver IP").grid(row=1, column=0, sticky="w")
            self.host_var = tk.StringVar(self.root, value="127.0.0.1")
            ttk.Entry(conn, textvariable=self.host_var, width=26).grid(row=1, column=1, sticky="we")
        else:
            ttk.Label(conn, text="My IP").grid(row=1, column=0, sticky="w")
            ttk.Label(conn, text=f"{local_ip()}  (bind 0.0.0.0)").grid(row=1, column=1, sticky="w")
        ttk.Label(conn, text="Port").grid(row=2, column=0, sticky="w")
        self.port_var = tk.StringVar(self.root, value=str(DEFAULT_PORT))
        ttk.Entry(conn, textvariable=self.port_var, width=8).grid(row=2, column=1, sticky="w")
        ttk.Label(conn, text="Passphrase\n(same on both)").grid(row=3, column=0, sticky="w")
        self.pass_var = tk.StringVar(self.root, value="")
        self.pass_entry = ttk.Entry(conn, textvariable=self.pass_var, width=26, show="*")
        self.pass_entry.grid(row=3, column=1, sticky="we")
        self.show_pass = tk.BooleanVar(self.root, value=False)
        ttk.Checkbutton(conn, text="show", variable=self.show_pass,
                        command=lambda: self.pass_entry.configure(show="" if self.show_pass.get() else "*")
                        ).grid(row=4, column=1, sticky="e")
        self.conn_btn = ttk.Button(conn, text="Connect" if self.role == "client" else "Start listening",
                                   command=self._connect)
        self.conn_btn.grid(row=5, column=0, columnspan=2, sticky="we", pady=(6, 0))
        ttk.Button(conn, text="Disconnect", command=self._disconnect).grid(
            row=6, column=0, columnspan=2, sticky="we", pady=(4, 0))

        cip = ttk.LabelFrame(left, text="2. Cryptography (single algorithm)", padding=8)
        cip.pack(fill="x", pady=(8, 0))
        ttk.Label(cip, text="AES-256-GCM", font=("Segoe UI", 11, "bold"),
                  foreground="#27ae60").pack(anchor="w")
        ttk.Label(cip, text="One algorithm provides:\n"
                            "• Confidentiality (AES-256 / CTR core)\n"
                            "• Integrity + authenticity (128-bit GCM tag)\n"
                            "• Replay protection (sequence = GCM nonce)\n\n"
                            "Key: derived from the shared passphrase\n(PBKDF2, 200k iterations).\n"
                            "No DES, no RSA, no separate HMAC.",
                  foreground="#333", justify="left").pack(anchor="w")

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

        # ---- live mic-level meter + waveform (shows the mic is actually capturing) ----
        meter = ttk.Frame(voice)
        meter.pack(fill="x", pady=(4, 0))
        ttk.Label(meter, text="Mic level").pack(side="left")
        self.level = ttk.Progressbar(meter, maximum=100, length=170)
        self.level.pack(side="left", padx=6)
        self.level_lbl = ttk.Label(meter, text="—", width=26)
        self.level_lbl.pack(side="left")
        self.wave = tk.Canvas(voice, height=58, bg="#0b1020", highlightthickness=1,
                              highlightbackground="#2a3350")
        self.wave.pack(fill="x", pady=(4, 0))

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

        # ---- Live call: real-time encrypted voice streaming (phone-like) ----
        callf = ttk.LabelFrame(right, text="📞 Live call (real-time encrypted streaming)", padding=8)
        callf.pack(fill="x", pady=(8, 0))
        crow = ttk.Frame(callf)
        crow.pack(fill="x")
        if self.role == "client":
            self.call_btn = ttk.Button(crow, text="📞 Start live call", command=self._toggle_call)
            self.call_btn.pack(side="left")
            if not audio_available():
                self.call_btn.configure(state="disabled")
            self.call_lbl = ttk.Label(crow, text="not on a call", padding=(8, 0))
            self.call_lbl.pack(side="left")
        else:
            self.live_play_var = tk.BooleanVar(self.root, value=True)
            ttk.Checkbutton(crow, text="🔊 Play incoming voice live (call mode)",
                            variable=self.live_play_var).pack(side="left")
            self.call_lbl = ttk.Label(callf, text="waiting for a call...", padding=(0, 4))
            self.call_lbl.pack(anchor="w")

        rec = ttk.LabelFrame(right, text="4. Received (decrypted) messages - double-click to play", padding=8)
        rec.pack(fill="x", pady=(8, 0))
        cols = ("from", "seconds", "chunks", "integrity", "file")
        self.tree = ttk.Treeview(rec, columns=cols, show="headings", height=5)
        for c, w in zip(cols, (90, 70, 60, 120, 320)):
            self.tree.heading(c, text=c)
            self.tree.column(c, width=w, anchor="w")
        self.tree.pack(fill="x")
        self.tree.bind("<Double-1>", self._play_selected)

        logf = ttk.LabelFrame(right, text="5. Security log", padding=8)
        logf.pack(fill="both", expand=True, pady=(8, 0))
        self.log = scrolledtext.ScrolledText(logf, height=10, font=("Consolas", 9), state="disabled")
        self.log.pack(fill="both", expand=True)
        self.log.tag_config("alert", foreground="#b00020", font=("Consolas", 9, "bold"))
        self.log.tag_config("ok", foreground="#1b7f3b")
        self.log.tag_config("info", foreground="#0b5394")
        self.stats_lbl = ttk.Label(right, text="sent 0 | received 0 | rejected 0")
        self.stats_lbl.pack(anchor="e")
        self._log("Enter the same passphrase on both laptops, then connect.", "info")

    def _log(self, text: str, tag: str = ""):
        self.log.configure(state="normal")
        self.log.insert("end", time.strftime("[%H:%M:%S] ") + text + "\n", tag)
        self.log.see("end")
        self.log.configure(state="disabled")

    def _on_event(self, kind, data):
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
            self._update_mic_meter()
            if secs >= MAX_SECONDS:
                self._toggle_record()
        elif self.call_recorder is not None:
            # live call in progress: drive the same mic meter + waveform
            secs = len(self.rec_buf) / (SAMPLE_RATE * SAMPLE_WIDTH)
            self.call_lbl.configure(
                text=f"● on call - streaming live  {secs:4.1f} s  ({self.call_chunks} pkts)",
                foreground="#b00020")
            self._update_mic_meter()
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
            self._log(f"Secure session with '{d['peer']}' established.", "ok")
            self._log(f"Cipher: {d['cipher']} (passphrase verified).", "info")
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
            meta = d["meta"]
            self._log(f"Incoming voice message '{meta.get('name')}' ...", "info")
            # receiver: open the speaker so chunks play live, like a phone call
            if self.role == "server" and getattr(self, "live_play_var", None) and self.live_play_var.get():
                try:
                    self.player.start(meta.get("rate", SAMPLE_RATE), meta.get("channels", CHANNELS))
                    self._live_rx = True
                    self.call_lbl.configure(text=f"🔊 on call - playing '{meta.get('name')}' live",
                                            foreground="#b00020")
                except Exception as exc:
                    self._live_rx = False
                    self._log(f"live playback unavailable: {exc}", "alert")
        elif kind == "voice_chunk":
            if self._live_rx:
                self.player.feed(d["pcm"])
        elif kind == "voice_end":
            ok = d["hash_ok"] and d["missing"] == 0
            if self._live_rx:
                self.player.finish()
                self._live_rx = False
                self.call_lbl.configure(text="call ended", foreground="#000")
            self.received.append(d)
            self.tree.insert("", "end", values=(d["meta"].get("name"), f"{d['seconds']:.1f}", d["chunks"],
                                                "OK (SHA-256)" if ok else "INCOMPLETE",
                                                os.path.basename(d["path"])))
            self._log(f"Voice message decrypted: {d['seconds']:.1f} s, {d['chunks']} packets, "
                      f"end-to-end hash {'OK' if d['hash_ok'] else 'MISMATCH'} -> {d['path']}",
                      "ok" if ok else "alert")
        elif kind == "voice_sent":
            self._log(f"Voice message sent: {d['chunks']} encrypted packets, {d['bytes']} bytes.", "ok")
        elif kind == "send_done":
            self.send_btn.configure(state="normal")
            self.progress["value"] = 1.0
            self._log(f"Encrypt+send time {d['elapsed']:.2f} s", "info")
        elif kind == "progress":
            self.progress["value"] = d["value"]

    def _connect(self):
        try:
            port = int(self.port_var.get())
        except ValueError:
            messagebox.showerror("Port", "Port must be a number")
            return
        if not self.pass_var.get():
            messagebox.showwarning("Passphrase", "Enter the shared passphrase first.")
            return
        self._disconnect(quiet=True)
        os.makedirs(self.out_dir, exist_ok=True)
        self.peer = Peer(self.role, self.pass_var.get(), self.name_var.get().strip() or self.role,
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
        if self.call_recorder is not None:          # end an in-progress live call first
            self._toggle_call()
        if self._live_rx:
            try:
                self.player.stop()
            except Exception:
                pass
            self._live_rx = False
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

    @staticmethod
    def _peak(pcm: bytes) -> float:
        """Peak amplitude of an int16 PCM buffer as a fraction 0..1 (0 = silence)."""
        if not pcm:
            return 0.0
        arr = np.frombuffer(pcm, dtype=np.int16)
        if arr.size == 0:
            return 0.0
        return float(np.max(np.abs(arr))) / 32768.0

    def _reset_wave(self):
        self._wave_cols = []
        self._rec_drawn = 0
        self.level["value"] = 0
        if hasattr(self, "wave"):
            self.wave.delete("all")

    def _draw_wave(self):
        """Redraw the scrolling waveform from the collected column heights."""
        c = self.wave
        c.delete("all")
        w = max(c.winfo_width(), 1)
        h = c.winfo_height()
        mid = h / 2
        c.create_line(0, mid, w, mid, fill="#2a3350")       # centre line
        cols = self._wave_cols
        if not cols:
            return
        n = len(cols)
        step = max(w / n, 1.0)
        for i, lvl in enumerate(cols):
            x = i * step
            half = lvl * (h / 2 - 2)
            colour = "#27ae60" if lvl < 0.85 else "#e67e22"   # orange when near clipping
            c.create_line(x, mid - half, x, mid + half, fill=colour)

    def _draw_static_wave(self, pcm: bytes):
        """Draw the whole clip's waveform (after Stop / Load WAV)."""
        if not hasattr(self, "wave"):
            return
        arr = np.frombuffer(pcm, dtype=np.int16).astype(np.float32) / 32768.0
        w = max(self.wave.winfo_width(), 120)
        if arr.size < w:
            self._wave_cols = [min(abs(float(x)) * MIC_GAIN, 1.0) for x in arr]
        else:
            cols = np.array_split(np.abs(arr), w)
            self._wave_cols = [min(float(seg.max()) * MIC_GAIN, 1.0) if seg.size else 0.0
                               for seg in cols]
        self._draw_wave()

    def _update_mic_meter(self):
        """Called every poll while recording: read the new PCM and show level + waveform."""
        new = bytes(self.rec_buf[self._rec_drawn:])
        self._rec_drawn = len(self.rec_buf)
        lvl = self._peak(new)                       # true peak 0..1
        self._clip_peak = max(self._clip_peak, lvl)
        shown = min(lvl * MIC_GAIN, 1.0)            # amplified for display sensitivity
        self.level["value"] = round(shown * 100)
        self.level_lbl.configure(
            text=(f"{shown * 100:3.0f}%  ✓ mic OK" if lvl > 0.004
                  else f"{shown * 100:3.0f}%  — very quiet"))
        self._wave_cols.append(shown)
        max_cols = max(int(self.wave.winfo_width()), 120)
        if len(self._wave_cols) > max_cols:
            self._wave_cols = self._wave_cols[-max_cols:]
        self._draw_wave()

    def _toggle_record(self):
        if self.recorder is None:
            self.rec_buf = bytearray()
            self._clip_peak = 0.0
            self._reset_wave()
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
            peak = self._peak(self.pending_pcm)
            self.level["value"] = round(min(peak * MIC_GAIN, 1.0) * 100)
            if peak < 0.01:
                self.rec_lbl.configure(text=f"recorded {secs:.1f} s - SILENT (peak {peak*100:.0f}%)")
                self.level_lbl.configure(text="⚠ no sound - check mic")
                self._log(f"Recorded {secs:.1f}s but it is SILENT (peak {peak*100:.0f}%). "
                          "Mic muted/too quiet, or wrong input device.", "alert")
            else:
                self.rec_lbl.configure(text=f"recorded {secs:.1f} s (peak {peak*100:.0f}%) - ready to send")
                self.level_lbl.configure(text=f"{peak*100:.0f}% peak  ✓")
            self._draw_static_wave(self.pending_pcm)
            self.progress["value"] = 0

    def _toggle_call(self):
        """Sender: start/stop a live phone-like call (mic streams straight to the peer)."""
        if self.call_recorder is None:
            if not self._require_conn():
                return
            name = f"{self.name_var.get().strip() or 'caller'}_live"
            try:
                self.call_stream = self.peer.begin_voice(name)   # sends VOICE_START now
            except Exception as exc:
                messagebox.showerror("Live call", f"Cannot start call: {exc}")
                return
            self.call_chunks = 0
            self.rec_buf = bytearray()
            self._reset_wave()

            def on_chunk(pcm: bytes):
                # push each mic chunk to the peer in real time, and feed the local meter
                try:
                    self.call_stream.push(pcm)
                    self.call_chunks += 1
                except Exception:
                    pass
                self.rec_buf.extend(pcm)

            self.call_recorder = Recorder(on_chunk)
            try:
                self.call_recorder.start()
            except Exception as exc:
                self.call_recorder = None
                try:
                    self.call_stream.finish()
                except Exception:
                    pass
                self.call_stream = None
                messagebox.showerror("Microphone", str(exc))
                return
            self.call_btn.configure(text="■ End call")
            self.call_lbl.configure(text="● on call - streaming live (encrypted)", foreground="#b00020")
            self._log("Live call started - streaming encrypted voice in real time.", "info")
        else:
            self.call_recorder.stop()
            self.call_recorder = None
            try:
                self.call_stream.finish()                        # sends VOICE_END (+ SHA-256)
            except Exception:
                pass
            self.call_stream = None
            self.call_btn.configure(text="📞 Start live call")
            self.call_lbl.configure(text=f"call ended ({self.call_chunks} pkts streamed)", foreground="#000")
            self._log("Live call ended.", "ok")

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
        peak = self._peak(pcm)
        self.level["value"] = round(peak * 100)
        self.level_lbl.configure(text=f"{peak*100:.0f}% peak  ✓" if peak >= 0.02
                                 else "⚠ file is silent")
        self.rec_lbl.configure(
            text=f"{self.pending_name}: {len(pcm) / (SAMPLE_RATE * 2):.1f} s (peak {peak*100:.0f}%) - ready")
        self._draw_static_wave(pcm)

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
        if self.call_recorder:
            self.call_recorder.stop()
        try:
            self.player.stop()
        except Exception:
            pass
        self._disconnect(quiet=True)
        self.root.destroy()

    def run(self):
        self.root.mainloop()
