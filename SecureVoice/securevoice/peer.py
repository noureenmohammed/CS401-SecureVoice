"""Full-duplex secure peer (used by both the SENDER and the RECEIVER applications).

* RECEIVER = TCP server: bind("0.0.0.0", 12347), listen(1), accept()
* SENDER   = TCP client: connect((receiver_ip, 12347))

After the handshake both ends are symmetric: a dedicated receive thread reads
frames while any other thread may send (guarded by a lock) -> full duplex,
voice messages can flow in both directions at the same time.
"""
from __future__ import annotations

import hashlib
import itertools
import socket
import threading
import time
import traceback

from . import CHANNELS, CHUNK_BYTES, SAMPLE_RATE, SAMPLE_WIDTH
from .crypto_layers import (DecryptionError, Identity, IntegrityError, LayerConfig,
                            ReplayError)
from .protocol import (ERROR, SECURE, TEXT, VOICE_CHUNK, VOICE_END, VOICE_START,
                       HandshakeError, VoiceAssembler, client_handshake, inner_text,
                       inner_voice_chunk, inner_voice_end, inner_voice_start, parse_inner,
                       recv_frame, send_frame, server_handshake)


class VoiceStream:
    """Incrementally send one voice message (used for live microphone streaming)."""

    def __init__(self, peer: "Peer", msg_id: int, name: str, rate: int, channels: int, width: int):
        self.peer, self.msg_id = peer, msg_id
        self.index = 0
        self.sha = hashlib.sha256()
        self.bytes = 0
        peer._send_inner(inner_voice_start(msg_id, rate, channels, width, name))

    def push(self, pcm: bytes) -> None:
        for i in range(0, len(pcm), CHUNK_BYTES):
            part = pcm[i:i + CHUNK_BYTES]
            self.peer._send_inner(inner_voice_chunk(self.msg_id, self.index, part))
            self.sha.update(part)
            self.index += 1
            self.bytes += len(part)

    def finish(self) -> None:
        self.peer._send_inner(inner_voice_end(self.msg_id, self.sha.digest()))
        self.peer.emit("voice_sent", id=self.msg_id, chunks=self.index, bytes=self.bytes)


class Peer:
    def __init__(self, role: str, identity: Identity, name: str | None = None,
                 layers: LayerConfig | None = None, pin: str | None = None,
                 out_dir: str = "received", on_event=None):
        assert role in ("client", "server")
        self.role = role
        self.identity = identity
        self.name = name or role
        self.layers = layers or LayerConfig()
        self.pin = pin or None
        self.on_event = on_event or (lambda kind, data: None)
        self.assembler = VoiceAssembler(out_dir, prefix="received")
        self.sock: socket.socket | None = None
        self.listen_sock: socket.socket | None = None
        self.channel = None
        self.session = None
        self.connected = threading.Event()
        self.closed = threading.Event()
        self._send_lock = threading.Lock()
        self._ids = itertools.count(int(time.time()) % 100000)
        self.stats = {"sent": 0, "received": 0, "rejected": 0, "missing": 0}

    # ------------------------------------------------------------------
    def emit(self, kind: str, **data) -> None:
        try:
            self.on_event(kind, data)
        except Exception:  # never let a GUI error kill the network thread
            traceback.print_exc()

    def log(self, text: str) -> None:
        self.emit("log", text=text)

    # ------------------------------------------------------------------
    # connection set-up
    # ------------------------------------------------------------------
    def listen(self, host: str = "0.0.0.0", port: int = 12347, background: bool = True):
        self.listen_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listen_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listen_sock.bind((host, port))
        self.listen_sock.listen(1)
        self.log(f"Listening on {host}:{port} ...")
        t = threading.Thread(target=self._accept_loop, daemon=True)
        t.start()
        return t if background else t.join()

    def _accept_loop(self):
        while not self.closed.is_set():
            try:
                conn, addr = self.listen_sock.accept()
            except OSError:
                break
            self.log(f"Incoming TCP connection from {addr[0]}:{addr[1]}")
            self._run_session(conn)

    def connect(self, host: str, port: int = 12347, background: bool = True):
        def run():
            try:
                s = socket.create_connection((host, port), timeout=10)
                s.settimeout(None)
            except OSError as exc:
                self.emit("error", text=f"Cannot connect to {host}:{port} - {exc}")
                return
            self.log(f"TCP connected to {host}:{port}")
            self._run_session(s)
        t = threading.Thread(target=run, daemon=True)
        t.start()
        return t if background else t.join()

    def _run_session(self, sock: socket.socket):
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.sock = sock
        try:
            if self.role == "client":
                res = client_handshake(sock, self.identity, self.layers, self.name, self.pin)
            else:
                res = server_handshake(sock, self.identity, self.name, self.pin)
        except (HandshakeError, ValueError, ConnectionError, OSError) as exc:
            self.emit("alert", text=f"HANDSHAKE FAILED: {exc}")
            self._close_sock()
            return
        self.channel, self.session, self.layers = res.channel, res, res.layers
        self.connected.set()
        self.emit("connected", peer=res.peer_name, peer_fp=res.peer_fingerprint,
                  my_fp=res.my_fingerprint, layers=res.layers.describe())
        self._recv_loop()

    # ------------------------------------------------------------------
    # receive side (dedicated thread)
    # ------------------------------------------------------------------
    def _recv_loop(self):
        sock = self.sock
        while not self.closed.is_set():
            try:
                ftype, payload = recv_frame(sock)
            except (ConnectionError, OSError):
                break
            if ftype == ERROR:
                self.emit("alert", text="Peer reported: " + payload.decode(errors="replace"))
                continue
            if ftype != SECURE:
                self.emit("alert", text=f"Unexpected frame type {ftype} after handshake - dropped")
                continue
            try:
                data = self.channel.open(payload)
                kind, body = parse_inner(data)
            except IntegrityError as exc:
                self._reject("INTEGRITY", exc)
                continue
            except ReplayError as exc:
                self._reject("REPLAY", exc)
                continue
            except (DecryptionError, ValueError, KeyError) as exc:
                self._reject("DECRYPTION", exc)
                continue
            self.stats["received"] += 1
            if self.channel.last_gap > 0:
                self.stats["missing"] += self.channel.last_gap
                self.emit("alert", text=f"SEQUENCE GAP: {self.channel.last_gap} packet(s) missing "
                                        "(dropped in transit?)")
            self._dispatch(kind, body)
        self.connected.clear()
        self.emit("disconnected")
        self._close_sock()

    def _reject(self, what: str, exc: Exception):
        self.stats["rejected"] += 1
        self.emit("alert", text=f"{what} CHECK FAILED - packet rejected: {exc}")

    def _dispatch(self, kind, body):
        if kind == TEXT:
            self.emit("text", text=body)
        elif kind == VOICE_START:
            self.assembler.start(body)
            self.emit("voice_start", meta=body)
        elif kind == VOICE_CHUNK:
            msg_id, idx, pcm = body
            self.assembler.chunk(msg_id, idx, pcm)
            self.emit("voice_chunk", id=msg_id, index=idx, pcm=pcm)
        elif kind == VOICE_END:
            msg_id, digest = body
            info = self.assembler.end(msg_id, digest)
            if info:
                self.emit("voice_end", **info)

    # ------------------------------------------------------------------
    # send side (any thread)
    # ------------------------------------------------------------------
    def _send_inner(self, inner: bytes) -> None:
        if not self.connected.is_set():
            raise ConnectionError("not connected")
        with self._send_lock:
            packet = self.channel.seal(inner)
            send_frame(self.sock, SECURE, packet)
            self.stats["sent"] += 1

    def send_text(self, text: str) -> None:
        self._send_inner(inner_text(text))
        self.emit("text_sent", text=text)

    def begin_voice(self, name: str, rate: int = SAMPLE_RATE, channels: int = CHANNELS,
                    width: int = SAMPLE_WIDTH) -> VoiceStream:
        return VoiceStream(self, next(self._ids), name, rate, channels, width)

    def send_voice(self, pcm: bytes, rate: int = SAMPLE_RATE, channels: int = CHANNELS,
                   width: int = SAMPLE_WIDTH, name: str = "voice", realtime: bool = False,
                   progress=None) -> dict:
        """Send a complete voice message. realtime=True paces it like a live call."""
        t0 = time.perf_counter()
        vs = self.begin_voice(name, rate, channels, width)
        bytes_per_sec = rate * channels * width
        total = len(pcm)
        for i in range(0, total, CHUNK_BYTES):
            vs.push(pcm[i:i + CHUNK_BYTES])
            if progress:
                progress(min(i + CHUNK_BYTES, total) / max(total, 1))
            if realtime:
                target = t0 + (i + CHUNK_BYTES) / bytes_per_sec
                delay = target - time.perf_counter()
                if delay > 0:
                    time.sleep(delay)
        vs.finish()
        return {"id": vs.msg_id, "chunks": vs.index, "bytes": vs.bytes,
                "elapsed": time.perf_counter() - t0}

    # ------------------------------------------------------------------
    def _close_sock(self):
        sock, self.sock = self.sock, None      # atomic swap: recv thread may close concurrently
        if sock:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()

    def close(self):
        self.closed.set()
        self.connected.clear()
        self._close_sock()
        if self.listen_sock:
            self.listen_sock.close()
            self.listen_sock = None
