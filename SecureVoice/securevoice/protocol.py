"""Wire protocol: TCP framing, authenticated handshake and inner message types.

Outer frame on the TCP stream:   length(4, big-endian) || type(1) || payload
    HELLO     json {role, name, pub, nonce, layers}          (clear text)
    KEYX      json {enc, sig}  client -> server               (RSA-OAEP + RSA-PSS)
    KEYX_ACK  json {sig}       server -> client               (RSA-PSS)
    SECURE    SecureChannel packet  seq || layered body || HMAC
    ERROR     utf-8 text

Inner message (inside SECURE, after decryption):   kind(1) || body
    TEXT         utf-8
    VOICE_START  json {id, rate, channels, width, name}
    VOICE_CHUNK  id(4) || index(4) || pcm
    VOICE_END    id(4) || sha256(pcm)(32)
"""
from __future__ import annotations

import hashlib
import json
import os
import socket
import struct
import wave
from dataclasses import dataclass, field

from .crypto_layers import (Identity, LayerConfig, SecureChannel, fingerprint,
                            rsa_encrypt, rsa_verify)

# ---- outer frame types ---------------------------------------------------
HELLO, KEYX, KEYX_ACK, SECURE, ERROR = 1, 2, 3, 4, 5
FRAME_NAMES = {HELLO: "HELLO", KEYX: "KEYX", KEYX_ACK: "KEYX_ACK", SECURE: "SECURE", ERROR: "ERROR"}

# ---- inner message kinds -------------------------------------------------
TEXT, VOICE_START, VOICE_CHUNK, VOICE_END = 1, 2, 3, 4

_HDR = struct.Struct(">IB")
MAX_FRAME = 16 * 1024 * 1024


class HandshakeError(Exception):
    pass


class MitmDetected(HandshakeError):
    pass


# --------------------------------------------------------------------------
# Framing
# --------------------------------------------------------------------------
def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by peer")
        buf += chunk
    return bytes(buf)


def send_frame(sock: socket.socket, ftype: int, payload: bytes) -> None:
    sock.sendall(_HDR.pack(len(payload), ftype) + payload)


def recv_frame(sock: socket.socket) -> tuple[int, bytes]:
    length, ftype = _HDR.unpack(_recv_exact(sock, _HDR.size))
    if length > MAX_FRAME:
        raise ConnectionError(f"frame too large ({length} bytes)")
    return ftype, _recv_exact(sock, length)


def jdump(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode()


# --------------------------------------------------------------------------
# Handshake
# --------------------------------------------------------------------------
@dataclass
class HandshakeResult:
    channel: SecureChannel
    layers: LayerConfig
    peer_name: str
    peer_fingerprint: str
    my_fingerprint: str
    info: dict = field(default_factory=dict)


def make_hello(role: str, name: str, ident: Identity, layers: LayerConfig | None) -> bytes:
    msg = {"role": role, "name": name, "pub": ident.public_pem, "nonce": os.urandom(16).hex()}
    if layers is not None:
        msg["layers"] = layers.to_dict()
    return jdump(msg)


def transcript(hello_s: bytes, hello_c: bytes, enc: bytes) -> bytes:
    return hashlib.sha256(b"SV-HS" + hello_s + b"|" + hello_c + b"|" + enc).digest()


def _check_pin(peer_pub: str, pin: str | None) -> str:
    fp = fingerprint(peer_pub)
    if pin and _norm(pin) != _norm(fp):
        raise MitmDetected(f"peer key fingerprint {fp} does not match pinned {pin} - "
                           "possible MAN-IN-THE-MIDDLE (key substitution)")
    return fp


def _norm(fp: str) -> str:
    return "".join(ch for ch in fp.upper() if ch in "0123456789ABCDEF")


def _expect(sock, ftype):
    got, payload = recv_frame(sock)
    if got == ERROR:
        raise HandshakeError("peer error: " + payload.decode(errors="replace"))
    if got != ftype:
        raise HandshakeError(f"expected {FRAME_NAMES.get(ftype)} got {FRAME_NAMES.get(got, got)}")
    return payload


def client_handshake(sock, ident: Identity, layers: LayerConfig, name: str = "client",
                     pin: str | None = None) -> HandshakeResult:
    hello_c = make_hello("client", name, ident, layers)
    send_frame(sock, HELLO, hello_c)
    hello_s = _expect(sock, HELLO)
    hs = json.loads(hello_s)
    peer_fp = _check_pin(hs["pub"], pin)

    master = os.urandom(32)
    enc = rsa_encrypt(hs["pub"], master)
    t = transcript(hello_s, hello_c, enc)
    send_frame(sock, KEYX, jdump({"enc": enc.hex(), "sig": ident.sign(b"KEYX" + t).hex()}))

    ack = json.loads(_expect(sock, KEYX_ACK))
    if not rsa_verify(hs["pub"], b"ACK" + t, bytes.fromhex(ack["sig"])):
        raise MitmDetected("server signature over handshake transcript is INVALID - "
                           "handshake was tampered with")
    return HandshakeResult(SecureChannel(master, layers, is_client=True), layers,
                           hs.get("name", "server"), peer_fp, ident.fingerprint,
                           {"master": master})


def server_handshake(sock, ident: Identity, name: str = "server",
                     pin: str | None = None) -> HandshakeResult:
    hello_s = make_hello("server", name, ident, None)
    send_frame(sock, HELLO, hello_s)
    hello_c = _expect(sock, HELLO)
    hc = json.loads(hello_c)
    try:
        peer_fp = _check_pin(hc["pub"], pin)
    except MitmDetected as exc:
        send_frame(sock, ERROR, str(exc).encode())
        raise
    layers = LayerConfig.from_dict(hc.get("layers", {}))

    kx = json.loads(_expect(sock, KEYX))
    enc = bytes.fromhex(kx["enc"])
    t = transcript(hello_s, hello_c, enc)
    if not rsa_verify(hc["pub"], b"KEYX" + t, bytes.fromhex(kx["sig"])):
        msg = ("client signature over handshake transcript is INVALID - "
               "handshake was tampered with (e.g. downgrade attack)")
        send_frame(sock, ERROR, msg.encode())
        raise MitmDetected(msg)
    master = ident.decrypt(enc)
    send_frame(sock, KEYX_ACK, jdump({"sig": ident.sign(b"ACK" + t).hex()}))
    return HandshakeResult(SecureChannel(master, layers, is_client=False), layers,
                           hc.get("name", "client"), peer_fp, ident.fingerprint,
                           {"master": master})


# --------------------------------------------------------------------------
# Inner messages
# --------------------------------------------------------------------------
def inner_text(text: str) -> bytes:
    return bytes([TEXT]) + text.encode()


def inner_voice_start(msg_id: int, rate: int, channels: int, width: int, name: str) -> bytes:
    return bytes([VOICE_START]) + jdump({"id": msg_id, "rate": rate, "channels": channels,
                                         "width": width, "name": name})


def inner_voice_chunk(msg_id: int, index: int, pcm: bytes) -> bytes:
    return bytes([VOICE_CHUNK]) + struct.pack(">II", msg_id, index) + pcm


def inner_voice_end(msg_id: int, digest: bytes) -> bytes:
    return bytes([VOICE_END]) + struct.pack(">I", msg_id) + digest


def parse_inner(data: bytes) -> tuple[int, object]:
    if not data:
        raise ValueError("empty message")
    kind, body = data[0], data[1:]
    if kind == TEXT:
        return kind, body.decode(errors="replace")
    if kind == VOICE_START:
        return kind, json.loads(body)
    if kind == VOICE_CHUNK:
        msg_id, idx = struct.unpack(">II", body[:8])
        return kind, (msg_id, idx, body[8:])
    if kind == VOICE_END:
        return kind, (struct.unpack(">I", body[:4])[0], body[4:36])
    raise ValueError(f"unknown inner message kind {kind}")


class VoiceAssembler:
    """Re-assembles VOICE_* messages into WAV files and checks the end-to-end hash."""

    def __init__(self, out_dir: str, prefix: str = "received"):
        self.out_dir = out_dir
        self.prefix = prefix
        self.active: dict[int, dict] = {}

    def start(self, meta: dict) -> None:
        self.active[meta["id"]] = {"meta": meta, "chunks": {}}

    def chunk(self, msg_id: int, idx: int, pcm: bytes) -> None:
        entry = self.active.setdefault(msg_id, {"meta": {"id": msg_id, "rate": 16000, "channels": 1,
                                                         "width": 2, "name": "unknown"}, "chunks": {}})
        entry["chunks"][idx] = pcm

    def end(self, msg_id: int, digest: bytes | None = None) -> dict | None:
        entry = self.active.pop(msg_id, None)
        if entry is None:
            return None
        meta, chunks = entry["meta"], entry["chunks"]
        pcm = b"".join(chunks[i] for i in sorted(chunks))
        expected = max(chunks) + 1 if chunks else 0
        os.makedirs(self.out_dir, exist_ok=True)
        safe = "".join(c for c in str(meta.get("name", "voice")) if c.isalnum() or c in "-_") or "voice"
        path = os.path.join(self.out_dir, f"{self.prefix}_{safe}_{msg_id}.wav")
        save_wav(path, pcm, meta["rate"], meta["channels"], meta["width"])
        ok = digest is not None and hashlib.sha256(pcm).digest() == digest
        return {"path": path, "meta": meta, "bytes": len(pcm), "chunks": len(chunks),
                "missing": expected - len(chunks), "hash_ok": ok,
                "seconds": len(pcm) / (meta["rate"] * meta["channels"] * meta["width"])}


def save_wav(path: str, pcm: bytes, rate: int, channels: int = 1, width: int = 2) -> None:
    with wave.open(path, "wb") as w:
        w.setnchannels(channels)
        w.setsampwidth(width)
        w.setframerate(rate)
        w.writeframes(pcm)


def load_wav(path: str) -> tuple[bytes, int, int, int]:
    with wave.open(path, "rb") as w:
        return w.readframes(w.getnframes()), w.getframerate(), w.getnchannels(), w.getsampwidth()
