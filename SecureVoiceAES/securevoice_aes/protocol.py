"""Wire protocol: TCP framing, passphrase handshake and inner voice messages.

Outer frame on the TCP stream:   length(4, big-endian) || type(1) || payload
    HELLO     json {role, name, nonce}          (clear text; nonces seed the key)
    CONFIRM   AES-256-GCM proof that the sender knows the passphrase
    SECURE    SecureChannel packet  seq || AES-GCM(ciphertext+tag)
    ERROR     utf-8 text

Handshake (no RSA; the shared secret is the passphrase):
    1. both sides send HELLO with a random 16-byte nonce
    2. master = PBKDF2(passphrase, nonce_client || nonce_server)
    3. each side sends CONFIRM = AES-GCM seal of a fixed token; if the peer's
       tag verifies, both sides proved knowledge of the passphrase. A wrong
       passphrase (or a MITM without it) fails the tag -> handshake aborts.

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

from .crypto import AuthError, SecureChannel, master_key, new_nonce

HELLO, CONFIRM, SECURE, ERROR = 1, 2, 4, 5
FRAME_NAMES = {HELLO: "HELLO", CONFIRM: "CONFIRM", SECURE: "SECURE", ERROR: "ERROR"}

TEXT, VOICE_START, VOICE_CHUNK, VOICE_END = 1, 2, 3, 4

_HDR = struct.Struct(">IB")
MAX_FRAME = 16 * 1024 * 1024
CONFIRM_TOKEN = b"SecureVoiceAES-confirm-v1"


class HandshakeError(Exception):
    pass


class BadPassphrase(HandshakeError):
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
    peer_name: str
    info: dict = field(default_factory=dict)


def _hello(role: str, name: str, nonce: bytes) -> bytes:
    return jdump({"role": role, "name": name, "nonce": nonce.hex()})


def _expect(sock, ftype):
    got, payload = recv_frame(sock)
    if got == ERROR:
        raise HandshakeError("peer error: " + payload.decode(errors="replace"))
    if got != ftype:
        raise HandshakeError(f"expected {FRAME_NAMES.get(ftype)} got {FRAME_NAMES.get(got, got)}")
    return payload


def _run_handshake(sock, passphrase: str, name: str, is_client: bool):
    my_nonce = new_nonce()
    send_frame(sock, HELLO, _hello("client" if is_client else "server", name, my_nonce))
    hs = json.loads(_expect(sock, HELLO))
    peer_nonce = bytes.fromhex(hs["nonce"])
    nonce_c, nonce_s = (my_nonce, peer_nonce) if is_client else (peer_nonce, my_nonce)

    master = master_key(passphrase, nonce_c, nonce_s)
    channel = SecureChannel(master, is_client=is_client)
    # prove knowledge of the passphrase with an AES-GCM tag over a fixed token
    proof_cipher = SecureChannel(master, is_client=is_client)
    send_frame(sock, CONFIRM, proof_cipher.tx.seal(0, CONFIRM_TOKEN, aad=b"confirm"))
    peer_confirm = _expect(sock, CONFIRM)
    try:
        token = proof_cipher.rx.open(0, peer_confirm, aad=b"confirm")
    except AuthError:
        msg = "passphrase mismatch (or man-in-the-middle without the key)"
        try:
            send_frame(sock, ERROR, msg.encode())
        except OSError:
            pass
        raise BadPassphrase(msg)
    if token != CONFIRM_TOKEN:
        raise BadPassphrase("confirmation token mismatch")
    return HandshakeResult(channel, hs.get("name", "peer"), {"master": master})


def client_handshake(sock, passphrase: str, name: str = "client") -> HandshakeResult:
    return _run_handshake(sock, passphrase, name, is_client=True)


def server_handshake(sock, passphrase: str, name: str = "server") -> HandshakeResult:
    return _run_handshake(sock, passphrase, name, is_client=False)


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
