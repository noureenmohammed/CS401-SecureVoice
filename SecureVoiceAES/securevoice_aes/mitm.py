"""Man-in-the-Middle node for the AES-256-GCM project.

    SENDER (client) ---TCP---> MITM :12357 ---TCP---> RECEIVER (server)

PASSIVE  (eavesdrop, never modifies)
    * captures every SECURE packet, measures entropy/histogram (always ~random)
    * AES-256 brute-force feasibility estimate (astronomically infeasible)

ACTIVE
    * TAMPER  flip bits in the ciphertext  -> GCM tag fails at the receiver
    * DROP    drop packets                 -> receiver sees a sequence gap
    * REPLAY  resend a captured packet      -> rejected (sequence already seen)
    * INJECT  forge a packet                -> GCM tag fails (no key)
    * INSIDER if the attacker KNOWS the passphrase it can terminate both
              handshakes and read everything; a wrong passphrase is rejected
              by the AES-GCM confirmation step (this is why the passphrase
              must stay secret).
"""
from __future__ import annotations

import hashlib
import itertools
import json
import os
import socket
import struct
import threading
import traceback

from . import CHUNK_BYTES
from .crypto import SecureChannel, master_key
from .protocol import (ERROR, FRAME_NAMES, HELLO, CONFIRM, SECURE, TEXT, VOICE_CHUNK, VOICE_END,
                       VOICE_START, BadPassphrase, HandshakeError, VoiceAssembler, client_handshake,
                       inner_text, inner_voice_chunk, inner_voice_end, inner_voice_start, parse_inner,
                       recv_frame, send_frame, server_handshake)
from . import cryptanalysis as ca

DIRS = ("c2s", "s2c")
DIR_LABEL = {"c2s": "Sender -> Receiver", "s2c": "Receiver -> Sender"}


class MitmProxy:
    def __init__(self, listen_host: str = "0.0.0.0", listen_port: int = 12357,
                 target_host: str = "127.0.0.1", target_port: int = 12357,
                 on_event=None, out_dir: str = "mitm_captures", passphrase: str | None = None):
        self.listen = (listen_host, listen_port)
        self.target = (target_host, target_port)
        self.on_event = on_event or (lambda k, d: None)
        self.out_dir = out_dir
        self.passphrase = passphrase        # set -> try the INSIDER attack
        self.reset_state()
        self.lsock: socket.socket | None = None
        self.stop_evt = threading.Event()

    def reset_state(self):
        self.socks: dict[str, socket.socket] = {}
        self.locks = {d: threading.Lock() for d in DIRS}
        self.hello = {}
        self.confirm = {}                                   # d -> captured CONFIRM payload
        self.captured = {d: [] for d in DIRS}
        self.max_seq = {d: 0 for d in DIRS}
        self.tamper = {d: 0 for d in DIRS}
        self.drop = {d: 0 for d in DIRS}
        self.chan_out: dict[str, SecureChannel] = {}
        self.hijacked = False                               # True -> real sender is cut off
        self.stolen_pcm = {d: bytearray() for d in DIRS}    # the sender's real voice (insider)
        self._impersonate_ids = itertools.count(90000)
        self.assembler = {d: VoiceAssembler(self.out_dir, prefix=f"stolen_{d}") for d in DIRS}
        self.stats = {d: {"frames": 0, "bytes": 0, "tampered": 0, "dropped": 0,
                          "replayed": 0, "injected": 0, "decrypted": 0} for d in DIRS}

    def emit(self, kind, **data):
        try:
            self.on_event(kind, data)
        except Exception:
            traceback.print_exc()

    def log(self, text):
        self.emit("log", text=text)

    # ------------------------------------------------------------------
    def start(self):
        self.lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.lsock.bind(self.listen)
        self.lsock.listen(1)
        mode = "INSIDER (knows passphrase)" if self.passphrase else "relay only"
        self.log(f"MITM listening on {self.listen[0]}:{self.listen[1]} -> forwarding to "
                 f"{self.target[0]}:{self.target[1]}  ({mode})")
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def stop(self):
        self.stop_evt.set()
        if self.lsock:
            try:
                self.lsock.close()
            except OSError:
                pass
            self.lsock = None

    def _accept_loop(self):
        while not self.stop_evt.is_set():
            try:
                client_sock, addr = self.lsock.accept()
            except OSError:
                break
            self.log(f"Sender connected from {addr[0]}:{addr[1]} - opening session to receiver "
                     f"{self.target[0]}:{self.target[1]}")
            threading.Thread(target=self._session, args=(client_sock,), daemon=True).start()

    def _session(self, client_sock):
        self.reset_state()
        try:
            server_sock = socket.create_connection(self.target, timeout=10)
        except OSError as exc:
            self.emit("error", text=f"cannot reach receiver {self.target[0]}:{self.target[1]} - {exc}")
            client_sock.close()
            return
        server_sock.settimeout(None)
        for s in (client_sock, server_sock):
            try:
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
        if self.passphrase:
            self._run_insider(client_sock, server_sock)
        else:
            self._run_transparent(client_sock, server_sock)

    # ------------------------------------------------------------------
    # transparent relay
    # ------------------------------------------------------------------
    def _run_transparent(self, client_sock, server_sock):
        self.socks = {"c2s": server_sock, "s2c": client_sock}
        src = {"c2s": client_sock, "s2c": server_sock}
        threads = [threading.Thread(target=self._pump, args=(d, src[d], self.socks[d]), daemon=True)
                   for d in DIRS]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.emit("session_end", stats=self.stats)

    def _pump(self, d, src, dst):
        while not self.stop_evt.is_set():
            try:
                ftype, payload = recv_frame(src)
            except (ConnectionError, OSError):
                break
            try:
                self._on_frame(d, ftype, payload, dst)
            except OSError:
                break
            except Exception:
                traceback.print_exc()
        for s in (src, dst):
            try:
                s.close()
            except OSError:
                pass

    def _on_frame(self, d, ftype, payload, dst):
        if ftype == HELLO:
            try:
                self.hello[d] = json.loads(payload)
                self.emit("handshake", dir=d, text=f"{DIR_LABEL[d]} HELLO: nonce seen "
                                                   "(seeds the key, useless without the passphrase)")
            except ValueError:
                pass
            send_frame(dst, ftype, payload)
        elif ftype in (CONFIRM, ERROR):
            if ftype == CONFIRM:
                self.confirm[d] = payload               # keep it for the offline passphrase attack
            self.emit("handshake", dir=d,
                      text=f"{DIR_LABEL[d]} {FRAME_NAMES.get(ftype)} relayed (AES-GCM, nothing to read)")
            send_frame(dst, ftype, payload)
        elif ftype == SECURE:
            self._on_secure(d, payload, dst)
        else:
            send_frame(dst, ftype, payload)

    def _on_secure(self, d, packet, dst):
        st = self.stats[d]
        st["frames"] += 1
        st["bytes"] += len(packet)
        seq = struct.unpack(">Q", packet[:8])[0] if len(packet) >= 8 else 0
        self.max_seq[d] = max(self.max_seq[d], seq)
        self.captured[d].append((seq, packet))
        if len(self.captured[d]) > 20000:
            self.captured[d].pop(0)
        # relay mode (no key): hand the raw ciphertext to the GUI so the attacker
        # can "listen" and hear only STATIC - proof that AES leaks nothing.
        if d == "c2s":
            self.emit("cipher_audio", data=bytes(packet[8:]))
        if self.hijacked and d == "c2s":        # CUT: stop the real sender reaching the receiver
            st["dropped"] += 1
            self.emit("attack", dir=d, atk="CUT",
                      text=f"[{DIR_LABEL[d]}] blocked packet seq {seq} (sender is CUT off)")
            return
        with self.locks[d]:
            drop = self.drop[d] > 0
            if drop:
                self.drop[d] -= 1
            tamper = self.tamper[d] > 0
            if tamper:
                self.tamper[d] -= 1
        if drop:
            st["dropped"] += 1
            self.emit("attack", dir=d, atk="DROP",
                      text=f"[{DIR_LABEL[d]}] dropped packet seq {seq} (receiver will see a sequence gap)")
            return
        if tamper:
            packet = self._flip(packet)
            st["tampered"] += 1
            self.emit("attack", dir=d, atk="TAMPER",
                      text=f"[{DIR_LABEL[d]}] flipped one bit in packet seq {seq} "
                           "(receiver's AES-GCM tag should reject it)")
        send_frame(dst, SECURE, packet)

    def _flip(self, packet: bytes) -> bytes:
        if len(packet) <= 8:
            return packet
        i = 8 + int.from_bytes(os.urandom(2), "big") % (len(packet) - 8)
        b = bytearray(packet)
        b[i] ^= 0x01
        return bytes(b)

    # ------------------------------------------------------------------
    # PASSIVE analysis
    # ------------------------------------------------------------------
    def captured_body(self, d: str) -> bytes:
        return b"".join(p[8:] for _, p in self.captured[d])

    def handshake_material(self):
        """Nonces + the client's CONFIRM, for the offline passphrase brute force.
        Returns (nonce_c, nonce_s, confirm_c2s) or None if not captured yet."""
        try:
            nonce_c = bytes.fromhex(self.hello["c2s"]["nonce"])
            nonce_s = bytes.fromhex(self.hello["s2c"]["nonce"])
            confirm_c2s = self.confirm.get("c2s")
            if confirm_c2s is None:
                return None
            return nonce_c, nonce_s, confirm_c2s
        except (KeyError, ValueError, TypeError):
            return None

    def analyze_direction(self, d: str) -> dict:
        return ca.analyze(self.captured_body(d))

    def attack_aes(self, d: str) -> dict:
        """There is no shortcut: report entropy + AES-256 brute-force infeasibility."""
        an = ca.analyze(self.captured_body(d))
        self.emit("attack", dir=d, atk="PASSIVE",
                  text=f"[{DIR_LABEL[d]}] {an['bytes']} B captured | entropy {an['entropy']:.4f} bits/byte "
                       f"| chi2 {an['chi2']:.0f} | looks_random={an['looks_random']}")
        est = ca.brute_force_estimate(ca.aes_keys_per_second())
        self.emit("attack", dir=d, atk="PASSIVE",
                  text=f"AES-256 brute force: ~{est['years']:.3e} years at {est['keys_per_sec']:.2e} "
                       "keys/s -> infeasible. The ciphertext leaks nothing.")
        return {"analysis": an, "estimate": est}

    def feasibility(self) -> list:
        return ca.feasibility_rows(ca.aes_keys_per_second())

    # ------------------------------------------------------------------
    # ACTIVE attacks
    # ------------------------------------------------------------------
    def arm_tamper(self, d: str, n: int = 1):
        with self.locks[d]:
            self.tamper[d] += n
        self.emit("attack", dir=d, atk="ARM", text=f"will tamper with the next {self.tamper[d]} "
                                                   f"packet(s) [{DIR_LABEL[d]}]")

    def arm_drop(self, d: str, n: int = 1):
        with self.locks[d]:
            self.drop[d] += n
        self.emit("attack", dir=d, atk="ARM", text=f"will drop the next {self.drop[d]} "
                                                  f"packet(s) [{DIR_LABEL[d]}]")

    def replay(self, d: str, index: int = -1) -> bool:
        caps = self.captured[d]
        dst = self.socks.get(d)
        if not caps or dst is None:
            self.emit("attack", dir=d, atk="REPLAY", text="nothing captured to replay yet")
            return False
        seq, packet = caps[index]
        with self.locks[d]:
            try:
                send_frame(dst, SECURE, packet)
            except OSError:
                return False
        self.stats[d]["replayed"] += 1
        self.emit("attack", dir=d, atk="REPLAY",
                  text=f"[{DIR_LABEL[d]}] replayed packet seq {seq} "
                       "(receiver should reject it: sequence number already seen)")
        return True

    def inject_text(self, d: str, text: str = "INJECTED BY MITM") -> bool:
        dst = self.socks.get(d)
        if dst is None:
            return False
        chan = self.chan_out.get(d)
        if chan is not None:
            packet = chan.seal(inner_text(text))
            note = "forged with the stolen session key (receiver will ACCEPT it)"
        else:
            packet = struct.pack(">Q", self.max_seq[d] + 1) + os.urandom(48)
            note = "forged without the key (receiver should reject it: AES-GCM tag mismatch)"
        with self.locks[d]:
            try:
                send_frame(dst, SECURE, packet)
            except OSError:
                return False
        self.stats[d]["injected"] += 1
        self.emit("attack", dir=d, atk="INJECT", text=f"[{DIR_LABEL[d]}] injected a text message - {note}")
        return True

    # ------------------------------------------------------------------
    # INSIDER attack: MITM knows the passphrase -> terminates both handshakes
    # ------------------------------------------------------------------
    def _run_insider(self, client_sock, server_sock):
        self.socks = {"c2s": server_sock, "s2c": client_sock}
        try:
            res_c = server_handshake(client_sock, self.passphrase, name="receiver (spoofed)")
            self.emit("attack", dir="c2s", atk="INSIDER",
                      text="completed the handshake with the SENDER using the known passphrase")
            res_s = client_handshake(server_sock, self.passphrase, name="sender (spoofed)")
            self.emit("attack", dir="s2c", atk="INSIDER",
                      text="completed the handshake with the RECEIVER using the known passphrase")
        except (BadPassphrase, HandshakeError, ConnectionError, OSError) as exc:
            self.emit("attack", dir="c2s", atk="INSIDER-FAILED",
                      text=f"attack DEFEATED (wrong/unknown passphrase): {exc}")
            for s in (client_sock, server_sock):
                try:
                    s.close()
                except OSError:
                    pass
            self.emit("session_end", stats=self.stats)
            return
        self.chan_out = {"c2s": res_s.channel, "s2c": res_c.channel}
        self.emit("attack", dir="c2s", atk="INSIDER",
                  text="attacker now reads ALL plaintext (the passphrase was not secret)")
        threads = [threading.Thread(target=self._insider_pump, args=(d, res_c, res_s), daemon=True)
                   for d in DIRS]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.emit("session_end", stats=self.stats)

    def _insider_pump(self, d, res_c, res_s):
        if d == "c2s":
            src, open_ch, seal_ch, dst = self.socks["s2c"], res_c.channel, res_s.channel, self.socks["c2s"]
        else:
            src, open_ch, seal_ch, dst = self.socks["c2s"], res_s.channel, res_c.channel, self.socks["s2c"]
        while not self.stop_evt.is_set():
            try:
                ftype, payload = recv_frame(src)
            except (ConnectionError, OSError):
                break
            if ftype != SECURE:
                try:
                    send_frame(dst, ftype, payload)
                except OSError:
                    break
                continue
            self.stats[d]["frames"] += 1
            self.stats[d]["bytes"] += len(payload)
            try:
                inner = open_ch.open(payload)
                kind, parsed = parse_inner(inner)
                self.stats[d]["decrypted"] += 1
                if kind == TEXT:
                    self.emit("stolen", dir=d, text=f"[{DIR_LABEL[d]}] read text: {parsed!r}")
                elif kind == VOICE_START:
                    self.assembler[d].start(parsed)
                    # let the attacker's GUI hear the intercepted voice live
                    self.emit("voice_rx_start", dir=d, rate=parsed.get("rate", 16000),
                              channels=parsed.get("channels", 1), name=parsed.get("name", "voice"))
                elif kind == VOICE_CHUNK:
                    self.assembler[d].chunk(*parsed)
                    self.stolen_pcm[d] += parsed[2]          # keep the sender's real voice samples
                    self.emit("voice_rx_chunk", dir=d, pcm=parsed[2])
                elif kind == VOICE_END:
                    info = self.assembler[d].end(*parsed)
                    self.emit("voice_rx_end", dir=d)
                    if info:
                        self.emit("stolen", dir=d,
                                  text=f"[{DIR_LABEL[d]}] stole full voice message -> {info['path']}")
                fwd = seal_ch.seal(inner)
            except Exception:
                fwd = payload
            if self.hijacked and d == "c2s":             # CUT: block the real sender from the receiver
                continue
            try:
                with self.locks[d]:
                    send_frame(dst, SECURE, fwd)
            except OSError:
                break
        for s in (src, dst):
            try:
                s.close()
            except OSError:
                pass

    # ------------------------------------------------------------------
    # ACTIVE: cut the sender and impersonate it with ITS OWN captured voice
    #   (insider mode only, where the MITM holds the real key to the receiver)
    # ------------------------------------------------------------------
    def can_impersonate(self) -> bool:
        return bool(self.chan_out) and len(self.stolen_pcm["c2s"]) > 0

    def cut_connection(self):
        self.hijacked = True
        self.emit("attack", dir="c2s", atk="CUT",
                  text="CUT the Sender->Receiver link: the real sender's audio no longer reaches the receiver")

    def restore_connection(self):
        self.hijacked = False
        self.emit("attack", dir="c2s", atk="RESTORE",
                  text="RESTORED the Sender->Receiver link: the real sender's audio passes again")

    def impersonate_sender(self, pcm: bytes | None = None, name: str = "SENDER (spoofed)") -> bool:
        chan = self.chan_out.get("c2s")
        dst = self.socks.get("c2s")
        if chan is None or dst is None:
            self.emit("attack", dir="c2s", atk="IMPERSONATE-FAILED",
                      text="need the key first: run the insider attack (MITM passphrase) and let the "
                           "sender send some audio so its voice is captured")
            return False
        voice = bytes(pcm if pcm is not None else self.stolen_pcm["c2s"])
        if not voice:
            self.emit("attack", dir="c2s", atk="IMPERSONATE-FAILED",
                      text="no sender audio captured yet to clone")
            return False
        self.cut_connection()
        msg_id = next(self._impersonate_ids)
        sha = hashlib.sha256()

        def seal_send(inner):
            with self.locks["c2s"]:
                send_frame(dst, SECURE, chan.seal(inner))

        try:
            seal_send(inner_voice_start(msg_id, 16000, 1, 2, name))
            for i, off in enumerate(range(0, len(voice), CHUNK_BYTES)):
                part = voice[off:off + CHUNK_BYTES]
                seal_send(inner_voice_chunk(msg_id, i, part))
                sha.update(part)
            seal_send(inner_voice_end(msg_id, sha.digest()))
        except OSError:
            return False
        secs = len(voice) / (16000 * 2)
        self.stats["c2s"]["injected"] += 1
        self.emit("attack", dir="c2s", atk="IMPERSONATE",
                  text=f"sent a {secs:.1f}s voice message to the receiver in the SENDER's OWN voice "
                       "(accepted: valid key + GCM tag) - impersonation succeeded")
        self.emit("stolen", dir="c2s",
                  text="the receiver now hears the attacker's message spoken in the sender's real voice")
        return True
