"""Man-in-the-Middle node (laptop #2).

Topology for the live demo:

    SENDER (client) ---TCP---> MITM :12347 ---TCP---> RECEIVER (server) :12347

The sender is pointed at the MITM's IP (simulating ARP/DNS redirection); the
MITM relays every frame and can attack it.

PASSIVE  (eavesdropping, never modifies traffic)
    * captures every SECURE packet per direction, saves ciphertext to disk
    * entropy / histogram / chi-square analysis
    * brute-force, statistical and known-plaintext attacks on the Affine layer
    * if the key is recovered -> decrypts captured + live voice into WAV files

ACTIVE
    * TAMPER   flip bits inside the ciphertext of the next N packets
    * DROP     silently drop the next N packets
    * REPLAY   re-send an old captured packet (as-is, or with a forged seq number)
    * INJECT   forge a text / voice message
    * KEY SUBSTITUTION (classic MITM on RSA key exchange): replace both public
      keys in the HELLOs with the attacker's key, learn the master secret and
      transparently decrypt / re-encrypt / modify all traffic.
      Defeated by fingerprint pinning + signed transcripts.
"""
from __future__ import annotations

import hashlib
import itertools
import json
import os
import socket
import struct
import threading
import time
import traceback

from . import CHUNK_BYTES

from .crypto_layers import (AffineCipher, CipherSuite, Identity, LayerConfig, SecureChannel,
                            rsa_encrypt)
from .protocol import (ERROR, FRAME_NAMES, HELLO, KEYX, KEYX_ACK, SECURE, TEXT, VOICE_CHUNK,
                       VOICE_END, VOICE_START, HandshakeError, MitmDetected, VoiceAssembler,
                       client_handshake, inner_text, inner_voice_chunk, inner_voice_end,
                       inner_voice_start, jdump, parse_inner, recv_frame, send_frame,
                       server_handshake, transcript)
from . import cryptanalysis as ca

DIRS = ("c2s", "s2c")
DIR_LABEL = {"c2s": "Sender -> Receiver", "s2c": "Receiver -> Sender"}


class MitmProxy:
    def __init__(self, listen_host: str = "0.0.0.0", listen_port: int = 12347,
                 target_host: str = "127.0.0.1", target_port: int = 12347,
                 on_event=None, out_dir: str = "mitm_captures",
                 key_substitution: bool = False, identity: Identity | None = None):
        self.listen = (listen_host, listen_port)
        self.target = (target_host, target_port)
        self.on_event = on_event or (lambda k, d: None)
        self.out_dir = out_dir
        self.key_substitution = key_substitution
        self.identity = identity
        self.reset_state()
        self.lsock: socket.socket | None = None
        self.stop_evt = threading.Event()

    # ------------------------------------------------------------------
    def reset_state(self):
        self.socks: dict[str, socket.socket] = {}         # 'c2s' -> socket towards server, etc.
        self.locks = {d: threading.Lock() for d in DIRS}
        self.layers: LayerConfig | None = None
        self.hello = {}
        self.captured = {d: [] for d in DIRS}
        self.max_seq = {d: 0 for d in DIRS}
        self.seq_offset = {d: 0 for d in DIRS}
        self.tamper = {d: 0 for d in DIRS}
        self.drop = {d: 0 for d in DIRS}
        self.cracked: dict[str, AffineCipher] = {}
        self.stolen_master: bytes | None = None
        self.chan_in: dict[str, SecureChannel] = {}
        self.chan_out: dict[str, SecureChannel] = {}
        self.hijacked = False                               # True -> real sender is cut off
        self.stolen_pcm = {d: bytearray() for d in DIRS}    # the sender's real voice, captured (insider)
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
    # proxy plumbing
    # ------------------------------------------------------------------
    def start(self):
        if self.key_substitution and self.identity is None:
            self.identity = Identity.generate()
        self.lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.lsock.bind(self.listen)
        self.lsock.listen(1)
        self.log(f"MITM listening on {self.listen[0]}:{self.listen[1]} -> forwarding to "
                 f"{self.target[0]}:{self.target[1]}  (key substitution: "
                 f"{'ON' if self.key_substitution else 'off'})")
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
        self.reset_state()                       # one capture set per connection
        try:
            server_sock = socket.create_connection(self.target, timeout=10)
        except OSError as exc:
            self.emit("error", text=f"cannot reach receiver {self.target[0]}:{self.target[1]} - {exc}")
            client_sock.close()
            return
        server_sock.settimeout(None)                 # drop the 10 s connect timeout: idle links must stay up
        for s in (client_sock, server_sock):
            try:
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
        if self.key_substitution:
            self._run_key_substitution(client_sock, server_sock)
        else:
            self._run_transparent(client_sock, server_sock)

    # ------------------------------------------------------------------
    # transparent relay: forwards every frame, snoops + attacks ciphertext
    #   (the MITM never learns the keys -> passive sees only ciphertext,
    #    active can tamper / drop / replay / inject but the receiver rejects)
    # ------------------------------------------------------------------
    def _run_transparent(self, client_sock, server_sock):
        self.socks = {"c2s": server_sock, "s2c": client_sock}   # destination per direction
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
                hs = json.loads(payload)
                self.hello[d] = hs
                if "layers" in hs:
                    self.layers = LayerConfig.from_dict(hs["layers"])
                    self.emit("handshake", dir=d, text=f"captured layer config: {self.layers.describe()}")
                self.emit("handshake", dir=d,
                          text=f"{DIR_LABEL[d]} HELLO: peer pub key seen ({len(hs.get('pub',''))} B PEM)")
            except (ValueError, KeyError):
                pass
            send_frame(dst, ftype, payload)
        elif ftype in (KEYX, KEYX_ACK, ERROR):
            self.emit("handshake", dir=d, text=f"{DIR_LABEL[d]} {FRAME_NAMES.get(ftype)} relayed "
                                               "(RSA-protected, nothing to read)")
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
        self._capture(d, seq, packet)
        self._maybe_decrypt(d, packet)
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
                           "(receiver's HMAC should reject it)")
        send_frame(dst, SECURE, packet)

    def _body_of(self, packet: bytes) -> bytes:
        """The layered ciphertext body: packet = seq(8) || body || tag(32 if HMAC)."""
        hmac_on = self.layers.hmac if self.layers else True
        if hmac_on and len(packet) > 40:
            return packet[8:-CipherSuite.TAG_LEN]
        return packet[8:]

    def _capture(self, d, seq, packet):
        self.captured[d].append((seq, self._body_of(packet), packet))
        if len(self.captured[d]) > 20000:                       # cap memory on long calls
            self.captured[d].pop(0)

    def _flip(self, packet: bytes) -> bytes:
        body = self._body_of(packet)
        if not body:
            return packet
        i = 8 + int.from_bytes(os.urandom(2), "big") % len(body)
        b = bytearray(packet)
        b[i] ^= 0x01
        return bytes(b)

    # ------------------------------------------------------------------
    # PASSIVE analysis (call from the UI after some packets are captured)
    # ------------------------------------------------------------------
    def captured_body(self, d: str) -> bytes:
        return b"".join(b for _, b, _ in self.captured[d])

    def biggest_body(self, d: str) -> bytes:
        caps = self.captured[d]
        return max((b for _, b, _ in caps), key=len) if caps else b""

    def analyze_direction(self, d: str) -> dict:
        return ca.analyze(self.captured_body(d))

    def attack_affine(self, d: str) -> list:
        """Ciphertext-only (brute force + statistical) and known-plaintext on the Affine layer."""
        body = self.biggest_body(d)
        if not body:
            self.emit("attack", dir=d, atk="PASSIVE", text="no packets captured yet")
            return []
        results = [ca.brute_force_affine(body), ca.statistical_attack_affine(body)]
        kp = None
        for _, b, _ in self.captured[d]:
            if len(b) >= len(ca.VOICE_START_PREFIX):
                r = ca.known_plaintext_affine(b, ca.VOICE_START_PREFIX)
                if r.success:
                    kp = r
                    break
        results.append(kp or ca.known_plaintext_affine(body[:len(ca.VOICE_START_PREFIX)],
                                                        ca.VOICE_START_PREFIX))
        for r in results:
            self.emit("attack", dir=d, atk="PASSIVE", text=r.summary())
            if r.success and r.key and d not in self.cracked:
                self.cracked[d] = AffineCipher(*r.key)
                self.stats[d]["decrypted"] = 0
                self.emit("attack", dir=d, atk="CRACK",
                          text=f"[{DIR_LABEL[d]}] Affine key recovered (a={r.key[0]}, b={r.key[1]}); "
                               "live packets in this direction will now be decoded")
        return results

    def brute_force_feasibility(self) -> list:
        return ca.brute_force_estimates(ca.des_keys_per_second())

    def _maybe_decrypt(self, d, packet):
        """If the Affine key is known AND it is the only cipher layer, decode live packets."""
        aff = self.cracked.get(d)
        if not aff or self.layers is None or self.layers.des or self.layers.aes:
            return
        try:
            inner = aff.decrypt(self._body_of(packet))
            kind, parsed = parse_inner(inner)
        except Exception:
            return
        self.stats[d]["decrypted"] += 1
        if kind == TEXT:
            self.emit("stolen", dir=d, text=f"[{DIR_LABEL[d]}] decoded text: {parsed!r}")
        elif kind == VOICE_START:
            self.assembler[d].start(parsed)
        elif kind == VOICE_CHUNK:
            self.assembler[d].chunk(*parsed)
        elif kind == VOICE_END:
            info = self.assembler[d].end(*parsed)
            if info:
                self.emit("stolen", dir=d, text=f"[{DIR_LABEL[d]}] reconstructed voice -> {info['path']}")

    # ------------------------------------------------------------------
    # ACTIVE attacks (armed from the UI)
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
        seq, _body, packet = caps[index]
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
        if chan is not None:                        # key-substitution succeeded -> forge a VALID packet
            packet = chan.seal(inner_text(text))
            note = "forged with the stolen session key (receiver will ACCEPT it)"
        else:                                       # no keys -> forged bytes, receiver rejects on HMAC
            packet = struct.pack(">Q", self.max_seq[d] + 1) + os.urandom(80)
            note = "forged without the key (receiver should reject it: HMAC mismatch)"
        with self.locks[d]:
            try:
                send_frame(dst, SECURE, packet)
            except OSError:
                return False
        self.stats[d]["injected"] += 1
        self.emit("attack", dir=d, atk="INJECT", text=f"[{DIR_LABEL[d]}] injected a text message - {note}")
        return True

    # ------------------------------------------------------------------
    # ACTIVE: cut the sender and impersonate it with ITS OWN captured voice
    #   (only possible in the insider / key-substitution session, where the
    #    MITM holds the real session key toward the receiver)
    # ------------------------------------------------------------------
    def can_impersonate(self) -> bool:
        return bool(self.chan_out) and len(self.stolen_pcm["c2s"]) > 0

    def cut_connection(self):
        """Stop relaying the real Sender's audio to the Receiver (hijack the channel)."""
        self.hijacked = True
        self.emit("attack", dir="c2s", atk="CUT",
                  text="CUT the Sender->Receiver link: the real sender's audio no longer reaches the receiver")

    def impersonate_sender(self, pcm: bytes | None = None, name: str = "SENDER (spoofed)") -> bool:
        """Cut the sender, then send a voice message to the receiver in the SENDER's own
        captured voice, sealed with the stolen session key so the receiver accepts it."""
        chan = self.chan_out.get("c2s")
        dst = self.socks.get("c2s")
        if chan is None or dst is None:
            self.emit("attack", dir="c2s", atk="IMPERSONATE-FAILED",
                      text="need the key first: run the insider (key-substitution) attack, "
                           "and let the sender send some audio so its voice is captured")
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
                       "(the receiver accepts it: valid key, valid HMAC) - impersonation succeeded")
        self.emit("stolen", dir="c2s",
                  text="the receiver now hears the attacker's message spoken in the sender's real voice")
        return True

    # ------------------------------------------------------------------
    # ACTIVE: RSA key-substitution MITM (terminates both handshakes with
    # the attacker's identity).  Succeeds only if the victims do NOT pin
    # fingerprints / verify the signed transcript.
    # ------------------------------------------------------------------
    def _run_key_substitution(self, client_sock, server_sock):
        self.socks = {"c2s": server_sock, "s2c": client_sock}
        try:
            res_c = server_handshake(client_sock, self.identity, name="receiver (spoofed by MITM)")
            self.emit("attack", dir="c2s", atk="KEYSUB",
                      text="completed handshake with the SENDER using the attacker's RSA key")
            res_s = client_handshake(server_sock, self.identity, res_c.layers,
                                     name="sender (spoofed by MITM)")
            self.emit("attack", dir="s2c", atk="KEYSUB",
                      text="completed handshake with the RECEIVER using the attacker's RSA key")
        except (MitmDetected, HandshakeError, ConnectionError, OSError) as exc:
            self.emit("attack", dir="c2s", atk="KEYSUB-FAILED",
                      text=f"key substitution DEFEATED: {exc}")
            for s in (client_sock, server_sock):
                try:
                    s.close()
                except OSError:
                    pass
            self.emit("session_end", stats=self.stats)
            return
        self.layers = res_c.layers
        # res_c: MITM is server to the sender | res_s: MITM is client to the receiver
        self.chan_out = {"c2s": res_s.channel, "s2c": res_c.channel}
        self.emit("attack", dir="c2s", atk="KEYSUB",
                  text="attacker now sits inside the session and reads ALL plaintext (victims did not pin keys)")
        threads = [threading.Thread(target=self._mitm_pump, args=(d, res_c, res_s), daemon=True)
                   for d in DIRS]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.emit("session_end", stats=self.stats)

    def _mitm_pump(self, d, res_c, res_s):
        # c2s: read from sender, decrypt with res_c, re-encrypt with res_s, send to receiver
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
                elif kind == VOICE_CHUNK:
                    self.assembler[d].chunk(*parsed)
                    self.stolen_pcm[d] += parsed[2]          # keep the sender's real voice samples
                elif kind == VOICE_END:
                    info = self.assembler[d].end(*parsed)
                    if info:
                        self.emit("stolen", dir=d,
                                  text=f"[{DIR_LABEL[d]}] stole full voice message -> {info['path']}")
                fwd = seal_ch.seal(inner)            # re-encrypt unchanged (or modify inner here)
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