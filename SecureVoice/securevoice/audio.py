"""Microphone recording and speaker playback (sounddevice / PortAudio)."""
from __future__ import annotations

import queue
import threading

import numpy as np

from . import CHANNELS, CHUNK_BYTES, SAMPLE_RATE

try:
    import sounddevice as sd
except Exception:  # pragma: no cover - audio hardware optional for tests
    sd = None


def audio_available() -> bool:
    return sd is not None


class Recorder:
    """Captures int16 mono PCM from the default microphone and hands chunks to a callback."""

    def __init__(self, on_chunk, rate: int = SAMPLE_RATE, channels: int = CHANNELS):
        self.on_chunk = on_chunk
        self.rate, self.channels = rate, channels
        self.stream = None
        self.q: queue.Queue = queue.Queue()
        self.worker = None
        self.running = False

    def _cb(self, indata, frames, time_info, status):
        self.q.put(bytes(indata))

    def _pump(self):
        while self.running or not self.q.empty():
            try:
                data = self.q.get(timeout=0.2)
            except queue.Empty:
                continue
            self.on_chunk(data)

    def start(self):
        if sd is None:
            raise RuntimeError("sounddevice not available")
        self.running = True
        self.worker = threading.Thread(target=self._pump, daemon=True)
        self.worker.start()
        self.stream = sd.RawInputStream(samplerate=self.rate, channels=self.channels,
                                        dtype="int16", blocksize=CHUNK_BYTES // 2,
                                        callback=self._cb)
        self.stream.start()

    def stop(self):
        if self.stream:
            self.stream.stop()
            self.stream.close()
            self.stream = None
        self.running = False
        if self.worker:
            self.worker.join(timeout=3)


class Player:
    """Plays PCM chunks as they arrive (live playback of incoming voice)."""

    def __init__(self):
        self.q: queue.Queue = queue.Queue()
        self.stream = None
        self.thread = None

    def start(self, rate: int, channels: int = 1):
        if sd is None:
            return
        self.stop()
        self.stream = sd.RawOutputStream(samplerate=rate, channels=channels, dtype="int16")
        self.stream.start()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        while True:
            data = self.q.get()
            if data is None or self.stream is None:
                break
            try:
                self.stream.write(data)
            except Exception:
                break

    def feed(self, pcm: bytes):
        if self.stream is not None:
            self.q.put(pcm)

    def finish(self):
        self.q.put(None)

    def stop(self):
        if self.stream is not None:
            self.q.put(None)
            if self.thread:
                self.thread.join(timeout=1)
            try:
                self.stream.stop()
                self.stream.close()
            except Exception:
                pass
            self.stream = None
            self.q = queue.Queue()


def play_pcm(pcm: bytes, rate: int, channels: int = 1):
    if sd is None or not pcm:
        return
    arr = np.frombuffer(pcm, dtype=np.int16)
    if channels > 1:
        arr = arr.reshape(-1, channels)
    sd.play(arr, rate)


def stop_playback():
    if sd is not None:
        sd.stop()


def synth_voice(seconds: float = 5.0, rate: int = SAMPLE_RATE, seed: int = 1) -> bytes:
    """Speech-like test signal (formant tones + syllable envelope + pauses)."""
    rng = np.random.default_rng(seed)
    t = np.arange(int(seconds * rate)) / rate
    f0 = 140 + 30 * np.sin(2 * np.pi * 0.7 * t)
    phase = 2 * np.pi * np.cumsum(f0) / rate
    sig = (np.sin(phase) + 0.5 * np.sin(2 * phase) + 0.3 * np.sin(3.2 * phase)
           + 0.2 * np.sin(5.1 * phase))
    env = np.clip(np.sin(2 * np.pi * 3.0 * t), 0, None) ** 1.5
    env *= (np.sin(2 * np.pi * 0.25 * t) > -0.4)           # pauses between "words"
    sig = sig * env * 6000 + rng.normal(0, 60, t.size)       # background noise
    return np.clip(sig, -32768, 32767).astype(np.int16).tobytes()
