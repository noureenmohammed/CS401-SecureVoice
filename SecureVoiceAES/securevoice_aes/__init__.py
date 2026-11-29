"""SecureVoiceAES - voice messaging protected by a SINGLE algorithm: AES-256-GCM.

AES-256 in GCM mode is the only cipher used. GCM gives, from AES alone:
    * confidentiality (AES-CTR core)
    * integrity + authenticity (the 128-bit GCM tag)  -> no separate HMAC
With a per-packet sequence number used as the GCM nonce it also resists replay.
The session key comes from a pre-shared passphrase (no RSA/DES anywhere).
"""

DEFAULT_PORT = 12357
SAMPLE_RATE = 16000
CHANNELS = 1
SAMPLE_WIDTH = 2        # bytes (int16)
CHUNK_BYTES = 4096      # ~128 ms of 16 kHz mono int16 audio
