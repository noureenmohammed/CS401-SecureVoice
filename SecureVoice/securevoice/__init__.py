"""SecureVoice - three-layer encrypted voice messaging (CS401 course project)."""

DEFAULT_PORT = 12347
SAMPLE_RATE = 16000
CHANNELS = 1
SAMPLE_WIDTH = 2  # bytes (int16)
CHUNK_BYTES = 4096  # ~128 ms of 16 kHz mono int16 audio
