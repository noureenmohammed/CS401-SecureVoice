"""Run on LAPTOP B - the RECEIVER (TCP server). Listens on 0.0.0.0:12347."""
from securevoice.gui_peer import PeerApp

if __name__ == "__main__":
    PeerApp("server").run()
