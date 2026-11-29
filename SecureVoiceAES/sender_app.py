"""Run on LAPTOP A - the SENDER (TCP client). Connects to the receiver's IP:12357."""
from securevoice_aes.gui_peer import PeerApp

if __name__ == "__main__":
    PeerApp("client").run()
