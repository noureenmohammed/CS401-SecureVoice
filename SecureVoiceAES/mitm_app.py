"""Run on LAPTOP C - the MITM (attacker). Sits between the Sender and the Receiver."""
from securevoice_aes.gui_mitm import MitmApp

if __name__ == "__main__":
    MitmApp().run()
