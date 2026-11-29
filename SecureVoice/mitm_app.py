"""Run on LAPTOP C - the MITM (attacker). Sits between the Sender and the Receiver.

Point the Sender at THIS laptop's IP (port 12347) and set the Receiver IP below to
the real receiver. The window lets you run passive analysis and active attacks.
"""
from securevoice.gui_mitm import MitmApp

if __name__ == "__main__":
    MitmApp().run()
