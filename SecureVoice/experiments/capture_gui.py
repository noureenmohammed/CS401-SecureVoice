"""Opens Receiver + Sender GUIs on localhost, exchanges messages, saves screenshots."""
import os, sys, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from PIL import ImageGrab
from securevoice.gui_peer import PeerApp
from securevoice.audio import synth_voice

def pump(apps, secs, cond=lambda: False):
    end = time.time() + secs
    while time.time() < end and not cond():
        for a in apps: a.root.update()
        time.sleep(0.03)

rx, tx = PeerApp("server"), PeerApp("client")
rx.root.geometry("1250x860+0+0"); tx.root.geometry("1250x860+60+40")
rx.pin_var.set(tx.identity.fingerprint); tx.pin_var.set(rx.identity.fingerprint)
rx._connect(); pump([rx, tx], 0.3); tx._connect()
pump([rx, tx], 8, lambda: tx.peer and tx.peer.connected.is_set() and rx.peer.connected.is_set())
tx.text_var.set("Hello Receiver - this text is protected by Affine+DES+AES"); tx._send_text()
tx.pending_pcm, tx.pending_name = synth_voice(60), "voice_60s"; tx._send_voice()
pump([rx, tx], 3, lambda: bool(rx.received))
rx.text_var.set("Received your 60 s voice message, replying now"); rx._send_text()
rx.pending_pcm, rx.pending_name = synth_voice(20, seed=4), "reply_20s"; rx._send_voice()
pump([rx, tx], 3, lambda: bool(tx.received)); pump([rx, tx], 0.6)
out = os.path.join(ROOT, "results", "figures")
for app, name in ((tx, "gui_sender.png"), (rx, "gui_receiver.png")):
    app.root.lift(); app.root.attributes("-topmost", True); pump([rx, tx], 0.6)
    x, y = app.root.winfo_rootx(), app.root.winfo_rooty()
    ImageGrab.grab((x, y, x + app.root.winfo_width(), y + app.root.winfo_height()), all_screens=True).save(os.path.join(out, name))
    app.root.attributes("-topmost", False)
tx._on_close(); rx._on_close(); print("saved")
