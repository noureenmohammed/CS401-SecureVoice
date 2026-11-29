import os, sys, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from PIL import ImageGrab
from securevoice_aes.gui_peer import PeerApp
from securevoice_aes.audio import synth_voice
PASS="demo-pass-123"
rx, tx = PeerApp("server"), PeerApp("client")
apps=[rx,tx]
def pump(s,c=lambda:False):
    e=time.time()+s
    while time.time()<e and not c():
        for a in apps: a.root.update()
        time.sleep(0.03)
rx.root.geometry("1120x780+0+0"); tx.root.geometry("1120x780+60+40")
rx.port_var.set("12560"); rx.pass_var.set(PASS); rx._connect(); pump(0.4)
tx.port_var.set("12560"); tx.host_var.set("127.0.0.1"); tx.pass_var.set(PASS); tx._connect()
pump(8, lambda: tx.peer and tx.peer.connected.is_set() and rx.peer and rx.peer.connected.is_set())
tx.text_var.set("Hello Receiver - protected by AES-256-GCM only"); tx._send_text()
tx.pending_pcm, tx.pending_name = synth_voice(60), "voice_60s"; tx._send_voice()
pump(3, lambda: bool(rx.received))
rx.text_var.set("Got your 60 s message, replying"); rx._send_text()
rx.pending_pcm, rx.pending_name = synth_voice(20, seed=4), "reply_20s"; rx._send_voice()
pump(3, lambda: bool(tx.received)); pump(0.6)
out=os.path.join(ROOT,"results","figures")
for app,name in ((tx,"gui_sender.png"),(rx,"gui_receiver.png")):
    app.root.lift(); app.root.attributes("-topmost",True); pump(0.6)
    x,y=app.root.winfo_rootx(),app.root.winfo_rooty()
    ImageGrab.grab((x,y,x+app.root.winfo_width(),y+app.root.winfo_height()),all_screens=True).save(os.path.join(out,name))
    app.root.attributes("-topmost",False)
tx._on_close(); rx._on_close(); print("gui saved")
