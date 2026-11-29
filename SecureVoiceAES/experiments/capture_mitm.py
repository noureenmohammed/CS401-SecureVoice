import os, sys, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from PIL import ImageGrab
from securevoice_aes.gui_peer import PeerApp
from securevoice_aes.gui_mitm import MitmApp
from securevoice_aes.audio import synth_voice
PASS="demo-pass-123"
rx, mi, tx = PeerApp("server"), MitmApp(), PeerApp("client")
apps=[rx,mi,tx]
def pump(s,c=lambda:False):
    e=time.time()+s
    while time.time()<e and not c():
        for a in apps: a.root.update()
        time.sleep(0.03)
rx.root.geometry("900x740+0+0"); mi.root.geometry("1180x820+300+20"); tx.root.geometry("900x740+120+60")
rx.port_var.set("12561"); rx.pass_var.set(PASS); rx._connect(); pump(0.4)
mi.vars["listen"].set("12562"); mi.vars["target"].set("127.0.0.1"); mi.vars["tport"].set("12561"); mi._start(); pump(0.3)
tx.port_var.set("12562"); tx.host_var.set("127.0.0.1"); tx.pass_var.set(PASS); tx._connect()
pump(8, lambda: tx.peer and tx.peer.connected.is_set() and rx.peer and rx.peer.connected.is_set())
tx.pending_pcm, tx.pending_name = synth_voice(10, seed=7), "voice_A"; tx._send_voice()
pump(3, lambda: bool(rx.received))
mi.dir_var.set("c2s"); mi._analyze(); pump(0.3); mi._attack_aes(); pump(0.5)
mi.proxy.arm_tamper("c2s",3); tx.pending_pcm, tx.pending_name = synth_voice(3), "voice_B"; tx._send_voice()
pump(2); mi.proxy.replay("c2s"); pump(1); mi.proxy.inject_text("c2s"); pump(1)
out=os.path.join(ROOT,"results","figures")
mi.root.lift(); mi.root.attributes("-topmost",True); pump(0.6)
x,y=mi.root.winfo_rootx(),mi.root.winfo_rooty()
ImageGrab.grab((x,y,x+mi.root.winfo_width(),y+mi.root.winfo_height()),all_screens=True).save(os.path.join(out,"gui_mitm.png"))
print("mitm stats c2s:", mi.proxy.stats["c2s"], "| rx rejected:", rx.peer.stats["rejected"], "missing:", rx.peer.stats["missing"])
tx._on_close(); mi._on_close(); rx._on_close(); print("mitm saved")
