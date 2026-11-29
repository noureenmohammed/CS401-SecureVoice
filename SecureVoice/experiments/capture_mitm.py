"""Sender -> MITM -> Receiver on localhost; run attacks; screenshot the MITM window."""
import os, sys, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from PIL import ImageGrab
from securevoice.gui_peer import PeerApp
from securevoice.gui_mitm import MitmApp
from securevoice.audio import synth_voice

rx, mi, tx = PeerApp("server"), MitmApp(), PeerApp("client")
apps = [rx, mi, tx]
def pump(secs, cond=lambda: False):
    end = time.time() + secs
    while time.time() < end and not cond():
        for a in apps: a.root.update()
        time.sleep(0.03)

rx.root.geometry("980x760+0+0"); mi.root.geometry("1180x820+300+20"); tx.root.geometry("980x760+120+60")
# receiver on 12500, mitm listens 12501 -> 12500, sender -> 12501, affine-only so the crack works live
rx.port_var.set("12500"); rx.pin_var.set(tx.identity.fingerprint); rx._connect(); pump(0.4)
mi.vars["listen"].set("12501"); mi.vars["target"].set("127.0.0.1"); mi.vars["tport"].set("12500")
mi._start(); pump(0.3)
tx.port_var.set("12501"); tx.pin_var.set(rx.identity.fingerprint)
for k in ("des","aes"): tx.layer_vars[k].set(False)        # Affine-only -> MITM can break it
tx._connect()
pump(8, lambda: tx.peer and tx.peer.connected.is_set() and rx.peer and rx.peer.connected.is_set())
tx.pending_pcm, tx.pending_name = synth_voice(8, seed=7), "voice_A"; tx._send_voice()
pump(3, lambda: bool(rx.received))
mi.dir_var.set("c2s"); mi._analyze(); pump(0.3)
mi._attack_affine(); pump(0.5)                             # recover the affine key
tx.pending_pcm, tx.pending_name = synth_voice(5, seed=8), "voice_B"; tx._send_voice()
pump(2.5)                                                  # live packets now decoded by MITM
mi.proxy.arm_tamper("c2s", 3); tx.pending_pcm, tx.pending_name = synth_voice(3), "voice_C"; tx._send_voice()
pump(2); mi.proxy.replay("c2s"); pump(1); mi.proxy.inject_text("c2s"); pump(1)
out = os.path.join(ROOT, "results", "figures")
mi.root.lift(); mi.root.attributes("-topmost", True); pump(0.6)
x, y = mi.root.winfo_rootx(), mi.root.winfo_rooty()
ImageGrab.grab((x, y, x + mi.root.winfo_width(), y + mi.root.winfo_height()), all_screens=True).save(os.path.join(out, "gui_mitm.png"))
print("stats c2s:", mi.proxy.stats["c2s"]); print("rx rejected:", rx.peer.stats["rejected"], "missing:", rx.peer.stats["missing"])
tx._on_close(); mi._on_close(); rx._on_close(); print("saved")
