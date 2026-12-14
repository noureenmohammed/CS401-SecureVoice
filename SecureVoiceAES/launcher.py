"""One program, pick your role.

Open this on each laptop and click the role that laptop plays:
  - SENDER   (Laptop A)  -> TCP client, connects to the MITM/receiver
  - RECEIVER (Laptop B)  -> TCP server, listens on :12357
  - MITM     (Laptop C)  -> attacker, sits between the sender and the receiver

It still runs ONE role per window (the demo is a 3-laptop network attack), but
you no longer need four separate .bat files - just launch and choose.
"""
from __future__ import annotations

import os
import tkinter as tk
from tkinter import ttk

if os.name == "nt":
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass


def _choose_role() -> str | None:
    """Small window with three buttons; returns 'client' | 'server' | 'mitm' | None."""
    picked = {"role": None}
    root = tk.Tk()
    root.title("SecureVoiceAES - choose role")
    root.geometry("460x430")
    root.minsize(420, 400)
    try:
        ttk.Style(root).theme_use("clam")
    except tk.TclError:
        pass

    frm = ttk.Frame(root, padding=18)
    frm.pack(fill="both", expand=True)
    ttk.Label(frm, text="SecureVoiceAES", font=("Segoe UI", 16, "bold")).pack(anchor="w")
    ttk.Label(frm, text="AES-256-GCM  •  port 12357  •  اختر دور اللابتوب ده",
              foreground="#555").pack(anchor="w", pady=(0, 12))

    def pick(role: str):
        picked["role"] = role
        root.destroy()

    def card(title, subtitle, role, colour):
        box = ttk.Frame(frm, padding=2)
        box.pack(fill="x", pady=6)
        btn = tk.Button(box, text=title, font=("Segoe UI", 13, "bold"),
                        bg=colour, fg="white", activebackground=colour,
                        relief="flat", pady=10, command=lambda: pick(role))
        btn.pack(fill="x")
        ttk.Label(box, text=subtitle, foreground="#555",
                  font=("Segoe UI", 9)).pack(anchor="w", pady=(2, 0))

    card("📤  SENDER  (Laptop A)",
         "بيبعت الصوت — بيكونّكت على IP بتاع الـMITM/Receiver", "client", "#1b7f3b")
    card("📥  RECEIVER  (Laptop B)",
         "بيستقبل الصوت — بيسمع على البورت 12357", "server", "#0b5394")
    card("🕵  MITM  (Laptop C)",
         "المهاجم في النص — relay / هجمات / brute-force / wiretap", "mitm", "#b00020")

    ttk.Label(frm, text="لو بتجرّب على لابتوب واحد: run_all.bat بيفتح الـ3 مع بعض.",
              foreground="#888", font=("Segoe UI", 8)).pack(anchor="w", pady=(14, 0))

    root.mainloop()
    return picked["role"]


def main():
    role = _choose_role()
    if role == "mitm":
        from securevoice_aes.gui_mitm import MitmApp
        MitmApp().run()
    elif role in ("client", "server"):
        from securevoice_aes.gui_peer import PeerApp
        PeerApp(role).run()
    # role is None -> the user closed the chooser; just exit.


if __name__ == "__main__":
    main()
