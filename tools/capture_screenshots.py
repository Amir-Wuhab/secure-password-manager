"""
capture_screenshots.py
======================
Drives the Tkinter GUI under a virtual display and captures screenshots for
the report's Testing and Evaluation section.

Run with:
    xvfb-run -s "-screen 0 1280x800x24" python3 tools/capture_screenshots.py

This is a development/documentation tool, not part of the application.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from secure_password_manager.gui import App, EntryDialog  # noqa: E402
from secure_password_manager.vault import Entry  # noqa: E402
from secure_password_manager.crypto_core import generate_password  # noqa: E402

OUT = Path(__file__).resolve().parent.parent / "docs" / "screenshots"
OUT.mkdir(parents=True, exist_ok=True)

VAULT = Path("/tmp/screenshot-demo.spm")
MASTER = "demo-master-passphrase-2026"

SAMPLE = [
    ("GitHub", "alice.dev", generate_password(24), "https://github.com", ["dev", "work"]),
    ("Gmail", "alice@gmail.com", generate_password(20), "https://mail.google.com", ["personal"]),
    ("University Portal", "S2024117", generate_password(18), "https://portal.aiu.edu.my", ["study"]),
    ("Maybank2u", "alice.mya", generate_password(22), "https://maybank2u.com.my", ["finance"]),
    ("Netflix", "alice@gmail.com", "netflix123", "https://netflix.com", ["media"]),
    ("Spotify", "alice@gmail.com", "netflix123", "https://spotify.com", ["media"]),
    ("Stack Overflow", "alice.dev", generate_password(20), "https://stackoverflow.com", ["dev"]),
    ("AWS Console", "alice-admin", generate_password(26), "https://aws.amazon.com", ["work", "cloud"]),
]


def shot(name: str, crop: str | None = None, delay: float = 0.6) -> None:
    """
    Capture the virtual screen to a PNG, optionally cropped to the window.

    Xvfb has no window manager, so windows are placed at known coordinates and
    cropped by geometry rather than looked up by title.
    """
    time.sleep(delay)
    path = OUT / f"{name}.png"
    cmd = ["import", "-window", "root"]
    if crop:
        cmd += ["-crop", crop, "+repage"]
    cmd.append(str(path))
    subprocess.run(
        cmd, check=True,
        env={**os.environ, "DISPLAY": os.environ.get("DISPLAY", ":99")},
    )
    print(f"  captured {path.name}")


def _geometry(window) -> str:
    """Return an ImageMagick crop spec matching a Tk window's screen position."""
    window.update_idletasks()
    return (
        f"{window.winfo_width()}x{window.winfo_height()}"
        f"+{window.winfo_rootx()}+{window.winfo_rooty()}"
    )


def main() -> int:
    if VAULT.exists():
        VAULT.unlink()

    print("Capturing GUI screenshots...")

    # --- 1. Vault creation screen -------------------------------------
    app = App(VAULT)
    app.update()
    app.frame.pw_entry.insert(0, MASTER)
    app.frame.confirm_entry.insert(0, MASTER)
    app.frame.update_strength()
    app.update()
    shot("01_create_vault", crop="1000x620+0+0")

    # --- 2. Unlocked, populated vault ---------------------------------
    app.frame.submit()
    app.update()
    for title, user, pwd, url, tags in SAMPLE:
        app.vault.add(Entry(title=title, username=user, password=pwd, url=url, tags=tags))
    app.vault.save()
    app.frame.refresh()
    app.update()
    shot("02_vault_unlocked", crop="1000x620+0+0")

    # --- 3. Entry detail with password revealed -----------------------
    app.frame.tree.selection_set(app.vault.get("GitHub").entry_id)
    # selection_set queues a <<TreeviewSelect>> event; let it drain first,
    # otherwise the handler runs after the toggle below and resets it.
    app.update()
    app.frame.toggle_reveal()
    app.update()
    shot("03_entry_detail_revealed", crop="1000x620+0+0")

    # --- 4. Search ----------------------------------------------------
    app.frame.search_var.set("dev")
    app.update()
    shot("04_search_filter", crop="1000x620+0+0")
    app.frame.search_var.set("")
    app.update()

    # --- 5. Health / audit report -------------------------------------
    app.frame.show_audit()
    app.update()
    audit_win = next(
        c for c in app.frame.winfo_children() if c.winfo_class() == "Toplevel"
    )
    shot("05_audit_report", crop=_geometry(audit_win))
    audit_win.destroy()
    app.update()

    # --- 6. Add-entry dialog with generator ---------------------------
    # EntryDialog is modal (wait_window), so build it manually instead.
    dialog = object.__new__(EntryDialog)
    import tkinter as tk
    tk.Toplevel.__init__(dialog, app.frame)
    dialog.title("New entry")
    dialog.configure(bg="#1e2430")
    dialog.result = None
    dialog.entry = None
    _build_dialog_body(dialog)
    dialog.generate()
    dialog.update()
    shot("06_new_entry_dialog", crop=_geometry(dialog))
    dialog.destroy()

    # --- 7. Locked state ----------------------------------------------
    app.lock()
    app.update()
    shot("07_locked", crop="1000x620+0+0")

    app.destroy()
    print(f"\nDone. {len(list(OUT.glob('*.png')))} screenshots in {OUT}")
    return 0


def _build_dialog_body(dialog) -> None:
    """Re-run EntryDialog's widget construction without the modal wait."""
    import tkinter as tk
    from tkinter import ttk

    frame = ttk.Frame(dialog, padding=20)
    frame.pack(fill="both", expand=True)

    dialog.vars = {
        k: tk.StringVar(value="") for k in ("title", "username", "password", "url", "tags")
    }
    dialog.vars["title"].set("Cloudflare")
    dialog.vars["username"].set("alice.dev")

    for row, (label, key) in enumerate([("Title *", "title"), ("Username", "username")]):
        ttk.Label(frame, text=label).grid(row=row, column=0, sticky="w", pady=5)
        ttk.Entry(frame, textvariable=dialog.vars[key], width=38).grid(
            row=row, column=1, columnspan=2, sticky="we", pady=5
        )

    ttk.Label(frame, text="Password").grid(row=2, column=0, sticky="w", pady=5)
    dialog.pw_entry = ttk.Entry(frame, textvariable=dialog.vars["password"], width=28)
    dialog.pw_entry.grid(row=2, column=1, sticky="we", pady=5)

    dialog.reveal = tk.BooleanVar(value=True)
    ttk.Checkbutton(frame, text="Show", variable=dialog.reveal).grid(row=2, column=2, padx=6)

    dialog.strength = ttk.Label(frame, text="", style="Muted.TLabel")
    dialog.strength.grid(row=3, column=1, columnspan=2, sticky="w")
    dialog.vars["password"].trace_add("write", lambda *_: dialog.update_strength())

    gen = ttk.LabelFrame(frame, text="Generate", padding=10)
    gen.grid(row=4, column=0, columnspan=3, sticky="we", pady=12)
    dialog.length = tk.IntVar(value=24)
    dialog.use_symbols = tk.BooleanVar(value=True)
    dialog.readable = tk.BooleanVar(value=False)
    ttk.Label(gen, text="Length").grid(row=0, column=0, sticky="w")
    ttk.Spinbox(gen, from_=8, to=128, textvariable=dialog.length, width=5).grid(
        row=0, column=1, padx=(4, 12)
    )
    ttk.Checkbutton(gen, text="Symbols", variable=dialog.use_symbols).grid(row=0, column=2)
    ttk.Checkbutton(gen, text="Avoid ambiguous", variable=dialog.readable).grid(
        row=0, column=3, padx=(8, 0)
    )
    ttk.Button(gen, text="Random password", command=dialog.generate).grid(
        row=1, column=0, columnspan=2, pady=(10, 0), sticky="we"
    )
    ttk.Button(gen, text="Passphrase", command=dialog.generate_phrase).grid(
        row=1, column=2, columnspan=2, pady=(10, 0), padx=(8, 0), sticky="we"
    )

    for row, (label, key) in enumerate([("URL", "url"), ("Tags", "tags")], start=5):
        ttk.Label(frame, text=label).grid(row=row, column=0, sticky="w", pady=5)
        ttk.Entry(frame, textvariable=dialog.vars[key], width=38).grid(
            row=row, column=1, columnspan=2, sticky="we", pady=5
        )

    ttk.Label(frame, text="Notes").grid(row=7, column=0, sticky="nw", pady=5)
    dialog.notes = tk.Text(frame, width=30, height=4, bg="#28303f", fg="#e6e9ef",
                           relief="flat", wrap="word")
    dialog.notes.grid(row=7, column=1, columnspan=2, sticky="we", pady=5)

    action = ttk.Frame(frame)
    action.grid(row=8, column=0, columnspan=3, pady=(16, 0), sticky="e")
    ttk.Button(action, text="Cancel").pack(side="right", padx=4)
    ttk.Button(action, text="Save", style="Accent.TButton").pack(side="right")

    dialog.geometry("+340+90")


if __name__ == "__main__":
    sys.exit(main())
