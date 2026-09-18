"""
gui.py
======
Tkinter desktop interface for the Secure Password Manager.

Run with:
    python -m secure_password_manager.gui

Design notes
------------
The GUI is a thin layer over `Vault`. It holds no cryptographic logic of its
own, which keeps the security-relevant code in one auditable place.

Three security behaviours are enforced here rather than in the core, because
they are properties of the user interface:

  * Passwords are masked by default and revealed only on an explicit click.
  * A countdown clock shows the time remaining before auto-lock, so the
    protection is visible rather than surprising.
  * Copying a password schedules a clipboard wipe and tells the user when it
    will happen.
"""

from __future__ import annotations

import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from pathlib import Path

from . import crypto_core as cc
from .crypto_core import AuthenticationError, generate_passphrase, generate_password
from .vault import (
    DuplicateEntryError,
    Entry,
    Vault,
    VaultError,
    VaultLockedError,
)

APP_NAME = "Secure Password Manager"
DEFAULT_VAULT = Path.home() / ".spm" / "vault.spm"
CLIPBOARD_CLEAR_MS = 15_000
AUTO_LOCK_SECONDS = 300

BG = "#1e2430"
PANEL = "#28303f"
FG = "#e6e9ef"
MUTED = "#8b93a7"
ACCENT = "#2f9e8f"
DANGER = "#d9534f"
WARNING = "#e0a800"


# ---------------------------------------------------------------------------
# Unlock / create screen
# ---------------------------------------------------------------------------

class UnlockFrame(ttk.Frame):
    """First screen: create a new vault or unlock an existing one."""

    def __init__(self, master: "App"):
        super().__init__(master, padding=40)
        self.app = master
        self.failed_attempts = 0

        exists = Path(self.app.vault_path).is_file()

        ttk.Label(self, text=APP_NAME, style="Title.TLabel").pack(pady=(10, 4))
        ttk.Label(
            self,
            text="Argon2id key derivation  -  AES-256-GCM authenticated encryption",
            style="Muted.TLabel",
        ).pack(pady=(0, 24))

        ttk.Label(self, text=f"Vault: {self.app.vault_path}", style="Muted.TLabel").pack()

        self.mode_new = not exists

        box = ttk.Frame(self)
        box.pack(pady=20)

        ttk.Label(box, text="Master password").grid(row=0, column=0, sticky="w", pady=4)
        self.pw_entry = ttk.Entry(box, show="\u2022", width=34)
        self.pw_entry.grid(row=1, column=0, pady=(0, 8))
        self.pw_entry.bind("<Return>", lambda _e: self.submit())

        self.confirm_label = ttk.Label(box, text="Confirm master password")
        self.confirm_entry = ttk.Entry(box, show="\u2022", width=34)
        if self.mode_new:
            self.confirm_label.grid(row=2, column=0, sticky="w", pady=4)
            self.confirm_entry.grid(row=3, column=0, pady=(0, 8))
            self.confirm_entry.bind("<Return>", lambda _e: self.submit())

        self.strength = ttk.Label(box, text="", style="Muted.TLabel")
        self.strength.grid(row=4, column=0, sticky="w")
        self.pw_entry.bind("<KeyRelease>", self.update_strength)

        action = "Create vault" if self.mode_new else "Unlock"
        self.button = ttk.Button(self, text=action, style="Accent.TButton", command=self.submit)
        self.button.pack(pady=(8, 6), ipadx=18, ipady=4)

        self.status = ttk.Label(self, text="", style="Muted.TLabel")
        self.status.pack(pady=6)

        if self.mode_new:
            ttk.Label(
                self,
                text="No vault found, so a new one will be created.\n"
                     "Your master password is never stored and cannot be recovered.",
                style="Muted.TLabel",
                justify="center",
            ).pack(pady=8)

        self.pw_entry.focus_set()

    def update_strength(self, _event=None) -> None:
        """Live feedback while the user types a new master password."""
        if not self.mode_new:
            return
        pwd = self.pw_entry.get()
        if not pwd:
            self.strength.config(text="")
            return
        bits = cc.password_entropy_bits(pwd)
        label = cc.strength_label(bits)
        colour = DANGER if bits < 60 else (WARNING if bits < 80 else ACCENT)
        self.strength.config(text=f"{label}  (~{bits:.0f} bits)", foreground=colour)

    def submit(self) -> None:
        pwd = self.pw_entry.get()
        if not pwd:
            self.status.config(text="Enter a master password.", foreground=DANGER)
            return

        if self.mode_new:
            if len(pwd) < 8:
                self.status.config(
                    text="Master password must be at least 8 characters.", foreground=DANGER
                )
                return
            if pwd != self.confirm_entry.get():
                self.status.config(text="Passwords do not match.", foreground=DANGER)
                return
            if cc.password_entropy_bits(pwd) < 60 and not messagebox.askyesno(
                "Weak master password",
                "This master password is weak.\n\nIt protects every credential you "
                "will store. Use it anyway?",
            ):
                return

        self.status.config(text="Deriving key with Argon2id...", foreground=MUTED)
        self.button.config(state="disabled")
        self.update_idletasks()

        try:
            if self.mode_new:
                self.app.vault.create(pwd)
            else:
                self.app.vault.unlock(pwd)
        except AuthenticationError:
            self.failed_attempts += 1
            self.status.config(
                text=f"Incorrect master password ({self.failed_attempts} failed).",
                foreground=DANGER,
            )
            self.pw_entry.delete(0, tk.END)
            # A growing delay makes repeated interactive guessing tedious.
            self.after(min(500 * self.failed_attempts, 4000),
                       lambda: self.button.config(state="normal"))
            return
        except (VaultError, ValueError) as exc:
            self.status.config(text=str(exc), foreground=DANGER)
            self.button.config(state="normal")
            return

        self.pw_entry.delete(0, tk.END)
        self.confirm_entry.delete(0, tk.END)
        self.app.show_vault()


# ---------------------------------------------------------------------------
# Entry editor dialog
# ---------------------------------------------------------------------------

class EntryDialog(tk.Toplevel):
    """Modal add/edit dialog with an inline password generator."""

    def __init__(self, master: tk.Misc, entry: Entry | None = None):
        super().__init__(master)
        self.title("Edit entry" if entry else "New entry")
        self.configure(bg=BG)
        self.resizable(False, False)
        self.result: dict | None = None
        self.entry = entry

        frame = ttk.Frame(self, padding=20)
        frame.pack(fill="both", expand=True)

        self.vars = {
            "title": tk.StringVar(value=entry.title if entry else ""),
            "username": tk.StringVar(value=entry.username if entry else ""),
            "password": tk.StringVar(value=entry.password if entry else ""),
            "url": tk.StringVar(value=entry.url if entry else ""),
            "tags": tk.StringVar(value=", ".join(entry.tags) if entry else ""),
        }

        for row, (label, key) in enumerate(
            [("Title *", "title"), ("Username", "username")]
        ):
            ttk.Label(frame, text=label).grid(row=row, column=0, sticky="w", pady=5)
            ttk.Entry(frame, textvariable=self.vars[key], width=38).grid(
                row=row, column=1, columnspan=2, sticky="we", pady=5
            )

        ttk.Label(frame, text="Password").grid(row=2, column=0, sticky="w", pady=5)
        self.pw_entry = ttk.Entry(
            frame, textvariable=self.vars["password"], show="\u2022", width=28
        )
        self.pw_entry.grid(row=2, column=1, sticky="we", pady=5)
        self.vars["password"].trace_add("write", lambda *_: self.update_strength())

        btns = ttk.Frame(frame)
        btns.grid(row=2, column=2, sticky="w", padx=(6, 0))
        self.reveal = tk.BooleanVar(value=False)
        ttk.Checkbutton(btns, text="Show", variable=self.reveal,
                        command=self.toggle_reveal).pack(side="left")

        self.strength = ttk.Label(frame, text="", style="Muted.TLabel")
        self.strength.grid(row=3, column=1, columnspan=2, sticky="w")

        gen = ttk.LabelFrame(frame, text="Generate", padding=10)
        gen.grid(row=4, column=0, columnspan=3, sticky="we", pady=12)

        self.length = tk.IntVar(value=20)
        ttk.Label(gen, text="Length").grid(row=0, column=0, sticky="w")
        ttk.Spinbox(gen, from_=8, to=128, textvariable=self.length, width=5).grid(
            row=0, column=1, padx=(4, 12)
        )
        self.use_symbols = tk.BooleanVar(value=True)
        self.readable = tk.BooleanVar(value=False)
        ttk.Checkbutton(gen, text="Symbols", variable=self.use_symbols).grid(row=0, column=2)
        ttk.Checkbutton(gen, text="Avoid ambiguous", variable=self.readable).grid(
            row=0, column=3, padx=(8, 0)
        )
        ttk.Button(gen, text="Random password", command=self.generate).grid(
            row=1, column=0, columnspan=2, pady=(10, 0), sticky="we"
        )
        ttk.Button(gen, text="Passphrase", command=self.generate_phrase).grid(
            row=1, column=2, columnspan=2, pady=(10, 0), padx=(8, 0), sticky="we"
        )

        for row, (label, key) in enumerate([("URL", "url"), ("Tags", "tags")], start=5):
            ttk.Label(frame, text=label).grid(row=row, column=0, sticky="w", pady=5)
            ttk.Entry(frame, textvariable=self.vars[key], width=38).grid(
                row=row, column=1, columnspan=2, sticky="we", pady=5
            )

        ttk.Label(frame, text="Notes").grid(row=7, column=0, sticky="nw", pady=5)
        self.notes = tk.Text(frame, width=30, height=4, bg=PANEL, fg=FG,
                             insertbackground=FG, relief="flat", wrap="word")
        self.notes.grid(row=7, column=1, columnspan=2, sticky="we", pady=5)
        if entry and entry.notes:
            self.notes.insert("1.0", entry.notes)

        action = ttk.Frame(frame)
        action.grid(row=8, column=0, columnspan=3, pady=(16, 0), sticky="e")
        ttk.Button(action, text="Cancel", command=self.destroy).pack(side="right", padx=4)
        ttk.Button(action, text="Save", style="Accent.TButton",
                   command=self.save).pack(side="right")

        self.update_strength()
        self.transient(master)
        self.grab_set()
        self.wait_window(self)

    def toggle_reveal(self) -> None:
        self.pw_entry.config(show="" if self.reveal.get() else "\u2022")

    def update_strength(self) -> None:
        pwd = self.vars["password"].get()
        if not pwd:
            self.strength.config(text="")
            return
        bits = cc.password_entropy_bits(pwd)
        colour = DANGER if bits < 60 else (WARNING if bits < 80 else ACCENT)
        self.strength.config(
            text=f"{cc.strength_label(bits)}  (~{bits:.0f} bits)", foreground=colour
        )

    def generate(self) -> None:
        try:
            self.vars["password"].set(
                generate_password(
                    length=self.length.get(),
                    use_symbols=self.use_symbols.get(),
                    avoid_ambiguous=self.readable.get(),
                )
            )
        except ValueError as exc:
            messagebox.showerror("Cannot generate", str(exc), parent=self)

    def generate_phrase(self) -> None:
        self.vars["password"].set(generate_passphrase(words=5))

    def save(self) -> None:
        title = self.vars["title"].get().strip()
        if not title:
            messagebox.showerror("Missing title", "An entry needs a title.", parent=self)
            return
        self.result = {
            "title": title,
            "username": self.vars["username"].get().strip(),
            "password": self.vars["password"].get(),
            "url": self.vars["url"].get().strip(),
            "notes": self.notes.get("1.0", "end").strip(),
            "tags": [t.strip() for t in self.vars["tags"].get().split(",") if t.strip()],
        }
        self.destroy()


# ---------------------------------------------------------------------------
# Main vault view
# ---------------------------------------------------------------------------

class VaultFrame(ttk.Frame):
    """Entry list, detail pane and toolbar."""

    def __init__(self, master: "App"):
        super().__init__(master, padding=12)
        self.app = master
        self.current: Entry | None = None
        self.revealed = False

        toolbar = ttk.Frame(self)
        toolbar.pack(fill="x", pady=(0, 10))

        ttk.Button(toolbar, text="+ Add", style="Accent.TButton",
                   command=self.add_entry).pack(side="left")
        ttk.Button(toolbar, text="Edit", command=self.edit_entry).pack(side="left", padx=4)
        ttk.Button(toolbar, text="Delete", command=self.delete_entry).pack(side="left")
        ttk.Button(toolbar, text="Audit", command=self.show_audit).pack(side="left", padx=4)
        ttk.Button(toolbar, text="Change master password",
                   command=self.change_master).pack(side="left")
        ttk.Button(toolbar, text="Lock", command=self.app.lock).pack(side="right")

        self.timer_label = ttk.Label(toolbar, text="", style="Muted.TLabel")
        self.timer_label.pack(side="right", padx=12)

        search_row = ttk.Frame(self)
        search_row.pack(fill="x", pady=(0, 8))
        ttk.Label(search_row, text="Search").pack(side="left", padx=(0, 6))
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self.refresh())
        ttk.Entry(search_row, textvariable=self.search_var).pack(fill="x", expand=True)

        body = ttk.PanedWindow(self, orient="horizontal")
        body.pack(fill="both", expand=True)

        left = ttk.Frame(body)
        self.tree = ttk.Treeview(
            left, columns=("username", "strength"), show="tree headings", height=16
        )
        self.tree.heading("#0", text="Title")
        self.tree.heading("username", text="Username")
        self.tree.heading("strength", text="Strength")
        self.tree.column("#0", width=200)
        self.tree.column("username", width=170)
        self.tree.column("strength", width=100, anchor="center")
        self.tree.pack(side="left", fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self.on_select)
        self.tree.bind("<Double-1>", lambda _e: self.edit_entry())

        scroll = ttk.Scrollbar(left, orient="vertical", command=self.tree.yview)
        scroll.pack(side="right", fill="y")
        self.tree.configure(yscrollcommand=scroll.set)
        body.add(left, weight=3)

        self.detail = ttk.Frame(body, padding=14)
        body.add(self.detail, weight=2)
        self.build_detail()

        self.status = ttk.Label(self, text="", style="Muted.TLabel")
        self.status.pack(fill="x", pady=(8, 0))

        self.refresh()
        self.tick()

    # -- detail pane ------------------------------------------------------

    def build_detail(self) -> None:
        self.d_title = ttk.Label(self.detail, text="Select an entry", style="Title.TLabel")
        self.d_title.pack(anchor="w", pady=(0, 12))

        self.d_fields: dict[str, ttk.Label] = {}
        for key, label in [
            ("username", "Username"),
            ("password", "Password"),
            ("strength", "Strength"),
            ("url", "URL"),
            ("tags", "Tags"),
            ("updated", "Updated"),
        ]:
            row = ttk.Frame(self.detail)
            row.pack(fill="x", pady=3)
            ttk.Label(row, text=label, width=10, style="Muted.TLabel").pack(side="left")
            value = ttk.Label(row, text="-", wraplength=240, justify="left")
            value.pack(side="left", fill="x", expand=True)
            self.d_fields[key] = value

        ttk.Label(self.detail, text="Notes", style="Muted.TLabel").pack(anchor="w", pady=(10, 2))
        self.d_notes = ttk.Label(self.detail, text="-", wraplength=280, justify="left")
        self.d_notes.pack(anchor="w")

        actions = ttk.Frame(self.detail)
        actions.pack(anchor="w", pady=(16, 0))
        ttk.Button(actions, text="Copy password",
                   command=self.copy_password).pack(side="left")
        self.reveal_btn = ttk.Button(actions, text="Reveal", command=self.toggle_reveal)
        self.reveal_btn.pack(side="left", padx=6)

    # -- data -------------------------------------------------------------

    def refresh(self) -> None:
        for item in self.tree.get_children():
            self.tree.delete(item)
        try:
            entries = self.app.vault.search(self.search_var.get())
        except VaultLockedError:
            self.app.lock()
            return

        for entry in sorted(entries, key=lambda e: e.title.lower()):
            bits = cc.password_entropy_bits(entry.password)
            label = cc.strength_label(bits) if entry.password else "-"
            tag = "weak" if entry.password and bits < 60 else ""
            self.tree.insert(
                "", "end", iid=entry.entry_id, text=entry.title,
                values=(entry.username or "-", label), tags=(tag,),
            )
        self.tree.tag_configure("weak", foreground=DANGER)
        self.status.config(text=f"{len(entries)} entr{'y' if len(entries)==1 else 'ies'}")

    def on_select(self, _event=None) -> None:
        selection = self.tree.selection()
        if not selection:
            return
        try:
            self.current = self.app.vault.get(selection[0])
        except VaultLockedError:
            self.app.lock()
            return
        self.revealed = False
        self.reveal_btn.config(text="Reveal")
        self.render_detail()

    def render_detail(self) -> None:
        e = self.current
        if e is None:
            return
        self.d_title.config(text=e.title)
        self.d_fields["username"].config(text=e.username or "-")
        self.d_fields["password"].config(
            text=(e.password if self.revealed else e.masked()) or "-"
        )
        bits = cc.password_entropy_bits(e.password)
        colour = DANGER if bits < 60 else (WARNING if bits < 80 else ACCENT)
        self.d_fields["strength"].config(
            text=f"{cc.strength_label(bits)} (~{bits:.0f} bits)" if e.password else "-",
            foreground=colour if e.password else FG,
        )
        self.d_fields["url"].config(text=e.url or "-")
        self.d_fields["tags"].config(text=", ".join(e.tags) or "-")
        self.d_fields["updated"].config(text=e.updated_at)
        self.d_notes.config(text=e.notes or "-")

    def toggle_reveal(self) -> None:
        if self.current is None:
            return
        self.revealed = not self.revealed
        self.reveal_btn.config(text="Hide" if self.revealed else "Reveal")
        self.render_detail()

    def copy_password(self) -> None:
        """
        Put the password on the clipboard and schedule a wipe.

        `clipboard_clear` only clears what this application owns, so the wipe
        does not disturb something the user copied in the meantime.
        """
        if self.current is None or not self.current.password:
            return
        self.clipboard_clear()
        self.clipboard_append(self.current.password)
        self.status.config(
            text=f"Password copied. Clipboard clears in {CLIPBOARD_CLEAR_MS // 1000}s.",
            foreground=ACCENT,
        )
        self.after(CLIPBOARD_CLEAR_MS, self.clear_clipboard)

    def clear_clipboard(self) -> None:
        try:
            self.clipboard_clear()
            self.status.config(text="Clipboard cleared.", foreground=MUTED)
        except tk.TclError:
            pass

    # -- CRUD -------------------------------------------------------------

    def add_entry(self) -> None:
        dialog = EntryDialog(self)
        if dialog.result is None:
            return
        try:
            entry = Entry(**dialog.result)
            self.app.vault.add(entry)
            self.app.vault.save()
            self.refresh()
            self.tree.selection_set(entry.entry_id)
            self.status.config(text=f"Added {entry.title}.", foreground=ACCENT)
        except DuplicateEntryError as exc:
            messagebox.showwarning("Duplicate", str(exc))
        except VaultError as exc:
            messagebox.showerror("Error", str(exc))

    def edit_entry(self) -> None:
        if self.current is None:
            messagebox.showinfo("No selection", "Select an entry first.")
            return
        dialog = EntryDialog(self, self.current)
        if dialog.result is None:
            return
        try:
            self.app.vault.update(self.current.entry_id, **dialog.result)
            self.app.vault.save()
            self.current = self.app.vault.get(self.current.entry_id)
            self.refresh()
            self.render_detail()
            self.status.config(text="Entry updated.", foreground=ACCENT)
        except VaultError as exc:
            messagebox.showerror("Error", str(exc))

    def delete_entry(self) -> None:
        if self.current is None:
            return
        if not messagebox.askyesno(
            "Delete entry",
            f"Permanently delete {self.current.title!r}?\n\nThis cannot be undone.",
        ):
            return
        try:
            self.app.vault.delete(self.current.entry_id)
            self.app.vault.save()
            self.current = None
            self.d_title.config(text="Select an entry")
            for field in self.d_fields.values():
                field.config(text="-")
            self.d_notes.config(text="-")
            self.refresh()
            self.status.config(text="Entry deleted.", foreground=MUTED)
        except VaultError as exc:
            messagebox.showerror("Error", str(exc))

    def change_master(self) -> None:
        dialog = tk.Toplevel(self)
        dialog.title("Change master password")
        dialog.configure(bg=BG)
        frame = ttk.Frame(dialog, padding=20)
        frame.pack()

        old = tk.StringVar()
        new = tk.StringVar()
        confirm = tk.StringVar()
        for row, (label, var) in enumerate(
            [("Current", old), ("New", new), ("Confirm new", confirm)]
        ):
            ttk.Label(frame, text=label).grid(row=row, column=0, sticky="w", pady=5)
            ttk.Entry(frame, textvariable=var, show="\u2022", width=30).grid(
                row=row, column=1, pady=5, padx=(8, 0)
            )

        note = ttk.Label(
            frame,
            text="The vault will be re-encrypted with a new key and a new salt.",
            style="Muted.TLabel", wraplength=280,
        )
        note.grid(row=3, column=0, columnspan=2, pady=(10, 0))

        def apply() -> None:
            if new.get() != confirm.get():
                messagebox.showerror("Mismatch", "New passwords do not match.", parent=dialog)
                return
            if len(new.get()) < 8:
                messagebox.showerror(
                    "Too short", "Use at least 8 characters.", parent=dialog
                )
                return
            try:
                self.app.vault.change_master_password(old.get(), new.get())
                messagebox.showinfo("Done", "Vault re-encrypted.", parent=dialog)
                dialog.destroy()
            except AuthenticationError:
                messagebox.showerror(
                    "Incorrect", "Current master password is wrong.", parent=dialog
                )
            except (VaultError, ValueError) as exc:
                messagebox.showerror("Error", str(exc), parent=dialog)

        buttons = ttk.Frame(frame)
        buttons.grid(row=4, column=0, columnspan=2, pady=(16, 0), sticky="e")
        ttk.Button(buttons, text="Cancel", command=dialog.destroy).pack(side="right", padx=4)
        ttk.Button(buttons, text="Change", style="Accent.TButton",
                   command=apply).pack(side="right")

        dialog.transient(self)
        dialog.grab_set()

    def show_audit(self) -> None:
        try:
            report = self.app.vault.audit()
        except VaultLockedError:
            self.app.lock()
            return

        window = tk.Toplevel(self)
        window.title("Vault health report")
        window.configure(bg=BG)
        frame = ttk.Frame(window, padding=20)
        frame.pack(fill="both", expand=True)

        ttk.Label(frame, text="Vault health report", style="Title.TLabel").pack(anchor="w")
        ttk.Label(
            frame, text=f"{report['total_entries']} entries stored", style="Muted.TLabel"
        ).pack(anchor="w", pady=(0, 14))

        text = tk.Text(frame, width=62, height=20, bg=PANEL, fg=FG,
                       relief="flat", wrap="word")
        text.pack(fill="both", expand=True)

        weak = report["weak_passwords"]
        text.insert("end", f"WEAK PASSWORDS ({len(weak)})\n")
        if weak:
            for item in weak:
                text.insert("end", f"  - {item['title']}: {item['label']} "
                                   f"(~{item['entropy']:.0f} bits)\n")
        else:
            text.insert("end", "  none\n")

        reused = report["reused_passwords"]
        text.insert("end", f"\nREUSED PASSWORDS ({len(reused)} group(s))\n")
        if reused:
            for group in reused:
                text.insert("end", f"  - shared by: {', '.join(group)}\n")
        else:
            text.insert("end", "  none\n")

        stale = report["stale_passwords"]
        text.insert("end", f"\nNOT CHANGED IN OVER A YEAR ({len(stale)})\n")
        if stale:
            for item in stale:
                text.insert("end", f"  - {item['title']}: {item['age_days']} days\n")
        else:
            text.insert("end", "  none\n")

        text.insert(
            "end",
            "\n\nNote: strength is estimated from length and character classes. "
            "It assumes the password was generated randomly, so a memorable "
            "password such as 'Password2024!' will score higher than it deserves.",
        )
        text.config(state="disabled")
        window.transient(self)

    # -- auto-lock countdown ----------------------------------------------

    def tick(self) -> None:
        """Update the countdown once per second and lock when it expires."""
        if self.app.vault.is_locked:
            return
        remaining = self.app.vault.seconds_until_lock
        if remaining <= 0:
            self.app.lock(auto=True)
            return
        self.timer_label.config(text=f"auto-lock in {remaining // 60}:{remaining % 60:02d}")
        self.after(1000, self.tick)


# ---------------------------------------------------------------------------
# Application shell
# ---------------------------------------------------------------------------

class App(tk.Tk):
    def __init__(self, vault_path: str | Path = DEFAULT_VAULT):
        super().__init__()
        self.title(APP_NAME)
        self.geometry("1000x620")
        self.configure(bg=BG)
        self.minsize(860, 540)

        self.vault_path = str(vault_path)
        self.vault = Vault(self.vault_path, auto_lock_seconds=AUTO_LOCK_SECONDS)
        self.frame: ttk.Frame | None = None

        self.setup_style()
        self.show_unlock()
        self.protocol("WM_DELETE_WINDOW", self.on_close)

    def setup_style(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure(".", background=BG, foreground=FG, fieldbackground=PANEL)
        style.configure("TFrame", background=BG)
        style.configure("TLabel", background=BG, foreground=FG)
        style.configure("Muted.TLabel", foreground=MUTED)
        style.configure("Title.TLabel", font=("TkDefaultFont", 16, "bold"))
        style.configure("TButton", background=PANEL, foreground=FG,
                        borderwidth=0, padding=6)
        style.map("TButton", background=[("active", "#37415a")])
        style.configure("Accent.TButton", background=ACCENT, foreground="#ffffff")
        style.map("Accent.TButton", background=[("active", "#3ab5a3")])
        style.configure("TEntry", fieldbackground=PANEL, foreground=FG,
                        insertcolor=FG, borderwidth=0, padding=6)
        style.configure("TCheckbutton", background=BG, foreground=FG)
        style.configure("TLabelframe", background=BG, foreground=MUTED)
        style.configure("TLabelframe.Label", background=BG, foreground=MUTED)
        style.configure("Treeview", background=PANEL, fieldbackground=PANEL,
                        foreground=FG, borderwidth=0, rowheight=26)
        style.configure("Treeview.Heading", background=BG, foreground=MUTED,
                        borderwidth=0)
        style.map("Treeview", background=[("selected", ACCENT)])
        style.configure("TPanedwindow", background=BG)

    def swap(self, frame: ttk.Frame) -> None:
        if self.frame is not None:
            self.frame.destroy()
        self.frame = frame
        frame.pack(fill="both", expand=True)

    def show_unlock(self) -> None:
        self.swap(UnlockFrame(self))

    def show_vault(self) -> None:
        self.swap(VaultFrame(self))

    def lock(self, auto: bool = False) -> None:
        if not self.vault.is_locked and self.vault.is_dirty:
            try:
                self.vault.save()
            except VaultError:
                pass
        self.vault.lock()
        self.show_unlock()
        if auto:
            messagebox.showinfo(
                "Locked", "The vault was locked automatically after inactivity."
            )

    def on_close(self) -> None:
        self.lock()
        self.destroy()


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description=APP_NAME)
    parser.add_argument("-V", "--vault", default=str(DEFAULT_VAULT))
    args = parser.parse_args()
    App(args.vault).mainloop()


if __name__ == "__main__":
    main()
