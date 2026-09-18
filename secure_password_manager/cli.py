"""
cli.py
======
Command-line interface for the Secure Password Manager.

Usage
-----
    python -m secure_password_manager.cli init
    python -m secure_password_manager.cli shell
    python -m secure_password_manager.cli add "GitHub" -u alice --generate
    python -m secure_password_manager.cli get "GitHub" --copy
    python -m secure_password_manager.cli list
    python -m secure_password_manager.cli audit
    python -m secure_password_manager.cli gen -l 24

Because Argon2id deliberately takes a few hundred milliseconds, unlocking once
and working inside `shell` is much faster than running many one-shot commands.
"""

from __future__ import annotations

import argparse
import os
import shlex
import shutil
import subprocess
import sys
import threading
import time
from getpass import getpass
from pathlib import Path

from . import crypto_core as cc
from .crypto_core import AuthenticationError, generate_passphrase, generate_password
from .vault import (
    DuplicateEntryError,
    Entry,
    EntryNotFoundError,
    Vault,
    VaultError,
    VaultLockedError,
)

DEFAULT_VAULT = Path.home() / ".spm" / "vault.spm"
CLIPBOARD_CLEAR_SECONDS = 15
MAX_UNLOCK_ATTEMPTS = 5


# ---------------------------------------------------------------------------
# Terminal helpers
# ---------------------------------------------------------------------------

class C:
    """ANSI colours, disabled when the output is not a terminal."""

    _on = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
    RESET = "\033[0m" if _on else ""
    BOLD = "\033[1m" if _on else ""
    DIM = "\033[2m" if _on else ""
    RED = "\033[31m" if _on else ""
    GREEN = "\033[32m" if _on else ""
    YELLOW = "\033[33m" if _on else ""
    CYAN = "\033[36m" if _on else ""


def info(msg: str) -> None:
    print(f"{C.CYAN}=>{C.RESET} {msg}")


def ok(msg: str) -> None:
    print(f"{C.GREEN}[ok]{C.RESET} {msg}")


def warn(msg: str) -> None:
    print(f"{C.YELLOW}[!]{C.RESET} {msg}")


def error(msg: str) -> None:
    print(f"{C.RED}[error]{C.RESET} {msg}", file=sys.stderr)


# ---------------------------------------------------------------------------
# Clipboard
# ---------------------------------------------------------------------------

def _clipboard_command() -> list[str] | None:
    """Find a platform clipboard tool, if one is installed."""
    if sys.platform == "darwin" and shutil.which("pbcopy"):
        return ["pbcopy"]
    if sys.platform == "win32":
        return ["clip"]
    for cmd in (["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "-ib"]):
        if shutil.which(cmd[0]):
            return cmd
    return None


def copy_to_clipboard(text: str, clear_after: int = CLIPBOARD_CLEAR_SECONDS) -> bool:
    """
    Copy a secret to the clipboard and schedule it to be cleared.

    The clipboard is shared by every process on the machine and, on some
    systems, synced to other devices. Auto-clearing narrows the exposure
    window. It is a mitigation, not a fix: anything running while the secret
    sits there can still read it.
    """
    cmd = _clipboard_command()
    if cmd is None:
        return False

    try:
        subprocess.run(cmd, input=text.encode("utf-8"), check=True)
    except (subprocess.SubprocessError, OSError):
        return False

    def _clear() -> None:
        time.sleep(clear_after)
        try:
            subprocess.run(cmd, input=b"", check=False)
        except (subprocess.SubprocessError, OSError):
            pass

    threading.Thread(target=_clear, daemon=True).start()
    return True


# ---------------------------------------------------------------------------
# Password prompting
# ---------------------------------------------------------------------------

def prompt_master(confirm: bool = False, prompt: str = "Master password: ") -> str:
    """
    Read a master password without echoing it.

    getpass reads directly from the controlling terminal, so the password never
    appears on screen and never enters the shell history.
    """
    while True:
        pwd = getpass(prompt)
        if not pwd:
            warn("Password cannot be empty.")
            continue
        if not confirm:
            return pwd
        if len(pwd) < 8:
            warn("Master password must be at least 8 characters.")
            continue

        bits = cc.password_entropy_bits(pwd)
        label = cc.strength_label(bits)
        print(f"    strength: {label} (~{bits:.0f} bits)")
        if bits < 60:
            warn(
                "This master password is weak. It is the single key to every "
                "credential you store -- consider a long passphrase instead."
            )
            if input("    Use it anyway? [y/N] ").strip().lower() != "y":
                continue

        if getpass("Confirm master password: ") != pwd:
            warn("Passwords do not match. Try again.")
            continue
        return pwd


def unlock_vault(vault: Vault) -> None:
    """
    Unlock with a bounded number of attempts and an increasing delay.

    The delay does not stop an attacker who has copied the vault file (they
    would attack it offline, where only the KDF slows them down). It does
    frustrate someone sitting at an unattended terminal.
    """
    for attempt in range(1, MAX_UNLOCK_ATTEMPTS + 1):
        try:
            vault.unlock(prompt_master())
            return
        except AuthenticationError:
            remaining = MAX_UNLOCK_ATTEMPTS - attempt
            if remaining == 0:
                error("Too many failed attempts. Exiting.")
                sys.exit(1)
            delay = min(2 ** (attempt - 1), 8)
            error(f"Incorrect master password. {remaining} attempt(s) left.")
            time.sleep(delay)


# ---------------------------------------------------------------------------
# Display
# ---------------------------------------------------------------------------

def show_entry(entry: Entry, reveal: bool = False) -> None:
    print()
    print(f"  {C.BOLD}{entry.title}{C.RESET}  {C.DIM}({entry.entry_id}){C.RESET}")
    if entry.username:
        print(f"  username : {entry.username}")
    password = entry.password if reveal else entry.masked()
    print(f"  password : {password}")
    if entry.password:
        bits = cc.password_entropy_bits(entry.password)
        print(f"  strength : {cc.strength_label(bits)} (~{bits:.0f} bits)")
    if entry.url:
        print(f"  url      : {entry.url}")
    if entry.tags:
        print(f"  tags     : {', '.join(entry.tags)}")
    if entry.notes:
        print(f"  notes    : {entry.notes}")
    print(f"  {C.DIM}updated  : {entry.updated_at}{C.RESET}")
    print()


def show_table(entries: list[Entry]) -> None:
    if not entries:
        info("No entries to show.")
        return

    w_title = max(5, min(30, max(len(e.title) for e in entries)))
    w_user = max(8, min(28, max(len(e.username or "-") for e in entries)))

    print()
    print(f"  {C.BOLD}{'TITLE':<{w_title}}  {'USERNAME':<{w_user}}  {'ID':<16}  STRENGTH{C.RESET}")
    print(f"  {'-' * w_title}  {'-' * w_user}  {'-' * 16}  {'-' * 12}")
    for e in entries:
        bits = cc.password_entropy_bits(e.password)
        label = cc.strength_label(bits) if e.password else "-"
        colour = C.RED if bits < 60 and e.password else ""
        print(
            f"  {e.title[:w_title]:<{w_title}}  "
            f"{(e.username or '-')[:w_user]:<{w_user}}  "
            f"{e.entry_id:<16}  {colour}{label}{C.RESET}"
        )
    print(f"\n  {len(entries)} entr{'y' if len(entries) == 1 else 'ies'}\n")


# ---------------------------------------------------------------------------
# Command implementations
# ---------------------------------------------------------------------------

def cmd_init(args: argparse.Namespace) -> int:
    vault = Vault(args.vault)
    if vault.exists() and not args.force:
        error(f"A vault already exists at {vault.path}. Use --force to overwrite it.")
        return 1
    if vault.exists() and args.force:
        warn("Overwriting the existing vault DESTROYS every stored credential.")
        if input("Type DELETE to confirm: ").strip() != "DELETE":
            info("Cancelled.")
            return 1

    print()
    info("Creating a new vault. Choose your master password carefully:")
    print(f"  {C.DIM}it is never stored, and it cannot be recovered if forgotten.{C.RESET}")
    print()

    master = prompt_master(confirm=True)
    info("Deriving master key with Argon2id (this is slow on purpose)...")
    started = time.perf_counter()
    vault.create(master, overwrite=args.force)
    elapsed = time.perf_counter() - started

    ok(f"Vault created at {vault.path}")
    print(f"  {C.DIM}key derivation took {elapsed * 1000:.0f} ms{C.RESET}")
    vault.lock()
    return 0


def cmd_add(args: argparse.Namespace, vault: Vault | None = None) -> int:
    own = vault is None
    if own:
        vault = Vault(args.vault)
        unlock_vault(vault)

    try:
        if args.generate:
            password = generate_password(
                length=args.length,
                use_symbols=not args.no_symbols,
                avoid_ambiguous=args.readable,
            )
            info(f"Generated a {args.length}-character password.")
        elif args.passphrase:
            password = generate_passphrase(words=args.words)
            info(f"Generated a {args.words}-word passphrase.")
        else:
            password = getpass("Password for this entry: ")
            if not password:
                warn("Empty password stored.")

        entry = Entry(
            title=args.title,
            username=args.username or "",
            password=password,
            url=args.url or "",
            notes=args.notes or "",
            tags=[t.strip() for t in (args.tags or "").split(",") if t.strip()],
        )
        vault.add(entry, allow_duplicate=args.allow_duplicate)
        vault.save()
        ok(f"Added {entry.title!r} (id {entry.entry_id})")

        if args.copy and copy_to_clipboard(password):
            info(f"Password copied to clipboard; clears in {CLIPBOARD_CLEAR_SECONDS}s.")
        elif args.show:
            print(f"  password: {password}")
        return 0
    except DuplicateEntryError as exc:
        error(str(exc))
        return 1
    finally:
        if own:
            vault.lock()


def cmd_get(args: argparse.Namespace, vault: Vault | None = None) -> int:
    own = vault is None
    if own:
        vault = Vault(args.vault)
        unlock_vault(vault)
    try:
        entry = vault.get(args.identifier)
        show_entry(entry, reveal=args.show)
        if args.copy:
            if copy_to_clipboard(entry.password):
                info(f"Password copied; clears in {CLIPBOARD_CLEAR_SECONDS}s.")
            else:
                warn("No clipboard tool found. Install xclip, wl-clipboard, or use --show.")
        return 0
    except (EntryNotFoundError, VaultError) as exc:
        error(str(exc))
        return 1
    finally:
        if own:
            vault.lock()


def cmd_list(args: argparse.Namespace, vault: Vault | None = None) -> int:
    own = vault is None
    if own:
        vault = Vault(args.vault)
        unlock_vault(vault)
    try:
        show_table(vault.all_entries())
        return 0
    finally:
        if own:
            vault.lock()


def cmd_search(args: argparse.Namespace, vault: Vault | None = None) -> int:
    own = vault is None
    if own:
        vault = Vault(args.vault)
        unlock_vault(vault)
    try:
        results = vault.search(args.query)
        info(f"{len(results)} match(es) for {args.query!r}")
        show_table(results)
        return 0
    finally:
        if own:
            vault.lock()


def cmd_update(args: argparse.Namespace, vault: Vault | None = None) -> int:
    own = vault is None
    if own:
        vault = Vault(args.vault)
        unlock_vault(vault)
    try:
        fields: dict[str, object] = {}
        if args.username is not None:
            fields["username"] = args.username
        if args.url is not None:
            fields["url"] = args.url
        if args.notes is not None:
            fields["notes"] = args.notes
        if args.tags is not None:
            fields["tags"] = [t.strip() for t in args.tags.split(",") if t.strip()]
        if args.generate:
            fields["password"] = generate_password(length=args.length)
            info("Rotated to a newly generated password.")
        elif args.password:
            fields["password"] = getpass("New password for this entry: ")

        if not fields:
            warn("Nothing to update. Pass at least one field.")
            return 1

        entry = vault.update(args.identifier, **fields)
        vault.save()
        ok(f"Updated {entry.title!r}")
        if args.generate and args.copy and copy_to_clipboard(entry.password):
            info("New password copied to clipboard.")
        return 0
    except (EntryNotFoundError, VaultError) as exc:
        error(str(exc))
        return 1
    finally:
        if own:
            vault.lock()


def cmd_delete(args: argparse.Namespace, vault: Vault | None = None) -> int:
    own = vault is None
    if own:
        vault = Vault(args.vault)
        unlock_vault(vault)
    try:
        entry = vault.get(args.identifier)
        if not args.yes:
            if input(f"Delete {entry.title!r} permanently? [y/N] ").strip().lower() != "y":
                info("Cancelled.")
                return 0
        vault.delete(entry.entry_id)
        vault.save()
        ok(f"Deleted {entry.title!r}")
        return 0
    except (EntryNotFoundError, VaultError) as exc:
        error(str(exc))
        return 1
    finally:
        if own:
            vault.lock()


def cmd_audit(args: argparse.Namespace, vault: Vault | None = None) -> int:
    own = vault is None
    if own:
        vault = Vault(args.vault)
        unlock_vault(vault)
    try:
        report = vault.audit()
        print()
        print(f"  {C.BOLD}Vault health report{C.RESET}")
        print(f"  entries: {report['total_entries']}")

        weak = report["weak_passwords"]
        print(f"\n  {C.BOLD}Weak passwords{C.RESET} ({len(weak)})")
        for item in weak:
            print(f"    {C.RED}*{C.RESET} {item['title']}: {item['label']} "
                  f"(~{item['entropy']:.0f} bits)")
        if not weak:
            print(f"    {C.GREEN}none{C.RESET}")

        reused = report["reused_passwords"]
        print(f"\n  {C.BOLD}Reused passwords{C.RESET} ({len(reused)} group(s))")
        for group in reused:
            print(f"    {C.RED}*{C.RESET} shared by: {', '.join(group)}")
        if not reused:
            print(f"    {C.GREEN}none{C.RESET}")

        stale = report["stale_passwords"]
        print(f"\n  {C.BOLD}Not changed in over a year{C.RESET} ({len(stale)})")
        for item in stale:
            print(f"    {C.YELLOW}*{C.RESET} {item['title']}: {item['age_days']} days")
        if not stale:
            print(f"    {C.GREEN}none{C.RESET}")
        print()
        return 0
    finally:
        if own:
            vault.lock()


def cmd_gen(args: argparse.Namespace) -> int:
    """Generate passwords without opening the vault."""
    for _ in range(args.count):
        if args.passphrase:
            pwd = generate_passphrase(words=args.words)
            # Use the word-list entropy, NOT the character-class estimate,
            # which would overstate a passphrase by a factor of roughly seven.
            bits = cc.passphrase_entropy_bits(args.words)
        else:
            pwd = generate_password(
                length=args.length,
                use_upper=not args.no_upper,
                use_digits=not args.no_digits,
                use_symbols=not args.no_symbols,
                avoid_ambiguous=args.readable,
            )
            bits = cc.password_entropy_bits(pwd)
        print(f"  {pwd}   {C.DIM}{cc.strength_label(bits)}, ~{bits:.0f} bits{C.RESET}")

    if args.passphrase:
        print(
            f"  {C.DIM}Entropy is word-list based: {args.words} words from a "
            f"{len(cc._WORDLIST)}-word list. A full EFF list (7,776 words) "
            f"would give ~{cc.passphrase_entropy_bits(args.words, 7776):.0f} bits."
            f"{C.RESET}"
        )

    if args.copy and args.count == 1 and copy_to_clipboard(pwd):
        info(f"Copied to clipboard; clears in {CLIPBOARD_CLEAR_SECONDS}s.")
    return 0


def cmd_passwd(args: argparse.Namespace) -> int:
    vault = Vault(args.vault)
    unlock_vault(vault)
    try:
        info("The vault will be re-encrypted under a new key and a new salt.")
        old = getpass("Current master password: ")
        new = prompt_master(confirm=True, prompt="New master password: ")
        vault.change_master_password(old, new)
        ok("Master password changed; vault re-encrypted.")
        return 0
    except AuthenticationError as exc:
        error(str(exc))
        return 1
    finally:
        vault.lock()


def cmd_export(args: argparse.Namespace) -> int:
    vault = Vault(args.vault)
    unlock_vault(vault)
    try:
        warn("This writes every password to disk in PLAINTEXT.")
        if input("Type EXPORT to confirm: ").strip() != "EXPORT":
            info("Cancelled.")
            return 1
        dest = vault.export_plaintext(args.output)
        ok(f"Exported {len(vault)} entries to {dest}")
        warn("Delete that file as soon as you have finished with it.")
        return 0
    finally:
        vault.lock()


def cmd_import(args: argparse.Namespace) -> int:
    vault = Vault(args.vault)
    unlock_vault(vault)
    try:
        count = vault.import_plaintext(args.input)
        vault.save()
        ok(f"Imported {count} entries.")
        return 0
    except (OSError, ValueError) as exc:
        error(f"Import failed: {exc}")
        return 1
    finally:
        vault.lock()


# ---------------------------------------------------------------------------
# Interactive shell
# ---------------------------------------------------------------------------

SHELL_HELP = """
  Commands
  --------
  list                        show every entry
  search <query>              search titles, usernames, URLs and tags
  get <id|title> [--show]     show one entry (add --copy to use the clipboard)
  add <title> [-u user] [-g]  add an entry; -g generates the password
  update <id|title> [-g]      change an entry
  delete <id|title>           remove an entry
  audit                       report weak, reused and stale passwords
  gen [-l 24]                 generate a password without storing it
  save                        force a save
  help                        this message
  lock / exit / quit          lock the vault and leave
"""


def run_shell(args: argparse.Namespace) -> int:
    """
    Unlock once and accept many commands.

    The vault auto-locks after the configured idle period; any command issued
    afterwards will report that and require a fresh unlock.
    """
    vault = Vault(args.vault, auto_lock_seconds=args.timeout)
    if not vault.exists():
        error(f"No vault at {vault.path}. Run `init` first.")
        return 1

    unlock_vault(vault)
    ok(f"Vault unlocked: {len(vault)} entries. Auto-locks after {args.timeout}s idle.")
    print(f"  {C.DIM}Type `help` for commands.{C.RESET}")

    parser = build_shell_parser()

    try:
        while True:
            try:
                raw = input(f"{C.CYAN}spm>{C.RESET} ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                break
            if not raw:
                continue

            try:
                parts = shlex.split(raw)
            except ValueError as exc:
                error(f"Could not parse that: {exc}")
                continue

            verb = parts[0].lower()
            if verb in {"exit", "quit", "lock"}:
                break
            if verb in {"help", "?"}:
                print(SHELL_HELP)
                continue
            if verb == "save":
                try:
                    vault.save()
                    ok("Saved.")
                except VaultLockedError as exc:
                    error(str(exc))
                continue

            try:
                sub = parser.parse_args(parts)
            except SystemExit:
                continue

            try:
                sub.vault = args.vault
                sub.func(sub, vault)
            except VaultLockedError as exc:
                error(str(exc))
                info("Re-authenticating...")
                unlock_vault(vault)
            except VaultError as exc:
                error(str(exc))
            except Exception as exc:  # keep the shell alive
                error(f"{type(exc).__name__}: {exc}")
    finally:
        if not vault.is_locked and vault.is_dirty:
            try:
                vault.save()
            except VaultError:
                pass
        vault.lock()
        ok("Vault locked.")
    return 0


def build_shell_parser() -> argparse.ArgumentParser:
    """A parser for in-shell commands (no --vault; the session already has one)."""
    parser = argparse.ArgumentParser(prog="", add_help=False, exit_on_error=False)
    sub = parser.add_subparsers(dest="command")
    _attach_entry_commands(sub)
    return parser


# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------

def _attach_entry_commands(sub: argparse._SubParsersAction) -> None:
    """Register the commands valid both stand-alone and inside the interactive shell."""

    p_add = sub.add_parser("add", help="add a new entry")
    p_add.add_argument("title")
    p_add.add_argument("-u", "--username", default="")
    p_add.add_argument("--url", default="")
    p_add.add_argument("-n", "--notes", default="")
    p_add.add_argument("-t", "--tags", default="", help="comma-separated")
    p_add.add_argument("-g", "--generate", action="store_true", help="generate the password")
    p_add.add_argument("-l", "--length", type=int, default=20)
    p_add.add_argument("-P", "--passphrase", action="store_true")
    p_add.add_argument("-w", "--words", type=int, default=5)
    p_add.add_argument("--no-symbols", action="store_true")
    p_add.add_argument("--readable", action="store_true", help="avoid ambiguous characters")
    p_add.add_argument("-c", "--copy", action="store_true")
    p_add.add_argument("-s", "--show", action="store_true")
    p_add.add_argument("--allow-duplicate", action="store_true")
    p_add.set_defaults(func=cmd_add)

    p_get = sub.add_parser("get", help="show a single entry")
    p_get.add_argument("identifier")
    p_get.add_argument("-s", "--show", action="store_true", help="reveal the password")
    p_get.add_argument("-c", "--copy", action="store_true")
    p_get.set_defaults(func=cmd_get)

    p_list = sub.add_parser("list", help="list all entries")
    p_list.set_defaults(func=cmd_list)

    p_search = sub.add_parser("search", help="search entries")
    p_search.add_argument("query")
    p_search.set_defaults(func=cmd_search)

    p_upd = sub.add_parser("update", help="modify an entry")
    p_upd.add_argument("identifier")
    p_upd.add_argument("-u", "--username")
    p_upd.add_argument("--url")
    p_upd.add_argument("-n", "--notes")
    p_upd.add_argument("-t", "--tags")
    p_upd.add_argument("-p", "--password", action="store_true", help="prompt for a new password")
    p_upd.add_argument("-g", "--generate", action="store_true", help="generate a new password")
    p_upd.add_argument("-l", "--length", type=int, default=20)
    p_upd.add_argument("-c", "--copy", action="store_true")
    p_upd.set_defaults(func=cmd_update)

    p_del = sub.add_parser("delete", help="remove an entry")
    p_del.add_argument("identifier")
    p_del.add_argument("-y", "--yes", action="store_true")
    p_del.set_defaults(func=cmd_delete)

    p_audit = sub.add_parser("audit", help="report weak, reused and stale passwords")
    p_audit.set_defaults(func=cmd_audit)

    p_gen = sub.add_parser("gen", help="generate a password")
    p_gen.add_argument("-l", "--length", type=int, default=20)
    p_gen.add_argument("-c", "--count", type=int, default=1)
    p_gen.add_argument("-P", "--passphrase", action="store_true")
    p_gen.add_argument("-w", "--words", type=int, default=5)
    p_gen.add_argument("--no-upper", action="store_true")
    p_gen.add_argument("--no-digits", action="store_true")
    p_gen.add_argument("--no-symbols", action="store_true")
    p_gen.add_argument("--readable", action="store_true")
    p_gen.add_argument("--copy", action="store_true")
    p_gen.set_defaults(func=lambda a, v=None: cmd_gen(a))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="spm",
        description="Secure Password Manager -- Argon2id + AES-256-GCM local vault",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "-V", "--vault", default=str(DEFAULT_VAULT),
        help=f"path to the vault file (default: {DEFAULT_VAULT})",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="create a new vault")
    p_init.add_argument("--force", action="store_true", help="overwrite an existing vault")
    p_init.set_defaults(func=lambda a: cmd_init(a))

    p_shell = sub.add_parser("shell", help="unlock once and run many commands")
    p_shell.add_argument("--timeout", type=int, default=300, help="idle auto-lock seconds")
    p_shell.set_defaults(func=lambda a: run_shell(a))

    p_passwd = sub.add_parser("passwd", help="change the master password")
    p_passwd.set_defaults(func=lambda a: cmd_passwd(a))

    p_exp = sub.add_parser("export", help="export entries to plaintext JSON (dangerous)")
    p_exp.add_argument("output")
    p_exp.set_defaults(func=lambda a: cmd_export(a))

    p_imp = sub.add_parser("import", help="import entries from plaintext JSON")
    p_imp.add_argument("input")
    p_imp.set_defaults(func=lambda a: cmd_import(a))

    _attach_entry_commands(sub)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print()
        info("Interrupted.")
        return 130
    except VaultError as exc:
        error(str(exc))
        return 1


if __name__ == "__main__":
    sys.exit(main())
