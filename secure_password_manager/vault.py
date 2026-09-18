"""
vault.py
========
The encrypted vault: file format, persistence, and entry management.

Threat model
------------
The vault file is assumed to be readable by an attacker (stolen laptop, backed
up to a cloud folder, recovered from a disk image). Everything of value is
therefore encrypted before it touches the disk, and the master password is
never written anywhere.

What this design DOES protect against
  * Offline reading of the vault file.
  * Silent modification of the vault file (detected by the GCM tag).
  * Downgrade of the KDF parameters (they are authenticated as AAD).
  * Rainbow-table attacks (per-vault random salt).

What it does NOT protect against
  * A keylogger or malware running as the user while the vault is unlocked.
  * A weak master password. The KDF slows guessing down; it cannot fix a
    password of "123456".
  * An attacker who can read the process memory while the vault is open.
  * Metadata such as the file size, which leaks roughly how many entries exist.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import tempfile
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from . import crypto_core as cc
from .crypto_core import (
    AuthenticationError,
    CryptoError,
    KdfParams,
    decrypt,
    derive_key,
    encrypt,
    generate_salt,
)

FORMAT_NAME = "SPM-VAULT"
FORMAT_VERSION = 1
CIPHER_NAME = "AES-256-GCM"

DEFAULT_AUTO_LOCK_SECONDS = 300  # 5 minutes of inactivity


class VaultError(Exception):
    """Base class for vault-level errors."""


class VaultLockedError(VaultError):
    """Raised when an operation requires an unlocked vault."""


class EntryNotFoundError(VaultError):
    """Raised when no entry matches the given identifier."""


class DuplicateEntryError(VaultError):
    """Raised when an entry with the same title and username already exists."""


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# Entry
# ---------------------------------------------------------------------------

@dataclass
class Entry:
    """A single credential record. Lives only in memory in plaintext form."""

    title: str
    username: str = ""
    password: str = ""
    url: str = ""
    notes: str = ""
    tags: list[str] = field(default_factory=list)
    entry_id: str = field(default_factory=lambda: secrets.token_hex(8))
    created_at: str = field(default_factory=_now)
    updated_at: str = field(default_factory=_now)
    password_updated_at: str = field(default_factory=_now)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @staticmethod
    def from_dict(data: dict[str, Any]) -> "Entry":
        return Entry(
            title=data["title"],
            username=data.get("username", ""),
            password=data.get("password", ""),
            url=data.get("url", ""),
            notes=data.get("notes", ""),
            tags=list(data.get("tags", [])),
            entry_id=data.get("entry_id", secrets.token_hex(8)),
            created_at=data.get("created_at", _now()),
            updated_at=data.get("updated_at", _now()),
            password_updated_at=data.get("password_updated_at", _now()),
        )

    def masked(self) -> str:
        return "*" * max(8, min(len(self.password), 16))

    def age_days(self) -> int:
        """How many days since the password was last changed."""
        try:
            changed = datetime.fromisoformat(self.password_updated_at)
        except ValueError:
            return 0
        return (datetime.now(timezone.utc) - changed).days


# ---------------------------------------------------------------------------
# Vault
# ---------------------------------------------------------------------------

class Vault:
    """
    An encrypted credential store backed by a single file.

    Lifecycle:  create() or unlock()  ->  operate  ->  save()  ->  lock()

    The derived key is held in a bytearray so that `lock()` can overwrite it.
    """

    def __init__(self, path: str | Path, auto_lock_seconds: int = DEFAULT_AUTO_LOCK_SECONDS):
        self.path = Path(path)
        self.auto_lock_seconds = auto_lock_seconds

        self._key: bytearray | None = None
        self._entries: list[Entry] = []
        self._kdf_params: KdfParams | None = None
        self._created_at: str | None = None
        self._last_activity: float = 0.0
        self._dirty: bool = False

    # -- state ------------------------------------------------------------

    @property
    def is_locked(self) -> bool:
        return self._key is None

    @property
    def is_dirty(self) -> bool:
        return self._dirty

    def exists(self) -> bool:
        return self.path.is_file()

    def _touch(self) -> None:
        self._last_activity = time.monotonic()

    @property
    def seconds_until_lock(self) -> int:
        """Seconds remaining before the idle timeout fires (0 if locked/disabled)."""
        if self.is_locked or self.auto_lock_seconds <= 0:
            return 0
        elapsed = time.monotonic() - self._last_activity
        return max(0, int(self.auto_lock_seconds - elapsed))

    def check_auto_lock(self) -> bool:
        """
        Lock the vault if it has been idle for too long.

        Returns True if this call caused a lock. An unattended unlocked vault
        is the single largest practical risk in a password manager, so the
        timeout is enforced by the core rather than left to the UI.
        """
        if self.is_locked or self.auto_lock_seconds <= 0:
            return False
        if time.monotonic() - self._last_activity > self.auto_lock_seconds:
            self.lock()
            return True
        return False

    def _require_unlocked(self) -> bytes:
        if self.check_auto_lock():
            raise VaultLockedError("Vault auto-locked after inactivity. Unlock again.")
        if self._key is None:
            raise VaultLockedError("Vault is locked")
        self._touch()
        return bytes(self._key)

    # -- header / AAD -----------------------------------------------------

    def _build_header(self, kdf_params: KdfParams, created_at: str) -> dict[str, Any]:
        return {
            "format": FORMAT_NAME,
            "version": FORMAT_VERSION,
            "cipher": CIPHER_NAME,
            "kdf": kdf_params.to_dict(),
            "created_at": created_at,
        }

    @staticmethod
    def _aad(header: dict[str, Any]) -> bytes:
        """
        Serialise the header deterministically for use as Additional
        Authenticated Data.

        AAD is not encrypted but IS authenticated. Binding the KDF parameters
        here means an attacker cannot edit the stored iteration count down to 1
        and then brute-force the password cheaply: the tag would no longer
        verify, and decryption would fail loudly.

        `sort_keys` and a fixed separator are essential -- if the byte
        serialisation of the same logical header ever differed between write
        and read, every vault would fail to open.
        """
        return json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")

    # -- create / unlock / lock ------------------------------------------

    def create(self, master_password: str, overwrite: bool = False) -> None:
        """Initialise a brand-new empty vault and write it to disk."""
        if self.exists() and not overwrite:
            raise VaultError(f"Vault already exists at {self.path}")
        if len(master_password) < 8:
            raise ValueError("Master password must be at least 8 characters")

        salt = generate_salt()
        self._kdf_params = cc.default_kdf_params(_b64e(salt))
        self._key = bytearray(derive_key(master_password, salt, self._kdf_params))
        self._entries = []
        self._created_at = _now()
        self._dirty = True
        self._touch()
        self.save()

    def unlock(self, master_password: str) -> None:
        """
        Open an existing vault.

        A failed attempt raises AuthenticationError. The caller is expected to
        apply a delay between attempts; see cli.py.
        """
        if not self.exists():
            raise VaultError(f"No vault found at {self.path}")

        try:
            raw = self.path.read_text(encoding="utf-8")
            document = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise VaultError(f"Vault file is not valid JSON: {exc}") from exc
        except OSError as exc:
            raise VaultError(f"Cannot read vault file: {exc}") from exc

        if document.get("format") != FORMAT_NAME:
            raise VaultError("Unrecognised file format -- this is not an SPM vault")
        if document.get("version") != FORMAT_VERSION:
            raise VaultError(
                f"Unsupported vault version {document.get('version')} "
                f"(this build understands version {FORMAT_VERSION})"
            )

        try:
            kdf_params = KdfParams.from_dict(document["kdf"])
            nonce = _b64d(document["nonce"])
            ciphertext = _b64d(document["ciphertext"])
            created_at = document["created_at"]
        except (KeyError, ValueError, TypeError) as exc:
            raise VaultError(f"Vault header is malformed: {exc}") from exc

        salt = _b64d(kdf_params.salt)
        key = derive_key(master_password, salt, kdf_params)

        header = self._build_header(kdf_params, created_at)
        plaintext = decrypt(key, nonce, ciphertext, self._aad(header))

        try:
            payload = json.loads(plaintext.decode("utf-8"))
            self._entries = [Entry.from_dict(e) for e in payload["entries"]]
        except (json.JSONDecodeError, KeyError, UnicodeDecodeError) as exc:
            raise VaultError(f"Decrypted payload is malformed: {exc}") from exc

        self._key = bytearray(key)
        self._kdf_params = kdf_params
        self._created_at = created_at
        self._dirty = False
        self._touch()

    def lock(self) -> None:
        """Wipe the key and all plaintext entries from memory."""
        if self._key is not None:
            cc.secure_wipe(self._key)
        self._key = None
        self._entries = []
        self._dirty = False

    # -- persistence ------------------------------------------------------

    def save(self) -> None:
        """
        Serialise, encrypt and atomically write the vault.

        Two details matter here:

        1. A FRESH nonce is generated for every save (inside `encrypt`). The
           whole vault is re-encrypted each time rather than patched in place,
           which keeps the nonce-reuse rule trivially easy to honour.

        2. The write is atomic: content goes to a temporary file in the same
           directory, is flushed and fsynced, and is then moved into place with
           os.replace. A crash mid-write therefore leaves either the old vault
           or the new one intact -- never a truncated file that would be
           unrecoverable.
        """
        key = self._require_unlocked()
        assert self._kdf_params is not None and self._created_at is not None

        payload = json.dumps(
            {"entries": [e.to_dict() for e in self._entries]},
            separators=(",", ":"),
        ).encode("utf-8")

        header = self._build_header(self._kdf_params, self._created_at)
        nonce, ciphertext = encrypt(key, payload, self._aad(header))

        document = dict(header)
        document["modified_at"] = _now()
        document["nonce"] = _b64e(nonce)
        document["ciphertext"] = _b64e(ciphertext)

        self.path.parent.mkdir(parents=True, exist_ok=True)

        fd, tmp_path = tempfile.mkstemp(
            dir=str(self.path.parent), prefix=".spm-", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(document, handle, indent=2)
                handle.flush()
                os.fsync(handle.fileno())
            # Owner read/write only. Defence in depth: the contents are
            # encrypted anyway, but there is no reason to let other local
            # users copy the file.
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, self.path)
        except Exception:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
            raise

        self._dirty = False

    def change_master_password(self, old_password: str, new_password: str) -> None:
        """
        Re-key the vault.

        A NEW salt is drawn as well, so the new key is unrelated to the old one
        and any precomputation an attacker performed against the old salt is
        wasted. The entries are then re-encrypted under the new key.
        """
        if self.is_locked:
            raise VaultLockedError("Unlock the vault before changing the master password")
        if len(new_password) < 8:
            raise ValueError("New master password must be at least 8 characters")

        assert self._kdf_params is not None
        old_salt = _b64d(self._kdf_params.salt)
        candidate = derive_key(old_password, old_salt, self._kdf_params)
        if not cc.constant_time_equal(candidate, bytes(self._key or b"")):
            raise AuthenticationError("Current master password is incorrect")

        new_salt = generate_salt()
        new_params = cc.default_kdf_params(_b64e(new_salt))
        new_key = derive_key(new_password, new_salt, new_params)

        cc.secure_wipe(self._key)  # type: ignore[arg-type]
        self._key = bytearray(new_key)
        self._kdf_params = new_params
        self._dirty = True
        self.save()

    # -- entry operations -------------------------------------------------

    def add(self, entry: Entry, allow_duplicate: bool = False) -> Entry:
        self._require_unlocked()
        if not entry.title.strip():
            raise ValueError("Entry title must not be empty")
        if not allow_duplicate:
            for existing in self._entries:
                if (
                    existing.title.lower() == entry.title.lower()
                    and existing.username.lower() == entry.username.lower()
                ):
                    raise DuplicateEntryError(
                        f"An entry for {entry.title!r} / {entry.username!r} already exists"
                    )
        self._entries.append(entry)
        self._dirty = True
        return entry

    def get(self, identifier: str) -> Entry:
        """Look up an entry by entry_id, or by exact title (case-insensitive)."""
        self._require_unlocked()
        for entry in self._entries:
            if entry.entry_id == identifier:
                return entry
        matches = [e for e in self._entries if e.title.lower() == identifier.lower()]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            raise VaultError(
                f"{len(matches)} entries are titled {identifier!r}; use the entry ID instead"
            )
        raise EntryNotFoundError(f"No entry matching {identifier!r}")

    def update(self, identifier: str, **fields: Any) -> Entry:
        entry = self.get(identifier)
        password_changed = (
            "password" in fields and fields["password"] != entry.password
        )
        for key, value in fields.items():
            if value is None:
                continue
            if not hasattr(entry, key):
                raise ValueError(f"Unknown field {key!r}")
            setattr(entry, key, value)
        entry.updated_at = _now()
        if password_changed:
            entry.password_updated_at = _now()
        self._dirty = True
        return entry

    def delete(self, identifier: str) -> Entry:
        entry = self.get(identifier)
        self._entries.remove(entry)
        self._dirty = True
        return entry

    def search(self, query: str) -> list[Entry]:
        """
        Substring search across title, username, URL and tags.

        The password field is deliberately excluded from the search index:
        searching by password value is not a legitimate use and would make it
        easy to confirm a guess.
        """
        self._require_unlocked()
        q = query.lower().strip()
        if not q:
            return list(self._entries)
        return [
            e
            for e in self._entries
            if q in e.title.lower()
            or q in e.username.lower()
            or q in e.url.lower()
            or any(q in t.lower() for t in e.tags)
        ]

    def all_entries(self) -> list[Entry]:
        self._require_unlocked()
        return sorted(self._entries, key=lambda e: e.title.lower())

    def __len__(self) -> int:
        return len(self._entries)

    def __iter__(self) -> Iterator[Entry]:
        return iter(self.all_entries())

    # -- health report ----------------------------------------------------

    def audit(self) -> dict[str, Any]:
        """
        Report weak, reused and stale passwords.

        Reuse is the most damaging real-world failure: one breached site then
        compromises every account sharing that password. Detecting it is only
        possible because the manager can see all plaintext passwords at once
        while unlocked.
        """
        self._require_unlocked()

        seen: dict[str, list[str]] = {}
        for entry in self._entries:
            if entry.password:
                seen.setdefault(entry.password, []).append(entry.title)
        reused = {titles[0]: titles for titles in seen.values() if len(titles) > 1}

        weak = [
            {
                "title": e.title,
                "entropy": round(cc.password_entropy_bits(e.password), 1),
                "label": cc.strength_label(cc.password_entropy_bits(e.password)),
            }
            for e in self._entries
            if e.password and cc.password_entropy_bits(e.password) < 60
        ]

        stale = [
            {"title": e.title, "age_days": e.age_days()}
            for e in self._entries
            if e.age_days() > 365
        ]

        return {
            "total_entries": len(self._entries),
            "weak_passwords": weak,
            "reused_passwords": [list(v) for v in reused.values()],
            "stale_passwords": stale,
        }

    # -- import / export --------------------------------------------------

    def export_plaintext(self, destination: str | Path) -> Path:
        """
        Export every entry to an UNENCRYPTED JSON file.

        This exists because a password manager that can hold your data hostage
        is a bad password manager -- users must be able to migrate out. It is
        nonetheless the single most dangerous operation in the program, so the
        CLI requires an explicit confirmation and the file is created with
        0600 permissions.
        """
        self._require_unlocked()
        dest = Path(destination)
        payload = {
            "warning": "THIS FILE IS NOT ENCRYPTED. Delete it once you are done.",
            "exported_at": _now(),
            "entries": [e.to_dict() for e in self._entries],
        }
        fd = os.open(str(dest), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
        return dest

    def import_plaintext(self, source: str | Path, skip_duplicates: bool = True) -> int:
        """Import entries from a plaintext JSON export. Returns the count added."""
        self._require_unlocked()
        data = json.loads(Path(source).read_text(encoding="utf-8"))
        added = 0
        for record in data.get("entries", []):
            entry = Entry.from_dict(record)
            entry.entry_id = secrets.token_hex(8)  # avoid ID collisions
            try:
                self.add(entry, allow_duplicate=not skip_duplicates)
                added += 1
            except DuplicateEntryError:
                continue
        return added

    # -- context manager --------------------------------------------------

    def __enter__(self) -> "Vault":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        if not self.is_locked and self._dirty:
            try:
                self.save()
            except VaultError:
                pass
        self.lock()
