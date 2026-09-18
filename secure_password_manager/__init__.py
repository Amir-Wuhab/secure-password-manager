"""
Secure Password Manager
=======================
A zero-knowledge local password vault built on Argon2id + AES-256-GCM.

Public API:
    from secure_password_manager import Vault, Entry, generate_password
"""

from .crypto_core import (
    AuthenticationError,
    CryptoError,
    generate_passphrase,
    generate_password,
    password_entropy_bits,
    strength_label,
)
from .vault import (
    DuplicateEntryError,
    Entry,
    EntryNotFoundError,
    Vault,
    VaultError,
    VaultLockedError,
)

__version__ = "1.0.0"

__all__ = [
    "Vault",
    "Entry",
    "VaultError",
    "VaultLockedError",
    "EntryNotFoundError",
    "DuplicateEntryError",
    "CryptoError",
    "AuthenticationError",
    "generate_password",
    "generate_passphrase",
    "password_entropy_bits",
    "strength_label",
]
