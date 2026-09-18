"""
crypto_core.py
==============
Low-level cryptographic primitives for the Secure Password Manager.

This module is deliberately kept small and free of any application logic so
that every cryptographic decision is visible in one place and can be tested
in isolation.

Cryptographic design
--------------------
Key derivation : Argon2id (memory-hard, RFC 9106) with PBKDF2-HMAC-SHA256
                 as a portable fallback.
Encryption     : AES-256-GCM (NIST SP 800-38D) -- an AEAD construction that
                 provides confidentiality AND integrity/authenticity in a
                 single pass.
Randomness     : os.urandom / secrets -- the operating system CSPRNG.

Security goals addressed
------------------------
Confidentiality : AES-256 in GCM mode hides the vault contents.
Integrity       : the 128-bit GCM authentication tag detects any modification
                  of the ciphertext.
Authenticity    : the tag also covers the Additional Authenticated Data (AAD),
                  which binds the KDF parameters to the ciphertext and so
                  prevents a "parameter downgrade" attack.
"""

from __future__ import annotations

import hmac
import os
import secrets
import string
import unicodedata
from dataclasses import dataclass, asdict
from math import log2
from typing import Final

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

try:  # Argon2id is available in `cryptography` >= 44
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

    ARGON2_AVAILABLE: Final[bool] = True
except ImportError:  # pragma: no cover - depends on installed version
    ARGON2_AVAILABLE = False


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

KEY_LENGTH: Final[int] = 32       # 32 bytes = AES-256
SALT_LENGTH: Final[int] = 16      # 128-bit salt, per RFC 9106 recommendation
NONCE_LENGTH: Final[int] = 12     # 96-bit nonce is the GCM-optimal size
TAG_LENGTH: Final[int] = 16       # 128-bit authentication tag

# Argon2id cost parameters.
# Chosen to take roughly 0.3-0.5 s on a typical laptop, which is slow enough to
# make offline guessing expensive but fast enough to keep the UI responsive.
ARGON2_TIME_COST: Final[int] = 3          # number of passes
ARGON2_MEMORY_COST: Final[int] = 65536    # 64 MiB, in kibibytes
ARGON2_PARALLELISM: Final[int] = 4        # lanes

# PBKDF2 fallback. OWASP (2023) recommends >= 600,000 iterations for SHA-256.
PBKDF2_ITERATIONS: Final[int] = 600_000


class CryptoError(Exception):
    """Raised when a cryptographic operation fails."""


class AuthenticationError(CryptoError):
    """
    Raised when the GCM tag does not verify.

    This means either the master password was wrong or the vault file has been
    tampered with/corrupted. The two cases are deliberately NOT distinguished:
    revealing which one occurred would leak information to an attacker.
    """


# ---------------------------------------------------------------------------
# Key derivation
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class KdfParams:
    """
    Parameters describing how the master key was derived.

    These are stored in the vault header in cleartext. That is safe: a KDF's
    security rests on the secrecy of the password and the cost of the function,
    never on the secrecy of its parameters (Kerckhoffs's principle). They are
    authenticated as AAD so they cannot be silently downgraded.
    """

    algorithm: str          # "argon2id" or "pbkdf2-sha256"
    salt: str               # base64-encoded
    time_cost: int = ARGON2_TIME_COST
    memory_cost: int = ARGON2_MEMORY_COST
    parallelism: int = ARGON2_PARALLELISM
    iterations: int = PBKDF2_ITERATIONS

    def to_dict(self) -> dict:
        return asdict(self)

    @staticmethod
    def from_dict(data: dict) -> "KdfParams":
        return KdfParams(
            algorithm=data["algorithm"],
            salt=data["salt"],
            time_cost=data.get("time_cost", ARGON2_TIME_COST),
            memory_cost=data.get("memory_cost", ARGON2_MEMORY_COST),
            parallelism=data.get("parallelism", ARGON2_PARALLELISM),
            iterations=data.get("iterations", PBKDF2_ITERATIONS),
        )


def generate_salt(length: int = SALT_LENGTH) -> bytes:
    """Return a fresh cryptographically secure random salt."""
    return os.urandom(length)


def normalise_password(password: str) -> bytes:
    """
    Normalise a master password to NFKD and encode as UTF-8.

    Without normalisation the same password typed on two different keyboards
    (for example a precomposed 'e-acute' versus 'e' + combining accent) would
    produce two different byte strings and therefore two different keys, and
    the user would be locked out of their own vault.
    """
    return unicodedata.normalize("NFKD", password).encode("utf-8")


def derive_key(password: str, salt: bytes, params: KdfParams | None = None) -> bytes:
    """
    Stretch a human master password into a 256-bit encryption key.

    A password has far too little entropy to be used directly as a key, so a
    deliberately slow, memory-hard function is applied. The salt guarantees
    that identical passwords in different vaults produce different keys, which
    defeats precomputed rainbow tables.
    """
    if not password:
        raise ValueError("Master password must not be empty")
    if len(salt) < 8:
        raise ValueError("Salt is too short")

    pwd = normalise_password(password)
    algorithm = params.algorithm if params else (
        "argon2id" if ARGON2_AVAILABLE else "pbkdf2-sha256"
    )

    if algorithm == "argon2id":
        if not ARGON2_AVAILABLE:
            raise CryptoError(
                "This vault uses Argon2id but the installed `cryptography` "
                "version does not support it. Upgrade to cryptography>=44."
            )
        kdf = Argon2id(
            salt=salt,
            length=KEY_LENGTH,
            iterations=params.time_cost if params else ARGON2_TIME_COST,
            lanes=params.parallelism if params else ARGON2_PARALLELISM,
            memory_cost=params.memory_cost if params else ARGON2_MEMORY_COST,
        )
        return kdf.derive(pwd)

    if algorithm == "pbkdf2-sha256":
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=KEY_LENGTH,
            salt=salt,
            iterations=params.iterations if params else PBKDF2_ITERATIONS,
        )
        return kdf.derive(pwd)

    raise CryptoError(f"Unsupported KDF algorithm: {algorithm!r}")


def default_kdf_params(salt_b64: str) -> KdfParams:
    """Build the KDF parameter set used for a brand-new vault."""
    return KdfParams(
        algorithm="argon2id" if ARGON2_AVAILABLE else "pbkdf2-sha256",
        salt=salt_b64,
    )


# ---------------------------------------------------------------------------
# Authenticated encryption
# ---------------------------------------------------------------------------

def encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    """
    Encrypt `plaintext` with AES-256-GCM.

    Returns (nonce, ciphertext) where `ciphertext` already has the 16-byte
    authentication tag appended, which is what the `cryptography` library's
    AESGCM interface produces.

    A FRESH random nonce is generated on every single call. This is the most
    important rule in GCM: reusing a (key, nonce) pair leaks the XOR of the two
    plaintexts and, far worse, allows an attacker to recover the authentication
    subkey H and forge arbitrary messages.
    """
    if len(key) != KEY_LENGTH:
        raise ValueError(f"Key must be {KEY_LENGTH} bytes, got {len(key)}")

    nonce = os.urandom(NONCE_LENGTH)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce, ciphertext


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    """
    Decrypt and verify an AES-256-GCM ciphertext.

    GCM verifies the tag BEFORE releasing any plaintext, so a wrong key or a
    modified ciphertext raises instead of returning garbage. This is what makes
    the scheme detect tampering rather than merely failing to make sense of it.
    """
    if len(key) != KEY_LENGTH:
        raise ValueError(f"Key must be {KEY_LENGTH} bytes, got {len(key)}")
    if len(nonce) != NONCE_LENGTH:
        raise ValueError(f"Nonce must be {NONCE_LENGTH} bytes, got {len(nonce)}")
    if len(ciphertext) < TAG_LENGTH:
        raise AuthenticationError("Ciphertext is too short to contain a tag")

    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise AuthenticationError(
            "Decryption failed: wrong master password, or the vault file has "
            "been modified or corrupted."
        ) from exc


def constant_time_equal(a: bytes, b: bytes) -> bool:
    """
    Compare two byte strings without leaking timing information.

    A naive `a == b` returns as soon as it finds a differing byte, so the time
    taken reveals how many leading bytes matched. An attacker can exploit that
    to recover a secret one byte at a time.
    """
    return hmac.compare_digest(a, b)


def secure_wipe(buffer: bytearray) -> None:
    """
    Best-effort overwrite of a mutable buffer holding key material.

    This is a mitigation, not a guarantee. CPython may have already copied the
    data elsewhere, and the OS may have paged it to disk. It is included
    because it costs nothing and reduces the window in which a memory dump
    would expose the key.
    """
    for i in range(len(buffer)):
        buffer[i] = 0


# ---------------------------------------------------------------------------
# Password generation and strength estimation
# ---------------------------------------------------------------------------

AMBIGUOUS: Final[str] = "Il1O0|`'\"{}[]()/\\<>;:,."

LOWER: Final[str] = string.ascii_lowercase
UPPER: Final[str] = string.ascii_uppercase
DIGITS: Final[str] = string.digits
SYMBOLS: Final[str] = "!@#$%^&*_-+=?~"


def generate_password(
    length: int = 20,
    use_lower: bool = True,
    use_upper: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    avoid_ambiguous: bool = False,
) -> str:
    """
    Generate a random password using the `secrets` module.

    `secrets` draws from the OS CSPRNG. The `random` module must never be used
    here: it is a Mersenne Twister whose entire future output can be predicted
    from 624 observed values.

    The generator guarantees at least one character from each selected class,
    then shuffles, so the position of the guaranteed characters is not
    predictable.
    """
    if length < 8:
        raise ValueError("Password length must be at least 8 characters")

    pools: list[str] = []
    if use_lower:
        pools.append(LOWER)
    if use_upper:
        pools.append(UPPER)
    if use_digits:
        pools.append(DIGITS)
    if use_symbols:
        pools.append(SYMBOLS)

    if not pools:
        raise ValueError("At least one character class must be enabled")

    if avoid_ambiguous:
        pools = ["".join(c for c in pool if c not in AMBIGUOUS) for pool in pools]
        pools = [p for p in pools if p]
        if not pools:
            raise ValueError("No characters left after removing ambiguous ones")

    if length < len(pools):
        raise ValueError(
            f"Length {length} is too short to include all {len(pools)} classes"
        )

    alphabet = "".join(pools)

    # One guaranteed character per selected class.
    chars = [secrets.choice(pool) for pool in pools]
    chars += [secrets.choice(alphabet) for _ in range(length - len(pools))]

    # Fisher-Yates shuffle driven by the CSPRNG.
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]

    return "".join(chars)


def generate_passphrase(words: int = 5, separator: str = "-") -> str:
    """
    Generate a Diceware-style passphrase from a small built-in word list.

    Included to show the alternative to character-random passwords: a
    passphrase of n words drawn from a list of size N carries n * log2(N) bits
    of entropy and is far easier for a human to retype.
    """
    if words < 3:
        raise ValueError("A passphrase should contain at least 3 words")
    return separator.join(secrets.choice(_WORDLIST) for _ in range(words))


def passphrase_entropy_bits(word_count: int, wordlist_size: int | None = None) -> float:
    """
    Return the TRUE entropy of a generated passphrase: n * log2(N).

    This must not be confused with `password_entropy_bits`. That function
    assumes every character was chosen independently, which is false for a
    passphrase -- the characters within a word are perfectly correlated. Asked
    to score a six-word passphrase, it reports around 258 bits, when the real
    figure with this 64-word list is 6 * log2(64) = 36 bits.

    The gap matters: an attacker who knows the passphrase scheme searches the
    word list, not the character space. Always quote this function's value for
    passphrases.
    """
    size = wordlist_size if wordlist_size is not None else len(_WORDLIST)
    if word_count <= 0 or size <= 1:
        return 0.0
    return word_count * log2(size)


def password_entropy_bits(password: str) -> float:
    """
    Estimate the entropy of a password in bits, assuming it was generated at
    random from the character classes it happens to contain.

    IMPORTANT LIMITATION, and one worth stating in the report: this is an
    upper bound only. It scores "Password1!" highly even though it appears in
    every cracking dictionary. A real strength meter (such as zxcvbn) uses
    dictionary and pattern matching. This estimate is meaningful for passwords
    produced by `generate_password`, where the randomness assumption holds.
    """
    if not password:
        return 0.0

    pool = 0
    if any(c in LOWER for c in password):
        pool += len(LOWER)
    if any(c in UPPER for c in password):
        pool += len(UPPER)
    if any(c in DIGITS for c in password):
        pool += len(DIGITS)
    if any(c in string.punctuation for c in password):
        pool += len(string.punctuation)
    if any(not c.isascii() for c in password):
        pool += 100  # rough allowance for non-ASCII input

    if pool == 0:
        return 0.0
    return len(password) * log2(pool)


def strength_label(entropy: float) -> str:
    """Map an entropy estimate onto a human-readable band."""
    if entropy < 40:
        return "Very weak"
    if entropy < 60:
        return "Weak"
    if entropy < 80:
        return "Moderate"
    if entropy < 100:
        return "Strong"
    return "Very strong"


# A deliberately short word list. A production tool would ship the full
# EFF long list of 7,776 words (12.9 bits per word).
_WORDLIST: Final[tuple[str, ...]] = (
    "anchor", "basket", "candle", "dolphin", "ember", "falcon", "granite",
    "harbor", "island", "jungle", "kettle", "lantern", "meadow", "nectar",
    "orchid", "pebble", "quartz", "ribbon", "saddle", "timber", "umbrella",
    "velvet", "walnut", "yonder", "zenith", "amber", "bronze", "cobalt",
    "copper", "indigo", "ivory", "maroon", "olive", "sable", "scarlet",
    "silver", "teal", "violet", "breeze", "canyon", "delta", "forest",
    "glacier", "horizon", "lagoon", "monsoon", "prairie", "summit", "tundra",
    "valley", "cascade", "compass", "beacon", "cipher", "vessel", "trellis",
    "marble", "cinder", "thistle", "willow", "juniper", "cypress", "fennel",
    "saffron",
)
