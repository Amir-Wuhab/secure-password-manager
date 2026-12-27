# Secure Password Manager

A local, zero-knowledge password vault built on **Argon2id** key derivation and
**AES-256-GCM** authenticated encryption.

Cryptography Essential — semester project (individual work).

![Unlocked vault](docs/screenshots/02_vault_unlocked.png)

---

## What it does

Stores website credentials in a single encrypted file. The master password is
never written to disk and cannot be recovered. Everything of value in the vault
file is encrypted before it touches storage, and any modification to that file
is detected on the next unlock.

Features:

- Create, unlock, and lock an encrypted vault
- Add, view, search, update, and delete credentials
- Generate random passwords and Diceware-style passphrases
- Vault health audit: weak, reused, and stale passwords
- Change the master password (re-keys and re-salts the whole vault)
- Auto-lock after inactivity
- Clipboard copy with automatic clearing
- Plaintext export and import for migration
- Two interfaces: Tkinter GUI and a CLI with an interactive shell

---

## Requirements

- Python 3.10 or newer
- `cryptography >= 44` (provides both Argon2id and AES-GCM)
- Tkinter, for the GUI only. Bundled with Python on Windows and macOS; on
  Debian/Ubuntu install `python3-tk`.

```bash
pip install -r requirements.txt
```

---

## Running it

### GUI

```bash
python -m secure_password_manager.gui
```

On first run, no vault exists, so the screen asks you to create one. After
that, the same screen unlocks it.

### CLI

```bash
# create a vault
python -m secure_password_manager.cli init

# unlock once and run many commands (recommended)
python -m secure_password_manager.cli shell

# one-shot commands
python -m secure_password_manager.cli add "GitHub" -u alice -g -l 24
python -m secure_password_manager.cli get "GitHub" --copy
python -m secure_password_manager.cli list
python -m secure_password_manager.cli search alice
python -m secure_password_manager.cli audit
python -m secure_password_manager.cli passwd

# generate a password without opening the vault
python -m secure_password_manager.cli gen -l 24
python -m secure_password_manager.cli gen -P -w 6
```

The vault lives at `~/.spm/vault.spm` by default. Override with `-V /path/to/vault.spm`.

Each one-shot command has to run Argon2id again, which takes a few hundred
milliseconds by design. `shell` derives the key once and keeps it in memory
until you lock or the idle timeout fires.

---

## Running the tests

```bash
python -m pytest tests/ -v
```

106 tests. The `TestAttackScenarios` class is the interesting one: each test
corresponds to a security claim made in the report.

---

## Regenerating the evidence

```bash
python3 tools/make_diagrams.py        # design diagrams -> docs/diagrams/
python3 tools/benchmark.py            # performance figures
xvfb-run -a -s "-screen 0 1280x800x24" \
  python3 tools/capture_screenshots.py   # GUI screenshots -> docs/screenshots/
```

The screenshot tool needs a display. On a normal desktop, drop the `xvfb-run`
prefix.

---

## Project layout

```
secure_password_manager/
    __init__.py       public API
    crypto_core.py    KDF, AEAD, password generation, entropy   <- all crypto lives here
    vault.py          file format, CRUD, search, audit, auto-lock
    cli.py            command line + interactive shell
    gui.py            Tkinter desktop interface
tests/
    test_spm.py       106 tests
tools/
    make_diagrams.py  Graphviz design diagrams
    benchmark.py      performance measurements
    capture_screenshots.py
docs/
    diagrams/         use case, architecture, DFDs, flowchart
    screenshots/      GUI evidence
    test_results.txt
    benchmark_results.txt
```

The layering is deliberate: the GUI and CLI talk only to `Vault`, and `Vault`
is the only thing that talks to `crypto_core`. No cryptographic operation
happens anywhere outside `crypto_core.py`, so the security-relevant surface is
one file of about 350 lines.

---

## Cryptographic design

| Concern | Choice | Why |
|---|---|---|
| Key derivation | Argon2id, t=3, m=64 MiB, p=4 | Memory-hard (RFC 9106); resists GPU and ASIC cracking far better than iterated hashing |
| Fallback KDF | PBKDF2-HMAC-SHA256, 600k iterations | Portable; OWASP 2023 guidance |
| Encryption | AES-256-GCM | AEAD: confidentiality and integrity in one pass, hardware-accelerated |
| Salt | 16 bytes, `os.urandom`, per vault | Defeats precomputed rainbow tables; different vaults with the same password get different keys |
| Nonce | 12 bytes, fresh on **every** save | 96 bits is GCM-optimal; reuse would be catastrophic |
| Tag | 128 bits | Detects any modification |
| AAD | Canonical JSON of the header | Binds the KDF parameters so they cannot be downgraded |
| Password generation | `secrets` (OS CSPRNG) | `random` is a Mersenne Twister and is predictable from its output |

### Vault file format

```json
{
  "format": "SPM-VAULT",
  "version": 1,
  "cipher": "AES-256-GCM",
  "kdf": {
    "algorithm": "argon2id",
    "salt": "<base64, 16 bytes>",
    "time_cost": 3,
    "memory_cost": 65536,
    "parallelism": 4,
    "iterations": 600000
  },
  "created_at": "2026-09-15T12:47:00+00:00",
  "modified_at": "2026-09-15T12:50:03+00:00",
  "nonce": "<base64, 12 bytes>",
  "ciphertext": "<base64, payload + 128-bit tag>"
}
```

The header is cleartext but authenticated. Storing KDF parameters openly is
safe — a KDF's security rests on the secrecy of the password and the cost of
the function, never on the secrecy of its parameters. Authenticating them as
AAD is what stops an attacker rewriting `memory_cost` down to something cheap.

Writes are atomic: content goes to a temp file in the same directory, is
flushed and fsynced, then moved into place with `os.replace`. A crash mid-write
leaves either the old vault or the new one, never a truncated file.

---

## Threat model

**Protects against**

- Offline reading of the vault file (stolen laptop, cloud backup, disk image)
- Silent modification of the vault file
- Downgrade of the stored KDF parameters
- Rainbow-table attacks
- Shoulder-surfing at the terminal (`getpass`, masked GUI fields)
- An unattended unlocked vault (idle auto-lock)

**Does not protect against**

- A weak master password. The KDF makes guessing expensive; it cannot fix `123456`.
- Malware or a keylogger running as the user
- Memory inspection while the vault is unlocked
- Metadata leakage — the file size reveals roughly how many entries exist
- A malicious or compromised clipboard reader during the copy window

---

## Known limitations

These are real and documented rather than hidden:

1. **The passphrase word list has only 64 words.** Six words give 36 bits, not
   the 78 bits a full EFF list (7,776 words) would provide. It is a
   demonstration list; production use needs the real one.
2. **`password_entropy_bits` is an upper bound.** It assumes random generation,
   so it scores `Password2024!` far higher than it deserves. A real strength
   meter (zxcvbn) does dictionary and pattern matching. Use
   `passphrase_entropy_bits` for passphrases — the character-class estimate
   overstates them by roughly seven times.
3. **`secure_wipe` is best-effort.** CPython may have copied the key elsewhere
   and the OS may have paged it to disk. It narrows the window; it does not
   close it.
4. **The whole vault is re-encrypted on every save.** Simple and keeps the
   nonce rule trivially safe, but it would not scale to very large vaults.
5. **No secure deletion of the old file.** `os.replace` leaves the previous
   ciphertext recoverable on some filesystems.
6. **Single-device.** No sync, no sharing, no browser integration.
7. **No breach-corpus check.** A password can be strong by entropy and still
   appear in a public breach list.

---

## Academic integrity

This project was developed individually. Claude AI was used as permitted by the
assessment brief. All cryptographic primitives come from the `cryptography`
library, which is acknowledged in the report's references; no cryptographic
algorithm was implemented from scratch, and no algorithm should be — writing
your own AES or Argon2 is how real systems get broken.
