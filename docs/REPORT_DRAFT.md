# Secure Password Manager: A Zero-Knowledge Credential Vault Using Argon2id and AES-256-GCM

**Course:** Cryptography Essential
**Assessment:** Individual Semester Project
**Student:** _[your name]_
**Student ID:** _[your ID]_
**Submission date:** _[date]_

---

> **How to use this draft.** The technical content, figures, measurements and
> analysis below are all derived from the working system and are accurate. The
> prose is a scaffold — rewrite it in your own voice before submitting. Sections
> marked _[expand]_ are deliberately thin because they need your own reading or
> your own judgement. Every reference in Section 10 must be one you have
> actually consulted; replace any you have not.

---

## Table of contents

1. Introduction
2. Problem Statement, Objectives and Scope
3. Literature Review and Cryptographic Background
4. System Design
5. Implementation
6. Testing and Evaluation
7. Results and Discussion
8. Limitations
9. Conclusion and Future Work
10. References
11. Appendices

---

## 1. Introduction

### 1.1 Background

Password-based authentication remains the dominant access control mechanism on
the web despite decades of documented weakness. The difficulty is structural
rather than technical: secure passwords must be long, random and unique per
site, and human memory cannot supply all three properties at once. Users
resolve the conflict by reusing passwords, which converts a single breach at
one service into compromise of every account sharing that credential — an
attack known as credential stuffing.

A password manager resolves the conflict differently. The user memorises one
strong master password; the manager stores the rest under encryption derived
from it. The security of every stored credential then reduces to two things:
the strength of the master password, and the correctness of the cryptographic
construction protecting the vault.

This project implements such a system and, more importantly for a cryptography
course, documents and tests the reasoning behind each cryptographic choice.

### 1.2 Motivation

_[expand — a paragraph on why you picked this topic. Something specific is
better than something general: a service you use, a breach you read about, a
habit of your own you wanted to fix.]_

### 1.3 Report structure

_[one short paragraph mapping the sections. Write this last.]_

---

## 2. Problem Statement, Objectives and Scope

### 2.1 Problem statement

Credentials stored in plaintext — in a notes application, a spreadsheet, a
browser's unencrypted store, or on paper — are readable by anyone who obtains
the file or the device. The problem this project addresses is:

> How can a set of credentials be stored on an untrusted local disk such that
> an attacker who obtains the file learns nothing about its contents, cannot
> modify it undetected, and cannot cheaply brute-force the protecting password?

Three sub-problems follow:

1. **Key material.** A human-memorable password has far too little entropy to
   serve directly as a 256-bit key.
2. **Integrity.** Confidentiality alone is insufficient. An attacker who can
   modify ciphertext undetected can, under some constructions, manipulate the
   plaintext.
3. **Operational exposure.** A vault that is unlocked and left unattended, or a
   password sitting indefinitely on a shared clipboard, undermines the
   cryptography entirely.

### 2.2 Objectives

| # | Objective |
|---|---|
| O1 | Derive a 256-bit key from a master password using a memory-hard KDF with published cost parameters |
| O2 | Encrypt the vault with an authenticated cipher providing confidentiality and integrity in one construction |
| O3 | Bind the cleartext file header cryptographically so its parameters cannot be downgraded |
| O4 | Generate passwords from a cryptographically secure random source with configurable character classes |
| O5 | Provide full credential lifecycle management (create, read, update, delete, search) |
| O6 | Enforce operational controls: idle auto-lock, clipboard clearing, masked display, failed-attempt backoff |
| O7 | Validate every security claim with an adversarial test, not merely a functional one |
| O8 | Evaluate performance and document limitations honestly |

### 2.3 Security goals

| Goal | Mechanism | Where implemented |
|---|---|---|
| Confidentiality | AES-256-GCM encryption of the entry payload | `crypto_core.encrypt` |
| Integrity | 128-bit GCM authentication tag | `crypto_core.decrypt` |
| Authenticity | GCM tag over ciphertext and AAD | `vault.Vault._aad` |
| Key strength | Argon2id, t=3, m=64 MiB, p=4 | `crypto_core.derive_key` |
| Freshness | Per-save random nonce; per-vault random salt | `crypto_core.encrypt`, `generate_salt` |

Non-repudiation is explicitly **not** a goal. It requires asymmetric
signatures and a notion of identity; a single-user local vault has neither.
Stating this is part of scoping the project honestly.

### 2.4 Scope

**In scope:** local single-user vault; symmetric encryption at rest; password
generation and strength estimation; two user interfaces; vault health auditing;
master password rotation; plaintext export/import for migration.

**Out of scope:** network synchronisation; multi-user sharing; browser
extension integration; two-factor authentication; hardware security module or
TPM-backed key storage; breach-corpus lookups; mobile clients.

### 2.5 Expected inputs and outputs

| Operation | Input | Output |
|---|---|---|
| Create vault | Master password (≥ 8 characters) | Encrypted vault file, mode 0600 |
| Unlock | Master password, vault file | Entry objects in memory, or `AuthenticationError` |
| Add entry | Title, username, password, URL, notes, tags | Updated encrypted vault file |
| Generate | Length, character-class flags | Random password + entropy estimate |
| Audit | (unlocked vault) | Lists of weak, reused and stale entries |

---

## 3. Literature Review and Cryptographic Background

### 3.1 Why a password cannot be a key

A 256-bit key drawn uniformly at random has 256 bits of entropy. A
twelve-character password drawn from 72 printable characters has at most
`12 × log₂(72) ≈ 74` bits, and real user-chosen passwords score far lower
because they are not uniformly distributed. Hashing such a password with a fast
function such as SHA-256 yields 256 bits of *output* but preserves the original
entropy — the search space an attacker must cover is unchanged.

The response is a **key derivation function** designed to be expensive. If one
guess costs the attacker `c` seconds instead of microseconds, the cost of an
exhaustive search scales by the same factor. This does not create entropy; it
raises the price of each guess.

### 3.2 Evolution of password hashing

_[expand — this is the core literature-review section and carries the 10%.
Structure it chronologically and cite properly.]_

Briefly, the progression:

**PBKDF2** (Kaliski, 2000; RFC 2898) applies a pseudorandom function
iteratively. Its weakness is that it is compute-bound but not memory-bound: it
uses negligible RAM, so an attacker can instantiate thousands of parallel
cracking units on a GPU or ASIC at low marginal cost. OWASP currently
recommends at least 600,000 iterations for PBKDF2-HMAC-SHA256 (OWASP, 2023).

**bcrypt** (Provos & Mazières, 1999) introduced modest memory use (4 KiB) via
its Eksblowfish key schedule, which frustrates naive hardware parallelism but
not determined attackers with modern FPGAs.

**scrypt** (Percival, 2009; RFC 7914) was the first widely deployed
*memory-hard* function. Memory-hardness means the function requires a large
working set, and memory is expensive on parallel hardware in a way that
arithmetic is not.

**Argon2** (Biryukov, Dinu & Khovratovich, 2016) won the Password Hashing
Competition and is specified in RFC 9106. It comes in three variants:

- *Argon2d* — data-dependent memory access; maximum GPU resistance but
  vulnerable to side-channel analysis of the access pattern.
- *Argon2i* — data-independent access; side-channel resistant but weaker
  against time–memory trade-off attacks.
- *Argon2id* — a hybrid: the first half-pass runs in Argon2i mode, the
  remainder in Argon2d mode. RFC 9106 recommends Argon2id as the default.

**This project uses Argon2id**, because a password manager faces both threat
classes: an attacker with the vault file (favouring Argon2d's GPU resistance)
and potentially a co-resident process able to observe cache timing (favouring
Argon2i's side-channel resistance). The hybrid addresses both.

Parameters chosen: `t = 3` passes, `m = 65536` KiB (64 MiB), `p = 4` lanes.
These follow RFC 9106's second recommended option and were tuned to cost a few
hundred milliseconds on typical hardware — slow enough to make offline guessing
expensive, fast enough that the interface stays responsive. Section 6.3
measures the actual cost.

### 3.3 Why authenticated encryption

Encryption alone provides confidentiality but says nothing about integrity. In
an unauthenticated stream cipher or CTR-mode construction, flipping a
ciphertext bit flips the corresponding plaintext bit. An attacker who knows the
plaintext structure can therefore make targeted, undetectable modifications.

Historically this was addressed by encrypt-then-MAC, but composing primitives
correctly is error-prone — the order matters, and getting it wrong (MAC-then-
encrypt, as in early TLS) has produced real vulnerabilities such as padding
oracle attacks.

**AEAD** (Authenticated Encryption with Associated Data) makes the composition
a single primitive. **AES-GCM** (Dworkin, 2007; NIST SP 800-38D) combines
AES in counter mode with GHASH authentication, producing ciphertext plus a
128-bit tag. Decryption verifies the tag *before* releasing any plaintext, so a
wrong key or modified ciphertext raises an error rather than returning
plausible-looking garbage.

GCM also accepts **Additional Authenticated Data**: input that is authenticated
but not encrypted. This project uses AAD for the vault header — see Section 4.4,
which is the design decision most worth examining.

### 3.4 The nonce reuse problem in GCM

GCM's principal operational hazard is nonce reuse. Encrypting two different
plaintexts under the same key and nonce is catastrophic in two distinct ways:

1. The keystream is identical, so `C₁ ⊕ C₂ = P₁ ⊕ P₂` — the XOR of the two
   plaintexts leaks directly.
2. Worse, it permits recovery of the GHASH authentication subkey `H`, after
   which the attacker can **forge arbitrary authenticated messages** under that
   key (Joux, 2006). The integrity guarantee collapses entirely.

This project's design makes the hazard structurally avoidable: the whole vault
is re-encrypted on every save with a freshly generated 96-bit nonce, and no
partial in-place update is ever performed. A test (`test_nonce_never_repeats`,
`test_repeated_saves_use_fresh_nonces`) enforces the property empirically.

The 96-bit nonce length is the GCM-optimal size; other lengths are hashed
through GHASH first, costing performance and complicating the birthday-bound
analysis.

### 3.5 Randomness

Cryptographic randomness must come from a CSPRNG. Python's `random` module is a
Mersenne Twister: observing 624 consecutive 32-bit outputs allows complete
reconstruction of the internal state and therefore prediction of all future
output. It must never be used for keys, salts, nonces or passwords.

This project uses `os.urandom` and the `secrets` module, both of which draw
from the operating system CSPRNG (`getrandom(2)` on Linux, `BCryptGenRandom` on
Windows).

Password generation additionally uses `secrets.randbelow` for a Fisher–Yates
shuffle rather than modulo reduction, which would introduce a small bias toward
lower-indexed characters.

### 3.6 Related work

_[expand — compare against KeePass, Bitwarden, 1Password. Two or three
paragraphs. Useful angles: KeePass's KDBX4 format also uses Argon2 and
ChaCha20/AES; Bitwarden's client-side encryption model and its published
security whitepaper; the 2022 LastPass breach, where vault files were exfiltrated
and weak master passwords became the whole attack surface — which is exactly the
limitation this project documents in Section 8.]_

---

## 4. System Design

### 4.1 Architectural overview

The system uses four layers with strictly one-directional dependencies.

**Figure 1** — `docs/diagrams/02_architecture.png`

| Layer | Module | Responsibility |
|---|---|---|
| Presentation | `gui.py`, `cli.py` | User interaction only |
| Application | `vault.py` | Vault lifecycle, CRUD, search, audit, persistence |
| Cryptographic | `crypto_core.py` | All KDF, AEAD, randomness and entropy operations |
| Library | `cryptography`, `os`, `secrets` | Vetted primitive implementations |

The constraint that matters: **no cryptographic operation occurs outside
`crypto_core.py`.** The GUI and CLI talk only to `Vault`; `Vault` is the only
caller of `crypto_core`. This confines the security-critical surface to roughly
350 lines, which is small enough to audit line by line — and small enough to
defend in a viva.

### 4.2 Use case model

**Figure 2** — `docs/diagrams/01_use_case.png`

Ten user-facing use cases, with four cryptographic use cases drawn as
`<<include>>` relationships (key derivation, encryption, integrity
verification) and one `<<extend>>` (auto-lock, which occurs conditionally).
Drawing the cryptographic operations as included use cases rather than hiding
them in the implementation makes explicit that, for example, *Change master
password* necessarily involves both re-derivation and re-encryption.

### 4.3 Data flow

**Figure 3** — `docs/diagrams/03_encryption_dfd.png` (save path)
**Figure 4** — `docs/diagrams/04_decryption_dfd.png` (unlock path)

Encryption path:

1. Generate a random 16-byte salt (new vaults only; existing vaults reuse the
   stored salt).
2. Derive a 256-bit key: `Argon2id(NFKD(master_password), salt, t=3, m=64 MiB, p=4)`.
3. Serialise entries to canonical JSON.
4. Construct the header and serialise it deterministically as AAD.
5. Generate a fresh random 12-byte nonce.
6. `AES-256-GCM.encrypt(key, nonce, payload, aad)` → ciphertext ‖ tag.
7. Write the header, nonce and ciphertext atomically at mode 0600.

Decryption path reverses this, with one critical property: the tag is verified
before any plaintext is released, and **a wrong password and a tampered file
produce the same error**. Distinguishing them would leak information to an
attacker probing the file.

### 4.4 Design decision: authenticating the header

The header — format identifier, version, cipher name and KDF parameters — is
stored in cleartext. It must be, since the parameters are needed to derive the
key before anything can be decrypted.

Storing them openly is safe under Kerckhoffs's principle: a KDF's security
rests on the secrecy of the password and the cost of the function, never on the
secrecy of its parameters.

But storing them *unauthenticated* would not be safe. Consider an attacker who
obtains the vault file and rewrites `memory_cost` from 65536 to 8 and
`time_cost` from 3 to 1. The legitimate user's next unlock would derive a key
using those cheap parameters. The attacker, having recorded the modification,
now knows offline guessing against that file costs microseconds rather than
hundreds of milliseconds — a downgrade of roughly five orders of magnitude.

Passing the header as **AAD** closes this. The tag covers the AAD, so any
modification to the header invalidates it and decryption fails. Two
implementation details are load-bearing:

- The serialisation must be **deterministic** (`sort_keys=True`, fixed
  separators). If the byte representation of the same logical header ever
  differed between write and read, every vault would fail to open.
- The AAD must be constructed identically on both paths, which is why
  `Vault._build_header` is a single shared method.

Test `test_kdf_downgrade_detected` verifies this with valid-but-weakened
parameters, which is the realistic attack. An earlier version of the test used
values so small the library rejected them before AAD checking ever occurred —
the test passed for the wrong reason and proved nothing.

### 4.5 Control flow

**Figure 5** — `docs/diagrams/05_unlock_flowchart.png`

Covers vault creation versus unlock, failed-attempt backoff (1 s, 2 s, 4 s, 8 s
over five attempts), the idle auto-lock loop, and key zeroisation on lock.

### 4.6 Key handling lifecycle

| Stage | State of key material |
|---|---|
| Before unlock | Does not exist |
| During unlock | Derived from password + stored salt |
| While unlocked | Held in a `bytearray` in process memory only |
| On save | Used for encryption; never written |
| On lock | Overwritten with zeros via `secure_wipe`, reference dropped |
| Master password | Never stored, never logged, never written to disk |

A `bytearray` rather than `bytes` is used specifically because it is mutable
and can therefore be overwritten. Section 8 notes why this is best-effort.

---

## 5. Implementation

### 5.1 Environment

| Item | Value |
|---|---|
| Language | Python 3.12.3 |
| Cryptographic library | `cryptography` 46.0.6 |
| GUI framework | Tkinter (ttk, `clam` theme) |
| Testing | pytest 8.x |
| Diagrams | Graphviz 2.42 |

No cryptographic algorithm was implemented from scratch. This is a deliberate
choice, not a shortcut: hand-rolled implementations of AES or Argon2 are a
well-documented source of real-world vulnerabilities, particularly timing side
channels. Understanding an algorithm and implementing it in production are
different tasks, and the assessment asks for the former.

### 5.2 Module summary

| Module | Lines | Role |
|---|---|---|
| `crypto_core.py` | 430 | KDF, AEAD, generation, entropy |
| `vault.py` | 577 | File format, CRUD, audit, auto-lock |
| `cli.py` | 769 | Command line and interactive shell |
| `gui.py` | 772 | Tkinter interface |
| `test_spm.py` | 758 | 106 tests |

### 5.3 Key derivation

```python
def derive_key(password: str, salt: bytes, params: KdfParams | None = None) -> bytes:
    pwd = normalise_password(password)
    kdf = Argon2id(
        salt=salt,
        length=KEY_LENGTH,          # 32 bytes = AES-256
        iterations=params.time_cost,
        lanes=params.parallelism,
        memory_cost=params.memory_cost,
    )
    return kdf.derive(pwd)
```

`normalise_password` applies Unicode NFKD normalisation before UTF-8 encoding.
Without it, the same password typed on two keyboards — a precomposed `é` versus
`e` plus a combining accent — produces two different byte strings, two
different keys, and a user permanently locked out of their own vault. Test
`test_unicode_normalisation` covers this.

### 5.4 Authenticated encryption

```python
def encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    nonce = os.urandom(NONCE_LENGTH)      # fresh on EVERY call
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce, ciphertext
```

The nonce is generated inside `encrypt` rather than passed in by the caller.
This is intentional API design: it makes nonce reuse impossible by construction
rather than dependent on every caller remembering the rule.

### 5.5 Atomic persistence

```python
fd, tmp_path = tempfile.mkstemp(dir=str(self.path.parent), ...)
with os.fdopen(fd, "w", encoding="utf-8") as handle:
    json.dump(document, handle, indent=2)
    handle.flush()
    os.fsync(handle.fileno())
os.chmod(tmp_path, 0o600)
os.replace(tmp_path, self.path)
```

`os.replace` is atomic on POSIX and on Windows. The temp file is created in the
same directory to guarantee the rename does not cross a filesystem boundary,
which would make it non-atomic. A crash mid-write therefore leaves either the
old vault or the new one — never a truncated file, which for an encrypted vault
would be unrecoverable.

### 5.6 Password generation

```python
chars = [secrets.choice(pool) for pool in pools]          # one per class
chars += [secrets.choice(alphabet) for _ in range(length - len(pools))]
for i in range(len(chars) - 1, 0, -1):                     # Fisher-Yates
    j = secrets.randbelow(i + 1)
    chars[i], chars[j] = chars[j], chars[i]
```

Guaranteeing one character per selected class satisfies common site composition
rules. The shuffle then removes the positional predictability that guarantee
would otherwise introduce — without it, the first four characters would always
be lowercase, uppercase, digit, symbol in that order.

### 5.7 Operational controls

| Control | Implementation | Rationale |
|---|---|---|
| Idle auto-lock | `Vault.check_auto_lock`, 300 s default | An unattended unlocked vault is the largest practical risk |
| Clipboard clearing | 15 s timer, both interfaces | The clipboard is readable by every local process |
| Masked display | `show="•"`, explicit reveal toggle | Shoulder-surfing |
| Failed-attempt backoff | 1/2/4/8 s, five attempts | Frustrates interactive guessing |
| Search excludes passwords | `Vault.search` | Searching by password value would confirm a guess |
| File permissions | `0o600` on vault and exports | Defence in depth |

The auto-lock check lives in `Vault`, not in the UI, so that both interfaces
inherit it and neither can forget to implement it.

---

## 6. Testing and Evaluation

### 6.1 Strategy

106 tests across six classes, structured to separate functional correctness
from security properties:

| Class | Tests | Focus |
|---|---|---|
| `TestKeyDerivation` | 11 | Determinism, salt independence, avalanche, normalisation, cost |
| `TestAuthenticatedEncryption` | 14 | Round-trip, nonce freshness, tamper rejection, AAD binding |
| `TestPasswordGenerator` | 14 | Length, class coverage, uniqueness, distribution, entropy |
| `TestVaultLifecycle` | 15 | Create, unlock, lock, persist, re-key, permissions |
| `TestEntryOperations` | 21 | CRUD, search, duplicates, audit |
| `TestAttackScenarios` | 12 | Adversarial — one test per security claim |
| `TestEdgeCases` | 19 | Unicode, large fields, corruption, malformed headers |

**Result: 106 passed.** Full output in `docs/test_results.txt`.

### 6.2 Adversarial testing

Each test in `TestAttackScenarios` corresponds to a claim made elsewhere in
this report. If one fails, the claim is false.

| Attack simulated | Test | Result |
|---|---|---|
| Read vault file for plaintext | `test_vault_file_contains_no_plaintext` | No title, username or password appears |
| Recover master password from file | `test_master_password_not_written_to_disk` | Absent |
| Flip one ciphertext bit | `test_bitflip_in_ciphertext_detected` | `AuthenticationError` |
| Weaken stored KDF parameters | `test_kdf_downgrade_detected` | `AuthenticationError` |
| Substitute the salt | `test_salt_substitution_detected` | `AuthenticationError` |
| Substitute the nonce | `test_nonce_substitution_detected` | `AuthenticationError` |
| Truncate the ciphertext | `test_truncation_detected` | `AuthenticationError` |
| Splice ciphertext from another vault | `test_ciphertext_splicing_detected` | `AuthenticationError` |
| Compare two vaults, same password | `test_two_vaults_same_password_differ_on_disk` | Files and salts differ |
| Force nonce reuse over repeated saves | `test_repeated_saves_use_fresh_nonces` | 10/10 unique |
| Leave vault idle | `test_auto_lock_fires` | Locks after timeout |
| Wrong password information leak | `test_wrong_password_reveals_nothing` | Same error, no entries loaded |

### 6.3 Performance

Measured on Python 3.12.3, Linux, single CPU core. Full output in
`docs/benchmark_results.txt`.

> **Note on the measurement environment.** These figures come from a
> single-core container, so `p=4` parallelism was serialised. On a multi-core
> machine Argon2id will complete faster. The numbers are therefore conservative
> as a latency estimate and should be re-measured on your own hardware before
> submission.

**Key derivation cost**

| Function | Time per derivation |
|---|---|
| Argon2id (t=3, m=64 MiB, p=4) | 152.9 ms (sd 7.8) |
| PBKDF2-HMAC-SHA256 (600k iterations) | 104.7 ms (sd 3.3) |
| Plain SHA-256 — *not used* | 0.0007 ms |

Argon2id costs approximately **217,000×** more per guess than a bare SHA-256
hash. That multiplier is the entire justification for using a KDF. At ~6.5
guesses per second, an attacker manages roughly 0.57 million guesses per day
per core — against a password with 60+ bits of entropy, computationally
hopeless. Against `password123`, irrelevant. This is the point made in Section 8.

Note also that the memory cost matters more than the wall-clock time: PBKDF2 is
only 1.5× faster here, but it uses negligible RAM, so an attacker can run
thousands of PBKDF2 instances in parallel on a GPU at a cost that 64 MiB per
Argon2id instance makes prohibitive.

**AES-256-GCM throughput**

| Payload | Encrypt | Decrypt | Rate |
|---|---|---|---|
| 100 KB | 0.03 ms | 0.02 ms | 3881 MB/s |
| 1 MB | 0.32 ms | 0.24 ms | 3155 MB/s |
| 10 MB | 3.34 ms | 2.37 ms | 2993 MB/s |

Encryption is never the bottleneck. A realistic vault sits well under 100 KB,
so the fixed KDF cost dominates completely.

**Vault scaling**

| Entries | File size | Save | Unlock | Search |
|---|---|---|---|---|
| 10 | 4.9 KB | 0.6 ms | 145.8 ms | 0.007 ms |
| 100 | 45.3 KB | 1.2 ms | 145.6 ms | 0.042 ms |
| 500 | 226.0 KB | 4.3 ms | 156.3 ms | 0.207 ms |
| 1000 | 452.0 KB | 7.1 ms | 168.9 ms | 0.395 ms |

Unlock time is essentially flat — dominated by Argon2id, not by entry count.
Save and search grow linearly but remain negligible at realistic scales.

**Password generation**

18,725 passwords/second. 10,000 generated passwords of length 20 yielded 10,000
unique values (no collisions), each estimated at 131.1 bits.

### 6.4 Functional evidence

GUI screenshots in `docs/screenshots/`:

| File | Shows |
|---|---|
| `01_create_vault.png` | Vault creation with live master-password strength feedback |
| `02_vault_unlocked.png` | Populated vault; weak entries highlighted red; auto-lock countdown |
| `03_entry_detail_revealed.png` | Entry detail with password revealed on explicit action |
| `04_search_filter.png` | Tag/username search filtering |
| `05_audit_report.png` | Health report detecting reuse across Netflix and Spotify |
| `06_new_entry_dialog.png` | Add-entry dialog with inline generator |
| `07_locked.png` | Locked state after explicit lock |

_[Insert the screenshots inline in your final document with numbered captions.]_

### 6.5 A defect found by testing

Testing surfaced a genuine flaw worth reporting rather than quietly fixing.

The original strength estimator, `password_entropy_bits`, computes
`length × log₂(pool_size)` from the character classes present. Applied to a
six-word passphrase such as `copper-velvet-basket-ribbon-candle-bronze`, it
reported **~258 bits**.

That figure is wrong by a factor of about seven. The estimator assumes each
character was chosen independently, which is false for a passphrase — the
characters within a word are perfectly correlated. An attacker who knows the
scheme searches the *word list*, not the character space. The true entropy is
`6 × log₂(64) = 36 bits`.

The fix was to add a separate `passphrase_entropy_bits(n, N) = n × log₂(N)` and
have the interface report that figure for passphrases. The corrected output now
reads "Very weak, ~36 bits", with a note that a full EFF 7,776-word list would
give ~78 bits.

This also exposed a second, honest limitation: the built-in 64-word list is too
small for real use. It is documented as a demonstration list in Section 8 rather
than silently expanded.

---

## 7. Results and Discussion

### 7.1 Objectives met

| Objective | Status | Evidence |
|---|---|---|
| O1 Memory-hard KDF | Met | §6.3; `TestKeyDerivation` |
| O2 Authenticated encryption | Met | §6.2; `TestAuthenticatedEncryption` |
| O3 Header binding | Met | `test_kdf_downgrade_detected` |
| O4 CSPRNG generation | Met | `TestPasswordGenerator` |
| O5 Credential lifecycle | Met | `TestEntryOperations`; screenshots |
| O6 Operational controls | Met | §5.7; `test_auto_lock_fires` |
| O7 Adversarial validation | Met | §6.2, 12 attack tests |
| O8 Performance and limits | Met | §6.3, §8 |

### 7.2 Discussion

_[expand — this section carries marks for judgement rather than description.
Suggested angles, in your own words:]_

- The security of the whole system reduces to one variable the software cannot
  control: master password strength. Everything else is engineering around that
  irreducible dependency. The LastPass breach is the case study.
- Authenticated encryption turned out to do more work than expected. It was
  selected for integrity, but the AAD facility solved a separate problem —
  parameter downgrade — that a confidentiality-only design would have left open.
- There is a real usability–security tension in the KDF cost. Raising it
  improves resistance linearly but degrades every unlock. 150 ms was chosen as
  the point where the delay is perceptible but not obstructive.
- The strength estimator defect (§6.5) illustrates that a security *feature* can
  itself be a vulnerability: a meter that overstates entropy actively encourages
  weak choices while appearing to do the opposite.

---

## 8. Limitations

Stated plainly, because a security system whose limitations are undocumented is
more dangerous than one with fewer features.

1. **Master password strength is the single point of failure.** Argon2id raises
   the cost per guess by ~217,000×, but against a dictionary word that is still
   a search of a few million candidates. The 2022 LastPass breach demonstrated
   the consequence at scale: once vault files were exfiltrated, users with weak
   master passwords had no remaining protection.

2. **The passphrase word list contains 64 words.** Six words give 36 bits, not
   the ~78 bits a full EFF list (7,776 words) would give. It is a demonstration
   list and is labelled as such in the code.

3. **`password_entropy_bits` is an upper bound only.** It scores
   `Password2024!` highly despite its presence in every cracking dictionary. A
   production tool would use zxcvbn-style dictionary and pattern matching.

4. **Memory zeroisation is best-effort.** CPython may have copied key material
   during string handling, and the OS may have paged it to swap. `secure_wipe`
   narrows the exposure window; it does not close it. A language with explicit
   memory control, or OS-level `mlock`, would be required for a real guarantee.

5. **No protection while unlocked.** A keylogger or a process able to read this
   process's memory defeats the system entirely. This is inherent to any
   software password manager.

6. **Metadata leaks.** File size reveals approximately how many entries exist,
   and modification time reveals when the vault was last used. Padding the
   plaintext to fixed-size buckets would mitigate the former.

7. **No secure deletion of the superseded file.** `os.replace` leaves the
   previous ciphertext potentially recoverable on journaling or copy-on-write
   filesystems, and on SSDs with wear levelling.

8. **Clipboard exposure window.** For up to 15 seconds the password is readable
   by any local process. Some platforms also sync clipboards across devices.

9. **Single-device, no backup strategy.** Losing the file loses everything;
   forgetting the master password loses everything. This is intrinsic to
   zero-knowledge design, not a defect, but users must understand it.

10. **No breach-corpus checking.** A password can score well on entropy and
    still appear in a public breach list.

---

## 9. Conclusion and Future Work

### 9.1 Conclusion

_[expand — 3 or 4 paragraphs in your own voice. Cover: what was built, that the
security claims were validated adversarially rather than merely asserted, the
measured cost factor, and the central conclusion that cryptographic strength is
bounded by the weakest link, which here is human password choice.]_

### 9.2 Future work

| Enhancement | Rationale |
|---|---|
| Full EFF 7,776-word list | Raises six-word passphrases from 36 to ~78 bits |
| zxcvbn-style strength estimation | Replaces an upper bound with a realistic estimate |
| Have I Been Pwned k-anonymity lookup | Detects breached passwords without transmitting them |
| Argon2 parameter auto-calibration | Targets a fixed wall-clock cost across varied hardware |
| Plaintext padding | Removes the entry-count metadata leak |
| TOTP secret storage | Consolidates the second authentication factor |
| Encrypted backup with versioning | Addresses the single-file failure mode |
| Optional YubiKey/TPM-held key component | Removes sole reliance on a memorised secret |

---

## 10. References

> **Replace any of these you have not actually read.** Verify every DOI and URL
> before submission, and confirm the APA 7 formatting your lecturer expects.

Biryukov, A., Dinu, D., & Khovratovich, D. (2016). Argon2: New generation of
memory-hard functions for password hashing and other applications. *2016 IEEE
European Symposium on Security and Privacy (EuroS&P)*, 292–302.
https://doi.org/10.1109/EuroSP.2016.31

Biryukov, A., Dinu, D., Khovratovich, D., & Josefsson, S. (2021). *Argon2
memory-hard function for password hashing and proof-of-work applications* (RFC
9106). Internet Engineering Task Force. https://doi.org/10.17487/RFC9106

Dworkin, M. (2007). *Recommendation for block cipher modes of operation:
Galois/Counter Mode (GCM) and GMAC* (NIST Special Publication 800-38D).
National Institute of Standards and Technology.
https://doi.org/10.6028/NIST.SP.800-38D

Ferguson, N., Schneier, B., & Kohno, T. (2010). *Cryptography engineering:
Design principles and practical applications*. Wiley.

Joux, A. (2006). *Authentication failures in NIST version of GCM*. National
Institute of Standards and Technology.

Kaliski, B. (2000). *PKCS #5: Password-Based Cryptography Specification version
2.0* (RFC 2898). Internet Engineering Task Force.
https://doi.org/10.17487/RFC2898

Katz, J., & Lindell, Y. (2020). *Introduction to modern cryptography* (3rd ed.).
CRC Press.

National Institute of Standards and Technology. (2023). *Digital identity
guidelines: Authentication and lifecycle management* (NIST SP 800-63B).
https://doi.org/10.6028/NIST.SP.800-63b

Open Worldwide Application Security Project. (2023). *Password storage cheat
sheet*. https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html

Percival, C., & Josefsson, S. (2016). *The scrypt password-based key derivation
function* (RFC 7914). Internet Engineering Task Force.
https://doi.org/10.17487/RFC7914

Provos, N., & Mazières, D. (1999). A future-adaptable password scheme.
*Proceedings of the 1999 USENIX Annual Technical Conference*, 81–91.

Python Cryptographic Authority. (2026). *cryptography* (Version 46.0.6)
[Computer software]. https://cryptography.io

Rogaway, P. (2002). Authenticated-encryption with associated-data. *Proceedings
of the 9th ACM Conference on Computer and Communications Security*, 98–107.
https://doi.org/10.1145/586110.586125

_[Add: a source on the 2022 LastPass breach if you discuss it; the Bitwarden or
KeePass security whitepaper for Section 3.6; and a zxcvbn reference (Wheeler,
2016) if you discuss strength estimation.]_

---

## 11. Appendices

- **Appendix A** — Full source code listing (`secure_password_manager/`)
- **Appendix B** — Complete test output (`docs/test_results.txt`)
- **Appendix C** — Benchmark output (`docs/benchmark_results.txt`)
- **Appendix D** — Design diagrams (`docs/diagrams/`, five figures)
- **Appendix E** — GUI screenshots (`docs/screenshots/`, seven figures)
- **Appendix F** — Vault file format specification (README §"Vault file format")
