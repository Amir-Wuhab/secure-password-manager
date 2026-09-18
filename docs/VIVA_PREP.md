# Demonstration and Q&A preparation

The rubric gives 10% for presenting the project and answering questions
accurately, and the Implementation criterion explicitly requires that the code
be "demonstrably understood by the student." These are the questions an
examiner is most likely to ask, with the answers grounded in this codebase.

Work through `crypto_core.py` line by line before the demo. That file is where
the probing will happen.

---

## Suggested demo sequence (8–10 minutes)

1. **Show the vault file first, before anything else.** `cat vault.spm` — it is
   opaque base64. This frames everything that follows.
2. Create a vault in the GUI. Point out the live entropy meter and the warning
   below 60 bits. Mention the Argon2id delay as you wait for it — the pause is
   a feature, and saying so turns dead air into a talking point.
3. Add an entry with the generator. Show length and character-class controls.
4. Add a second entry with a deliberately reused weak password.
5. Run Audit. It flags both the weakness and the reuse.
6. Lock, then attempt an unlock with a wrong password. Show the error and the
   backoff.
7. **The centrepiece:** tamper with the vault file live. Open it, change
   `memory_cost` from 65536 to 8192, save, and try to unlock with the *correct*
   password. It fails. Explain that this is the AAD binding, not luck.
8. Run `pytest tests/ -v` and let the 106 passes scroll past.

If time is short, cut steps 3–5. Do not cut step 7 — it is the strongest single
demonstration of cryptographic understanding in the project.

---

## Questions you should expect

### On key derivation

**Why not just hash the master password with SHA-256?**
SHA-256 is fast by design — that is what makes it useful as a hash and useless
as a KDF. Hashing produces 256 bits of output but preserves the password's
original entropy, so the attacker's search space is unchanged while each guess
costs microseconds. My benchmark measured Argon2id at 152.9 ms against
0.0007 ms for SHA-256: roughly 217,000× more expensive per guess. That
multiplier is the whole point.

**Why Argon2id rather than Argon2i or Argon2d?**
Argon2d uses data-dependent memory access, which maximises GPU resistance but
leaks information through the access pattern to a side-channel observer.
Argon2i uses data-independent access, which is side-channel resistant but
weaker against time–memory trade-off attacks. Argon2id runs the first half-pass
in Argon2i mode and the remainder in Argon2d mode. A password manager faces
both threats — an attacker with the file, and potentially a co-resident process
— so the hybrid is right. RFC 9106 also recommends it as the default.

**Why those specific parameters?**
t=3, m=64 MiB, p=4, following RFC 9106's second recommended option. I tuned for
a few hundred milliseconds: slow enough that offline guessing is expensive, fast
enough that the interface stays usable. It is a deliberate usability–security
trade-off, and I can move it either way by editing three constants.

**What does "memory-hard" actually buy you?**
PBKDF2 is compute-bound but uses negligible RAM, so an attacker can run
thousands of instances in parallel on a GPU at near-zero marginal cost. Argon2id
requires 64 MiB per instance. Memory is expensive to parallelise in a way that
arithmetic is not, so the attacker's throughput is capped by RAM rather than by
core count. In my benchmark PBKDF2 was only 1.5× faster in wall-clock terms —
the real difference is not latency, it is parallelisability.

**Why is the salt stored in plaintext?**
Kerckhoffs's principle: security must rest on the secret key, not on the
secrecy of the design or its parameters. The salt's job is not secrecy — it is
uniqueness. It ensures two vaults with the same master password derive
different keys, which defeats precomputed rainbow tables. It has to be readable
before decryption because it is needed *to* decrypt.

**Why normalise the password to NFKD?**
Because `é` can be encoded as one code point or as `e` plus a combining accent.
Those are different byte strings, so they derive different keys. Without
normalisation a user who typed their password on a different keyboard layout
would be permanently locked out of their own vault. `test_unicode_normalisation`
covers it.

---

### On encryption

**Why GCM rather than CBC?**
CBC provides confidentiality only. An attacker who can modify ciphertext
undetected can make targeted plaintext changes, and CBC specifically has a
history of padding-oracle attacks. GCM is an AEAD mode: it gives
confidentiality and integrity in one construction, and it verifies the
authentication tag *before* releasing any plaintext. Composing encryption and
MAC by hand is error-prone — order matters, and getting it wrong broke early
TLS.

**What happens if a nonce is reused?**
Two things, and the second is worse. First, the keystream repeats, so
C₁ ⊕ C₂ = P₁ ⊕ P₂ — the XOR of the plaintexts leaks. Second, reuse permits
recovery of the GHASH authentication subkey H, after which the attacker can
forge arbitrary authenticated messages under that key. The integrity guarantee
collapses entirely.

**How does your design prevent it?**
Structurally rather than by discipline. The nonce is generated *inside*
`encrypt`, never passed in by a caller, so no caller can get it wrong. The whole
vault is re-encrypted on every save with a fresh 96-bit nonce; there is no
partial in-place update. Two tests enforce it empirically:
`test_nonce_never_repeats` checks 500 encryptions give 500 distinct nonces, and
`test_repeated_saves_use_fresh_nonces` checks it across real saves.

**Why 12 bytes?**
96 bits is GCM's native nonce size. Other lengths get hashed through GHASH
first, which costs performance and complicates the birthday-bound analysis.

**What is AAD and why do you use it?** *(The most important question here.)*
Additional Authenticated Data is input that is authenticated but not encrypted.
I pass the vault header — format, version, cipher name and KDF parameters — as
AAD. Those must be cleartext because they are needed to derive the key before
anything can be decrypted. But if they were merely cleartext and
*unauthenticated*, an attacker could rewrite `memory_cost` from 65536 down to 8
and `time_cost` to 1. The user's next unlock would silently derive a key using
those cheap parameters, and offline guessing would become five orders of
magnitude cheaper. Binding the header as AAD means any such edit invalidates the
tag and the vault refuses to open. I can demonstrate it live.

**Why does your AAD serialisation use `sort_keys=True`?**
Because it has to be byte-identical on write and on read. If the same logical
header ever serialised to different bytes — different key ordering, different
separators — the tag would not verify and every vault would fail to open. It is
a correctness requirement, not a style choice.

---

### On the implementation

**Why didn't you implement AES yourself?**
Because hand-rolled cryptographic primitives are a well-documented source of
real vulnerabilities, particularly timing side channels. The `cryptography`
library binds to OpenSSL, which uses AES-NI hardware instructions and is
constant-time. Understanding an algorithm and shipping your own implementation
of it are different tasks. I can explain how AES-GCM works; I would not deploy
my own version of it, and neither would anyone competent.

**Why `secrets` rather than `random`?**
`random` is a Mersenne Twister. Observing 624 consecutive 32-bit outputs lets an
attacker reconstruct the internal state and predict all future output. It is
fine for simulations and catastrophic for keys, salts, nonces or passwords.
`secrets` and `os.urandom` draw from the OS CSPRNG.

**Why Fisher–Yates rather than sorting randomly or using modulo?**
Modulo reduction over a non-power-of-two alphabet introduces bias toward
lower-indexed characters. `secrets.randbelow` handles that correctly. The
shuffle itself is needed because I guarantee one character per selected class —
without shuffling, the first four characters would always be lowercase,
uppercase, digit, symbol in that fixed order, which is predictable structure.

**Walk me through what happens when I click Unlock.**
The header is parsed and the format and version validated. The salt and KDF
parameters are read from it. Argon2id derives a candidate key from the entered
password and that salt. The header is re-serialised deterministically as AAD.
AES-GCM decryption is attempted; it verifies the tag over both the ciphertext
and the AAD before releasing anything. On success the JSON payload is parsed
into Entry objects held in memory only, and the auto-lock timer starts. On
failure it raises `AuthenticationError` — and note it raises the *same* error
whether the password was wrong or the file was tampered with. Distinguishing
them would leak information.

**Why is the save atomic?**
Content goes to a temp file in the same directory, is flushed and fsynced, then
moved into place with `os.replace`, which is atomic on POSIX and Windows. Same
directory matters — a cross-filesystem rename is not atomic. A crash mid-write
therefore leaves either the old vault or the new one. A truncated encrypted
vault would be unrecoverable, so this is not a nicety.

**Why does `search` not match on the password field?**
Because searching by password value is not a legitimate use and would let
someone confirm a guess without ever decrypting anything. There is a test for
it: `test_search_does_not_match_passwords`.

---

### On limitations — expect these, and do not get defensive

**What is the weakest part of your system?**
The master password, and no amount of cryptography fixes it. Argon2id makes
each guess 217,000× more expensive, but against a dictionary word that is still
a search of a few million candidates — about a week at my measured rate, and far
less on better hardware. The 2022 LastPass breach is the case study: once vault
files were exfiltrated, users with weak master passwords had nothing left.

**Can you guarantee the key is erased from memory?**
No, and I say so in the report. `secure_wipe` overwrites the `bytearray` — which
is why I use a mutable `bytearray` rather than `bytes` — but CPython may have
copied the material during string handling, and the OS may have paged it to
swap. It narrows the window; it does not close it. A real guarantee needs
explicit memory control or OS-level `mlock`.

**Did testing find any actual bugs?** *(Answer this one well — it shows
judgement rather than polish.)*
Yes, a real one. My strength estimator computed entropy from character classes,
which scored a six-word passphrase at ~258 bits. The true figure is
6 × log₂(64) = 36 bits — wrong by about seven times. The estimator assumes each
character is independent, but characters within a word are perfectly correlated;
an attacker searches the word list, not the character space. I added a separate
`passphrase_entropy_bits` function and the interface now reports 36 bits. It
also exposed that my 64-word demonstration list is too small for real use, which
I documented rather than quietly expanding.

The wider point is that a security feature can itself be a vulnerability. A
strength meter that overstates entropy actively encourages weak choices while
appearing to do the opposite.

**What would you do differently with more time?**
Full EFF 7,776-word list; zxcvbn-style estimation instead of an upper bound;
Have I Been Pwned k-anonymity lookup; plaintext padding to remove the
entry-count metadata leak; and Argon2 parameter auto-calibration so the cost
targets a fixed wall-clock time across different hardware rather than fixed
parameters.

---

## Things not to say

- Do not claim the system is "unbreakable" or "military-grade." Both are
  meaningless and an examiner will push on them.
- Do not claim you implemented AES or Argon2. You used a vetted library, which
  is the correct engineering decision — say that instead.
- Do not say the salt or the KDF parameters are secret. They are not, and the
  design does not need them to be.
- If you do not know something, say so and reason about it out loud. That scores
  better than a confident wrong answer.

---

## Before you present

- [ ] Re-run `python3 tools/benchmark.py` on your own machine. The figures in
      the report came from a single-core container where `p=4` was serialised;
      yours will differ and you should quote your own.
- [ ] Re-take the screenshots on your own machine if your lecturer expects them
      to match your demo environment.
- [ ] Confirm `python -m pytest tests/ -v` passes locally: 106 tests.
- [ ] Practise the tamper demonstration (step 7) until it is smooth. Keep a
      backup copy of the vault file so a mistake does not derail the demo.
- [ ] Read `crypto_core.py` end to end. Every non-obvious choice has a comment
      explaining *why*; those comments are your answer script.
