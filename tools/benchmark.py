"""
benchmark.py
============
Performance measurements for the report's evaluation section.

Run with:
    python3 tools/benchmark.py

Measures three things that matter to the security argument:

  1. KDF cost      -- how long one password guess costs an attacker.
  2. AEAD throughput -- whether encryption is ever the bottleneck (it is not).
  3. Vault scaling -- how unlock and save times grow with the entry count.
"""

from __future__ import annotations

import os
import base64
import statistics
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from secure_password_manager import crypto_core as cc  # noqa: E402
from secure_password_manager.crypto_core import (  # noqa: E402
    KdfParams,
    decrypt,
    derive_key,
    encrypt,
    generate_password,
    generate_salt,
)
from secure_password_manager.vault import Entry, Vault  # noqa: E402

MASTER = "benchmark-master-passphrase"


def timed(fn, repeats: int = 5) -> tuple[float, float]:
    """Return (mean_ms, stdev_ms) over `repeats` runs."""
    samples = []
    for _ in range(repeats):
        started = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - started) * 1000)
    return statistics.mean(samples), (
        statistics.stdev(samples) if len(samples) > 1 else 0.0
    )


def section(title: str) -> None:
    print(f"\n{title}")
    print("-" * len(title))


def bench_kdf() -> None:
    section("1. Key derivation cost")
    salt = generate_salt()

    mean, sd = timed(lambda: derive_key(MASTER, salt), repeats=7)
    print(f"  Argon2id (t=3, m=64 MiB, p=4) : {mean:7.1f} ms  (sd {sd:.1f})")
    guesses_per_sec = 1000 / mean
    print(f"    -> about {guesses_per_sec:.1f} guesses/second on this machine,")
    print(f"       roughly {guesses_per_sec * 86400 / 1e6:.2f} million guesses/day")

    params = KdfParams(
        algorithm="pbkdf2-sha256",
        salt=base64.b64encode(salt).decode(),
        iterations=600_000,
    )
    mean_p, sd_p = timed(lambda: derive_key(MASTER, salt, params), repeats=3)
    print(f"  PBKDF2-HMAC-SHA256 (600k iter) : {mean_p:7.1f} ms  (sd {sd_p:.1f})")

    print("\n  Comparison with an unsalted, unstretched hash:")
    import hashlib

    mean_h, _ = timed(lambda: hashlib.sha256(MASTER.encode()).digest(), repeats=1000)
    print(f"  Plain SHA-256 (NOT used here)  : {mean_h:7.4f} ms")
    print(f"    -> Argon2id is about {mean / mean_h:,.0f}x more expensive per guess.")
    print("       That factor is the entire point of using a KDF.")


def bench_aead() -> None:
    section("2. AES-256-GCM throughput")
    key = os.urandom(32)
    for label, size in [("1 KB", 1024), ("100 KB", 100 * 1024), ("1 MB", 1024 * 1024),
                        ("10 MB", 10 * 1024 * 1024)]:
        data = os.urandom(size)
        mean_e, _ = timed(lambda: encrypt(key, data), repeats=5)
        nonce, ct = encrypt(key, data)
        mean_d, _ = timed(lambda: decrypt(key, nonce, ct), repeats=5)
        mb = size / (1024 * 1024)
        rate = mb / (mean_e / 1000) if mean_e > 0 else 0
        print(f"  {label:>7}: encrypt {mean_e:7.2f} ms   decrypt {mean_d:7.2f} ms"
              f"   ({rate:6.0f} MB/s)")
    print("\n  Encryption is never the bottleneck: a realistic vault of a few")
    print("  hundred entries is well under 100 KB, so the KDF dominates entirely.")


def bench_vault_scaling() -> None:
    section("3. Vault scaling")
    print(f"  {'entries':>8}  {'file size':>10}  {'save':>9}  {'unlock':>9}"
          f"  {'search':>9}")
    print(f"  {'-'*8}  {'-'*10}  {'-'*9}  {'-'*9}  {'-'*9}")

    for count in (10, 50, 100, 500, 1000):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bench.spm"
            vault = Vault(path)
            vault.create(MASTER)
            for i in range(count):
                vault.add(Entry(title=f"Site{i:04d}", username=f"user{i}@example.com",
                                password=generate_password(20),
                                url=f"https://site{i}.example.com",
                                notes="x" * 40))
            vault.save()

            mean_s, _ = timed(vault.save, repeats=3)
            size_kb = path.stat().st_size / 1024
            vault.lock()

            reopened = Vault(path)
            mean_u, _ = timed(lambda: reopened.unlock(MASTER), repeats=3)
            mean_q, _ = timed(lambda: reopened.search("site05"), repeats=20)

            print(f"  {count:>8}  {size_kb:>8.1f} KB  {mean_s:>7.1f} ms"
                  f"  {mean_u:>7.1f} ms  {mean_q:>7.3f} ms")

    print("\n  Save and unlock are dominated by the fixed Argon2id cost, not by")
    print("  the number of entries. Search is linear but negligible at this scale.")


def bench_generator() -> None:
    section("4. Password generation")
    mean, sd = timed(lambda: generate_password(20), repeats=1000)
    print(f"  generate_password(20): {mean:.4f} ms  (sd {sd:.4f})")
    print(f"  -> about {1000/mean:,.0f} passwords/second")

    sample = [generate_password(20) for _ in range(10_000)]
    print(f"  10,000 generated, {len(set(sample)):,} unique "
          f"({'no collisions' if len(set(sample)) == 10_000 else 'COLLISION FOUND'})")

    entropies = [cc.password_entropy_bits(p) for p in sample[:1000]]
    print(f"  entropy estimate: {statistics.mean(entropies):.1f} bits "
          f"(min {min(entropies):.1f}, max {max(entropies):.1f})")


def main() -> int:
    print("=" * 66)
    print("Secure Password Manager -- performance benchmark")
    print("=" * 66)
    print(f"  Python {sys.version.split()[0]} on {sys.platform}")
    print(f"  CPU count: {os.cpu_count()}")

    bench_kdf()
    bench_aead()
    bench_vault_scaling()
    bench_generator()

    print("\n" + "=" * 66)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
