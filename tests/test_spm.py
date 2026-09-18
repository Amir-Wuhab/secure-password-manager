"""
test_spm.py
===========
Test suite for the Secure Password Manager.

Run with:
    python -m pytest tests/ -v

The tests are grouped to mirror the report's evaluation section:

  TestKeyDerivation      -- KDF correctness and properties
  TestAuthenticatedEnc   -- AES-GCM confidentiality and integrity
  TestPasswordGenerator  -- randomness and constraint satisfaction
  TestVaultLifecycle     -- create / unlock / save / lock
  TestEntryOperations    -- CRUD and search
  TestAttackScenarios    -- the security claims, tested adversarially
  TestEdgeCases          -- boundary and error conditions
"""

from __future__ import annotations

import base64
import json
import os
import string
import time
from pathlib import Path

import pytest

from secure_password_manager import crypto_core as cc
from secure_password_manager.crypto_core import (
    AuthenticationError,
    decrypt,
    derive_key,
    encrypt,
    generate_passphrase,
    generate_password,
    generate_salt,
    password_entropy_bits,
)
from secure_password_manager.vault import (
    DuplicateEntryError,
    Entry,
    EntryNotFoundError,
    Vault,
    VaultError,
    VaultLockedError,
)

MASTER = "correct-horse-battery-staple"


@pytest.fixture
def vault_path(tmp_path: Path) -> Path:
    return tmp_path / "test.spm"


@pytest.fixture
def open_vault(vault_path: Path) -> Vault:
    """A created, unlocked vault holding three entries."""
    vault = Vault(vault_path)
    vault.create(MASTER)
    vault.add(Entry(title="GitHub", username="alice", password="Tr0ub4dor&3xyz!QQ",
                    url="https://github.com", tags=["dev"]))
    vault.add(Entry(title="Bank", username="alice@example.com", password="hunter2"))
    vault.add(Entry(title="Email", username="alice@example.com",
                    password="9Xk!mQ2#vL8@pR4$wZ7", tags=["personal"]))
    vault.save()
    return vault


# ---------------------------------------------------------------------------

class TestKeyDerivation:

    def test_key_is_256_bits(self):
        key = derive_key(MASTER, generate_salt())
        assert len(key) == 32

    def test_deterministic_for_same_input(self):
        salt = generate_salt()
        assert derive_key(MASTER, salt) == derive_key(MASTER, salt)

    def test_different_salt_gives_different_key(self):
        """This is what defeats precomputed rainbow tables."""
        assert derive_key(MASTER, generate_salt()) != derive_key(MASTER, generate_salt())

    def test_different_password_gives_different_key(self):
        salt = generate_salt()
        assert derive_key(MASTER, salt) != derive_key(MASTER + "x", salt)

    def test_single_character_change_changes_whole_key(self):
        """Avalanche: roughly half the bits should flip."""
        salt = generate_salt()
        a = derive_key("password1", salt)
        b = derive_key("password2", salt)
        differing_bits = sum(bin(x ^ y).count("1") for x, y in zip(a, b))
        assert 80 < differing_bits < 176  # expected ~128 of 256

    def test_unicode_normalisation(self):
        """The same password typed two ways must produce the same key."""
        salt = generate_salt()
        precomposed = "caf\u00e9-password"          # e-acute as one code point
        decomposed = "cafe\u0301-password"          # e + combining accent
        assert derive_key(precomposed, salt) == derive_key(decomposed, salt)

    def test_empty_password_rejected(self):
        with pytest.raises(ValueError):
            derive_key("", generate_salt())

    def test_short_salt_rejected(self):
        with pytest.raises(ValueError):
            derive_key(MASTER, b"tiny")

    def test_kdf_is_deliberately_slow(self):
        """
        The cost parameters must actually cost something. If this drops to
        near zero, offline guessing becomes cheap and the design is broken.
        """
        salt = generate_salt()
        started = time.perf_counter()
        derive_key(MASTER, salt)
        assert time.perf_counter() - started > 0.05

    def test_pbkdf2_fallback_works(self):
        params = cc.KdfParams(
            algorithm="pbkdf2-sha256",
            salt=base64.b64encode(b"0123456789abcdef").decode(),
            iterations=10_000,
        )
        key = derive_key(MASTER, b"0123456789abcdef", params)
        assert len(key) == 32

    def test_unknown_algorithm_rejected(self):
        params = cc.KdfParams(algorithm="rot13", salt="AAAAAAAAAAAAAAAAAAAAAA==")
        with pytest.raises(cc.CryptoError):
            derive_key(MASTER, generate_salt(), params)


class TestAuthenticatedEncryption:

    def test_roundtrip(self):
        key = os.urandom(32)
        message = b"attack at dawn"
        nonce, ct = encrypt(key, message)
        assert decrypt(key, nonce, ct) == message

    def test_ciphertext_hides_plaintext(self):
        key = os.urandom(32)
        _, ct = encrypt(key, b"SECRET_MARKER_STRING")
        assert b"SECRET_MARKER_STRING" not in ct

    def test_nonce_never_repeats(self):
        """
        Nonce reuse in GCM is catastrophic: it leaks the XOR of plaintexts and
        allows forgery. 500 encryptions must give 500 distinct nonces.
        """
        key = os.urandom(32)
        nonces = {encrypt(key, b"same plaintext")[0] for _ in range(500)}
        assert len(nonces) == 500

    def test_same_plaintext_gives_different_ciphertext(self):
        """Semantic security: an observer cannot tell two saves were identical."""
        key = os.urandom(32)
        _, ct1 = encrypt(key, b"identical")
        _, ct2 = encrypt(key, b"identical")
        assert ct1 != ct2

    def test_wrong_key_rejected(self):
        nonce, ct = encrypt(os.urandom(32), b"data")
        with pytest.raises(AuthenticationError):
            decrypt(os.urandom(32), nonce, ct)

    def test_modified_ciphertext_rejected(self):
        key = os.urandom(32)
        nonce, ct = encrypt(key, b"important data here")
        tampered = bytearray(ct)
        tampered[0] ^= 0x01
        with pytest.raises(AuthenticationError):
            decrypt(key, nonce, bytes(tampered))

    def test_modified_tag_rejected(self):
        key = os.urandom(32)
        nonce, ct = encrypt(key, b"important data here")
        tampered = bytearray(ct)
        tampered[-1] ^= 0xFF  # the tag is the final 16 bytes
        with pytest.raises(AuthenticationError):
            decrypt(key, nonce, bytes(tampered))

    def test_wrong_nonce_rejected(self):
        key = os.urandom(32)
        _, ct = encrypt(key, b"data")
        with pytest.raises(AuthenticationError):
            decrypt(key, os.urandom(12), ct)

    def test_aad_must_match(self):
        """Changing the AAD invalidates the tag, which is what protects the header."""
        key = os.urandom(32)
        nonce, ct = encrypt(key, b"data", aad=b"version=1")
        assert decrypt(key, nonce, ct, aad=b"version=1") == b"data"
        with pytest.raises(AuthenticationError):
            decrypt(key, nonce, ct, aad=b"version=2")

    def test_wrong_key_size_rejected(self):
        with pytest.raises(ValueError):
            encrypt(os.urandom(16), b"data")

    def test_truncated_ciphertext_rejected(self):
        key = os.urandom(32)
        nonce, ct = encrypt(key, b"data")
        with pytest.raises(AuthenticationError):
            decrypt(key, nonce, ct[:8])

    def test_empty_plaintext_roundtrip(self):
        key = os.urandom(32)
        nonce, ct = encrypt(key, b"")
        assert decrypt(key, nonce, ct) == b""

    def test_large_plaintext_roundtrip(self):
        key = os.urandom(32)
        blob = os.urandom(2 * 1024 * 1024)
        nonce, ct = encrypt(key, blob)
        assert decrypt(key, nonce, ct) == blob

    def test_constant_time_compare(self):
        assert cc.constant_time_equal(b"abc", b"abc")
        assert not cc.constant_time_equal(b"abc", b"abd")


class TestPasswordGenerator:

    def test_requested_length(self):
        for length in (8, 16, 20, 64, 128):
            assert len(generate_password(length)) == length

    def test_includes_every_selected_class(self):
        for _ in range(50):
            pwd = generate_password(16)
            assert any(c in string.ascii_lowercase for c in pwd)
            assert any(c in string.ascii_uppercase for c in pwd)
            assert any(c in string.digits for c in pwd)
            assert any(c in cc.SYMBOLS for c in pwd)

    def test_respects_disabled_classes(self):
        pwd = generate_password(20, use_symbols=False, use_digits=False)
        assert not any(c in cc.SYMBOLS for c in pwd)
        assert not any(c in string.digits for c in pwd)

    def test_avoid_ambiguous(self):
        pwd = generate_password(40, avoid_ambiguous=True)
        assert not any(c in cc.AMBIGUOUS for c in pwd)

    def test_passwords_are_unique(self):
        """1,000 twenty-character passwords should never collide."""
        assert len({generate_password(20) for _ in range(1000)}) == 1000

    def test_character_distribution_is_roughly_uniform(self):
        """
        A crude bias check. With a uniform CSPRNG no single character should
        dominate. This would catch, for example, a modulo-bias bug.
        """
        sample = "".join(generate_password(64) for _ in range(200))
        counts = {c: sample.count(c) for c in set(sample)}
        expected = len(sample) / len(counts)
        assert max(counts.values()) < expected * 2.5

    def test_too_short_rejected(self):
        with pytest.raises(ValueError):
            generate_password(4)

    def test_no_classes_rejected(self):
        with pytest.raises(ValueError):
            generate_password(20, use_lower=False, use_upper=False,
                              use_digits=False, use_symbols=False)

    def test_minimum_length_accommodates_all_classes(self):
        """
        At the minimum length of 8 there is still room for all four character
        classes. The `length < len(pools)` guard in generate_password is
        therefore unreachable in practice; it is retained as defence in depth
        in case the minimum length is ever lowered.
        """
        pwd = generate_password(8)
        assert len(pwd) == 8
        assert any(c in string.ascii_lowercase for c in pwd)
        assert any(c in string.ascii_uppercase for c in pwd)
        assert any(c in string.digits for c in pwd)
        assert any(c in cc.SYMBOLS for c in pwd)

    def test_passphrase_word_count(self):
        assert len(generate_passphrase(words=6).split("-")) == 6

    def test_passphrase_minimum(self):
        with pytest.raises(ValueError):
            generate_passphrase(words=2)

    def test_entropy_increases_with_length(self):
        assert password_entropy_bits("aaaaaaaa") < password_entropy_bits("a" * 20)

    def test_entropy_increases_with_variety(self):
        assert password_entropy_bits("abcdefghij") < password_entropy_bits("aB3!efghij")

    def test_generated_passwords_are_strong(self):
        assert password_entropy_bits(generate_password(20)) > 100

    def test_empty_password_zero_entropy(self):
        assert password_entropy_bits("") == 0.0

    def test_strength_labels(self):
        assert cc.strength_label(20) == "Very weak"
        assert cc.strength_label(120) == "Very strong"


class TestVaultLifecycle:

    def test_create_writes_file(self, vault_path):
        Vault(vault_path).create(MASTER)
        assert vault_path.is_file()

    def test_new_vault_is_empty(self, vault_path):
        vault = Vault(vault_path)
        vault.create(MASTER)
        assert len(vault) == 0

    def test_unlock_with_correct_password(self, open_vault, vault_path):
        open_vault.lock()
        reopened = Vault(vault_path)
        reopened.unlock(MASTER)
        assert len(reopened) == 3

    def test_unlock_with_wrong_password(self, open_vault, vault_path):
        open_vault.lock()
        with pytest.raises(AuthenticationError):
            Vault(vault_path).unlock("wrong-password")

    def test_lock_clears_entries(self, open_vault):
        open_vault.lock()
        assert open_vault.is_locked
        with pytest.raises(VaultLockedError):
            open_vault.all_entries()

    def test_operations_require_unlock(self, open_vault):
        open_vault.lock()
        for call in (
            lambda: open_vault.add(Entry(title="X")),
            lambda: open_vault.get("GitHub"),
            lambda: open_vault.search("a"),
            lambda: open_vault.save(),
            lambda: open_vault.audit(),
        ):
            with pytest.raises(VaultLockedError):
                call()

    def test_create_refuses_to_clobber(self, open_vault, vault_path):
        with pytest.raises(VaultError):
            Vault(vault_path).create(MASTER)

    def test_unlock_missing_file(self, tmp_path):
        with pytest.raises(VaultError):
            Vault(tmp_path / "nope.spm").unlock(MASTER)

    def test_short_master_password_rejected(self, vault_path):
        with pytest.raises(ValueError):
            Vault(vault_path).create("short")

    def test_persistence_across_sessions(self, vault_path):
        first = Vault(vault_path)
        first.create(MASTER)
        first.add(Entry(title="Persisted", password="value123"))
        first.save()
        first.lock()

        second = Vault(vault_path)
        second.unlock(MASTER)
        assert second.get("Persisted").password == "value123"

    def test_change_master_password(self, open_vault, vault_path):
        open_vault.change_master_password(MASTER, "a-brand-new-master-phrase")
        open_vault.lock()

        with pytest.raises(AuthenticationError):
            Vault(vault_path).unlock(MASTER)

        reopened = Vault(vault_path)
        reopened.unlock("a-brand-new-master-phrase")
        assert len(reopened) == 3

    def test_rekey_rotates_salt(self, open_vault, vault_path):
        before = json.loads(vault_path.read_text())["kdf"]["salt"]
        open_vault.change_master_password(MASTER, "another-master-phrase")
        after = json.loads(vault_path.read_text())["kdf"]["salt"]
        assert before != after

    def test_rekey_rejects_wrong_current_password(self, open_vault):
        with pytest.raises(AuthenticationError):
            open_vault.change_master_password("not-the-password", "new-master-phrase")

    def test_context_manager_saves_and_locks(self, vault_path):
        vault = Vault(vault_path)
        vault.create(MASTER)
        with vault:
            vault.add(Entry(title="Auto", password="saved123"))
        assert vault.is_locked

        reopened = Vault(vault_path)
        reopened.unlock(MASTER)
        assert reopened.get("Auto").password == "saved123"

    def test_file_permissions_are_owner_only(self, open_vault, vault_path):
        if os.name == "nt":
            pytest.skip("POSIX permissions do not apply on Windows")
        assert vault_path.stat().st_mode & 0o077 == 0


class TestEntryOperations:

    def test_add_and_retrieve_by_title(self, open_vault):
        assert open_vault.get("GitHub").username == "alice"

    def test_retrieve_by_id(self, open_vault):
        entry = open_vault.get("GitHub")
        assert open_vault.get(entry.entry_id).title == "GitHub"

    def test_title_lookup_is_case_insensitive(self, open_vault):
        assert open_vault.get("github").title == "GitHub"

    def test_missing_entry_raises(self, open_vault):
        with pytest.raises(EntryNotFoundError):
            open_vault.get("Nonexistent")

    def test_duplicate_rejected(self, open_vault):
        with pytest.raises(DuplicateEntryError):
            open_vault.add(Entry(title="GitHub", username="alice"))

    def test_duplicate_allowed_when_requested(self, open_vault):
        open_vault.add(Entry(title="GitHub", username="alice"), allow_duplicate=True)
        assert len(open_vault) == 4

    def test_same_title_different_user_allowed(self, open_vault):
        open_vault.add(Entry(title="GitHub", username="bob"))
        assert len(open_vault) == 4

    def test_ambiguous_title_lookup_raises(self, open_vault):
        open_vault.add(Entry(title="GitHub", username="bob"))
        with pytest.raises(VaultError):
            open_vault.get("GitHub")

    def test_update_field(self, open_vault):
        open_vault.update("Bank", username="new@example.com")
        assert open_vault.get("Bank").username == "new@example.com"

    def test_update_bumps_password_timestamp(self, open_vault):
        entry = open_vault.get("Bank")
        before = entry.password_updated_at
        time.sleep(1.1)
        open_vault.update("Bank", password="a-different-password")
        assert open_vault.get("Bank").password_updated_at != before

    def test_update_non_password_field_keeps_timestamp(self, open_vault):
        before = open_vault.get("Bank").password_updated_at
        open_vault.update("Bank", url="https://bank.example")
        assert open_vault.get("Bank").password_updated_at == before

    def test_update_unknown_field_rejected(self, open_vault):
        with pytest.raises(ValueError):
            open_vault.update("Bank", nonexistent_field="x")

    def test_delete(self, open_vault):
        open_vault.delete("Bank")
        assert len(open_vault) == 2
        with pytest.raises(EntryNotFoundError):
            open_vault.get("Bank")

    def test_search_by_title(self, open_vault):
        assert len(open_vault.search("git")) == 1

    def test_search_by_username(self, open_vault):
        assert len(open_vault.search("alice@example.com")) == 2

    def test_search_by_tag(self, open_vault):
        assert open_vault.search("dev")[0].title == "GitHub"

    def test_search_empty_returns_all(self, open_vault):
        assert len(open_vault.search("")) == 3

    def test_search_does_not_match_passwords(self, open_vault):
        """Searching by password value must not confirm a guess."""
        assert open_vault.search("hunter2") == []

    def test_empty_title_rejected(self, open_vault):
        with pytest.raises(ValueError):
            open_vault.add(Entry(title="   "))

    def test_entry_ids_are_unique(self, open_vault):
        ids = [e.entry_id for e in open_vault]
        assert len(ids) == len(set(ids))

    def test_audit_detects_weak(self, open_vault):
        titles = [w["title"] for w in open_vault.audit()["weak_passwords"]]
        assert "Bank" in titles

    def test_audit_detects_reuse(self, open_vault):
        open_vault.add(Entry(title="Forum", username="alice", password="hunter2"))
        groups = open_vault.audit()["reused_passwords"]
        assert any({"Bank", "Forum"} <= set(g) for g in groups)

    def test_audit_clean_vault(self, vault_path):
        vault = Vault(vault_path)
        vault.create(MASTER)
        vault.add(Entry(title="Strong", password=generate_password(24)))
        report = vault.audit()
        assert report["weak_passwords"] == []
        assert report["reused_passwords"] == []


class TestAttackScenarios:
    """
    Adversarial tests. Each one corresponds to a security claim made in the
    report; if a test here fails, the claim is false.
    """

    def test_vault_file_contains_no_plaintext(self, open_vault, vault_path):
        raw = vault_path.read_text()
        for secret in ("GitHub", "alice", "hunter2", "Tr0ub4dor", "bank"):
            assert secret.lower() not in raw.lower()

    def test_master_password_not_written_to_disk(self, open_vault, vault_path):
        assert MASTER not in vault_path.read_text()

    def test_bitflip_in_ciphertext_detected(self, open_vault, vault_path):
        open_vault.lock()
        doc = json.loads(vault_path.read_text())
        ct = bytearray(base64.b64decode(doc["ciphertext"]))
        ct[len(ct) // 2] ^= 0x01
        doc["ciphertext"] = base64.b64encode(bytes(ct)).decode()
        vault_path.write_text(json.dumps(doc))

        with pytest.raises(AuthenticationError):
            Vault(vault_path).unlock(MASTER)

    def test_kdf_downgrade_detected(self, open_vault, vault_path):
        """
        An attacker who weakens the stored KDF cost would make offline guessing
        cheap. The AAD binding must make the vault refuse to open.
        """
        open_vault.lock()
        doc = json.loads(vault_path.read_text())
        doc["kdf"]["memory_cost"] = 8192   # a valid but much weaker setting
        doc["kdf"]["time_cost"] = 1
        doc["kdf"]["iterations"] = 1000
        vault_path.write_text(json.dumps(doc))

        with pytest.raises(AuthenticationError):
            Vault(vault_path).unlock(MASTER)

    def test_salt_substitution_detected(self, open_vault, vault_path):
        open_vault.lock()
        doc = json.loads(vault_path.read_text())
        doc["kdf"]["salt"] = base64.b64encode(os.urandom(16)).decode()
        vault_path.write_text(json.dumps(doc))

        with pytest.raises(AuthenticationError):
            Vault(vault_path).unlock(MASTER)

    def test_nonce_substitution_detected(self, open_vault, vault_path):
        open_vault.lock()
        doc = json.loads(vault_path.read_text())
        doc["nonce"] = base64.b64encode(os.urandom(12)).decode()
        vault_path.write_text(json.dumps(doc))

        with pytest.raises(AuthenticationError):
            Vault(vault_path).unlock(MASTER)

    def test_truncation_detected(self, open_vault, vault_path):
        open_vault.lock()
        doc = json.loads(vault_path.read_text())
        doc["ciphertext"] = doc["ciphertext"][: len(doc["ciphertext"]) // 2]
        vault_path.write_text(json.dumps(doc))

        with pytest.raises((AuthenticationError, VaultError)):
            Vault(vault_path).unlock(MASTER)

    def test_ciphertext_splicing_detected(self, open_vault, tmp_path):
        """
        Two vaults with different master passwords. Moving the ciphertext of
        one into the header of the other must fail: the keys differ, so the
        tag cannot verify.
        """
        open_vault.lock()
        other_path = tmp_path / "other.spm"
        other = Vault(other_path)
        other.create("a-completely-different-master")
        other.add(Entry(title="Other", password="secret"))
        other.save()
        other.lock()

        victim = json.loads(Path(open_vault.path).read_text())
        attacker = json.loads(other_path.read_text())
        victim["ciphertext"] = attacker["ciphertext"]
        victim["nonce"] = attacker["nonce"]
        Path(open_vault.path).write_text(json.dumps(victim))

        with pytest.raises(AuthenticationError):
            Vault(open_vault.path).unlock(MASTER)

    def test_two_vaults_same_password_differ_on_disk(self, tmp_path):
        """Per-vault salts and nonces mean identical inputs give different files."""
        a, b = tmp_path / "a.spm", tmp_path / "b.spm"
        for path in (a, b):
            vault = Vault(path)
            vault.create(MASTER)
            vault.add(Entry(title="Same", username="same", password="same"))
            vault.save()
            vault.lock()
        assert a.read_text() != b.read_text()
        assert json.loads(a.read_text())["kdf"]["salt"] != \
               json.loads(b.read_text())["kdf"]["salt"]

    def test_repeated_saves_use_fresh_nonces(self, open_vault, vault_path):
        nonces = set()
        for _ in range(10):
            open_vault.save()
            nonces.add(json.loads(vault_path.read_text())["nonce"])
        assert len(nonces) == 10

    def test_auto_lock_fires(self, vault_path):
        vault = Vault(vault_path, auto_lock_seconds=1)
        vault.create(MASTER)
        assert not vault.is_locked
        time.sleep(1.2)
        assert vault.check_auto_lock()
        assert vault.is_locked

    def test_activity_postpones_auto_lock(self, vault_path):
        vault = Vault(vault_path, auto_lock_seconds=2)
        vault.create(MASTER)
        for _ in range(3):
            time.sleep(0.8)
            vault.all_entries()  # each access refreshes the timer
        assert not vault.is_locked

    def test_wrong_password_reveals_nothing(self, open_vault, vault_path):
        """
        A failed unlock must not distinguish 'wrong password' from 'corrupt
        file', and must leave no entries loaded.
        """
        open_vault.lock()
        target = Vault(vault_path)
        with pytest.raises(AuthenticationError):
            target.unlock("incorrect")
        assert target.is_locked


class TestEdgeCases:

    def test_unicode_entry_fields(self, open_vault):
        open_vault.add(Entry(title="\u4e2d\u6587\u7f51\u7ad9",
                             username="\u7528\u6237", password="\u5bc6\u78013!xY",
                             notes="\u0645\u0631\u062d\u0628\u0627"))
        open_vault.save()
        open_vault.lock()
        open_vault.unlock(MASTER)
        assert open_vault.get("\u4e2d\u6587\u7f51\u7ad9").username == "\u7528\u6237"

    def test_very_long_field(self, open_vault):
        long_note = "x" * 100_000
        open_vault.add(Entry(title="Long", notes=long_note))
        open_vault.save()
        open_vault.lock()
        open_vault.unlock(MASTER)
        assert len(open_vault.get("Long").notes) == 100_000

    def test_special_characters_in_password(self, open_vault):
        tricky = "a\"b'c\\d\ne\tf{}[]<>&|;$`"
        open_vault.add(Entry(title="Tricky", password=tricky))
        open_vault.save()
        open_vault.lock()
        open_vault.unlock(MASTER)
        assert open_vault.get("Tricky").password == tricky

    def test_empty_password_allowed(self, open_vault):
        open_vault.add(Entry(title="NoPassword", password=""))
        assert open_vault.get("NoPassword").password == ""

    def test_many_entries(self, vault_path):
        vault = Vault(vault_path)
        vault.create(MASTER)
        for i in range(500):
            vault.add(Entry(title=f"Site{i:03d}", username=f"user{i}",
                            password=generate_password(16)))
        vault.save()
        vault.lock()

        vault.unlock(MASTER)
        assert len(vault) == 500
        assert vault.get("Site250").username == "user250"

    def test_corrupt_json_rejected(self, vault_path):
        vault_path.write_text("{not valid json")
        with pytest.raises(VaultError):
            Vault(vault_path).unlock(MASTER)

    def test_wrong_format_rejected(self, vault_path):
        vault_path.write_text(json.dumps({"format": "SOMETHING-ELSE", "version": 1}))
        with pytest.raises(VaultError):
            Vault(vault_path).unlock(MASTER)

    def test_future_version_rejected(self, open_vault, vault_path):
        open_vault.lock()
        doc = json.loads(vault_path.read_text())
        doc["version"] = 99
        vault_path.write_text(json.dumps(doc))
        with pytest.raises(VaultError):
            Vault(vault_path).unlock(MASTER)

    def test_missing_header_field_rejected(self, open_vault, vault_path):
        open_vault.lock()
        doc = json.loads(vault_path.read_text())
        del doc["nonce"]
        vault_path.write_text(json.dumps(doc))
        with pytest.raises(VaultError):
            Vault(vault_path).unlock(MASTER)

    def test_export_import_roundtrip(self, open_vault, tmp_path, vault_path):
        export_path = tmp_path / "export.json"
        open_vault.export_plaintext(export_path)
        assert export_path.is_file()

        target = Vault(tmp_path / "target.spm")
        target.create("target-master-password")
        assert target.import_plaintext(export_path) == 3
        assert target.get("GitHub").password == open_vault.get("GitHub").password

    def test_export_file_is_owner_only(self, open_vault, tmp_path):
        if os.name == "nt":
            pytest.skip("POSIX permissions do not apply on Windows")
        path = open_vault.export_plaintext(tmp_path / "export.json")
        assert path.stat().st_mode & 0o077 == 0

    def test_import_skips_duplicates(self, open_vault, tmp_path):
        export_path = tmp_path / "export.json"
        open_vault.export_plaintext(export_path)
        assert open_vault.import_plaintext(export_path) == 0  # all already present

    def test_atomic_save_leaves_no_temp_files(self, open_vault, vault_path):
        open_vault.save()
        leftovers = list(vault_path.parent.glob(".spm-*.tmp"))
        assert leftovers == []

    def test_save_creates_parent_directory(self, tmp_path):
        nested = tmp_path / "a" / "b" / "c" / "vault.spm"
        Vault(nested).create(MASTER)
        assert nested.is_file()


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
