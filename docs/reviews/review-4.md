# SKULL Locker (open-source file locker) - independent review by Claude Opus (claude-opus-5-5)

> 15 Nov 2026 · code fingerprint 411c8f7a03c96e01 · read-only review (no tools). Each fix is decided by the test suite.

## Verdict
**READY AFTER FIXES.** The cryptography and the lock/unlock order are sound. Two problems should be fixed before a public release. `clean_stale()` follows symlinks, so a planted link can overwrite one of the user's files with zeros. The installed launcher puts a whole folder ahead of the standard library on `sys.path`, which undoes the protection that `-P` gives the right-click command.

## Findings

| # | Severity | Where | Problem | Fix |
|---|---|---|---|---|
| 1 | **high** | `locker.py:clean_stale` | `glob()` also returns symlinks. `t.stat()` and `open(t, "r+b")` follow them, so the code overwrites the **target** with up to 64 MiB of zeros and then removes the link. Example: a tar or zip archive (Linux/macOS, or any extractor that keeps links) contains `.unlocking-x.tmp -> ../../Documents/thesis.docx`. The next time SKULL locks or unlocks any file in that folder, the start of `thesis.docx` becomes zeros. Hard links are dangerous in the same way. | Use `os.lstat`. Skip anything that is not a regular file (`stat.S_ISREG`) or has `st_nlink != 1`. Open with `O_NOFOLLOW` where it exists, and on Windows refuse reparse points (`st_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT`). Also check that the file belongs to the current user. |
| 2 | **high/medium** | `__main__.py:write_launcher` | `sys.path.insert(0, home)` puts the package's parent folder **before the standard library**. If someone runs it from an unpacked folder such as `Downloads\skull_locker\`, `home` is `Downloads`, and a planted `json.py`, `hashlib.py` or `nacl/` there runs every time the user right-clicks. If the package sits in site-packages, any installed backport named like a stdlib module (`enum`, `typing`, …) shadows the real one. `test_1` only plants files next to the *clicked file*, not in `home`. | Use `sys.path.append(home)`, or load the package from its exact path with `importlib.util.spec_from_file_location`. After import, check that `skull_locker.__file__` is under `home`. Refuse `install-menu` when `home` is a Downloads or temp folder. |
| 3 | medium | `locker.py:clean_stale` | The "overwrite pass" has no `flush`/`fsync` before `unlink()`, so the zeros may never reach the disk. The OS can simply discard dirty pages of a deleted file. It also covers only the first 64 MiB, and it allocates a 64 MiB buffer to do it. | Move the chunked wipe from `lock()` into a shared `_wipe(path)` helper with `fsync`, and use it here. |
| 4 | medium | `locker.py:unlock` (failure path) | When unlock fails mid-stream, the `.unlocking-*.tmp` file already holds plaintext from the chunks that passed authentication. `tmp.unlink()` removes it without overwriting it. The docstring and design doc both say "nothing is written out", which is not literally true. | Wipe the temp file with `_wipe` before unlinking it on failure, and correct the wording. Optionally, verify the whole file first with `out=None` before writing anything (this reads the file twice). |
| 5 | medium | `__main__.py:_gui` / `main` (recovery key) | The confirmation checks only 1 of 8 groups (32 of 256 bits). A typo in the other 56 characters goes unnoticed until the day the key is needed, and then it does not work. The design doc already lists this as open (§6.5). | Add a checksum group (for example a truncated BLAKE2b of the key), validated in `_recovery_bytes`. The `.skull` format does not need to change. Alternatively, require the whole key to be typed back. |
| 6 | medium | `locker.py:lock` / `_identity` | The check before the original is wiped compares only `(size, mtime_ns)`. It has no `st_ino`/`st_dev` and does not re-hash the file. On FAT/exFAT, mtime has 2-second resolution. The wipe also opens the file again by path, so a file replaced in the meantime can slip through. (Open item §6.4.) | Keep one handle open from read to wipe, and compare `st_ino`/`st_dev` (on Windows, the file ID). Re-hash just before the wipe, or at least for files under N MB. |
| 7 | medium | `locker.py:RISKY_EXT` | `.py`, `.pyw`, `.pyz` and `.pyc` are missing, yet every SKULL user has Python installed, so these files run on double-click. Also missing: `.mht`, `.mhtml`, `.xhtml`, `.cab`, `.diagcab`, `.jnlp`, `.rdp`, `.psd1`, `.ps1xml`, `.ade`, `.adp`, `.mde`, `.vsto`, `.xbap`, `.shs`, `.gadget`. | Add these to the list. Consider warning on every extension that is not in a known-safe list, rather than relying on a deny-list. |
| 8 | low | `locker.py:_wrap` / `_key_from` | The key-wrap associated data is the constant `b"skull-key"`. It is not tied to `by`, the salt or the KDF parameters. The header still gets authenticated, but only later, at the first chunk. A one-bit change in `salt` is reported as `WrongSecret`, which invites the user to keep retrying passwords. | Use AD = `MAGIC + by + salt + ops + mem`, and bump the format version, or leave this for v2. |
| 9 | low | `locker.py:_unwrap` + `WrongSecret`/`Damaged` | Poly1305 AEAD is not key-committing, and the two error classes tell the user which stage failed. This makes a partitioning-oracle attack possible in principle: an attacker builds a `.skull` whose wrap opens under many candidate passwords and learns from the victim which error appeared. It is exotic, but possible. | Add a key commitment (store BLAKE2b(kek, "commit") and compare it in constant time before unwrapping), or document this as a v2 item. |
| 10 | low | `locker.py:lock` (header) | Visible without the password: the exact plaintext size, the length of the original name (`name.ct`), the KDF settings, and whether a recovery key exists. (Partly listed in §6.6.) | Pad the encrypted name to a fixed 256 bytes. Document that the size is visible. |
| 11 | low | `locker.py:unlock` | The restored file gets mode `0600` from `mkstemp` and the current timestamps. The original's permissions are lost. `remove_locked=True` is the default in the API, CLI and GUI, so the encrypted copy disappears on every unlock. | Document this, or restore the mode and mtime (both are already in the "Not yet" list). Make keeping the `.skull` the default, or ask the user. |
| 12 | low | `locker.py:unlock.last_warning` | The warning is passed back through a function attribute, which is global state shared between threads and callers. | Return `(path, warning)`, or a small result object. |
| 13 | low | `__main__.py:main` (CLI) | The recovery key is printed to the terminal, where it stays in scrollback and in any logging. Non-`LockError` exceptions print full tracebacks that include paths. Neither is serious on the user's own machine. | Tell the user to clear the screen after writing the key down. Catch `Exception` in `__main__` and print only the error type, as the GUI does. |
| 14 | low | `locker.py:_fsync_dir` (Windows) | The claim "NTFS journals the rename" is unverified. Nothing proves the rename is durable on Windows before the original is wiped. | Cover it with the crash-injection tests (§6.2), or call `FlushFileBuffers` on a handle to the folder. |
| 15 | low | Password in memory (`_gui`, `main`, `lock` lambdas) | Copies of the password exist as `str`, as `bytes` from `.encode()`, and inside closures. `del pw` does not wipe anything. This is documented honestly. | Accept and document it. Keep fewer copies (encode once, avoid the closures over `password`). |

Checked with no defect found:
- **Key derivation:** Argon2id at 64 MiB / 3 passes, NFC normalisation applied the same way in `password_problem` and `_kdf`, and bounded settings in both directions.
- **Nonces:** random 24-byte nonces under independent keys, and separate subkeys for stream and name.
- **Authentication:** every byte is covered. The magic and header are the first chunk's AD, and the secretstream header feeds into the key state.
- **Stream integrity:** cutting the file (including at a chunk boundary), reordering, duplicating chunks, and adding data after FINAL are all rejected.
- **Verify-before-delete:** the original is wiped only after the key is derived again from the header on disk, each key path is checked, the content hash matches, the file is renamed and the folder is synced.
- **Header parsing:** limited to 1 MiB, with a strict shape check before anything in it is used.
- **Error log:** it contains no file names.

## Missing tests
1. `clean_stale` with a symlink and a hard link named `.unlocking-x.tmp` that point at a user file: the target must be untouched (finding 1).
2. `clean_stale` on a stale temp file larger than 64 MiB: the whole file is wiped and `fsync` is called (monkeypatch `os.fsync`).
3. A planted `json.py` or `skull_locker/` in the launcher's `home` folder never runs, and the launcher file contains exactly the expected code.
4. A known-answer test of `_subkeys` against libsodium's real `crypto_kdf_derive_from_key`, via ctypes on libsodium (open item §6.1).
5. Crash injection: kill a child process after each step of `lock()` and `unlock()` (write, fsync, verify, replace, wipe, unlink). Then assert that the original or a valid `.skull` always exists and no plaintext temp file survives `clean_stale`.
6. A multi-GB file, asserting that peak memory stays bounded.
7. Property-based header fuzzing (Hypothesis), including bad fields inside entries: `nonce` given as an int or of the wrong length, `name` without `ct`, salt that is not hex. Each must raise `LockError`, never another exception type.
8. The original replaced by a different file with the same size and mtime between the read and the wipe: the original must not be wiped (finding 6).
9. The GUI unlock path: a recovery key typed into the password box, both correct (retried as a recovery key) and a 64-character non-hex password. Also CLI `unlock` with a recovery key.
10. Windows-only CI tests on real NTFS: reserved names (`CON.txt`, `nul .txt`, `COM¹`), trailing dots and spaces, `:stream` names, `Zone.Identifier` copied by `_copy_zone`, and `install-menu` / `remove-menu` against the real registry.
11. `.py`, `.pyw` and the other added extensions are flagged as risky (finding 7).
12. The stored sample `.skull` uses the production settings (`ops=3`, `mem=64 MiB`), and a fresh import has `ALLOW_WEAK_KDF is False`.
13. Two concurrent `lock()` calls on the same file: exactly one valid `.skull` remains, and the messages are true.
14. Unlock with `out_dir` on another filesystem, and with an `out_dir` that does not exist: clean error, no files left behind.
15. A failed unlock: the temp file's bytes are wiped before it is unlinked (finding 4).
16. Mode and mtime of the restored file: decide the expected behaviour and assert it (finding 11).

## What is done well
- Only libsodium primitives are used (Argon2id, secretstream, XChaCha20-Poly1305), with a random per-file key wrapped separately by the password and by the recovery key.
- The whole header is authenticated as first-chunk AD, and the FINAL tag plus the "data after the end" check stop truncation and appended data.
- Lock checks its own output properly before touching the original: the key is derived again from the header on disk, both key paths are verified, and the content hash is compared.
- Atomic `O_EXCL` name claiming on unlock, private `mkstemp` temp files, `fsync` of both the file and the folder before the other copy is deleted.
- Strict header checks with sensible limits, so a crafted file cannot exhaust memory or hang the machine; the tests cover this well.
- Careful cleaning of restored names: control and Bidi characters removed, device names handled, length cut in bytes, checks done on the final name.
- The right-click entry is per-user, puts no code on the command line, and uses `-P -E`.
- Clear error types (`WrongSecret` / `Damaged`), an error log with no file names, and an honest threat model (backups, SSDs, Python memory).
- Each fix is tied to a review finding and has its own regression test.
