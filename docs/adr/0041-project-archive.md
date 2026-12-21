# ADR-0041: Encrypted project archives

Status: **Accepted** (20 December 2026).

## Context

D20 and WP-7.1 call for a project to be exported as one file and imported again, at
start-up ("Import project archive") and from the Projects screen. A project database holds
captured traffic, which can carry credentials, cookies and client data, so the master plan
(D5, SEC-4) asks for archives encrypted by default, a round trip that keeps all data, and a
wrong passphrase or damaged file that fails closed. The plan named `age` and tar plus
zstd; the workspace already has Argon2id and XChaCha20-Poly1305 in `aegis-ca`, used and
tested for the CA key file.

## Decision

1. **One encrypted file, `.aegis-project`.** An archive is a consistent copy of the
   project database (SQLite `VACUUM INTO`, taken while the project stays open) plus a small
   manifest, sealed under a key derived from a passphrase. Nothing else is in it: keyring
   secrets (the callback server secret, model API keys) and the CA stay on the machine that
   made them, and the importer says so.
2. **Format, version 1.** A 56-byte header: magic `AEGISAR1`, format version, the Argon2id
   cost (memory, passes, lanes; 64 MiB, 3, 1 by default, refused above 2 GiB, 64, 16), a
   16-byte salt and a 19-byte nonce prefix. Then the sealed stream: frames of a 4-byte
   length and XChaCha20-Poly1305 ciphertext, each with nonce `prefix ‖ counter ‖ last`
   (the STREAM construction) and the whole header as associated data. Frame 0 is the
   manifest (JSON, at most 64 KiB); the database follows in 1 MiB frames, the last frame
   marked. Reordering, dropping, truncating or appending frames fails authentication.
   No compression: it adds a dependency and a decompression-bomb surface for a file that
   is written rarely.
3. **Passphrase.** At least 12 characters, chosen by the operator each time; it is never
   stored. A wrong passphrase and a damaged first frame read the same ("wrong passphrase or
   not an Aegis archive"); later damage reads as damage. Nothing is created until the whole
   archive has been read and checked.
4. **Import is a new project, checked before it is trusted.** The decrypted database must
   pass `integrity_check`, carry a schema version this build knows, and have a schema
   (`sqlite_schema`: every table, index, trigger and view, with its SQL) identical to the
   one this build's migrations produce at that version, so an archive cannot bring its own
   triggers or views. It then gets a new project id, a name that does not clash, and is
   migrated to the current schema. The archive's own id is never reused.
5. **File choice stays in the shell.** The page asks to export or import; the desktop
   host shows the save or open dialog, so the page never names a path. Archives are
   written readable by their owner only.

6. **What changes traffic arrives turned off** (0.12.0, review A-1). An archive could
   otherwise put rules into force that the operator never saw: an upstream proxy that
   carries their traffic to someone else's machine, match-and-replace rules that change
   what is sent, session rules, or a Collaborator server that receives callbacks. On
   import, match-and-replace rules, upstream rules (schema 19), session-handling rules
   and the Collaborator setting are turned off, Repeater's redirect following goes back to
   following by hand only (schema 20), and no upstream proxy claims a password,
   since no archive carries a keyring secret. Scope arrives as it was saved. Before the
   project opens, the import lists the scope rules, the match-and-replace rules, each
   upstream proxy with the host and port it would send traffic to, the session rules and
   the Collaborator server, and says where each turned-off item is turned on.

## Consequences

- The plan's `age` and tar plus zstd are replaced by the existing primitives; no new
  dependency. An `age`-compatible export can be added later as another format version.
- Scheduled backups (WP-7.1, M3) can reuse the same writer.
- A project that is very large takes as long to export as `VACUUM INTO` takes to copy it;
  the operator sees progress as a busy state, not a percentage, for now.
