# Content-addressed store

Status: additive, AIM-PROP-2026-10 C-4.1/C-4.2; hardened in the AMAX marathon
(I-08).

`Store` is a local directory of canonical images keyed by their Blake3 hash.

```
Store::open(root)
Store::put(image) -> [u8;32]
Store::put_module(&module)
Store::get(&hash) -> Vec<u8>
Store::contains(&hash)
Store::len() / Store::try_len()
```

- `put` proves the canonical form and derives the path from the hash only. A
  second put of identical bytes deduplicates; an object with the same key but
  different bytes is refused, never overwritten.
- Writes go to a scratch file in the store directory, which is opened with
  `O_CREAT|O_EXCL` under a per-store slot counter, then committed by a hard
  link. The link is atomic and fails when the object already exists, on Unix and
  on Windows alike; a race is resolved by comparing bytes, so identical content
  is a no-op and different content is an error. Filesystems without hard links
  fall back to a rename guarded by an existence check for object paths;
  envelope paths fail closed with `infinity/store` there instead: no
  atomic no-replace rename exists in stable std, so a rename could
  replace a raced envelope (CAND-R2-INF-CLI03-R3-F3-R1-L9-R1-F4).
  The scratch file is fsynced before the link, and the store directory
  is fsynced after the link (or after the fallback rename), so the
  directory entry itself survives an OS crash or power loss; a failed
  directory sync fails the `put` with `infinity/store` instead of
  acknowledging an object that may vanish. A deduplicated
  acknowledgement fsyncs the store directory too: the entry it
  acknowledges may be one a failed sync left behind, so a retry after
  a failed directory sync succeeds only with a successful sync
  (R2-INF-STORE-03 round 2). On non-Unix the directory sync is a
  documented no-op. Creating the store directory likewise syncs its
  parent, which is what persists the new directory's own entry, and
  reopening an existing writable root syncs its parent too, so a root
  left behind by a failed creation is persisted before the handle is
  returned (R2-INF-STORE-03 round 2). The parent is the canonical
  root's parent, so a root opened through a `.` or `..` alias syncs
  the directory that actually holds the root's entry
  (R2-INF-STORE-03 round 3).
  Every write re-checks the root after the scratch file is created and before
  any byte is written, and again before the commit: a root swapped in either
  window is refused and the write fails with `infinity/store`
  (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F6). A refused write leaves no
  byte-bearing scratch file behind.
  The window between the last re-check and the link itself stays a documented residual:
  a swap landing exactly there can still publish the object into the swapped
  directory, so the check and the publish are two calls, not one atomic step.
- `get` reads under this handle's ceiling (`Limits::max_total_bytes`, 1 GiB
  by default) *before* allocating, proves the canonical form (not just
  structural validity), and checks the result against the requested key. A
  signature envelope gets the ceiling plus the fixed 4096-byte overhead
  (CAND-R2-INF-CLI03-R3-F4-R1-A4).
- Only regular files are objects. A symbolic link at an object or envelope path
  is refused, and `Store::open` refuses a root that is a symbolic link or not a
  directory. On Windows this includes junctions: the standard library reports
  a junction (a mount-point reparse point) as a symbolic link, so a junction
  root is refused the same way (CAND-R2-INF-CLI03-R3-F3-R1-A4).
- On Windows the group- or world-writable check does not exist:
  `Store::open` accepts a root any local user can write, because a
  Windows directory inherits its parent ACL. The check itself is a
  mode-bit test only (`mode & 0o022`): on Linux it refuses such a root,
  but it cannot see non-POSIX ACLs -- macOS (the directory grant
  `chmod +a "everyone allow list,search,add_file,add_subdirectory,delete_child"`
  leaves `0755`), NFSv4/SMB mounts -- or a writable parent directory
  of the destination, which the root check says nothing about.
  On macOS `Store::open` accepts such a root: on Unix the mode-bit test
  refuses a mode-writable root, but on macOS it is blind to ACLs, so an
  ACL-broadened `0755` root is accepted. A plain `everyone allow write`
  ACE is NOT such a broadening: `write` is a non-directory permission
  on macOS, so that ACE is inert on a directory -- it is stored, but
  grants no other user anything there. The post-creation temp-name swap
  stays open there, the same residual as on Windows: the CLI's re-check
  catches only a swap that happened before the temp file was created,
  and on Linux a planted temp name is refused by the CLI's pre-rename
  identity check (`temp_file_still_ours` in
  `cli/active-infinity-cli/src/lib.rs`, called immediately before the
  rename) regardless of the root's mode -- the root's mode-bit refusal
  is a layer, not the sole block: it refuses a group- or
  world-writable root, so another user cannot plant the temp name
  inside the root in the first place -- and
  the Unix residual is only the check-then-rename race, a swap landing
  between the check and the rename. A real Windows
  check would need a DACL read; the project declines that as a policy choice
  (it forbids `unsafe` in its own code and adds no new dependency for this),
  not because it is technically impossible -- a dependency may use `unsafe`
  internally. A shared root therefore stays a documented residual
  on Windows, macOS, and Linux mounts with non-POSIX ACLs (NFSv4/SMB).
  The bound is an integrity bound only: the content-hash check bounds
  only the bytes `get` returns -- a substituted object fails the check
  and `get` reports it as absent or unreadable. It does not bound
  availability or evidence: a shared root can deny service (an object
  can be unlinked, and a mismatched occupant at an object path blocks
  `put` permanently, since there is no delete or repair API) and can
  plant `<hash>.sig`, which is not content-addressed -- an envelope
  planted before the publisher stores theirs, or after unlinking the
  publisher's, is the envelope `get_signature` returns. Envelope
  presence is therefore not evidence of authorship: authenticity
  requires `get_verified` with a pinned key.
- One object has one envelope: re-storing the identical `SignedImage` is a
  no-op; a second envelope for the same image (another signer, another
  signature) is refused rather than replacing evidence a reader may have pinned.
  That is first-writer-wins, not root-trust-independent: whoever writes
  `<hash>.sig` first -- publisher or an attacker on a shared root -- owns
  the envelope `get_signature` returns, and the planted envelope blocks
  the publisher's `put_signed` permanently.
- On Unix the store directory is created `0700` and objects are written `0600`.
  Secrets inside an image are in the clear at rest: anyone who can read the
  directory can read them. A shared store is a shared secret domain.
  The `0700` is the mode bits only: a root `Store::open` creates under a
  parent carrying an inheritable non-POSIX ACL (macOS, NFSv4/SMB) inherits
  that ACL, so the created root can be writable -- and its objects readable
  -- by another user while the mode bits still read `0700`. The
  post-creation re-validation runs the same mode-bit check, which is blind
  to ACLs, so such a root is accepted.
  The create-path broadening stays a documented residual
  (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F5), the same residual as for an
  existing ACL-broadened root above.
- On Unix a writable store's root must be owned by the process's effective
  uid (R2-INF-STORE-02): `Store::open` refuses a foreign-owned root even
  at mode `0755`, because the owner is the one with write permission
  there, and `ensure_root` re-checks ownership on every write, so a root
  re-owned after open is refused on the next write. A root shared
  deliberately for reads is opened with `Store::open_read_only`, which
  accepts a foreign-owned root and fails every write method closed with
  `infinity/store` ("store is read-only"); it creates no directory,
  sweeps no scratch files, and writes no pin file. On Windows (and other
  non-Unix platforms) no ownership check exists: there is no uid to
  compare, and the project adds no Win32 dependency for a SID check, so
  a foreign-owned root is accepted there exactly as before -- the same
  policy choice as for the Windows DACL check above.
- No secret payload is logged; errors carry `infinity/store` only.
- `get` reports every failure with the one message
  "object is absent or unreadable", whether the name is absent, the bytes
  fail the content-hash check, or the object cannot be read, so a lookup
  is not a message oracle: the failure message never says which case
  happened. It is still a timing oracle (CAND-R2-INF-CLI03-R3-F4-R1-A1):
  an absent name costs one metadata call (tens of microseconds on the
  measured Windows host), while a present name pays the read plus the
  full canonical validation, about 150 microseconds for a 352-byte image
  and about 4.3 milliseconds for a 1 MiB image in a release build, so
  the two are distinguishable by wall-clock time. No minimal store-side
  change closes that gap: the present cost grows with the object size,
  and an absent name has no size to match, so fixed dummy work would
  equalize one size and miss every other, and dummy work sized to the
  ceiling would make every failed lookup take seconds. The residual is
  accepted: existence is already directly observable through `contains`,
  `len`, and the success bit, so locally the timing signal reveals
  nothing new. A service that sits in front of a store must map
  every `infinity/store` failure to one response and must not forward
  `Display`. `contains` is a snapshot and does not reserve the object for
  a later `get`: it answers from the name alone, so a regular file at the
  name -- including planted bytes that are not a valid image -- answers
  `true`, and only `get` proves the bytes are the canonical image for this
  hash (CAND-R2-INF-CLI03-R3-F4-R1-A2).
- The metadata-to-open swap check in `read_bounded` is Unix-only: on Unix the
  device/inode pair catches a regular file swapped for another regular file
  between the metadata call and the open. On Windows and other non-Unix
  platforms the check is inert: on Windows, stable Rust exposes no file
  identity (`MetadataExt::file_index` and `volume_serial_number` are
  nightly-only, `windows_by_handle`, rust-lang/rust#63010; this crate
  forbids `unsafe`, so the Win32 `GetFileInformationByHandle` route is
  closed too), and the other non-Unix `root_identity` arm likewise returns
  `None` for want of a stable identity. A new Win32-binding dependency
  would be a contract change, not a minimal fix, so no minimal fix exists
  on stable Rust. A file swapped in that window is read, not refused --
  but the residual is bounded: `get` still proves the canonical form and
  checks the content hash against the requested key, so a swapped file
  fails the hash check and `get` reports it as absent or unreadable.
  The worst case is a failed `get`, never a wrong `get`
  (CAND-R2-INF-CLI03-R3-F4-R1-A3).
- `len` counts regular files named `<64 lowercase hex>.ainf`; `try_len` fails
  when the directory cannot be read, while `len` reports zero.

- The `store get` write path carries a deny-only test seam
  (`ACTIVE_INFINITY_CLI_REQUIRE_STORE_ROOT`). When the variable is set to
  a non-empty value, it names the store root `write_output` must see: a
  `store get` whose forbidden root is missing or resolves to a different
  directory is refused, and the seam is consulted in every build,
  including release builds. It can only deny, never allow: when the
  variable is unset or empty the binary behaves exactly as before. Other
  commands pass `None` legitimately (no store is in play there); the seam
  is armed only for the `store get` invocations in the pin tests, as an
  environment variable on those child processes -- never process-wide. It
  is a deliberate, documented exception to H2.33 ("No debug unlock or
  test ambient authority in release builds"): the shipped CLI still reads
  this one variable in release builds, so it is recorded as a residual in
  `docs/hardening/STATUS.md`; the H2.33 audit
  (`tests/redteam_battery.rs::h2_33_cfg_audit`) scans the CLI sources
  and allowlists exactly this variable and the production signing seed
  (`ACTIVE_INFINITY_SIGN_SEED`). See `cli/active-infinity-cli/src/lib.rs`
  (`expected_store_root`).

A detached signature envelope (`SignedImage`, feature `signatures`) wraps the
same image. The signature is sidecar evidence; the content hash remains the
identity. See ADR 0013 and `docs/spec/schema.md`.
