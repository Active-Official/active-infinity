//! Local content-addressed store.
//!
//! The key is the Blake3 content hash of a validated canonical image. Paths are
//! derived only from the hash; callers never supply a path. Writes are atomic
//! and a second put of identical bytes is a deduplicated no-op.
//!
//! # Threat model
//!
//! The store directory is trusted to hold objects, not to authenticate its
//! readers: it is created `0700` and objects are written `0600` on Unix, but a
//! local user who can already see the directory can read every image, secrets
//! included. A failed get has one message; contains, len, and the success bit
//! remain existence signals. A service in front of a store must map every
//! `infinity/store` failure to one response instead of forwarding
//! [`std::fmt::Display`].

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use crate::layout::Limits;
#[cfg(feature = "signatures")]
use crate::SignedImage;
use crate::{encode_with_limits, validate::validate_canonical, Error, InfinityModule, Result};

/// Temporary slots a single put may try before giving up. Each attempt is an
/// exclusive create, so an occupied slot costs one failed open, never a write.
const SCRATCH_ATTEMPTS: u64 = 64;
/// Envelope overhead over the image: magic, version, key and signature.
#[cfg(feature = "signatures")]
const SIGNATURE_OVERHEAD: u64 = 4096;
/// Scratch files older than this are crashes, not work in progress.
const STALE_SCRATCH: Duration = Duration::from_secs(24 * 60 * 60);

/// A local directory store keyed by the canonical Blake3 hash.
#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
    /// The limits this handle enforces (INF-16): every `put`/`get` validates
    /// against these ceilings and reads no object larger than
    /// [`Store::object_limit`]. A store opened with [`Store::open`] carries
    /// [`Limits::default`]; [`Store::open_with_limits`] and
    /// [`Store::with_limits`] let a deployment choose stricter ones. The
    /// limits live on the handle, not on the directory: two handles over one
    /// root may enforce different ceilings, and a handle never rewrites
    /// objects another handle stored under looser limits — it simply refuses
    /// to read or write above its own ceiling.
    limits: Limits,
    /// True when this handle was opened with [`Store::open_read_only`]:
    /// the root may be owned by another user (a deliberate shared read),
    /// and every write method fails closed with `infinity/store`
    /// ("store is read-only") before touching the filesystem. Reads are
    /// unaffected. The flag is a property of the handle, like `limits`:
    /// [`Store::with_limits`] preserves it.
    read_only: bool,
    /// Device/inode captured when the store was opened (Unix only; see
    /// [`root_identity`]). Every write re-checks it: once before the scratch
    /// file is created, once after it is created and before any byte is
    /// written, and once before the commit -- a root swapped for a symlink
    /// or another directory after validation must not receive objects.
    /// On non-Unix the root pin ([`Store::pin`]) does the same job.
    root_id: Option<(u64, u64)>,
    /// Blake3 digest of the root pin token (non-Unix only). Windows has no
    /// stable file identity on stable Rust, so the store pins its root with
    /// a per-directory token file instead (see `read_pin` below). The digest,
    /// not the token, is held: a debug dump of the store must not print the
    /// token.
    #[cfg(not(unix))]
    pin: Option<[u8; 32]>,
    /// Scratch slot counter, seeded from the clock so a planted run of slot
    /// names cannot exhaust the attempt budget. The names are not a secret:
    /// they are only ever opened with `create_new`, so an occupied name costs a
    /// retry and can never redirect a write.
    scratch: Arc<AtomicU64>,
}

impl Store {
    /// Open or create a store directory.
    ///
    /// A root that is a symbolic link or not a directory is refused: following
    /// a link would let whoever controls the link choose where objects land.
    /// On Windows this includes junctions: the standard library reports a
    /// junction (a mount-point reparse point) as a symbolic link, so a
    /// junction root is refused the same way (CAND-R2-INF-CLI03-R3-F3-R1-A4).
    /// A root `open` creates is checked again after creation with the same
    /// checks, so a link or a writable directory planted while it was being
    /// created is refused the same way, and a root that cannot be inspected
    /// after creation is an error rather than an empty identity.
    /// The directory is created owner-only on Unix. On non-Unix the store
    /// also pins its root with a token file (`.active-store-pin`) created at
    /// open: every write re-checks it, so a directory swapped in at the same
    /// path after open is refused. The token is a tripwire, not a kernel
    /// identity — a whole-directory copy carries it along, so a copied root
    /// is not detected; see `read_pin` below.
    ///
    /// On Unix a writable store's root must be owned by the process's
    /// effective uid (R2-INF-STORE-02): a foreign-owned root is refused
    /// even when its mode is `0755`, because the owner is the one with
    /// write permission there. A deployment that deliberately shares a
    /// root for reads uses [`Store::open_read_only`] instead. On Windows
    /// (and other non-Unix platforms) there is no uid to compare, so no
    /// ownership check runs: a foreign-owned root is accepted exactly as
    /// before, a documented limitation, not a guarantee.
    ///
    /// The store enforces [`Limits::default`] (1 GiB objects). A deployment
    /// that needs a stricter ceiling uses [`Store::open_with_limits`]
    /// instead; `open` is exactly `open_with_limits(root,
    /// Limits::default())`, so existing callers keep exactly the behaviour
    /// they had (INF-16).
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        Self::open_with_limits(root, Limits::default())
    }

    /// Open an existing store directory for reads only (R2-INF-STORE-02).
    ///
    /// This is the constructor for a deliberate shared read: a root owned
    /// by another user is accepted, and every write method on the handle
    /// ([`Store::put`], [`Store::put_module`], `Store::put_signed`)
    /// fails closed with `infinity/store` ("store is read-only") before
    /// touching the filesystem. Reads ([`Store::get`],
    /// `Store::get_signature`, [`Store::contains`], [`Store::len`])
    /// behave exactly as on a writable handle. A read-only handle never
    /// creates a missing root, never sweeps stale scratch files, and (on
    /// non-Unix) never writes a root pin file: opening it has no write
    /// side effect on the directory. The root still has to pass every
    /// other check — not a symbolic link, a directory, and not group- or
    /// world-writable — only the ownership check is skipped, because a
    /// foreign owner is the intended deployment here.
    ///
    /// The store enforces [`Limits::default`] (1 GiB objects); a
    /// deployment that needs a stricter ceiling uses
    /// [`Store::open_read_only_with_limits`] instead.
    pub fn open_read_only(root: impl Into<PathBuf>) -> Result<Self> {
        Self::open_read_only_with_limits(root, Limits::default())
    }

    /// Open an existing store directory for reads only, enforcing
    /// `limits` (R2-INF-STORE-02). Same contract as
    /// [`Store::open_read_only`]: a foreign-owned root is accepted for
    /// reads and every write method fails closed.
    pub fn open_read_only_with_limits(root: impl Into<PathBuf>, limits: Limits) -> Result<Self> {
        Self::open_with_limits_inner(root, limits, true)
    }

    /// Open or create a store directory enforcing `limits` (INF-16).
    ///
    /// The limits are checked first, before the directory is touched: a
    /// configuration with a zero ceiling ([`Limits::check`]) is an argument
    /// error (`infinity/invalid-argument`) and never creates a directory.
    /// Once opened, every `put`/`get`/`put_signed`/`get_signature` on this
    /// handle validates against these limits and reads no object larger than
    /// [`Store::object_limit`]. The limits are a property of the handle, so
    /// a second handle over the same root — opened with `open`, with
    /// different limits, or with [`Store::with_limits`] — is unaffected.
    pub fn open_with_limits(root: impl Into<PathBuf>, limits: Limits) -> Result<Self> {
        Self::open_with_limits_inner(root, limits, false)
    }

    /// Shared open path: `read_only` selects the read-only contract
    /// (see [`Store::open_read_only`]). A read-only open never creates
    /// a missing root and never sweeps stale scratch files, so opening
    /// it has no write side effect on the directory.
    fn open_with_limits_inner(
        root: impl Into<PathBuf>,
        limits: Limits,
        read_only: bool,
    ) -> Result<Self> {
        limits.check()?;
        let root = root.into();
        let identity = match fs::symlink_metadata(&root) {
            Ok(meta) => {
                let identity = validate_root_metadata(&meta, read_only)?;
                if !read_only {
                    // R2-INF-STORE-03 round 2 (MEDIUM 2): the root
                    // already exists, so `create_store_dir` never ran
                    // for it -- but the root may be one a failed
                    // creation left behind, its parent sync never
                    // having succeeded. Sync the parent before the
                    // handle is returned, exactly as a fresh creation
                    // does, so the root's own entry is durable. The
                    // parent is the canonical root's parent (see
                    // `parent_dir`), so a `.`/`..` alias syncs the
                    // directory that actually holds the root's entry
                    // (R2-INF-STORE-03 round 3). A read-only open
                    // never syncs: opening it has no
                    // write side effect on the directory. The failure
                    // message matches `create_store_dir`'s parent-sync
                    // failure: the failing operation is the same.
                    if let Some(parent) = parent_dir(&root)? {
                        sync_dir(&parent)
                            .map_err(|_| Error::Store("cannot create store directory"))?;
                    }
                }
                identity
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                if read_only {
                    // A read-only open must not create the directory it
                    // was asked to read: creating it would be a write
                    // to a path the caller may not own.
                    return Err(Error::Store("cannot inspect store directory"));
                }
                create_store_dir(&root)?;
                // The root was just created: re-run the same validation on
                // what is actually there now. A link, a non-directory, or
                // a group- or world-writable directory planted between the
                // first check and the creation is refused the same way, a
                // metadata failure after creation is an error instead of
                // an empty identity, and on Unix a root whose identity
                // cannot be established is refused: an empty `root_id`
                // leaves `ensure_root` unable to detect a later directory
                // swap at the same path (CAND-R2-INF-CLI03-R3-F3-R1-A1).
                // The re-validation is the mode-bit check only: it cannot
                // see an inheritable non-POSIX ACL copied from the parent
                // onto the created root (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F5),
                // so an ACL-broadened created root is accepted; the spec
                // states the residual (docs/spec/store.md).
                let meta = fs::symlink_metadata(&root)
                    .map_err(|_| Error::Store("cannot inspect store directory"))?;
                validate_root_metadata(&meta, read_only)?
            }
            Err(_) => return Err(Error::Store("cannot inspect store directory")),
        };
        #[cfg(not(unix))]
        let pin = {
            if !read_only {
                ensure_pin_file(&root);
            }
            read_pin(&root)
        };
        let store = Self {
            root,
            limits,
            read_only,
            root_id: identity,
            #[cfg(not(unix))]
            pin,
            scratch: Arc::new(AtomicU64::new(scratch_seed())),
        };
        if !read_only {
            store.sweep_stale_scratch();
        }
        Ok(store)
    }

    /// A second handle over this store's root enforcing `limits` (INF-16).
    ///
    /// This re-opens the root — same validation, same root pin — so a root
    /// swapped since this handle was opened is refused exactly as a fresh
    /// [`Store::open_with_limits`] would refuse it. No object is copied or
    /// rewritten; only the ceiling changes. The limits are checked before
    /// the root is touched, so an invalid configuration fails without
    /// side effects. The original handle is unaffected. A read-only
    /// handle stays read-only: the new handle is opened with
    /// [`Store::open_read_only_with_limits`], so it still accepts a
    /// foreign-owned root and still fails every write closed.
    pub fn with_limits(&self, limits: Limits) -> Result<Self> {
        if self.read_only {
            Self::open_read_only_with_limits(self.root.clone(), limits)
        } else {
            Self::open_with_limits(self.root.clone(), limits)
        }
    }

    /// The limits this handle enforces.
    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// The largest object this handle will read or write, in bytes: the
    /// configured [`Limits::max_total_bytes`]. A signature envelope gets
    /// this ceiling plus the envelope overhead on top.
    pub fn object_limit(&self) -> u64 {
        self.limits.max_total_bytes
    }

    /// Store directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Put a validated canonical image. Returns its content hash.
    ///
    /// Canonical is enforced, not assumed: a structurally valid image that
    /// re-encodes differently would otherwise get a second key for one logical
    /// module, and a signature over it would bind bytes nobody can reproduce.
    pub fn put(&self, image: &[u8]) -> Result<[u8; 32]> {
        self.require_writable()?;
        let meta = validate_canonical(image, self.limits)?;
        let hash = meta.content_hash;
        let path = self.path_for(&hash);
        match fs::symlink_metadata(&path) {
            Ok(existing) => {
                if !existing.is_file() {
                    return Err(Error::Store("object path is not a regular file"));
                }
                // CAND-R2-INF-CLI03-R3-F3-R1-L9-R1-F3: compare lengths
                // from metadata first. A planted occupant exactly at the
                // ceiling used to be read in full (1 GiB allocated and
                // read per put) before the comparison; a length mismatch
                // now refuses without reading, and an equal length reads
                // under the image's own length, never the store ceiling.
                // An occupant's size or content is store state, not the
                // caller's input: report one store code so a caller cannot
                // distinguish absent, oversized and mismatched objects.
                if existing.len() != image.len() as u64 {
                    return Err(Error::Store("object exists with different bytes"));
                }
                let stored = read_bounded(&path, image.len() as u64)
                    .map_err(|_| Error::Store("object exists with different bytes"))?;
                if stored == image {
                    // R2-INF-STORE-03 round 2 (MEDIUM 1): the entry
                    // may be one a failed-sync `put` left behind, so
                    // persist it before acknowledging the object --
                    // the same rule as `compare_existing` below.
                    sync_dir(&self.root)?;
                    return Ok(hash);
                }
                return Err(Error::Store("object exists with different bytes"));
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err(Error::Store("cannot inspect object")),
        }
        self.store_bytes(&path, image)?;
        Ok(hash)
    }

    /// Encode and store a module.
    pub fn put_module(&self, module: &InfinityModule) -> Result<[u8; 32]> {
        self.put(&encode_with_limits(module, self.limits)?)
    }

    /// Get an object by hash.
    ///
    /// The bytes are read under this handle's size ceiling (see
    /// [`Store::object_limit`]), proven canonical and checked against the
    /// requested key before they are returned. A symbolic link at the object
    /// path is refused; objects are regular files. An object stored under a
    /// looser handle that exceeds this handle's ceiling is refused exactly
    /// like an absent one (see `store_read_fault`): the ceiling is a
    /// property of the handle, and a stricter handle never learns an
    /// object's size from the error code.
    ///
    /// Every failure answers with the one generic message "object is absent
    /// or unreadable" (INF-L09): an absent name, a malformed planted file,
    /// a non-file at the object path, an oversized planted file and a valid
    /// image stored under another hash's name are indistinguishable. The
    /// read, validation and hash-check faults all collapse to that message,
    /// so a prober who can plant (or observe) a file under a chosen name
    /// learns nothing about what the name holds.
    pub fn get(&self, hash: &[u8; 32]) -> Result<Vec<u8>> {
        // One answer for "no such object": a planted file larger than the
        // ceiling must not be distinguishable from an absent one by its code
        // (cross-cutting pass 1, #9).
        let image =
            read_bounded(&self.path_for(hash), self.object_limit()).map_err(store_read_fault)?;
        // Every fault a planted object can raise collapses to the one
        // generic message: the path is derived from the caller's hash, so a
        // validation code would distinguish an absent name from a malformed
        // one (pass 2, #9), and a `Store` error passed through here would
        // do the same if validation ever gained one (INF-L09).
        let meta = validate_canonical(&image, self.limits)
            .map_err(|_| Error::Store("object is absent or unreadable"))?;
        if &meta.content_hash != hash {
            return Err(Error::Store("object is absent or unreadable"));
        }
        Ok(image)
    }

    /// Whether the store contains a regular object file for this hash.
    ///
    /// This is a snapshot: a `contains` answer does not reserve the object, so
    /// a later `get` can still fail. It answers from the name alone and does
    /// not read or validate the bytes, so a planted file that is not a valid
    /// image still answers `true`; only `get` proves the bytes are the
    /// canonical image for this hash. It never reports a symbolic link or a
    /// directory as an object.
    pub fn contains(&self, hash: &[u8; 32]) -> bool {
        fs::symlink_metadata(self.path_for(hash)).is_ok_and(|meta| meta.is_file())
    }

    #[cfg(feature = "signatures")]
    /// Store a signed image and keep its detached envelope.
    ///
    /// The envelope is verified before anything is written, so a store never
    /// holds a signature that does not match its object. The image is stored
    /// through [`Store::put`], which validates it and deduplicates bytes.
    ///
    /// One object has one envelope: re-storing the identical envelope is a
    /// no-op on every platform, and a second envelope for the same image (a
    /// different signer, or different signature bytes) is refused rather than
    /// replacing evidence that may already be pinned by a reader.
    ///
    /// The envelope is verified under this handle's limits, so a strict store
    /// refuses an envelope a default store accepts (R2-INF-SIG-02).
    pub fn put_signed(&self, signed: &SignedImage) -> Result<[u8; 32]> {
        self.require_writable()?;
        signed.verify_with_limits(self.limits)?;
        let hash = self.put(&signed.image)?;
        let path = self.path_for_signature(&hash);
        self.store_bytes(&path, &signed.to_bytes())?;
        Ok(hash)
    }

    #[cfg(feature = "signatures")]
    /// The verified detached envelope for a stored object, if one exists.
    ///
    /// `None` means the object was stored without a signature; an envelope that
    /// fails verification, or one that covers a different object, is an error.
    ///
    /// The envelope is parsed and verified under this handle's limits, so a
    /// strict store refuses an envelope a default store accepts (R2-INF-SIG-02).
    pub fn get_signature(&self, hash: &[u8; 32]) -> Result<Option<SignedImage>> {
        let path = self.path_for_signature(hash);
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(Error::Store("cannot inspect signature")),
            Ok(meta) if !meta.is_file() => {
                return Err(Error::Store("signature path is not a regular file"))
            }
            Ok(_) => {}
        }
        let bytes = read_bounded(
            &path,
            self.object_limit().saturating_add(SIGNATURE_OVERHEAD),
        )?;
        let signed = SignedImage::from_bytes_with_limits(&bytes, self.limits)?;
        if &signed.content_hash_with_limits(self.limits)? != hash {
            return Err(Error::Signature(
                "the signature covers a different object than the requested hash",
            ));
        }
        Ok(Some(signed))
    }

    #[cfg(feature = "signatures")]
    /// Get an object and require a verified signature over exactly those bytes.
    ///
    /// This is the authenticity path: [`Store::get`] proves integrity only.
    /// `trusted` pins the signing key; without it the envelope proves that the
    /// image and its key are self-consistent, which is not the same as
    /// authorship.
    pub fn get_verified(
        &self,
        hash: &[u8; 32],
        trusted: Option<&ed25519_dalek::VerifyingKey>,
    ) -> Result<Vec<u8>> {
        let image = self.get(hash)?;
        let signed = self
            .get_signature(hash)?
            .ok_or(Error::Signature("no signature for the object"))?;
        // No byte comparison is needed: `get` proved that `image` hashes to
        // `hash`, and `get_signature` proved that the envelope's image does
        // too. Comparing the buffers would only add a length-dependent timing
        // signal over secret-bearing bytes.
        if let Some(key) = trusted {
            // A small-order key verifies every message under a forged
            // signature, so it cannot be a trust anchor.
            if key.is_weak() {
                return Err(Error::Signature("the trusted key is weak"));
            }
            if key.to_bytes() != signed.public_key {
                return Err(Error::Signature("the object was signed by another key"));
            }
        }
        Ok(image)
    }

    /// [`Store::get_verified`] with the trusted key as raw bytes.
    ///
    /// A caller that keeps a public key as hex or bytes does not need the
    /// signature crate's types to pin a signer.
    #[cfg(feature = "signatures")]
    pub fn get_verified_with_key(&self, hash: &[u8; 32], public_key: &[u8; 32]) -> Result<Vec<u8>> {
        let key = ed25519_dalek::VerifyingKey::from_bytes(public_key)
            .map_err(|_| Error::Signature("invalid public key"))?;
        self.get_verified(hash, Some(&key))
    }

    /// Fail closed on a read-only handle, before any validation or
    /// filesystem access: a read-only store never writes, not even the
    /// deduplicated no-op path of [`Store::put`]. Called at the top of
    /// every public write method; [`Store::ensure_root`] repeats the
    /// refusal for the private write path, so a future internal caller
    /// that forgot its gate still fails closed.
    fn require_writable(&self) -> Result<()> {
        if self.read_only {
            return Err(Error::Store("store is read-only"));
        }
        Ok(())
    }

    /// Refuse to use a root that changed since it was opened.
    fn ensure_root(&self) -> Result<()> {
        if self.read_only {
            // A read-only handle never writes: `store_bytes` and `commit`
            // are unreachable through a public write method (gated at
            // `put`/`put_signed`), and the open-path sweep is skipped
            // for read-only handles, so this arm is defense-in-depth
            // only -- a future write path that forgot its gate still
            // fails closed here, with the read-only message rather than
            // a root message.
            return Err(Error::Store("store is read-only"));
        }
        let meta = fs::symlink_metadata(&self.root)
            .map_err(|_| Error::Store("store root is unavailable"))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(Error::Store("store root changed since it was opened"));
        }
        if let (Some(expected), Some(actual)) = (self.root_id, root_identity(&meta)) {
            if expected != actual {
                return Err(Error::Store("store root changed since it was opened"));
            }
        }
        if is_group_or_world_writable(&meta) {
            // Anyone who can write the directory can plant or replace
            // objects; a shared store is not a store. Re-checked on
            // every write so a root that becomes group- or
            // world-writable after open is refused on the next write
            // (R2-INF-STORE-01 part (b)).
            return Err(Error::Store("store root is group- or world-writable"));
        }
        // R2-INF-STORE-02: the owner can write the directory too, so a
        // root re-owned by another user after open is refused on the
        // next write exactly like a root that became writable. The
        // same check runs at open (`validate_root_metadata`); this is
        // its write-path re-check.
        check_root_ownership(&meta)?;
        #[cfg(not(unix))]
        if let Some(expected) = self.pin {
            // The pin file is gone, torn or different: the directory at the
            // path is not the one this store was opened on. Fail closed —
            // "no pin file" and "a swapped-in fresh directory" look the
            // same, and only the first could be repaired by re-pinning.
            if read_pin(&self.root) != Some(expected) {
                return Err(Error::Store("store root changed since it was opened"));
            }
        }
        Ok(())
    }

    /// Number of stored objects.
    ///
    /// A directory that cannot be read counts as empty; use [`Store::try_len`]
    /// when the difference matters.
    pub fn len(&self) -> usize {
        self.try_len().unwrap_or(0)
    }

    /// Number of stored objects, failing when the directory cannot be read.
    ///
    /// Only regular files named `<64 lowercase hex>.ainf` count: a hand-placed
    /// name, a directory or a link is not an object.
    pub fn try_len(&self) -> Result<usize> {
        let mut count = 0;
        for entry in
            fs::read_dir(&self.root).map_err(|_| Error::Store("cannot read store directory"))?
        {
            let entry = entry.map_err(|_| Error::Store("cannot read store directory"))?;
            if !is_object_name(&entry.file_name()) {
                continue;
            }
            if entry.file_type().is_ok_and(|kind| kind.is_file()) {
                count += 1;
            }
        }
        Ok(count)
    }

    /// True when the store is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn path_for(&self, hash: &[u8; 32]) -> PathBuf {
        self.root.join(format!("{}.ainf", hex32(hash)))
    }

    #[cfg(feature = "signatures")]
    fn path_for_signature(&self, hash: &[u8; 32]) -> PathBuf {
        self.root.join(format!("{}.sig", hex32(hash)))
    }

    /// Write `bytes` to a fresh scratch file and commit it at `dest` without
    /// replacing an existing object.
    fn store_bytes(&self, dest: &Path, bytes: &[u8]) -> Result<()> {
        self.ensure_root()?;
        let name = dest
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(Error::Store("invalid object name"))?;
        #[cfg(test)]
        invoke_store_test_hook(StoreTestHookPoint::BeforeScratch);
        let (mut file, temp) = self.scratch_file(name)?;
        // CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F6: the root was checked once,
        // before the scratch file was created. A root swapped in between
        // -- an attacker with write access to the parent -- would receive
        // the bytes, so re-check it now, before any byte is written. On
        // failure drop the handle, remove the temp, and refuse the write.
        // The temp holds no bytes yet, so nothing is lost if its path no
        // longer resolves (a rename moved its directory away).
        #[cfg(test)]
        invoke_store_test_hook(StoreTestHookPoint::AfterScratch);
        if let Err(error) = self.ensure_root() {
            drop(file);
            let _ = fs::remove_file(&temp);
            return Err(error);
        }
        let written = file.write_all(bytes).and_then(|()| file.sync_all());
        if written.is_err() {
            drop(file);
            let _ = fs::remove_file(&temp);
            return Err(Error::Store("cannot write object"));
        }
        self.commit(file, &temp, dest, bytes)
    }

    /// Create a new scratch file under the store root.
    ///
    /// `create_new` is the load-bearing part: it is `O_CREAT|O_EXCL`, which
    /// refuses a path that already exists, symbolic link or not, on Unix and
    /// Windows alike. A pre-planted name therefore costs one retry instead of
    /// redirecting the write into somebody else's file.
    fn scratch_file(&self, name: &str) -> Result<(File, PathBuf)> {
        for _ in 0..SCRATCH_ATTEMPTS {
            let slot = self.scratch.fetch_add(1, Ordering::Relaxed);
            let path = self
                .root
                .join(format!(".{name}.tmp.{}.{slot}", std::process::id()));
            match create_new_file(&path) {
                Ok(file) => return Ok((file, path)),
                Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
                Err(_) => return Err(Error::Store("cannot create a temporary object")),
            }
        }
        Err(Error::Store("cannot create a temporary object"))
    }

    /// Give the scratch file its final name without clobbering an existing
    /// object.
    ///
    /// The scratch file arrives still open: the pre-commit re-check runs
    /// first (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F6), and the handle is
    /// dropped before the link/rename below.
    ///
    /// A hard link is the atomic no-replace primitive that both Unix and
    /// Windows provide. Filesystems without hard links fall back to a rename
    /// guarded by an existence check (`commit_fallback`) for object paths
    /// only -- envelope paths fail closed there (see `commit_fallback`).
    /// The scratch file already holds the complete, synced bytes, so one
    /// atomic rename publishes it and a reader never observes a partial
    /// object at the final name.
    ///
    /// After the link (or the fallback rename) the store directory is
    /// synced (`sync_dir`), so the new entry survives an OS crash or
    /// power loss (R2-INF-STORE-03): the file sync in `store_bytes`
    /// persists the bytes, but only the directory sync persists the
    /// entry that names them. A failed directory sync fails the `put`
    /// with `infinity/store` instead of acknowledging an object that
    /// may vanish. The already-existing arms sync the directory too:
    /// a deduplicated put created no entry, but the entry it
    /// acknowledges may be one a `put` whose directory sync failed
    /// left behind, so the acknowledgement persists the entry first
    /// (R2-INF-STORE-03 round 2): a retry after a failed sync succeeds
    /// only with a successful sync.
    fn commit(&self, file: File, temp: &Path, dest: &Path, bytes: &[u8]) -> Result<()> {
        // CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F6: the bytes are written and
        // synced, but the root may have been swapped since the
        // post-scratch re-check. Re-check it before publishing: on
        // failure truncate the scratch file through its still-open
        // handle (its path may no longer resolve -- a rename moved its
        // directory away), drop the handle, remove the temp, and refuse
        // the commit. The window between this check and the link itself
        // remains (see docs/spec/store.md): the check and the publish
        // are two calls, not one atomic step. The handle is dropped
        // before the link/rename below, exactly as before.
        #[cfg(test)]
        invoke_store_test_hook(StoreTestHookPoint::BeforeCommit);
        if let Err(error) = self.ensure_root() {
            let _ = file.set_len(0);
            drop(file);
            let _ = fs::remove_file(temp);
            return Err(error);
        }
        drop(file);
        match fs::hard_link(temp, dest) {
            Ok(()) => {
                // R2-INF-STORE-03: the link created the object entry;
                // sync the store directory so the entry survives an OS
                // crash or power loss. The scratch file is removed
                // whether the sync succeeded or not; a failed sync fails
                // the `put` instead of acknowledging an object whose
                // entry may vanish.
                let synced = sync_dir(&self.root);
                let _ = fs::remove_file(temp);
                synced
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(temp);
                self.compare_existing(dest, bytes)
            }
            Err(_) if dest.exists() => {
                let _ = fs::remove_file(temp);
                self.compare_existing(dest, bytes)
            }
            Err(_) => self.commit_fallback(temp, dest, bytes),
        }
    }

    /// Publish the scratch file on a filesystem without hard links.
    ///
    /// The scratch file already holds the complete, synced bytes
    /// (`store_bytes` wrote and synced them before calling `commit`), so
    /// this only renames it into place — no second write, and no window in
    /// which a reader can observe a partial object at the final name.
    ///
    /// The rename fallback is restricted to content-addressed object paths
    /// (`<64 hex>.ainf`): the bytes at such a name are identical by hash,
    /// so a replacement in the residual window converges the store
    /// instead of corrupting it, and a reader validates whatever it
    /// finds. Envelope paths (`<64 hex>.sig`) are NOT content-addressed
    /// -- two envelopes over one image differ -- so a replacement there
    /// would silently substitute one valid envelope for another,
    /// violating the one-envelope rule (docs/spec/store.md). No atomic
    /// no-replace rename exists in stable std (see below), so an
    /// envelope commit on a filesystem without hard links fails closed
    /// with `infinity/store` instead of renaming. On a filesystem with
    /// hard links this arm is never reached and `put_signed` is
    /// unaffected.
    ///
    /// The existence check keeps the no-replace rule for the normal case.
    /// The residual window (an object planted between the check and the
    /// rename) is replaced by the rename on Unix AND on Windows:
    /// `std::fs::rename` is `MoveFileExW` with
    /// `MOVEFILE_REPLACE_EXISTING` on Windows (std
    /// `sys/fs/windows.rs:1305-1306`, rustc 1.100.0; the
    /// `ERROR_ACCESS_DENIED` fallback uses `SetFileInformationByHandle`
    /// with `FILE_RENAME_FLAG_REPLACE_IF_EXISTS`), so the old comment
    /// claiming the Windows rename refuses an existing destination was
    /// wrong (CAND-R2-INF-CLI03-R3-F3-R1-L9-R1-F4).
    ///
    /// After a successful rename the store directory is synced
    /// (`sync_dir`), so the new entry survives an OS crash or power loss
    /// (R2-INF-STORE-03), exactly as on the hard-link path.
    fn commit_fallback(&self, temp: &Path, dest: &Path, bytes: &[u8]) -> Result<()> {
        if dest.exists() {
            let _ = fs::remove_file(temp);
            return self.compare_existing(dest, bytes);
        }
        #[cfg(test)]
        invoke_store_test_hook(StoreTestHookPoint::BeforeFallbackRename);
        if is_envelope_path(dest) {
            // CAND-R2-INF-CLI03-R3-F3-R1-L9-R1-F4: no atomic
            // no-replace publish exists for envelopes on a filesystem
            // without hard links (see the doc comment above), so fail
            // closed rather than let the rename below replace a raced
            // envelope. The scratch file is removed, exactly as on
            // every other refusal in this function.
            let _ = fs::remove_file(temp);
            return Err(Error::Store("cannot commit object"));
        }
        match fs::rename(temp, dest) {
            // R2-INF-STORE-03: the rename created the object entry;
            // sync the store directory so the entry survives an OS crash
            // or power loss, exactly as on the hard-link path. The
            // rename consumed the scratch file, so there is nothing to
            // clean up; a failed sync fails the `put`.
            Ok(()) => sync_dir(&self.root),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(temp);
                self.compare_existing(dest, bytes)
            }
            Err(_) => {
                let _ = fs::remove_file(temp);
                Err(Error::Store("cannot commit object"))
            }
        }
    }

    /// A raced or pre-existing object is accepted only when it is byte-identical.
    ///
    /// Lengths are compared from metadata first
    /// (CAND-R2-INF-CLI03-R3-F3-R1-L9-R1-F3): a planted occupant exactly at
    /// the ceiling used to be read in full before the comparison; a mismatch
    /// now refuses without reading, and an equal length reads under
    /// `bytes.len()`, never the store ceiling. `bytes` was validated
    /// against this handle's limits by its caller, so its length is the
    /// exact bound -- no ceiling parameter is needed.
    fn compare_existing(&self, dest: &Path, bytes: &[u8]) -> Result<()> {
        let meta = fs::symlink_metadata(dest)
            .map_err(|_| Error::Store("object exists with different bytes"))?;
        if meta.len() != bytes.len() as u64 {
            return Err(Error::Store("object exists with different bytes"));
        }
        let existing = read_bounded(dest, bytes.len() as u64)
            .map_err(|_| Error::Store("object exists with different bytes"))?;
        if existing == bytes {
            // R2-INF-STORE-03 round 2 (MEDIUM 1): the entry may have
            // been published by a `put` whose directory sync failed,
            // so the acknowledgement must persist the entry first: a
            // retry after a failed sync succeeds only with a
            // successful sync.
            sync_dir(&self.root)
        } else {
            Err(Error::Store("object exists with different bytes"))
        }
    }

    /// Remove scratch files left behind by a process that died mid-write.
    ///
    /// Only names this store creates are considered, and only after a day, so
    /// a concurrent writer's file is never touched.
    fn sweep_stale_scratch(&self) {
        if self.ensure_root().is_err() {
            return;
        }
        let Ok(entries) = fs::read_dir(&self.root) else {
            return;
        };
        let now = SystemTime::now();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if !is_scratch_name(name) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let Ok(modified) = meta.modified() else {
                continue;
            };
            if now
                .duration_since(modified)
                .is_ok_and(|age| age > STALE_SCRATCH)
            {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

/// The checks every store root must pass, whether it already existed or
/// was just created: not a symbolic link, a directory, and not writable
/// by anyone but its owner. Returns the root's stable identity; on Unix
/// that identity must always be present — a created root whose identity
/// cannot be established is refused rather than opened with an empty
/// `root_id`, which would leave `ensure_root` unable to detect a later
/// directory swap at the same path (CAND-R2-INF-CLI03-R3-F3-R1-A1).
/// On Unix a writable root must also be owned by the process's effective
/// uid (R2-INF-STORE-02); a read-only root skips that check -- a
/// foreign-owned root is the deliberate shared-read deployment, and
/// `open_read_only` is the constructor that allows it.
fn validate_root_metadata(meta: &fs::Metadata, read_only: bool) -> Result<Option<(u64, u64)>> {
    if meta.file_type().is_symlink() {
        return Err(Error::Store("store root is a symbolic link"));
    }
    if !meta.is_dir() {
        return Err(Error::Store("store root is not a directory"));
    }
    if is_group_or_world_writable(meta) {
        // Anyone who can write the directory can plant or replace
        // objects; a shared store is not a store.
        return Err(Error::Store("store root is group- or world-writable"));
    }
    if !read_only {
        check_root_ownership(meta)?;
    }
    let identity = root_identity(meta);
    #[cfg(unix)]
    if identity.is_none() {
        return Err(Error::Store("cannot identify store directory"));
    }
    Ok(identity)
}

/// A stable identity for the store directory, when the platform exposes one.
#[cfg(unix)]
fn root_identity(meta: &fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((meta.dev(), meta.ino()))
}

#[cfg(windows)]
fn root_identity(_meta: &fs::Metadata) -> Option<(u64, u64)> {
    // There is no file-index identity on stable Rust:
    // `MetadataExt::file_index` and `volume_serial_number` are nightly-only
    // (`windows_by_handle`, rust-lang/rust#63010), and this crate forbids
    // `unsafe` code, so the Win32 `GetFileInformationByHandle` route is
    // closed too. The store pins its root with a per-directory token file
    // instead (see `read_pin`); a directory swapped for another directory
    // at the same path is NOT caught by the OS ACL model — the verifier's
    // `w6_swap` reproduction proved an open store split its objects across
    // two directories with no error. The object-level `read_bounded`
    // identity check below is Unix-only for the same reason; there it is
    // mitigated by the bounded read plus the content-hash re-validation in
    // `get`.
    None
}

#[cfg(not(any(unix, windows)))]
fn root_identity(_meta: &fs::Metadata) -> Option<(u64, u64)> {
    // Same position as Windows: no stable file identity, so the root pin
    // (`read_pin`) does the job instead.
    None
}

/// Name of the root pin file (non-Unix only). It is not an object, a
/// signature or a scratch file, so `len`, `sweep_stale_scratch` and `get`
/// never touch it.
#[cfg(not(unix))]
const PIN_NAME: &str = ".active-store-pin";
/// Length of a root pin token, in bytes.
#[cfg(not(unix))]
const PIN_LEN: usize = 32;
/// Re-reads of a pin file that is being written by a concurrent open.
#[cfg(not(unix))]
const PIN_READ_RETRIES: usize = 8;

/// Path of the root pin file.
#[cfg(not(unix))]
fn pin_path(root: &Path) -> PathBuf {
    root.join(PIN_NAME)
}

/// A fresh root pin token: 32 unpredictable bytes.
///
/// The token is a tripwire, not a key — anyone who can read the store
/// directory can read the token, and a whole-directory copy carries it
/// along. Its only job is that a fresh directory at the same path does not
/// hold the same bytes. Time, process id and a per-open sequence (the same
/// entropy the scratch slots use) mixed under Blake3 are enough for that;
/// no new randomness dependency is needed.
#[cfg(not(unix))]
fn pin_token() -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"active-infinity store root pin v1");
    for _ in 0..4 {
        hasher.update(&scratch_seed().to_le_bytes());
    }
    *hasher.finalize().as_bytes()
}

/// Read the root pin token's Blake3 digest, if the pin file is a complete
/// regular file holding exactly [`PIN_LEN`] bytes.
///
/// Any fault — absent, a link or directory, too long, too short, unreadable —
/// is `None`, never an error: a malformed pin file means "no usable pin",
/// and the caller decides what that means. A short file is re-read a few
/// times first: a concurrent open may still be writing it, and a single
/// 32-byte write lands within microseconds.
#[cfg(not(unix))]
fn read_pin(root: &Path) -> Option<[u8; 32]> {
    let path = pin_path(root);
    for _ in 0..PIN_READ_RETRIES {
        match read_bounded(&path, PIN_LEN as u64) {
            Ok(bytes) if bytes.len() == PIN_LEN => {
                return Some(*blake3::hash(&bytes).as_bytes());
            }
            Ok(_) => continue,
            Err(_) => return None,
        }
    }
    None
}

/// Write a fresh pin token into a file created with `create_new`.
/// Returns true when the pin file is complete; a failed write removes the
/// torn file so a later open can try again.
#[cfg(not(unix))]
fn write_pin_file(path: &Path) -> bool {
    match create_new_file(path) {
        Ok(mut file) => {
            let token = pin_token();
            if file
                .write_all(&token)
                .and_then(|()| file.sync_all())
                .is_err()
            {
                drop(file);
                let _ = fs::remove_file(path);
                false
            } else {
                true
            }
        }
        Err(_) => false,
    }
}

/// Create the root pin file if the root has none, best-effort.
///
/// `Store::open` calls this before adopting the pin, so every handle that
/// opens a writable root carries a pin from birth. A read-only root simply
/// stays unpinned — its writes would fail at the filesystem anyway — and
/// `open` never fails because the pin could not be created.
///
/// A torn create (a process that died between `create_new` and the write)
/// leaves a short file that would block pinning forever: when the exclusive
/// create loses the race to a short file, the short file is removed and the
/// create retried once. A complete pin file is never touched.
#[cfg(not(unix))]
fn ensure_pin_file(root: &Path) {
    let path = pin_path(root);
    if write_pin_file(&path) {
        return;
    }
    let short = read_bounded(&path, PIN_LEN as u64).is_ok_and(|bytes| bytes.len() != PIN_LEN);
    if short {
        let _ = fs::remove_file(&path);
        let _ = write_pin_file(&path);
    }
}

#[cfg(unix)]
fn is_group_or_world_writable(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o022 != 0
}

/// Refuse a store root owned by another user (R2-INF-STORE-02).
///
/// The writability check assumes the directory's owner is the caller:
/// mode `0755` is accepted as safe. But if the directory is owned by
/// another uid, that other uid is the one with write permission, so the
/// owner can plant, replace, or delete objects at will. Permission bits
/// alone cannot establish "nobody but me can write here" -- they say who
/// *may* write only relative to an owner the code never identified. The
/// comparison is against the process *effective* uid: the identity the
/// kernel uses for permission checks, so a setuid/seteuid process is
/// judged by what it can actually write. No special case for euid 0 is
/// needed: a root-owned root is accepted (0 == 0), and a process running
/// as root against a root owned by someone else is still refused -- root
/// can write there too, but so can the other owner, so the store's
/// integrity would still depend on a stranger. Off Unix there is no uid
/// to compare: the check is a no-op and a foreign-owned root is
/// accepted, the same documented limitation as the writability check
/// (`is_group_or_world_writable` is a stub off Unix).
#[cfg(unix)]
fn check_root_ownership(meta: &fs::Metadata) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    if is_foreign_owner(meta.uid()) {
        return Err(Error::Store("store root is owned by another user"));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_root_ownership(_meta: &fs::Metadata) -> Result<()> {
    Ok(())
}

/// Pure predicate behind [`check_root_ownership`], unit-tested with
/// synthetic uids: `true` when `owner` is not the process's effective
/// uid. The euid comes from `rustix::process::geteuid`, a safe wrapper:
/// `libc::geteuid` is `unsafe` in libc 0.2.191 and this crate forbids
/// `unsafe` code (`#![forbid(unsafe_code)]`), so `rustix` is the route.
/// `rustix` is already in the lock as a transitive dependency, so this
/// adds only the direct edge for Unix targets (see Cargo.toml).
#[cfg(unix)]
fn is_foreign_owner(owner: u32) -> bool {
    owner != rustix::process::geteuid().as_raw()
}

#[cfg(not(unix))]
fn is_group_or_world_writable(_meta: &fs::Metadata) -> bool {
    false
}

/// A starting slot that no other `Store` open in this process shares.
///
/// The clock alone is not enough: its resolution is coarse enough that two
/// stores opened in one tick started at the same slot, and a tenant that
/// planted that run of names could exhaust both stores' attempt budgets
/// (cross-cutting pass 3, #3). The process id separates processes, the atomic
/// counter separates opens inside one process, and the clock separates runs.
fn scratch_seed() -> u64 {
    static OPENS: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0);
    let sequence = OPENS.fetch_add(1, Ordering::Relaxed);
    nanos
        ^ u64::from(std::process::id()).rotate_left(32)
        ^ sequence.wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

// Test-only count of content reads through `read_bounded`
// (CAND-R2-INF-CLI03-R3-F3-R1-L9-R1-F3).
//
// `#[cfg(test)]`: compiled out of every shipped build. Thread-local so
// parallel lib tests on other threads cannot pollute a test's
// before/after delta: `put` reads synchronously on the calling thread,
// so a delta of 0 across a `put` proves that `put` read nothing.
// Incremented immediately before `read_to_end`, i.e. after the metadata
// size check -- a refusal from metadata does not count as a read, and a
// control that reads (an identical occupant) increments it by exactly
// one.
#[cfg(test)]
thread_local! {
    static READ_BOUNDED_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Test-only read count on this thread (see `READ_BOUNDED_READS`).
#[cfg(test)]
fn read_bounded_reads() -> u64 {
    READ_BOUNDED_READS.with(|count| count.get())
}

// Test-only count of successful directory syncs through `sync_dir`
// (R2-INF-STORE-03).
//
// `#[cfg(test)]`: compiled out of every shipped build. Thread-local so
// parallel lib tests on other threads cannot pollute a test's
// before/after delta: `put` syncs synchronously on the calling thread,
// so a delta of 0 across a `put` proves that `put` synced nothing.
// Incremented only after the sync succeeded on Unix (in the no-op stub
// off Unix) -- a failed sync does not count, and a control that syncs
// (a fresh put, a fallback commit) increments it by exactly one.
#[cfg(test)]
thread_local! {
    static SYNC_DIR_CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Test-only directory-sync count on this thread (see `SYNC_DIR_CALLS`).
#[cfg(test)]
fn sync_dir_calls() -> u64 {
    SYNC_DIR_CALLS.with(|count| count.get())
}

// Test-only record of the directories `sync_dir` actually synced
// (R2-INF-STORE-03 round 3).
//
// `#[cfg(test)]`: compiled out of every shipped build. Thread-local
// like `SYNC_DIR_CALLS`, and recorded at the same place (after a
// successful sync, or in the no-op stub off Unix), so the two stay
// in step. A counter proves a sync happened but not WHICH directory
// was synced: the round-2 `parent_dir` helper synced the wrong
// directory for `.`/`..` aliases while the counter still read 1.
// The regression tests take a before/after slice of this record, so
// no clearing is needed even when tests share a thread.
#[cfg(test)]
thread_local! {
    static SYNC_DIR_PATHS: std::cell::RefCell<Vec<PathBuf>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Test-only paths `sync_dir` synced on this thread (see
/// `SYNC_DIR_PATHS`).
#[cfg(test)]
fn sync_dir_paths() -> Vec<PathBuf> {
    SYNC_DIR_PATHS.with(|paths| paths.borrow().clone())
}

// Test-only one-shot directory-sync failure (R2-INF-STORE-03 round 2).
//
// `#[cfg(test)]`: compiled out of every shipped build. Thread-local so
// a test arms the failure on its own thread only: the next `sync_dir`
// call on that thread fails with `infinity/store` ("cannot commit
// object") instead of syncing, and disarms itself, so exactly one sync
// fails and the retry that follows syncs for real. A failed sync never
// increments `SYNC_DIR_CALLS`, so the before/after delta across the
// retry proves the retry synced. Both `sync_dir` arms (Unix and the
// non-Unix no-op stub) consult this flag, so the failure injection
// works on every platform the tests run on.
#[cfg(test)]
thread_local! {
    static SYNC_DIR_FAIL_NEXT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Arm a one-shot directory-sync failure on this thread (see
/// `SYNC_DIR_FAIL_NEXT`).
#[cfg(test)]
fn fail_next_sync_dir() {
    SYNC_DIR_FAIL_NEXT.with(|flag| flag.set(true));
}

/// Disarm a one-shot directory-sync failure on this thread, if one is
/// armed. Tests call this defensively at the start of a failure
/// injection so a flag left armed by an earlier test on this thread
/// cannot fail an unrelated sync.
#[cfg(test)]
fn clear_next_sync_dir_failure() {
    SYNC_DIR_FAIL_NEXT.with(|flag| flag.set(false));
}

/// Consume the armed one-shot failure, if any: `true` when this
/// `sync_dir` call must fail instead of syncing.
#[cfg(test)]
fn take_next_sync_dir_failure() -> bool {
    SYNC_DIR_FAIL_NEXT.with(|flag| flag.replace(false))
}

/// Read a regular file no larger than `limit`, refusing links and directories.
///
/// The size is checked from metadata before any allocation, and the read is
/// bounded again so a file that grows after the check still cannot exceed the
/// ceiling.
fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path).map_err(|error| match error.kind() {
        ErrorKind::NotFound => Error::Store("object not found"),
        _ => Error::Store("cannot inspect object"),
    })?;
    if !meta.is_file() {
        return Err(Error::Store("object is not a regular file"));
    }
    if meta.len() > limit {
        return Err(Error::Limit {
            kind: "store object bytes",
            limit,
        });
    }
    let file = File::open(path).map_err(|_| Error::Store("cannot read object"))?;
    // `symlink_metadata` checked the path, but `open` follows links: re-check
    // the opened file. A swapped FIFO blocks `open`; a swapped directory or
    // symlink is caught here. On Unix the device/inode pair also catches a
    // regular file swapped for another regular file between the two calls.
    let opened = file
        .metadata()
        .map_err(|_| Error::Store("cannot inspect object"))?;
    if !opened.is_file() {
        return Err(Error::Store("object is not a regular file"));
    }
    if let (Some(expected), Some(actual)) = (root_identity(&meta), root_identity(&opened)) {
        if expected != actual {
            return Err(Error::Store("object changed while it was opened"));
        }
    }
    let reserve = usize::try_from(opened.len())
        .unwrap_or(usize::MAX)
        .min(1 << 20);
    let mut bytes = Vec::with_capacity(reserve);
    #[cfg(test)]
    READ_BOUNDED_READS.with(|count| count.set(count.get() + 1));
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Store("cannot read object"))?;
    if bytes.len() as u64 > limit {
        return Err(Error::Limit {
            kind: "store object bytes",
            limit,
        });
    }
    Ok(bytes)
}

fn create_new_file(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Persist a directory entry created inside `dir` (R2-INF-STORE-03).
///
/// `File::sync_all` persists a file's data and metadata, but not the
/// directory entry that names it: after `hard_link` (or the fallback
/// `rename`) publishes an object, the entry itself must be synced, or
/// an OS crash / power loss can lose the acknowledged object even
/// though its bytes reached disk. Opening the directory and syncing it
/// persists the entry.
///
/// On Unix `File::open` opens a directory and `sync_all` fsyncs it. On
/// non-Unix std cannot open a directory as a file, so this is a
/// documented no-op there (the same stub pattern as
/// `check_root_ownership`): the `put` still succeeds, and durability
/// of the entry is a platform limitation, not a failure.
///
/// A failed sync fails the `put` with `infinity/store`
/// ("cannot commit object") instead of acknowledging an object whose
/// entry may not survive a crash.
///
/// In test builds a successful sync increments the `SYNC_DIR_CALLS`
/// thread-local counter (see `sync_dir_calls`), so the regression
/// tests can prove the commit path syncs with a before/after delta: on
/// Unix the count rises only after `sync_all` succeeded, so a delta
/// proves the sync happened; off Unix it rises in the no-op stub, so a
/// delta proves the commit path invoked the sync. The counter is
/// thread-local (as `READ_BOUNDED_READS` is) so parallel lib tests on
/// other threads cannot pollute a test's delta.
#[cfg(unix)]
fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(test)]
    if take_next_sync_dir_failure() {
        return Err(Error::Store("cannot commit object"));
    }
    File::open(dir)
        .and_then(|file| file.sync_all())
        .map_err(|_| Error::Store("cannot commit object"))?;
    #[cfg(test)]
    SYNC_DIR_CALLS.with(|count| count.set(count.get() + 1));
    #[cfg(test)]
    SYNC_DIR_PATHS.with(|paths| paths.borrow_mut().push(dir.to_path_buf()));
    Ok(())
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) -> Result<()> {
    #[cfg(test)]
    if take_next_sync_dir_failure() {
        return Err(Error::Store("cannot commit object"));
    }
    #[cfg(test)]
    SYNC_DIR_CALLS.with(|count| count.set(count.get() + 1));
    #[cfg(test)]
    SYNC_DIR_PATHS.with(|paths| paths.borrow_mut().push(_dir.to_path_buf()));
    Ok(())
}

/// The directory that holds `path`'s own entry, resolved through the
/// filesystem (R2-INF-STORE-03 round 3). `create_store_dir` and the
/// existing-root open arm share this so the parent that gets synced
/// cannot drift between the two arms.
///
/// `path` is canonicalized first, so `.` and `..` aliases resolve to
/// the directory they actually name. A lexical parent is wrong for
/// them: `Path::new(".").parent()` is empty, so the round-2 helper
/// synced the store itself for `Store::open(".")`, and
/// `store/child/..` lexically parents to `child`, while the entry
/// that must survive lives in the canonical root's parent.
/// Canonicalizing also resolves symlinks in intermediate components,
/// which is correct too: the entry physically lives in the resolved
/// parent. A symlinked root itself needs no such care: `Store::open`
/// refuses a symlink root (`validate_root_metadata`) before any
/// handle is returned, so the canonical target's parent is never the
/// durability basis for an acknowledged store. The caller must have
/// created or verified `path` already -- both call sites have -- so
/// a canonicalization failure is a creation/open failure
/// (`infinity/store`, "cannot create store directory"), never a
/// silent fallback to the wrong directory. A filesystem root has no
/// parent entry to persist, so this returns `None` for it and the
/// caller syncs nothing.
fn parent_dir(path: &Path) -> Result<Option<PathBuf>> {
    let canonical =
        fs::canonicalize(path).map_err(|_| Error::Store("cannot create store directory"))?;
    Ok(canonical.parent().map(Path::to_path_buf))
}

/// Create the store directory, including missing parents, and persist
/// the creation (R2-INF-STORE-03).
///
/// The store directory is itself an entry in its parent, so the parent
/// is what gets synced: syncing the created directory itself would
/// persist only its metadata, not its name in the parent. The parent
/// is the canonical root's parent (see `parent_dir`): a bare
/// relative name resolves against the current directory, and `.`/`..`
/// aliases resolve to the directory they actually name.
/// Only the store directory's own entry is synced: intermediate
/// directories a recursive create had to make are not individually
/// synced, so a crash could still lose a never-before-seen ancestor
/// path -- the store root is what must survive at its path. A failed
/// parent sync fails the creation with `infinity/store` ("cannot
/// create store directory") instead of handing out a handle over a
/// directory that may vanish.
fn create_store_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder
            .create(path)
            .map_err(|_| Error::Store("cannot create store directory"))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path).map_err(|_| Error::Store("cannot create store directory"))?;
    }
    if let Some(parent) = parent_dir(path)? {
        sync_dir(&parent).map_err(|_| Error::Store("cannot create store directory"))?;
    }
    Ok(())
}

/// `<64 lowercase hex>.ainf`, the only name `len` counts.
fn is_object_name(name: &std::ffi::OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    let Some(stem) = name.strip_suffix(".ainf") else {
        return false;
    };
    stem.len() == 64
        && stem
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// A scratch name: `.` + object name + `.tmp.` + pid + `.` + slot.
fn is_scratch_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix('.') else {
        return false;
    };
    match rest.rsplit_once(".tmp.") {
        Some((inner, tail)) => {
            if !is_scratch_inner(inner) {
                return false;
            }
            let mut parts = tail.split('.');
            matches!(
                (parts.next(), parts.next()),
                (Some(pid), Some(slot))
                    if !pid.is_empty()
                        && pid.bytes().all(|byte| byte.is_ascii_digit())
                        && !slot.is_empty()
                        && slot.bytes().all(|byte| byte.is_ascii_digit())
            ) && parts.next().is_none()
        }
        None => false,
    }
}

/// An envelope path (`<64 hex>.sig`): the name `store_bytes` is called
/// with for a detached signature envelope (`path_for_signature`). An
/// envelope is not content-addressed, so the rename fallback must never
/// publish over one (CAND-R2-INF-CLI03-R3-F3-R1-L9-R1-F4). The suffix
/// rule is deliberately conservative: any `.sig` name fails closed,
/// never only a well-formed one; `store_bytes` is only ever called
/// with a `<64 hex>.sig` envelope or a `<64 hex>.ainf` object, so the
/// conservative rule costs nothing in production.
fn is_envelope_path(dest: &Path) -> bool {
    dest.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.ends_with(".sig"))
}

/// The inner name of a scratch file: an object name (`<64 hex>.ainf`) or an
/// envelope name (`<64 hex>.sig`).
fn is_scratch_inner(inner: &str) -> bool {
    if is_object_name(std::ffi::OsStr::new(inner)) {
        return true;
    }
    let Some(stem) = inner.strip_suffix(".sig") else {
        return false;
    };
    stem.len() == 64
        && stem
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn hex32(hash: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(64);
    for byte in hash {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Report any object-read fault as the one generic store message.
///
/// The path is derived from a hash the caller chose, so an over-sized planted
/// object would otherwise answer `infinity/limit` and tell a prober that the
/// name exists. The same holds for the distinct messages `read_bounded`
/// itself produces ("object not found", "object is not a regular file",
/// "cannot inspect object", "cannot read object", "object changed while it
/// was opened"): passing any of them through would let a prober distinguish
/// an absent name from a planted file (INF-L09). Every fault collapses to
/// "object is absent or unreadable", so `get` has exactly one failure
/// answer whatever the name holds.
fn store_read_fault(_error: Error) -> Error {
    Error::Store("object is absent or unreadable")
}

/// Test-only hook points in the write path
/// (CAND-R2-INF-CLI03-R3-F3-R1-L7-R1-F6).
///
/// The hook is `#[cfg(test)]`: it is compiled out of every shipped build
/// and exists only in the unit-test binary, so it cannot affect production
/// behaviour. The deterministic swap tests arm it to swap the store root
/// at one point of a write and prove the re-checks refuse the write
/// before any byte lands in the swapped directory (see
/// `store_bytes_root_swap_tests` below).
#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum StoreTestHookPoint {
    /// After the first `ensure_root`, before the scratch file is created.
    BeforeScratch,
    /// After the scratch file is created, before the second `ensure_root`.
    AfterScratch,
    /// At the top of `commit`, before the pre-commit `ensure_root`.
    BeforeCommit,
    /// In `commit_fallback`, after the `dest.exists()` check and
    /// before the envelope fail-closed return / the rename
    /// (CAND-R2-INF-CLI03-R3-F3-R1-L9-R1-F4).
    BeforeFallbackRename,
}

/// A test hook: called with the hook point when armed. Factored into
/// a `type` alias so the static below stays a simple type (clippy
/// `type_complexity`).
#[cfg(test)]
type StoreTestHook = Box<dyn Fn(StoreTestHookPoint) + Send + Sync>;

/// The armed test hook, if any. One hook only: the hook tests hold
/// the serial lock below for their whole arming, so two of them never
/// arm it at once, and every hook test clears it before its write
/// returns (a hook left armed by a panicking test is overwritten by
/// the next hook test before its write runs).
#[cfg(test)]
static STORE_TEST_HOOK: std::sync::Mutex<Option<StoreTestHook>> = std::sync::Mutex::new(None);

/// Serialises the hook tests: the hook is process-global, so two hook
/// tests must never arm it at once. Each hook test holds this lock for
/// its whole body.
#[cfg(test)]
static STORE_TEST_HOOK_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Run the armed test hook at `point`, if one is armed. A poisoned lock
/// (a hook closure that panicked) is recovered: the panic already failed
/// the test that armed it, and the hook must not wedge later tests.
#[cfg(test)]
fn invoke_store_test_hook(point: StoreTestHookPoint) {
    let guard = STORE_TEST_HOOK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(hook) = guard.as_ref() {
        hook(point);
    }
}

#[cfg(test)]
mod commit_fallback_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn store() -> (tempfile::TempDir, Store) {
        let directory = tempfile::tempdir().expect("tempdir");
        let store = Store::open(directory.path()).expect("store");
        (directory, store)
    }

    fn scratch(directory: &tempfile::TempDir, bytes: &[u8]) -> PathBuf {
        let path = directory.path().join(".fallback.tmp");
        std::fs::write(&path, bytes).expect("write scratch");
        path
    }

    #[test]
    fn fallback_publishes_the_complete_scratch_file() {
        let (directory, store) = store();
        // The `BeforeFallbackRename` hook tests arm a
        // process-global hook: hold the serial lock for this
        // whole body so this test's `commit_fallback` call
        // cannot fire a hook armed by a concurrent new test
        // (CAND-R2-INF-CLI03-R3-F3-R1-L9-R1-F4).
        let _serial = STORE_TEST_HOOK_SERIAL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let bytes = b"complete object bytes";
        let temp = scratch(&directory, bytes);
        let dest = directory.path().join("object.ainf");
        store
            .commit_fallback(&temp, &dest, bytes)
            .expect("fallback commit");
        assert!(!temp.exists(), "scratch file is moved, not copied");
        assert_eq!(std::fs::read(&dest).expect("read dest"), bytes);
    }

    #[test]
    fn fallback_refuses_to_replace_a_different_object() {
        let (directory, store) = store();
        // The `BeforeFallbackRename` hook tests arm a
        // process-global hook: hold the serial lock for this
        // whole body so this test's `commit_fallback` call
        // cannot fire a hook armed by a concurrent new test
        // (CAND-R2-INF-CLI03-R3-F3-R1-L9-R1-F4).
        let _serial = STORE_TEST_HOOK_SERIAL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let dest = directory.path().join("object.ainf");
        std::fs::write(&dest, b"planted different bytes").expect("plant occupant");
        let bytes = b"new object bytes";
        let temp = scratch(&directory, bytes);
        let error = store
            .commit_fallback(&temp, &dest, bytes)
            .expect_err("a different occupant must be refused");
        assert_eq!(error.code(), "infinity/store");
        assert_eq!(
            std::fs::read(&dest).expect("read dest"),
            b"planted different bytes",
            "the occupant is untouched"
        );
    }

    #[test]
    fn fallback_accepts_an_identical_existing_object() {
        let (directory, store) = store();
        // The `BeforeFallbackRename` hook tests arm a
        // process-global hook: hold the serial lock for this
        // whole body so this test's `commit_fallback` call
        // cannot fire a hook armed by a concurrent new test
        // (CAND-R2-INF-CLI03-R3-F3-R1-L9-R1-F4).
        let _serial = STORE_TEST_HOOK_SERIAL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let bytes = b"already stored bytes";
        let dest = directory.path().join("object.ainf");
        std::fs::write(&dest, bytes).expect("plant occupant");
        let temp = scratch(&directory, bytes);
        store
            .commit_fallback(&temp, &dest, bytes)
            .expect("an identical occupant is a deduplicated no-op");
        assert_eq!(std::fs::read(&dest).expect("read dest"), bytes);
    }

    /// Run one `commit_fallback` with the `BeforeFallbackRename`
    /// hook armed: when it fires it plants `plant` at `dest` (if
    /// `Some`) and counts the firing. Returns the commit result
    /// and the firing count. The serial lock is held for the whole
    /// arming: the hook is process-global, so two hook tests must
    /// never arm it at once (see `run_swapped_write`). The hook is
    /// cleared before returning, even when the commit errors.
    fn run_fallback_with_plant(
        store: &Store,
        temp: &Path,
        dest: &Path,
        bytes: &[u8],
        plant: Option<&[u8]>,
    ) -> (Result<()>, usize) {
        let _serial = STORE_TEST_HOOK_SERIAL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let firings = Arc::new(AtomicUsize::new(0));
        let dest_owned = dest.to_path_buf();
        let plant_owned = plant.map(|b| b.to_vec());
        let firings_hook = Arc::clone(&firings);
        let hook = move |fired: StoreTestHookPoint| {
            if fired == StoreTestHookPoint::BeforeFallbackRename {
                firings_hook.fetch_add(1, Ordering::SeqCst);
                if let Some(planted) = &plant_owned {
                    std::fs::write(&dest_owned, planted).expect("plant dest in the window");
                }
            }
        };
        {
            let mut guard = STORE_TEST_HOOK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = Some(Box::new(hook));
        }
        let result = store.commit_fallback(temp, dest, bytes);
        {
            let mut guard = STORE_TEST_HOOK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = None;
        }
        (result, firings.load(Ordering::SeqCst))
    }

    #[test]
    fn fallback_fails_closed_for_an_envelope_planted_in_the_window() {
        // CAND-R2-INF-CLI03-R3-F3-R1-L9-R1-F4: the reviewer asked
        // for exactly this test -- a hook that creates dest
        // between the existence check and the rename, asserting
        // the destination is not replaced. On unfixed bytes the
        // rename replaces the planted envelope (on Windows too:
        // `fs::rename` is `MoveFileExW` with
        // `MOVEFILE_REPLACE_EXISTING`); on fixed bytes the
        // envelope path fails closed before any rename.
        let (directory, store) = store();
        let bytes = b"new envelope bytes";
        let planted = b"planted envelope bytes";
        let dest = directory.path().join("object.sig");
        let temp = scratch(&directory, bytes);
        let (result, firings) = run_fallback_with_plant(&store, &temp, &dest, bytes, Some(planted));
        assert_eq!(firings, 1, "the hook fired exactly once, in the window");
        assert_eq!(
            std::fs::read(&dest).expect("read dest"),
            planted,
            "the raced envelope must not be replaced"
        );
        let error = result.expect_err("a raced envelope must fail closed");
        assert_eq!(error.code(), "infinity/store");
        assert!(!temp.exists(), "the scratch file is removed");
    }

    #[test]
    fn fallback_fails_closed_for_an_envelope_even_when_uncontested() {
        // The fail-closed arm is not conditional on a race being
        // observed: on a filesystem without hard links no atomic
        // no-replace publish exists for envelopes at all, so even
        // an uncontested envelope commit fails closed with
        // `infinity/store` and publishes nothing. On a filesystem
        // with hard links this path is never reached and
        // `put_signed` is unaffected.
        let (directory, store) = store();
        let bytes = b"envelope bytes";
        let dest = directory.path().join("object.sig");
        let temp = scratch(&directory, bytes);
        let (result, firings) = run_fallback_with_plant(&store, &temp, &dest, bytes, None);
        assert_eq!(firings, 1, "the hook fired exactly once, in the window");
        assert!(
            !dest.exists(),
            "an uncontested envelope must not be published by the rename fallback"
        );
        let error = result.expect_err("an uncontested envelope must fail closed");
        assert_eq!(error.code(), "infinity/store");
        assert!(!temp.exists(), "the scratch file is removed");
    }

    #[test]
    fn fallback_still_publishes_an_object_planted_identical_in_the_window() {
        // The rename fallback stays for content-addressed object
        // paths: the bytes at the name are identical by hash, so
        // a replacement in the window converges instead of
        // corrupting.
        let (directory, store) = store();
        let bytes = b"already stored bytes";
        let dest = directory.path().join("object.ainf");
        let temp = scratch(&directory, bytes);
        let (result, firings) = run_fallback_with_plant(&store, &temp, &dest, bytes, Some(bytes));
        assert_eq!(firings, 1, "the hook fired exactly once, in the window");
        result.expect("an identical occupant in the window is a no-op");
        assert_eq!(std::fs::read(&dest).expect("read dest"), bytes);
        assert!(!temp.exists(), "the scratch file is moved, not copied");
    }

    #[test]
    fn fallback_replaces_a_differently_planted_object() {
        // The object path keeps the old rename behaviour: a
        // different occupant planted in the window is replaced.
        // In production the bytes are the validated canonical
        // image for that hash, so the replacement converges the
        // store to the image (a reader validates whatever it
        // finds); only the envelope path, whose bytes are not
        // content-addressed, fails closed.
        let (directory, store) = store();
        let bytes = b"new object bytes";
        let planted = b"planted different bytes";
        let dest = directory.path().join("object.ainf");
        let temp = scratch(&directory, bytes);
        let (result, firings) = run_fallback_with_plant(&store, &temp, &dest, bytes, Some(planted));
        assert_eq!(firings, 1, "the hook fired exactly once, in the window");
        result.expect("the object path still publishes through the rename");
        assert_eq!(std::fs::read(&dest).expect("read dest"), bytes);
        assert!(!temp.exists(), "the scratch file is moved, not copied");
    }
}

#[cfg(test)]
mod validate_root_metadata_tests {
    use super::*;

    fn metadata(path: &Path) -> fs::Metadata {
        fs::symlink_metadata(path).expect("metadata")
    }

    #[test]
    fn accepts_a_plain_directory_and_reports_its_identity() {
        let directory = tempfile::tempdir().expect("tempdir");
        let root = directory.path().join("store");
        fs::create_dir(&root).expect("create");
        let identity =
            validate_root_metadata(&metadata(&root), false).expect("a plain directory is accepted");
        // On Unix the identity must always be present: a root opened
        // without one would leave `ensure_root` blind to a later swap.
        #[cfg(unix)]
        assert!(identity.is_some(), "a Unix root must carry an identity");
        #[cfg(not(unix))]
        assert!(identity.is_none(), "no stable identity exists off Unix");
    }

    #[test]
    fn refuses_a_non_directory() {
        let directory = tempfile::tempdir().expect("tempdir");
        let root = directory.path().join("store");
        fs::write(&root, b"not a directory").expect("file fixture");
        let error = validate_root_metadata(&metadata(&root), false)
            .expect_err("a non-directory is refused");
        assert_eq!(error.code(), "infinity/store");
        assert!(
            format!("{error}").contains("store root is not a directory"),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_symlink() {
        let directory = tempfile::tempdir().expect("tempdir");
        let target = directory.path().join("target");
        fs::create_dir(&target).expect("target");
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        let error =
            validate_root_metadata(&metadata(&link), false).expect_err("a symlink is refused");
        assert_eq!(error.code(), "infinity/store");
        assert!(
            format!("{error}").contains("store root is a symbolic link"),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_group_or_world_writable_directory() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().expect("tempdir");
        let root = directory.path().join("store");
        fs::create_dir(&root).expect("create");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o777)).expect("chmod");
        let error = validate_root_metadata(&metadata(&root), false)
            .expect_err("a group- or world-writable directory is refused");
        assert_eq!(error.code(), "infinity/store");
        assert!(
            format!("{error}").contains("store root is group- or world-writable"),
            "{error}"
        );

        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).expect("chmod");
        validate_root_metadata(&metadata(&root), false).expect("a 0755 directory is accepted");
    }

    /// R2-INF-STORE-02: the ownership predicate distinguishes the
    /// process euid from any other uid, with synthetic uids -- no
    /// foreign-owned directory is needed to prove the comparison.
    #[cfg(unix)]
    #[test]
    fn ownership_predicate_distinguishes_own_and_foreign_uids() {
        let own = rustix::process::geteuid().as_raw();
        assert!(!is_foreign_owner(own), "the euid itself is never foreign");
        let foreign = if own == 0 { 1 } else { 0 };
        assert!(is_foreign_owner(foreign), "any other uid is foreign");
    }

    /// R2-INF-STORE-02: the ownership check accepts a directory the
    /// process owns (its tempdir), proving the metadata plumbing on
    /// the accept path; the refusal path is proven end-to-end by
    /// `tests/r2_inf_store_02_tests.rs::open_refuses_a_foreign_owned_root`.
    #[cfg(unix)]
    #[test]
    fn ownership_check_accepts_an_own_directory() {
        let directory = tempfile::tempdir().expect("tempdir");
        let root = directory.path().join("store");
        fs::create_dir(&root).expect("create");
        check_root_ownership(&metadata(&root)).expect("an own directory is accepted");
    }

    /// CAND-R2-INF-CLI03-R3-F3-R1-A4: a Windows junction (a mount-point
    /// reparse point) at the store root is refused. The standard library
    /// reports a junction as a symbolic link on Windows
    /// (`FileType::is_symlink` is a reparse-point-bit check there), so the
    /// existing symlink branch refuses it; this test pins that behaviour
    /// so a future `std` change that narrows `is_symlink` to the symlink
    /// tag cannot silently open a junction root. `mklink /J` needs no
    /// privilege, unlike a symlink.
    #[cfg(windows)]
    #[test]
    fn refuses_a_junction() {
        let directory = tempfile::tempdir().expect("tempdir");
        let target = directory.path().join("target");
        fs::create_dir(&target).expect("target");
        let link = directory.path().join("link");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .status()
            .expect("mklink runs");
        assert!(status.success(), "mklink /J failed: {status}");
        let error =
            validate_root_metadata(&metadata(&link), false).expect_err("a junction is refused");
        assert_eq!(error.code(), "infinity/store");
        assert!(
            format!("{error}").contains("store root is a symbolic link"),
            "{error}"
        );
    }
}

#[cfg(test)]
mod store_bytes_root_swap_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    /// A store at `directory/store`, owning the tempdir the swap tests
    /// use. The paths are derived from the tempdir, so the fixture
    /// owns the only handle on it: `attacker` is the directory swapped
    /// into place, `moved` is where the real root is renamed aside to.
    struct SwapFixture {
        directory: tempfile::TempDir,
        store: Store,
    }

    impl SwapFixture {
        fn new() -> Self {
            let directory = tempfile::tempdir().expect("tempdir");
            let attacker = directory.path().join("attacker");
            fs::create_dir(&attacker).expect("attacker dir");
            let root = directory.path().join("store");
            let store = Store::open(&root).expect("store");
            Self { directory, store }
        }

        fn root(&self) -> PathBuf {
            self.directory.path().join("store")
        }

        fn moved(&self) -> PathBuf {
            self.directory.path().join("moved")
        }

        fn attacker(&self) -> PathBuf {
            self.directory.path().join("attacker")
        }

        fn dest(&self) -> PathBuf {
            self.root().join(format!("{}.ainf", hex32(&[0x11; 32])))
        }

        /// The byte-bearing scratch files under `dir`, if any: a write
        /// refused by a re-check must leave none behind. A zero-byte
        /// scratch name may remain (its directory was renamed away, so
        /// the path-based removal cannot reach it) -- what matters is
        /// that it holds no bytes.
        fn byte_bearing_scratch(dir: &Path) -> Vec<PathBuf> {
            let Ok(entries) = fs::read_dir(dir) else {
                return Vec::new();
            };
            entries
                .flatten()
                .filter_map(|entry| {
                    let name = entry.file_name();
                    let name = name.to_str()?;
                    if !is_scratch_name(name) {
                        return None;
                    }
                    let path = entry.path();
                    let len = fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
                    if len > 0 {
                        Some(path)
                    } else {
                        None
                    }
                })
                .collect()
        }

        /// The object files under `dir`, if any: a refused write must
        /// publish none.
        fn objects(dir: &Path) -> Vec<PathBuf> {
            let Ok(entries) = fs::read_dir(dir) else {
                return Vec::new();
            };
            entries
                .flatten()
                .filter_map(|entry| {
                    let name = entry.file_name();
                    let name = name.to_str()?;
                    if is_object_name(std::ffi::OsStr::new(name)) {
                        Some(entry.path())
                    } else {
                        None
                    }
                })
                .collect()
        }
    }

    /// Rename the real root aside and move the attacker directory into
    /// its place. Runs only where no file is open inside the root: at
    /// BeforeScratch on every platform, and at AfterScratch /
    /// BeforeCommit on Unix only. On Windows a rename fails while the
    /// scratch file is open (probe: scratch/cli03l7f6/rename-probe.rs,
    /// os error 5), so those two points break the root pin on Windows
    /// instead (see `break_root_pin`).
    fn swap_root(root: &Path, moved: &Path, attacker: &Path) {
        fs::rename(root, moved).expect("move the root aside");
        fs::rename(attacker, root).expect("move the attacker dir into place");
    }

    /// Break the Windows root pin: the pin file is the only identity
    /// Windows checks, so removing it makes `ensure_root` refuse the
    /// root exactly as a swapped directory would (`read_pin` returns
    /// `None`, not the pinned digest). The directory itself is never
    /// moved, so this arm works while the scratch file is open.
    #[cfg(windows)]
    fn break_root_pin(root: &Path) {
        fs::remove_file(pin_path(root)).expect("remove the pin file");
    }

    /// Arm the hook at `point` with the swap for that point, run one
    /// `store_bytes` write, and return the error, the number of times
    /// the BeforeCommit hook fired, and the fixture for the assertions.
    /// The serial lock is held for the whole arming: the hook is
    /// process-global, so two hook tests must never arm it at once.
    /// The commit-firings count is the arming that proves the write did
    /// (or did not) reach commit: the BeforeCommit hook fires only
    /// after a successful write, so a swap refused by the post-scratch
    /// re-check must show zero firings.
    fn run_swapped_write(point: StoreTestHookPoint) -> (Error, usize, SwapFixture) {
        let _serial = STORE_TEST_HOOK_SERIAL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let fixture = SwapFixture::new();
        let commit_firings = Arc::new(AtomicUsize::new(0));
        let root = fixture.root();
        let moved = fixture.moved();
        let attacker = fixture.attacker();
        let firings = Arc::clone(&commit_firings);
        let hook = move |fired: StoreTestHookPoint| {
            if fired == StoreTestHookPoint::BeforeCommit {
                firings.fetch_add(1, Ordering::SeqCst);
            }
            if fired == point {
                match point {
                    StoreTestHookPoint::BeforeScratch => {
                        swap_root(&root, &moved, &attacker);
                    }
                    StoreTestHookPoint::AfterScratch | StoreTestHookPoint::BeforeCommit => {
                        #[cfg(unix)]
                        swap_root(&root, &moved, &attacker);
                        #[cfg(windows)]
                        break_root_pin(&root);
                    }
                    StoreTestHookPoint::BeforeFallbackRename => {
                        unreachable!("run_swapped_write never arms BeforeFallbackRename");
                    }
                }
            }
        };
        {
            let mut guard = STORE_TEST_HOOK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = Some(Box::new(hook));
        }
        let error = fixture
            .store
            .store_bytes(&fixture.dest(), b"swap-test object bytes")
            .expect_err("a swapped root must be refused");
        {
            let mut guard = STORE_TEST_HOOK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = None;
        }
        (error, commit_firings.load(Ordering::SeqCst), fixture)
    }

    /// A refused write: the error is `infinity/store` naming the root
    /// change, the write reached commit exactly `want_firings` times,
    /// and no object or byte-bearing scratch file lands in either
    /// directory.
    fn assert_refused(
        error: &Error,
        commit_firings: usize,
        want_firings: usize,
        fixture: &SwapFixture,
    ) {
        assert_eq!(error.code(), "infinity/store");
        assert!(
            format!("{error}").contains("store root changed since it was opened"),
            "{error}"
        );
        assert_eq!(
            commit_firings, want_firings,
            "the write must reach commit exactly {want_firings} time(s)"
        );
        assert!(
            SwapFixture::objects(&fixture.root()).is_empty(),
            "no object may be published into the swapped-in directory"
        );
        assert!(
            SwapFixture::objects(&fixture.moved()).is_empty(),
            "no object may be published into the moved-aside root"
        );
        assert!(
            SwapFixture::byte_bearing_scratch(&fixture.root()).is_empty(),
            "no byte-bearing scratch file may remain in the swapped-in directory"
        );
        assert!(
            SwapFixture::byte_bearing_scratch(&fixture.moved()).is_empty(),
            "no byte-bearing scratch file may remain in the moved-aside root"
        );
    }

    #[test]
    fn a_swap_between_the_first_check_and_the_scratch_create_is_refused_before_any_write() {
        let (error, commit_firings, fixture) = run_swapped_write(StoreTestHookPoint::BeforeScratch);
        // The swap lands before the scratch file is created, so the
        // temp is created in the attacker directory -- and the
        // post-scratch re-check must refuse the write before any byte
        // is written, so commit is never reached (zero firings).
        assert_refused(&error, commit_firings, 0, &fixture);
    }

    #[test]
    fn a_swap_after_the_scratch_create_is_refused_before_any_write() {
        let (error, commit_firings, fixture) = run_swapped_write(StoreTestHookPoint::AfterScratch);
        // The temp is created in the real root and the swap lands
        // before any byte is written, so the post-scratch re-check
        // must refuse the write before the write, and commit is never
        // reached (zero firings). The temp itself holds no bytes yet.
        assert_refused(&error, commit_firings, 0, &fixture);
    }

    #[test]
    fn a_swap_before_commit_is_refused_and_leaves_no_byte_bearing_scratch() {
        let (error, commit_firings, fixture) = run_swapped_write(StoreTestHookPoint::BeforeCommit);
        // The bytes were written and synced before the swap, so the
        // write reached commit (one firing) -- and the pre-commit
        // re-check must refuse to publish them. The scratch file is
        // truncated through its still-open handle, so no byte-bearing
        // scratch file remains in either directory.
        assert_refused(&error, commit_firings, 1, &fixture);
    }

    /// R2-INF-STORE-01 (b): a root chmodded world-writable at the
    /// pre-commit hook point is refused by the pre-commit `ensure_root`
    /// re-check, and no object is published. Unix only: the policy is
    /// a mode-bit check. The hook fires after the bytes are written
    /// and synced, so the writability message itself pins the refusal
    /// to the pre-commit check: the first and post-scratch checks ran
    /// while the root was still 0700, before the hook chmodded it.
    /// No commit-firings assertion: the hook is process-global, so a
    /// concurrent non-hook write in the same lib-test process can fire
    /// it too and the count is not deterministic under parallel test
    /// execution (the full-suite lib run showed 2 firings). The mode
    /// is restored to 0700 before the assertions so the fixture reads
    /// the real root. The hook chmod ignores its result: a stale path
    /// (a hook left armed by a panicking test) must not panic inside
    /// another test's write; a chmod that fails on this test's own
    /// write still fails the test, at the refusal assertion below.
    #[cfg(unix)]
    #[test]
    fn a_root_chmodded_world_writable_before_commit_is_refused_at_commit() {
        use std::os::unix::fs::PermissionsExt;

        let _serial = STORE_TEST_HOOK_SERIAL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let fixture = SwapFixture::new();
        let root = fixture.root();
        let hook = move |fired: StoreTestHookPoint| {
            if fired == StoreTestHookPoint::BeforeCommit {
                let _ = fs::set_permissions(&root, fs::Permissions::from_mode(0o777));
            }
        };
        {
            let mut guard = STORE_TEST_HOOK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = Some(Box::new(hook));
        }
        let error = fixture
            .store
            .store_bytes(&fixture.dest(), b"swap-test object bytes")
            .expect_err("a world-writable root must be refused at commit");
        {
            let mut guard = STORE_TEST_HOOK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = None;
        }
        let _ = fs::set_permissions(&fixture.root(), fs::Permissions::from_mode(0o700));
        assert_eq!(error.code(), "infinity/store");
        assert!(
            format!("{error}").contains("store root is group- or world-writable"),
            "{error}"
        );
        assert!(
            SwapFixture::objects(&fixture.root()).is_empty(),
            "no object may be published into the widened root"
        );
        assert!(
            SwapFixture::byte_bearing_scratch(&fixture.root()).is_empty(),
            "no byte-bearing scratch file may remain in the widened root"
        );
    }
}

#[cfg(test)]
mod ceiling_occupant_tests {
    use super::*;

    /// A minimal valid canonical image, mirroring `tests/store_tests.rs`.
    fn image() -> Vec<u8> {
        let mut module = InfinityModule::new();
        let name = module.push(crate::Inode::Str("stored".into()));
        let secret = module.push(crate::Inode::Secret(crate::SecretBytes::from(
            "store-canary",
        )));
        let root = module.push(crate::Inode::Table {
            fields: vec![("name".into(), name), ("secret".into(), secret)],
        });
        module.set_root(Some(root));
        encode_with_limits(&module, Limits::default()).expect("encode")
    }

    fn store() -> (tempfile::TempDir, Store) {
        let directory = tempfile::tempdir().expect("tempdir");
        let store = Store::open(directory.path()).expect("store");
        (directory, store)
    }

    /// Plant a file of exactly `len` bytes at `path` that consumes (almost)
    /// no disk. On Windows the NTFS sparse flag must be set first: probes in
    /// scratch proved `set_len`, seek+write, and the creation-time sparse
    /// attribute each allocate the full 1 GiB without it, while `fsutil
    /// sparse setflag` + `set_len` leaves zero allocated ranges
    /// (sparse-probe-r4.raw.log). `fsutil` is a guaranteed-present Windows
    /// system tool; the test fails closed if it is missing or refuses.
    /// Elsewhere `set_len` (ftruncate) is natively sparse. Shelling out
    /// from a test has precedent here (`tests/marathon_store_tests.rs`
    /// runs cargo the same way).
    #[cfg(windows)]
    fn plant_sparse(path: &Path, len: u64) {
        use std::process::Command;
        std::fs::File::create(path).expect("create plant");
        let status = Command::new("fsutil")
            .args(["sparse", "setflag"])
            .arg(path.as_os_str())
            .status()
            .expect("run fsutil");
        assert!(status.success(), "fsutil sparse setflag must succeed");
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .expect("reopen plant");
        file.set_len(len).expect("set_len plant");
        assert_eq!(
            std::fs::metadata(path).expect("plant metadata").len(),
            len,
            "planted file has the ceiling length"
        );
    }

    #[cfg(not(windows))]
    fn plant_sparse(path: &Path, len: u64) {
        let file = std::fs::File::create(path).expect("create plant");
        file.set_len(len).expect("set_len plant");
        assert_eq!(
            std::fs::metadata(path).expect("plant metadata").len(),
            len,
            "planted file has the ceiling length"
        );
    }

    /// The refusal every occupant test asserts: one store code, so a caller
    /// cannot distinguish absent, oversized and mismatched objects.
    fn assert_refused(error: &Error) {
        assert_eq!(error.code(), "infinity/store");
        assert!(
            error
                .to_string()
                .contains("object exists with different bytes"),
            "error: {error}"
        );
    }

    /// CAND-R2-INF-CLI03-R3-F3-R1-L9-R1-F3 (row 1285): a planted occupant
    /// exactly at the ceiling (the default 1 GiB) must be refused from
    /// metadata, without reading it. The counter delta across the `put`
    /// is 0: no `read_bounded` read happened on this thread.
    #[test]
    fn put_refuses_a_ceiling_sized_occupant_without_reading_it() {
        let (_directory, store) = store();
        let image = image();
        let hash = crate::content_hash(&image).expect("content hash");
        let path = store.path_for(&hash);
        plant_sparse(&path, store.object_limit());
        assert_eq!(
            std::fs::metadata(&path).expect("plant metadata").len(),
            1 << 30,
            "the occupant is exactly at the 1 GiB ceiling"
        );
        let before = read_bounded_reads();
        let error = store
            .put(&image)
            .expect_err("a ceiling occupant must be refused");
        assert_refused(&error);
        assert_eq!(
            read_bounded_reads() - before,
            0,
            "put read the occupant instead of refusing it from metadata"
        );
        assert_eq!(
            std::fs::metadata(&path).expect("plant metadata").len(),
            1 << 30,
            "the occupant is untouched"
        );
    }

    /// Control for the counter (row 1285): the identical-occupant `put`
    /// DOES read, exactly once. If this test ever reports 0, the counter
    /// is broken -- a 0 in the refusal tests would then prove nothing.
    /// It also pins the normal path: a second `put` of identical bytes is
    /// still the deduplicated no-op.
    #[test]
    fn put_reads_an_identical_occupant_once() {
        let (_directory, store) = store();
        let image = image();
        let hash = store.put(&image).expect("first put");
        let before = read_bounded_reads();
        assert_eq!(store.put(&image).expect("dedupe"), hash);
        assert_eq!(
            read_bounded_reads() - before,
            1,
            "the counter must see the one occupant read"
        );
        assert_eq!(store.len(), 1);
    }

    /// Any length mismatch refuses without reading, not only a
    /// ceiling-sized one: a small different-bytes occupant costs no read.
    #[test]
    fn put_refuses_a_different_small_occupant_without_reading_it() {
        let (_directory, store) = store();
        let image = image();
        let hash = crate::content_hash(&image).expect("content hash");
        let path = store.path_for(&hash);
        let occupant = vec![7u8; image.len() + 1];
        std::fs::write(&path, &occupant).expect("plant occupant");
        let before = read_bounded_reads();
        let error = store
            .put(&image)
            .expect_err("a different occupant must be refused");
        assert_refused(&error);
        assert_eq!(
            read_bounded_reads() - before,
            0,
            "put read the occupant instead of refusing it from metadata"
        );
        assert_eq!(
            std::fs::read(&path).expect("read occupant"),
            occupant,
            "the occupant is untouched"
        );
    }

    /// Equal length still reads and compares: a same-length different
    /// occupant is refused, but only after the one read that proves the
    /// bytes differ. This pins the normal path's behaviour for the
    /// equal-length case the fix keeps.
    #[test]
    fn put_reads_an_equal_length_different_occupant_and_refuses_it() {
        let (_directory, store) = store();
        let image = image();
        let hash = crate::content_hash(&image).expect("content hash");
        let path = store.path_for(&hash);
        let mut occupant = image.clone();
        let last = occupant.len() - 1;
        occupant[last] ^= 0x01;
        std::fs::write(&path, &occupant).expect("plant occupant");
        let before = read_bounded_reads();
        let error = store
            .put(&image)
            .expect_err("a different occupant must be refused");
        assert_refused(&error);
        assert_eq!(
            read_bounded_reads() - before,
            1,
            "the equal-length path must read once to compare"
        );
    }

    /// `compare_existing` (the commit-race path) refuses a ceiling-sized
    /// occupant from metadata without reading it, and accepts an identical
    /// occupant after exactly one read.
    #[test]
    fn compare_existing_refuses_a_ceiling_sized_occupant_without_reading_it() {
        let (directory, store) = store();
        let image = image();
        let dest = directory.path().join("object.ainf");
        plant_sparse(&dest, store.object_limit());
        let before = read_bounded_reads();
        let error = store
            .compare_existing(&dest, &image)
            .expect_err("a ceiling occupant must be refused");
        assert_refused(&error);
        assert_eq!(
            read_bounded_reads() - before,
            0,
            "compare_existing read the occupant instead of refusing it from metadata"
        );
        std::fs::write(&dest, &image).expect("plant identical occupant");
        let before = read_bounded_reads();
        store
            .compare_existing(&dest, &image)
            .expect("an identical occupant is accepted");
        assert_eq!(
            read_bounded_reads() - before,
            1,
            "the counter must see the one occupant read"
        );
    }
}

#[cfg(test)]
mod dir_sync_tests {
    use super::*;

    /// A minimal valid canonical image, mirroring `tests/store_tests.rs`
    /// and `ceiling_occupant_tests::image` above.
    fn image() -> Vec<u8> {
        let mut module = InfinityModule::new();
        let name = module.push(crate::Inode::Str("stored".into()));
        let secret = module.push(crate::Inode::Secret(crate::SecretBytes::from(
            "store-canary",
        )));
        let root = module.push(crate::Inode::Table {
            fields: vec![("name".into(), name), ("secret".into(), secret)],
        });
        module.set_root(Some(root));
        encode_with_limits(&module, Limits::default()).expect("encode")
    }

    fn store() -> (tempfile::TempDir, Store) {
        let directory = tempfile::tempdir().expect("tempdir");
        let store = Store::open(directory.path()).expect("store");
        (directory, store)
    }

    /// Hold the hook serial while a measured write runs.
    ///
    /// The write path fires the process-global test hook
    /// (`BeforeCommit`, `BeforeFallbackRename`) in test builds, so a
    /// `put` or `commit_fallback` that runs while another hook test is
    /// armed would fire that test's hook on this thread -- a swap hook
    /// would move a foreign fixture and panic here -- and a concurrent
    /// hook test would count this test's commit as its own firing. The
    /// serial lock is what the hook tests hold for their whole arming
    /// (see `run_fallback_with_plant`); holding it here keeps the
    /// measurement clean both ways. The sync counter itself is
    /// thread-local, so only the hook needs this. `Store::open` (the
    /// create-directory test) traverses no hook point, so it takes no
    /// lock, and neither do the direct `sync_dir` tests.
    fn hold_hook_serial() -> std::sync::MutexGuard<'static, ()> {
        STORE_TEST_HOOK_SERIAL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// R2-INF-STORE-03: a fresh `put` must sync the store directory
    /// exactly once. The hard-link commit creates the object entry, and
    /// only the directory sync persists that entry: without it an
    /// acknowledged `put` can vanish on an OS crash or power loss even
    /// though the scratch file was synced.
    #[test]
    fn put_syncs_the_store_directory() {
        let (_directory, store) = store();
        let image = image();
        let _serial = hold_hook_serial();
        let before = sync_dir_calls();
        store.put(&image).expect("put");
        assert_eq!(
            sync_dir_calls() - before,
            1,
            "a fresh put must sync the store directory exactly once"
        );
    }

    /// R2-INF-STORE-03: the fallback commit must sync the store
    /// directory too. The rename publishes the object entry, and the
    /// same entry-persistence gap applies as on the hard-link path.
    #[test]
    fn fallback_commit_syncs_the_store_directory() {
        let (directory, store) = store();
        let bytes = b"fallback object bytes";
        let temp = directory.path().join(".fallback.tmp");
        std::fs::write(&temp, bytes).expect("write scratch");
        let dest = directory.path().join("object.ainf");
        let _serial = hold_hook_serial();
        let before = sync_dir_calls();
        store
            .commit_fallback(&temp, &dest, bytes)
            .expect("fallback commit");
        assert_eq!(
            sync_dir_calls() - before,
            1,
            "a fallback commit must sync the store directory exactly once"
        );
    }

    /// R2-INF-STORE-03: creating the store directory must sync its
    /// parent exactly once. The parent sync is what persists the new
    /// directory's own entry: syncing the created directory itself
    /// would persist only its metadata, not its name in the parent.
    #[test]
    fn creating_the_store_directory_syncs_its_parent() {
        let directory = tempfile::tempdir().expect("tempdir");
        let missing = directory.path().join("nested").join("store");
        let before = sync_dir_calls();
        Store::open(&missing).expect("open creates the store");
        assert_eq!(
            sync_dir_calls() - before,
            1,
            "creating the store directory must sync its parent exactly once"
        );
    }

    /// R2-INF-STORE-03: the `.sig` envelope funnels through
    /// `store_bytes` -> `commit` exactly like an object (`put_signed`
    /// calls `store_bytes` with the envelope path), so one signed put
    /// syncs the store directory twice -- once for the image, once for
    /// the envelope -- and the envelope entry is durable too.
    #[test]
    #[cfg(feature = "signatures")]
    fn put_signed_syncs_the_store_directory_twice() {
        let (_directory, store) = store();
        let signed = SignedImage::sign_with_seed(image(), &[9u8; 32]).expect("sign");
        let _serial = hold_hook_serial();
        let before = sync_dir_calls();
        store.put_signed(&signed).expect("put signed");
        assert_eq!(
            sync_dir_calls() - before,
            2,
            "a signed put must sync the store directory twice: image and envelope"
        );
    }

    /// R2-INF-STORE-03: `sync_dir` on an existing directory succeeds.
    /// On Unix this opens the directory and fsyncs it for real; off
    /// Unix it is the documented no-op, and the `put` still succeeds.
    #[test]
    fn sync_dir_accepts_an_existing_directory() {
        let directory = tempfile::tempdir().expect("tempdir");
        sync_dir(directory.path()).expect("an existing directory syncs");
    }

    /// R2-INF-STORE-03: on Unix a missing directory cannot be synced,
    /// and the failure is `infinity/store` ("cannot commit object") so
    /// the `put` fails instead of acknowledging an object whose entry
    /// may not survive a crash.
    #[test]
    #[cfg(unix)]
    fn sync_dir_refuses_a_missing_directory() {
        let directory = tempfile::tempdir().expect("tempdir");
        let missing = directory.path().join("no-such-dir");
        let error = sync_dir(&missing).expect_err("a missing directory cannot sync");
        assert_eq!(error.code(), "infinity/store");
        assert!(
            error.to_string().contains("cannot commit object"),
            "unexpected sync_dir error: {error}"
        );
    }

    /// R2-INF-STORE-03: off Unix the directory sync is a documented
    /// no-op, so it never fails a `put` -- including for a path that
    /// does not exist, where the Unix implementation errors.
    #[test]
    #[cfg(not(unix))]
    fn sync_dir_is_a_noop_off_unix() {
        let directory = tempfile::tempdir().expect("tempdir");
        let missing = directory.path().join("no-such-dir");
        sync_dir(&missing).expect("dir sync is a documented no-op off Unix");
    }

    /// R2-INF-STORE-03 round 2 (MEDIUM 1): a `put` whose directory
    /// sync fails leaves the linked entry in place but unacknowledged.
    /// The retry takes `put`'s identical-bytes arm, so it must sync
    /// the store directory before acknowledging the object: a retry
    /// that succeeds with a sync delta of zero acknowledges an entry
    /// that may still vanish on power loss.
    #[test]
    fn retry_after_failed_directory_sync_syncs_on_put() {
        let (_directory, store) = store();
        let image = image();
        let _serial = hold_hook_serial();
        clear_next_sync_dir_failure();
        fail_next_sync_dir();
        let error = store
            .put(&image)
            .expect_err("a failed directory sync must fail the put");
        assert_eq!(error.code(), "infinity/store");
        assert_eq!(
            store.len(),
            1,
            "the failed put left the linked entry in place"
        );
        let before = sync_dir_calls();
        let hash = store
            .put(&image)
            .expect("the retry after a failed sync must succeed");
        assert_eq!(
            sync_dir_calls() - before,
            1,
            "the retry must sync the store directory exactly once"
        );
        store.get(&hash).expect("the retried object reads back");
    }

    /// R2-INF-STORE-03 round 2 (MEDIUM 1): the `.sig` envelope
    /// funnels through `store_bytes` -> `commit` exactly like an
    /// object, so a failed envelope sync must be repaired by the
    /// retry too. The one-shot failure is armed by a `BeforeCommit`
    /// hook on the second commit (the envelope's): the first commit
    /// is the image's, and arming there would fail the image sync
    /// instead. The retry then acknowledges the image through `put`'s
    /// identical-bytes arm and the envelope through
    /// `compare_existing`, so the sync delta across the retry must be
    /// exactly two -- one per deduplicated entry.
    #[test]
    #[cfg(feature = "signatures")]
    fn retry_after_failed_directory_sync_syncs_on_put_signed() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (_directory, store) = store();
        let signed = SignedImage::sign_with_seed(image(), &[9u8; 32]).expect("sign");
        let hash = signed
            .content_hash_with_limits(store.limits())
            .expect("signed image hash");
        let _serial = hold_hook_serial();
        clear_next_sync_dir_failure();
        let commits = Arc::new(AtomicUsize::new(0));
        let commits_hook = Arc::clone(&commits);
        let hook = move |fired: StoreTestHookPoint| {
            if fired == StoreTestHookPoint::BeforeCommit
                && commits_hook.fetch_add(1, Ordering::SeqCst) == 1
            {
                fail_next_sync_dir();
            }
        };
        {
            let mut guard = STORE_TEST_HOOK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = Some(Box::new(hook));
        }
        let result = store.put_signed(&signed);
        {
            let mut guard = STORE_TEST_HOOK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *guard = None;
        }
        let error = result.expect_err("a failed envelope sync must fail the signed put");
        assert_eq!(error.code(), "infinity/store");
        assert_eq!(
            store.len(),
            1,
            "the failed signed put left the linked image entry in place"
        );
        assert!(
            store
                .get_signature(&hash)
                .expect("inspect the envelope")
                .is_some(),
            "the failed signed put left the linked envelope entry in place"
        );
        let before = sync_dir_calls();
        let retried = store
            .put_signed(&signed)
            .expect("the retry after a failed sync must succeed");
        assert_eq!(retried, hash, "the retry acknowledges the same object");
        assert_eq!(
            sync_dir_calls() - before,
            2,
            "the retry must sync once for the deduplicated image and once for the deduplicated envelope"
        );
    }

    /// R2-INF-STORE-03 round 2 (MEDIUM 1): the fallback-existing arm
    /// resolves through `compare_existing`, so an identical occupant
    /// must be acknowledged only after syncing the store directory:
    /// without the sync the acknowledgement covers an entry that may
    /// still vanish on power loss.
    #[test]
    fn fallback_existing_arm_syncs_the_store_directory() {
        let (directory, store) = store();
        let bytes = b"already stored bytes";
        let dest = directory.path().join("object.ainf");
        std::fs::write(&dest, bytes).expect("plant occupant");
        let temp = directory.path().join(".fallback.tmp");
        std::fs::write(&temp, bytes).expect("write scratch");
        let _serial = hold_hook_serial();
        let before = sync_dir_calls();
        store
            .commit_fallback(&temp, &dest, bytes)
            .expect("an identical occupant is a deduplicated no-op");
        assert_eq!(
            sync_dir_calls() - before,
            1,
            "the fallback-existing arm must sync the store directory exactly once"
        );
        assert_eq!(std::fs::read(&dest).expect("read dest"), bytes);
    }

    /// R2-INF-STORE-03 round 2 (MEDIUM 2): `create_store_dir` leaves
    /// the newly created root behind when syncing its parent fails, so
    /// reopening that leftover root must sync the parent before the
    /// handle is returned -- otherwise the root's own directory entry
    /// stays non-durable while later puts only sync the root itself.
    /// The reopen is required to fail while the parent sync fails, and
    /// to sync its parent exactly once when it succeeds.
    #[test]
    fn reopening_a_root_left_by_a_failed_creation_syncs_its_parent() {
        let directory = tempfile::tempdir().expect("tempdir");
        let missing = directory.path().join("nested").join("store");
        clear_next_sync_dir_failure();
        fail_next_sync_dir();
        let error = Store::open(&missing).expect_err("a failed parent sync must fail the creation");
        assert_eq!(error.code(), "infinity/store");
        assert!(
            missing.is_dir(),
            "the failed creation leaves the new root behind"
        );
        fail_next_sync_dir();
        match Store::open(&missing) {
            Ok(_) => panic!("reopening must not return a handle before the parent sync succeeds"),
            Err(error) => assert_eq!(error.code(), "infinity/store"),
        }
        clear_next_sync_dir_failure();
        let before = sync_dir_calls();
        let _store = Store::open(&missing).expect("reopening after a failed creation must succeed");
        assert_eq!(
            sync_dir_calls() - before,
            1,
            "reopening an existing writable root must sync its parent exactly once"
        );
    }

    /// R2-INF-STORE-03 round 3 (MEDIUM): the round-2 `parent_dir`
    /// helper derived a lexical parent, so reopening a root through
    /// `root/child/..` synced `child` instead of the directory that
    /// actually holds the root's entry. The counter-only reopen test
    /// cannot see that: it reads 1 either way. This test records
    /// WHICH directory was synced and asserts it is the root's
    /// actual parent -- not `child`.
    #[test]
    fn reopening_through_dotdot_syncs_the_actual_parent() {
        let directory = tempfile::tempdir().expect("tempdir");
        let missing = directory.path().join("nested").join("store");
        clear_next_sync_dir_failure();
        fail_next_sync_dir();
        let error = Store::open(&missing).expect_err("a failed parent sync must fail the creation");
        assert_eq!(error.code(), "infinity/store");
        assert!(
            missing.is_dir(),
            "the failed creation leaves the new root behind"
        );
        let child = missing.join("child");
        std::fs::create_dir(&child).expect("create the child the alias traverses");
        let alias = child.join("..");
        // The alias must reach the parent-sync arm: while the sync
        // fails, the reopen fails.
        fail_next_sync_dir();
        match Store::open(&alias) {
            Ok(_) => panic!(
                "reopening through `..` must not return a handle before the parent sync succeeds"
            ),
            Err(error) => assert_eq!(error.code(), "infinity/store"),
        }
        clear_next_sync_dir_failure();
        let before_calls = sync_dir_calls();
        let before_paths = sync_dir_paths().len();
        let _store = Store::open(&alias).expect("reopening through `..` must succeed");
        assert_eq!(
            sync_dir_calls() - before_calls,
            1,
            "reopening must sync its parent exactly once"
        );
        let synced = &sync_dir_paths()[before_paths..];
        assert_eq!(synced.len(), 1, "exactly one directory sync");
        let expected = std::fs::canonicalize(missing.parent().expect("the store has a parent"))
            .expect("canonicalize the expected parent");
        assert_eq!(
            synced[0], expected,
            "the reopen must sync the root's actual parent, not `child`"
        );
        let wrong = std::fs::canonicalize(&child).expect("canonicalize the child");
        assert_ne!(synced[0], wrong, "the reopen must not sync `child`");
    }

    /// R2-INF-STORE-03 round 3 (MEDIUM): `Store::open(".")` from
    /// inside the store directory must sync the directory that
    /// holds the store's entry -- the store's parent -- not the
    /// store itself. The round-2 lexical helper returned `"."`
    /// for this case, syncing the store instead of its parent.
    /// The working directory is process-global, so the change is
    /// held only for the open calls and restored by the guard even
    /// on panic; no test in this crate reads the working directory
    /// (verified: no `current_dir` use in `src` or `tests`, and no
    /// relative-path file opens there), and the window is two
    /// `Store::open` calls.
    #[test]
    fn reopening_through_dot_syncs_the_actual_parent() {
        let directory = tempfile::tempdir().expect("tempdir");
        let store_path = directory.path().join("store");
        clear_next_sync_dir_failure();
        fail_next_sync_dir();
        let error =
            Store::open(&store_path).expect_err("a failed parent sync must fail the creation");
        assert_eq!(error.code(), "infinity/store");
        assert!(
            store_path.is_dir(),
            "the failed creation leaves the new root behind"
        );
        struct RestoreCwd(PathBuf);
        impl Drop for RestoreCwd {
            fn drop(&mut self) {
                let _ = std::env::set_current_dir(&self.0);
            }
        }
        let cwd = std::env::current_dir().expect("read the working directory");
        let _restore = RestoreCwd(cwd);
        std::env::set_current_dir(&store_path).expect("enter the store directory");
        fail_next_sync_dir();
        match Store::open(".") {
            Ok(_) => panic!(
                "reopening through `.` must not return a handle before the parent sync succeeds"
            ),
            Err(error) => assert_eq!(error.code(), "infinity/store"),
        }
        clear_next_sync_dir_failure();
        let before_calls = sync_dir_calls();
        let before_paths = sync_dir_paths().len();
        let _store = Store::open(".").expect("reopening through `.` must succeed");
        assert_eq!(
            sync_dir_calls() - before_calls,
            1,
            "reopening must sync its parent exactly once"
        );
        let synced = &sync_dir_paths()[before_paths..];
        assert_eq!(synced.len(), 1, "exactly one directory sync");
        let expected =
            std::fs::canonicalize(directory.path()).expect("canonicalize the expected parent");
        assert_eq!(
            synced[0], expected,
            "the reopen must sync the store's actual parent, not the store itself"
        );
        let wrong = std::fs::canonicalize(&store_path).expect("canonicalize the store");
        assert_ne!(
            synced[0], wrong,
            "the reopen must not sync the store itself"
        );
    }
}
