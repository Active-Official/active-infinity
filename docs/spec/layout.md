# Active Infinity wire layout (`AINF`, format 1.2)

**Status:** normative. This document is the contract: an implementation that
disagrees with it is wrong, and the repository's `tests/doc_gate.rs` fails the
build when the prose and the code drift apart.

Active Infinity is the canonical binary form of an Active module. A module is an
arena of tagged nodes plus a root, name bindings, annotations, provenance and an
optional extension directory. Dependency edges are **derived** from node
children, never stored independently, so a module cannot carry a graph that
disagrees with its nodes.

- The magic is `AINF`.
- The format version is 1, with the minor number currently 2.
- The fixed header size is 224 bytes.
- The content hash is Blake3-256 over the whole canonical image with the hash
  field zeroed.
- Integers are little-endian. Floats are IEEE-754 binary64 bit patterns.
- Every section starts at an 8-byte aligned offset; the gap between sections is
  zero padding. The canonical image has no other slack.

---

## 1. Fixed header (224 bytes)

| Offset | Size | Field |
|-------:|-----:|-------|
| 0 | 4 | magic `41 49 4E 46` (`AINF`) |
| 4 | 2 | format major version (`1`) |
| 6 | 2 | format minor version (`2`) |
| 8 | 2 | header flags |
| 10 | 2 | header size (`224`) |
| 12 | 4 | reserved (zero) |
| 16 | 32 | content hash (Blake3-256) |
| 48 | 8 | dialect hash |
| 56 | 8 | total image size in bytes |
| 64 | 136 | 17 section descriptors, in the order of §2 |
| 200 | 24 | reserved (zero) |

Each section descriptor is `{ offset: u32, count: u32 }`. `count` is an element
count for fixed-stride sections and a byte length for `provenance`. For
`strings`, `blobs`, `secrets` and `extensions` the element count is stored and
the byte length is derived from the section body (§4).

### 1.1 Header flags

| Bit | Name | Meaning |
|----:|------|---------|
| 0 | `canonical` | the writer declares canonical form; a reader that relies on canonical identity must prove it by re-encoding (§6.1) |
| 1 | `annotations` | an annotation table is present |
| 2 | `provenance` | a provenance block is present |
| 3 | `extensions` | an extension directory is present |
| 4 | reserved | must be zero |
| 5 | `secrets` | a secret table is present |
| 6..15 | reserved | must be zero |

The `canonical`, `annotations`, `provenance`, `extensions` and `secrets` flags
must agree with their sections: a section present without its flag, or a flag
without its section, is `infinity/annotation`, `infinity/provenance`,
`infinity/extension` or `infinity/secret-entry`.

### 1.2 Dialect hash

`dialect_hash = first 8 bytes of Blake3("active-infinity/dialect" || major ||
dialect-version || unit-table-limit || unit-name-table || node-kind-range ||
aux-tag-set || canonical-form)`.

The preimage is byte-exact and independent of host endianness or language:
`major` is 2-byte little-endian, `dialect-version` is 8-byte little-endian
(currently 2), `unit-table-limit` is 4-byte little-endian
(`max(UNIT_MAX_BUILTIN)`, currently 66), and the four fragments are ASCII
with no terminator. The unit-name table lists every built-in unit's spelling
by discriminant (`id=name`, `;`-separated, §5.2), so renaming a built-in
changes the dialect:

```text
units:0=nanoseconds;1=microseconds;2=milliseconds;3=seconds;4=minutes;5=hours;6=days;7=weeks;8=bytes;9=kibibytes;10=mebibytes;11=gibibytes;12=tebibytes;13=pebibytes;14=exbibytes;15=kilobytes;16=megabytes;17=gigabytes;18=terabytes;19=per-second;20=per-minute;21=per-hour;22=requests-per-second;23=requests-per-minute;24=requests-per-hour;25=percent;26=hertz;27=kilohertz;28=megahertz;29=gigahertz;30=terahertz;31=bits;32=kilobits;33=megabits;34=gigabits;35=bits-per-second;36=kilobits-per-second;37=megabits-per-second;38=gigabits-per-second;39=megabytes-per-second;40=tokens;41=kilo-tokens;42=mega-tokens;43=tokens-per-second;44=flops;45=teraflops;46=petaflops;47=pascal;48=bar;49=psi;50=volts;51=amperes;52=watts;53=joules;54=kilowatt-hours;55=newtons;56=degrees;57=radians;58=rpm;59=meters;60=kilometers;61=kilograms;62=grams;63=kelvin;64=celsius;65=fahrenheit;66=decibel
node-kinds:0..=24
aux-tags:0,1,2,3,4,10,11,12,20,21,22,23,24,25,26,30,31
canonical:2;roots-content-order;bindings-by-name;ties-framed-render+length-prefixed-redacted-annotation-parts+subtree-annotation-digest+sharing-structure-digest;annotation-depth-max-128;enum-members-sorted;blob-key-hash+size+payload-presence;blob-sort-hash+size;blob-merge-adjacent-identical-records;blob-ties-first-occurrence
```

The aux-tag list is in ascending order, comma-separated, with no spaces.
The constants that produce the preimage (`NODE_KIND_MAX`, `AUX_TAGS`,
`DIALECT_KINDS_TEXT`, `DIALECT_AUX_TAGS_TEXT`, `DIALECT_UNIT_NAMES_TEXT`,
`DIALECT_VERSION`, `DIALECT_CANONICAL_TEXT`) and the golden value
`0x680a_e891_0dd6_d098` are pinned
by `tests/marathon_layout_tests.rs`, which fails if a tag or kind is added
without updating the preimage. The canonical-form fragment names the rules
the dialect covers; changing any of them moves the dialect version (see §10).
The previous golden, `0x23f9_4360_a471_a63e`, is the legacy 1.1 dialect
(`DIALECT_HASH_GOLDEN_1_1`); the legacy 1.0 dialect is
`0x7782_d0ea_5e28_b75d` (`DIALECT_HASH_GOLDEN_1_0`, whose preimage baked the
minor in).

The wire minor is deliberately NOT part of the preimage: a minor bump must
not re-address stored images. A reader accepts the current dialect, the
legacy 1.1 dialect, and the legacy 1.0 dialect, and refuses any other
dialect with `infinity/dialect` before parsing any record. A 1.0 or 1.1
image is structurally valid but not canonical under 1.2: it migrates by
re-encoding, which writes the 1.2 header and a new content hash — except
six classes that have no migration path. Five of the six classes require
editing the source — a plain rebuild fails, because the current encoder refuses
each of these shapes too: interleaved annotation chains over 128 edges
(refused by both decode modes with `infinity/limit`, kind
`annotation depth`; shorten the chain to 128 edges or fewer), images with
a named unit that spells a built-in name (refused as `infinity/unit-ref`,
§4.7; rename the unit), images whose annotation `Constraint { expr }`
closes a cycle with the content graph (refused by both decode modes with
`infinity/cycle`; remove or re-point the annotation), images whose
combined content-plus-annotation depth is over 4096 (refused by both
decode modes with `infinity/depth`; shorten the chain, move the
annotation to a shallower subject, or move the secret locator out of the
deepest node; an image at exactly 4096 whose re-encode grows a promoted
secret child is in the same class — a SecretRef to a literal-only
Interpolate at the deepest node gains a promoted Secret child, making
the encoded depth 4097), and images whose annotation key work exceeds 80
MiB (refused by both decode modes with `infinity/limit`, kind
`annotation key work`; consolidate or remove constraint annotations, or
reduce the number of tied subjects, then rebuild). The sixth class is
different: images whose public string heap holds an entry equal to a
secret-table entry are refused by the canonical decode with
`infinity/not-canonical` (the canonical proof re-encodes and the
re-encode is refused, so the image is non-canonical under 1.2), while
the lenient decode accepts such an image — it verifies the hash only,
and the redaction below removes the copies before the re-encode;
recovery is `redact_image`, not re-encode and not a source edit —
R2-INF-CANON-02 — or the non-destructive `canonical_redacted`, which
keeps the secret nodes for a projection. When two field names redact to
the same key, the later one gains a deterministic `~N` suffix (rework 3
F5), so the recovery never refuses a collision.
The dialect changes only when the meaning of an existing id changes, which
the versioning rules forbid (§10), or when a canonical-form rule changes,
which moves the dialect version instead. The one exception is the sixth
class above: it IS a canonical-form rule change (a heap entry equal to a
stored secret is refused where 1.1 accepted it), but it does NOT move the
dialect. The standing decision is one bump to dialect 2; a 1.2 image of
this shape is therefore non-canonical under 1.2 as written, and its
recovery is `redact_image`, not a dialect move and not a re-encode. A
future canonical-form rule change still moves the dialect per the rule
above.

### 1.3 Content hash

The writer lays out the whole image with the 32-byte hash field zeroed, computes
Blake3-256 over every byte, and writes the digest into bytes 16..48. Readers
recompute and compare (`infinity/hash-mismatch`). Consequences:

- a single changed byte changes the hash;
- the hash is stable across runs, processes, machines and endianness;
- the hash is the module's content address and the unit of delta negotiation.

---

## 2. Section order

Sections appear in exactly this order, densely, each at `align8(previous end)`:

1. `nodes`
2. `children`
3. `fields`
4. `parts`
5. `edges`
6. `strings`
7. `blobs`
8. `annotations`
9. `provenance`
10. `extensions`
11. `units`
12. `types`
13. `aux`
14. `numbers`
15. `secrets`
16. `hashes`
17. `bindings`

The first section starts at 224. `total_size` is `align8` of the last section's
end, and the buffer length must equal `total_size` exactly
(`infinity/trailing-bytes`, `infinity/truncated`).

---

## 3. Node records (32 bytes)

| Offset | Size | Field |
|-------:|-----:|-------|
| 0 | 1 | kind |
| 1 | 1 | flags |
| 2 | 2 | reserved (zero) |
| 4 | 4 | `aux` |
| 8 | 8 | `a` |
| 16 | 8 | `b` |
| 24 | 8 | `c` |

Unused fields must be zero. A non-zero unused field, an unused flag bit, or a
flag on a kind that defines none is `infinity/node`: nothing can hide in slack.

### 3.1 Kinds

| Kind | Name | `aux` | `a` | `b` | `c` | flags |
|-----:|------|-------|-----|-----|-----|-------|
| 0 | `Null` | — | — | — | — | — |
| 1 | `Bool` | — | `0` or `1` | — | — | — |
| 2 | `Int` | — | i64 bits | — | — | — |
| 3 | `Float` | — | f64 bits | — | — | — |
| 4 | `Str` | string id | — | — | — | — |
| 5 | `DurationMs` | — | milliseconds | — | — | — |
| 6 | `Quantity` | value node | unit index | — | — | — |
| 7 | `Array` | — | first child | count | — | — |
| 8 | `Table` | — | first field | count | — | — |
| 9 | `Secret` | — | secret index | — | — | — |
| 10 | `SecretRef` | — | locator node | — | — | — |
| 11 | `Ref` | — | node | — | — | — |
| 12 | `Env` | name string id | default node or `0xFFFF_FFFF` | — | — | — |
| 13 | `Ident` | string id | — | — | — | — |
| 14 | `Interpolate` | — | first part | count | — | — |
| 15 | `Binary` | binop code | lhs node | rhs node | — | — |
| 16 | `Unary` | unop code | expr node | — | — | — |
| 17 | `Constrained` | constraint kind | target node | aux start | aux count | — |
| 18 | `Patch` | patch kind | — | aux start | aux count | — |
| 19 | `SchemaField` | type index | — | aux start | aux count | — |
| 20 | `SchemaTable` | — | first field | count | — | bit 0 = closed |
| 21 | `SchemaArray` | — | element node | — | — | — |
| 22 | `Semantic` | tag (`0` prompt, `1` policy, `2` template) | inner node | — | — | — |
| 23 | `Blob` | media-type string id | blob index | size | — | bit 0 = tainted, bit 1 = payload present |
| 24 | `ContentAddressed` | — | media-type node | data node | — | — |

Kinds above 24 are refused with `infinity/node`.

`Secret` is a **kind**, not a bit: taint cannot be stripped by re-encoding.
Two secret **payloads** never compare equal (`SecretBytes::eq` is always false);
module equality blinds the payload and compares structure, which is what lets a
re-encoded module equal its source without revealing whether two secrets match.
Equality is therefore *weaker* than byte identity whenever a secret is present:
two modules whose secret nodes sit in the same structure but carry different
bytes — or the same bytes in a different order — compare equal while hashing
differently. Use the content hash (or the canonical image) as an identity key,
never `PartialEq`. `SecretBytes` overwrites its buffer on drop. The secret table is
never enumerated by any projection.

Redaction covers free text: annotation text, provenance keys, values,
producer, model and tool, and schema-field deprecation notes. A deprecation note
is redacted before the string heap is collected, so the unredacted copy is never
interned. Structural names - table field names, binding names,
unit names and an env variable's name - are schema, not free text, and are
carried verbatim; a module that puts secret material into a name publishes that
name, just as the secret table carries the secret itself — with two exceptions:
a name that IS a whole stored secret is refused at encode (`infinity/encode`,
R2-INF-CANON-02) instead of being stored, because a label is a structural
identifier and redacting it would change what the module means; and a name
that contains a stored secret fragment above the 4-byte floor, or two
counted fragment matches from one interpolation, is refused under the
fragment rule below. A name that
merely CONTAINS a whole secret as a substring is still stored verbatim: the
refusal is whole-secret equality only, so a `strings` scan of the image still
reads the secret out of such a name. That gap is a recorded residual risk (see
`docs/hardening/STATUS.md`). An interpolation's
literal parts are *not* schema: they are secret material and move to the secret
heap (step 2 below).

Stored metadata is redacted against **whole secrets** only. An interpolated
locator contributes fragments (`"S"`, `"hunter-"`); rewriting every occurrence
of a one-byte fragment in prose would destroy the annotation, and a fragment
inside `***SECRET***` could not be marked at all. The fragments are removed
from the public string heap as locator literals -- promotion moves each
literal part of a non-root-published interpolation into the secret heap
(a root-published interpolation's literals stay public: the root
publishes them, see `docs/spec/projection.md`) -- and stay hidden by
every export; a
consumer that wants prose-level redaction of fragments applies the
projection rule to the decoded module (`interop::to_redacted_json` or
`interop::provenance_json_for`).

The encode-time fragment rule (R2-INF-CANON-03) is:

- Structural text -- every string the image stores verbatim and never
  redacts: table and schema-table field names, binding names, unit names,
  env names, media types, `Str` and `Ident` values, constraint strings,
  patch paths, enum members, and interpolation literals -- is refused at
  encode when it contains a stored fragment of at least 4 bytes, or when
  it contains at least two counted fragment matches from one interpolation,
  each at least 2 bytes. The ordered concatenation of an interpolation's
  literal parts is itself a fragment (the skeleton): a text containing it
  refuses when it is at least 4 bytes, and it counts as a fragment of its
  own length in the chunk rule. A 1-byte fragment never counts toward a
  combination. The chunk rule is also applied per image: when one
  interpolation contributes at least two counted matches, each at least
  3 bytes, anywhere in the collected string heap -- even split across two
  heap entries -- the encode is refused. Two-byte fragments are excluded
  from the per-image aggregation (they stay counted in the per-text
  rule): a 2-byte substring occurs in ordinary identifiers (`"on"` in
  `"version"`, `"of"` in `"profile"`), so counting two of them anywhere
  in the heap refuses unrelated modules. The false-positive policy is
  stated plainly: the per-image rule still refuses two unrelated heap
  strings that each hold a 3-byte part of one interpolation (e.g.
  `"grid:"` and `"json:v1"` for `secret("id:"+x+":v1")`) -- that is the
  price of keeping the split-leak closed for splits at part boundaries; a
  split of a fragment itself is still uncatchable (see the residual
  below). The skeleton has its own false-positive surface, and it is
  DOCUMENTED, not gated: a 2-3 byte skeleton counts as a fragment of its
  own length in the chunk rule, so an ordinary label holding it plus one
  counted part refuses -- `secret("id"+x+"_")` with `id_token`,
  `secret("sk"+x+"_")` with `task_summary`, `secret("on"+x+"e")` with
  `phone`, and `secret("to"+x+"k")` with `token` all refuse, although
  each label is unrelated to the secret; a label holding a skeleton of
  at least 4 bytes refuses outright through the floor
  (`secret("un"+x+"it")` with `unit`, `secret("api"+x+"_")` with
  `api_key`). The chunk-rule participation of a 2-3 byte skeleton is
  deliberately NOT gated at 4 bytes: gating it would reopen the F-A
  case, where a 3-byte skeleton refuses through the chunk rule alongside
  the part it contains (`secret("ab"+x+"c")` with label `"abc"`). The
  price is stated here so the refusal of an ordinary label is a known
  policy, not a surprise. `Str` values are checked
  exactly like `Ident` values: both are stored verbatim in the public
  string heap. The 4-byte floor is on the check, not on the secret:
  below-floor fragments stay secret material for exports.
- Only `Interpolate` literal parts are fragment sources. A `Binary` /
  `Unary` (or any other expression) locator operand is stored only as a
  whole `Secret` node and is not fragment-checked, so a structural text
  may carry the operands' joined literal at any length. That is a
  separate documented residual (CAND-CANON03-RW1-B1: the code fix that
  would make those operands fragment sources changes the accepted set
  and needs its own decision); the residual below covers `Interpolate`
  fragments only.
- Stored metadata prose -- annotation text and constraint sources,
  provenance, and schema-field deprecation notes -- is refused at encode
  when it contains a stored fragment of any length, with no floor. The
  floor does not apply here because a fragment in prose breaks the
  canonical fixed point: on re-encode the promoted fragment is a whole
  secret, so the prose is redacted (or the redaction refuses, when the
  fragment sits inside the `***SECRET***` marker) and the re-encoded
  image differs from, or fails against, the stored one, so `decode`
  refuses it as not canonical. Labels are never redacted, so the floor
  holds the fixed point for structural text.
- Residual, stated explicitly, per interpolation and per text: a
  structural text may still contain a single counted below-floor
  fragment (2-3 bytes) from one interpolation, plus any number of
  1-byte parts -- one counted fragment alone, below the 4-byte floor,
  is not a copy of secret material in any meaningful sense, and
  refusing it would reintroduce the R2-INF-CANON-03 (b)
  over-broadness. A text holding only 1-byte parts still encodes,
  since a 1-byte fragment never counts toward a combination, and a
  text holding only a 2-3 byte skeleton whose parts are all 1 byte
  still encodes too. What no substring rule can catch is a PERMUTED
  reassembly (the parts in a different order, e.g. `"bcda"` for
  `secret("a"+x+"b"+y+"c"+z+"d")`), a skeleton split across heap
  entries whose parts are all below the per-image floor, so no single
  stored text contains it, and any fragment/skeleton split across heap
  entries into pieces that are not whole fragments, including a single
  >=4-byte part -- e.g. `secret("hunter2"+x)` with labels `"xhunt"`
  and `"er2x"` still encodes, because the per-image rule counts whole
  fragments only and never sees substrings. A sound fix would need an
  ordered-coverage rule over heap entries; the work budget half now
  exists (CAND-CANON03-NF-R1-F1): every fragment scan in the veto
  charges one shared fragment-scan budget (see section 6, step 5), so
  the coverage residual is bounded work, not unbounded work, but the
  ordered-coverage rule itself remains out of scope for this round.
  Only fragments the image actually
  stores veto the encode: a fragment whose source interpolation is
  dropped by canonical numbering cannot refuse it. The veto is
  encoder-only: `decode` cannot reject a hand-crafted image whose label
  or `Str` carries a fragment, because promotion erases the
  interpolation.

### 3.1a Reachability

An image is a rooted graph: every node must be reachable from the module root,
a binding, an annotation subject or a constraint expression. The wire validator
enforces that (`infinity/node`, reason `unreachable node`).

Canonicalization renumbers from those roots and **drops** unreachable nodes,
because in-place stream deltas replace a subtree and leave the previous one
orphaned on purpose: compacting the arena on every patch would turn a linear
patch into a full rebuild. An in-memory module may therefore hold orphaned
nodes; `InfinityModule::check_reachable` reports them for callers that need the
wire rule. `encode` refuses an unreachable node by default (`infinity/node`,
reason `unreachable node`) — a silently dropped node, above all a secret, is
data loss the caller never sees (INF-04). Only the explicit opt-in
`EncodeOpts::drop_unreachable` drops them: the stream-delta re-encodes and
the merge canonicalize step, which replace a subtree without compacting.

### 3.2 Operator codes

`BinOp`: `0 +`, `1 -`, `2 *`, `3 /`, `4 ==`, `5 !=`, `6 <`, `7 <=`, `8 >`,
`9 >=`, `10 and`, `11 or`.
`UnOp`: `0 neg`, `1 not`.

### 3.3 Constraints and patches

Constraint kinds: `0 MinMax`, `1 Enum`, `2 Pattern`, `3 Odd`, `4 Custom`.
Aux tags inside a `Constrained` node:

| Tag | Meaning | Value |
|----:|---------|-------|
| 0 | `min` | numbers index |
| 1 | `max` | numbers index |
| 2 | enum member | string id |
| 3 | pattern | string id |
| 4 | custom payload | string id |

The aux payload must match the declared kind (an enum constraint has at least
one member; `Odd` has none; `Pattern`/`Custom` have exactly one).

Patch kinds: `0 Set`, `1 Remove`, `2 Rename`. Aux tags:

| Tag | Meaning | Value |
|----:|---------|-------|
| 10 | path (or rename source) | string id |
| 11 | value | node id |
| 12 | rename destination | string id |

### 3.4 Schema fields and types

`SchemaField` aux tags: `20 min`, `21 max`, `22 min_len`, `23 max_len`,
`24 pattern`, `25 default` (all node ids) and `26 deprecated` (string id).

Type records (16 bytes: `code`, `flags`, `aux start`, `aux count`):

| Code | Type | Aux |
|-----:|------|-----|
| 0 | `Null` | — |
| 1 | `Bool` | — |
| 2 | `Int` | — |
| 3 | `Float` | — |
| 4 | `String` | — |
| 5 | `Duration` | — |
| 6 | `Bytes` | — |
| 7 | `Table` | tag 31 with `0`/`1` closed flag |
| 8 | `Enum` | tag 30 per member (string id) |
| 9 | `Secret` | — |
| 10 | `Any` | — |
| 11 | `Blob` | — |

Flags are zero except for `Table`, where bit 0 carries `closed`.

---

## 4. Heaps and side tables

### 4.1 Children, fields, parts

- `children`: `u32` node ids.
- `fields`: 16 bytes `{ name string id, pad 0, node id, pad 0 }`.
- `parts`: 8 bytes `{ tag, value }` with tag `0` = literal (string id) and
  tag `1` = expression (node id).

`fields` are shared by `Table` and `SchemaTable`.

### 4.2 Strings

`strings` holds `count + 1` `u32` offsets followed by the heap. Offsets are
relative to the heap start; entry `i` is `[offset[i], offset[i+1])`. The table's
last offset equals the heap length. All strings are UTF-8 (`infinity/utf8`) and
strictly increasing in byte order (`infinity/offset`), so the heap is a sorted
set and interning is unambiguous. A zero-length heap means no strings; there is
then no offset table.

### 4.3 Blobs

`blobs` holds `count` entries of 40 bytes `{ Blake3-256 hash, payload offset,
payload length }` followed by the payload heap. Entry `i`'s payload offset is the
cumulative sum of the preceding lengths (no gaps). Entries are strictly
increasing by `(hash, offset, length)`.

Table records are identified by their full `(hash, offset, length)` tuple:
the tuples strictly increase, and each entry's offset is the cumulative
sum of the preceding lengths (no gaps). Records are NOT unique by
`(hash, emitted length)`: a payload-less entry (length 0) is keyed by its
declared `size`, so two detached `Blob` nodes sharing one hash but
declaring different sizes are distinct table entries when a same-hash
payload entry sorts between them, and their declared sizes survive on the
node records; only adjacent byte-identical emitted records (same hash,
same offset, length 0) merge into one. A structurally valid image may
therefore carry two length-0 records under one hash at different offsets;
whether such an image is canonical depends on the sort-plus-merge order
below -- a table that is not that order is `infinity/not-canonical`, not
malformed (`infinity/blob`). Within one hash, entries sort by
`(hash, sort size)`, where the sort size is the payload length for an entry
that carries a payload and the declared `size` for a payload-less entry; a
payload-less entry therefore sorts before a same-hash payload entry only
when its declared size is smaller, and after it when its declared size is
larger. Each payload-less entry's representative is the first payload-less
`Blob` node for that declared size in canonical node order; all nodes for
one entry declare the same size, so the representative's declared size is
the entry's size. Adjacent emitted records that are byte-identical (same
hash, same offset, length 0) merge into one table entry; the surviving
entry is the first record of the run in emission order. Equal sort sizes
keep the canonical first-occurrence order (the sort is stable over the
canonical node order of step 3), so a same-hash payload entry and a
payload-less entry with the same size keep the order their nodes first
occur in. A second implementation that keys a payload-less entry by its
emitted length (0), or that always sorts a zero-length entry first, emits
different canonical bytes for the same module.

A `Blob` node with the payload flag set must have `length == size` and
`Blake3(payload) == hash` (`infinity/blob`). A blob with the tainted flag must
not carry a payload: tainted identity travels without bytes.

### 4.4 Annotations

`count` records of 16 bytes `{ node id, kind, a, b }`:

| Kind | Name | `a` | `b` |
|-----:|------|-----|-----|
| 0 | `Intent` | string id | `0` |
| 1 | `Constraint` | source string id | expression node |
| 2 | `AiImmutable` | `0`/`1` | `0` |

Records are strictly increasing by `(node, kind, a, b)`.

### 4.5 Provenance

The `provenance` descriptor's `count` is a **byte length**. The block is:

| Offset | Size | Field |
|-------:|-----:|-------|
| 0 | 4 | block version (`1`) |
| 4 | 4 | entry count |
| 8 | 8 | timestamp (Unix epoch milliseconds, `0` = unrecorded) |
| 16 | 4 | producer string id or `0xFFFF_FFFF` |
| 20 | 4 | model string id or `0xFFFF_FFFF` |
| 24 | 4 | tool string id or `0xFFFF_FFFF` |
| 28 | 4 | flags (bit 0 = parent hash present) |
| 32 | 32 | parent content hash (zero when absent) |
| 64 | 32 | reserved (zero) |
| 96 | … | entries, 16 bytes each `{ kind, key string id, a, b }` |

Entry kinds: `0` text (`a` = string id), `1` int (`a` = numbers index),
`2` flag (`a` = `0`/`1`), `3` hash (`a` = hashes index). `b` must be `0`.
Kinds `4` and above are **reserved**: a reader refuses them with
`infinity/provenance` rather than decoding a value that would re-encode as a
different kind. Entries are strictly increasing by key (provenance is a map, so
duplicate keys are refused). The block length must equal `96 + 16 * count`.

### 4.6 Extensions

`count` directory entries of 16 bytes `{ tag u64, payload offset u32, payload
length u32 }`, followed by payloads. Tags are unique and strictly increasing;
payload offsets are absolute image offsets, non-overlapping and inside the
section (`infinity/extension`). The directory ends where the first payload
begins, payloads are packed in tag order with each starting at the next
multiple of 8 (`align8(previous end)`, with zero padding in between), and the
last payload ends the section body: padding to the next section is zero. There
is no slack a reader could not account for. Tag `1` is reserved for future use
by this specification; other tags are application-defined and opaque to this
layer, so an implementation that does not understand a tag can still copy it
through unchanged.

### 4.7 Units

`count` records of 8 bytes `{ discriminant u32, name string id u32 }`.

Discriminants `0..=66` are built-in (§5.2) and their `name` field is `0`.
Discriminant `0xFFFF` is a named unit and `name` must point at a non-empty
string. A named unit whose name equals a built-in name (§5.2) is
`infinity/unit-ref`; the built-in spelling is reserved. The encoder refuses
such a module, so no new image can carry the collision — but a stored 1.0 or
1.1 image that carries one is refused by the validator and has no migration
path (see §1.2). Any other discriminant is `infinity/unknown-unit`. Records
are strictly increasing by `(discriminant, name)`.

### 4.8 Aux

`count` records of 8 bytes `{ tag u32, value u32 }`. Node records and type
records index into this table; every tag is validated against its consumer.
Known tags: 0, 1, 2, 3, 4 (constraints), 10, 11, 12 (patches), 20–26 (schema
fields), 30, 31 (types).

### 4.9 Numbers

`count` `i64` values, strictly increasing. Constraint bounds and integer
provenance values reference entries by index.

### 4.10 Secrets

`count` records of 8 bytes `{ heap offset u32, length u32 }` followed by the
secret heap. Offsets are cumulative from `0` (no gaps). The heap holds the raw
secret bytes and is never enumerated by any export, projection or diagnostic.
Secret entries are *not* deduplicated: identical secrets occupy distinct table
entries so table layout cannot become an equality oracle.

### 4.11 Hashes

`count` 32-byte digests, strictly increasing. Provenance hash entries reference
entries by index.

### 4.12 Bindings

`count` records of 8 bytes. Record 0 is the module index:
`{ root node id or 0xFFFF_FFFF, reserved 0 }`. Records 1.. are
`{ name string id, node id }`, strictly increasing by name.

---

## 5. Identity tables

### 5.1 Node kinds

See §3.1. Kind ids are permanent.

### 5.2 Unit discriminants

| Id | Unit | Id | Unit | Id | Unit |
|---:|------|---:|------|---:|------|
| 0 | nanoseconds | 23 | requests-per-minute | 46 | petaflops |
| 1 | microseconds | 24 | requests-per-hour | 47 | pascal |
| 2 | milliseconds | 25 | percent | 48 | bar |
| 3 | seconds | 26 | hertz | 49 | psi |
| 4 | minutes | 27 | kilohertz | 50 | volts |
| 5 | hours | 28 | megahertz | 51 | amperes |
| 6 | days | 29 | gigahertz | 52 | watts |
| 7 | weeks | 30 | terahertz | 53 | joules |
| 8 | bytes | 31 | bits | 54 | kilowatt-hours |
| 9 | kibibytes | 32 | kilobits | 55 | newtons |
| 10 | mebibytes | 33 | megabits | 56 | degrees |
| 11 | gibibytes | 34 | gigabits | 57 | radians |
| 12 | tebibytes | 35 | bits-per-second | 58 | rpm |
| 13 | pebibytes | 36 | kilobits-per-second | 59 | meters |
| 14 | exbibytes | 37 | megabits-per-second | 60 | kilometers |
| 15 | kilobytes | 38 | gigabits-per-second | 61 | kilograms |
| 16 | megabytes | 39 | megabytes-per-second | 62 | grams |
| 17 | gigabytes | 40 | tokens | 63 | kelvin |
| 18 | terabytes | 41 | kilo-tokens | 64 | celsius |
| 19 | per-second | 42 | mega-tokens | 65 | fahrenheit |
| 20 | per-minute | 43 | tokens-per-second | 66 | decibel |
| 21 | per-hour | 44 | flops | `0xFFFF` | named unit |
| 22 | requests-per-second | 45 | teraflops | | |

Ids 0–18 are quantities of a dimension; 19–46 are rates, ratios and AI-age
units; 47–66 are domain SI units. Absolute temperatures (63–65) and decibels
(66) keep their non-arithmetic property from the text language.

---

## 6. Canonical form

A canonical image is produced by this exact procedure, and re-canonicalizing a
canonical image reproduces it byte for byte:

1. **Normalize nodes.** Table fields and schema-table fields are sorted by key.
   `-0.0` becomes `+0.0`; every NaN becomes the quiet NaN
   `0x7ff8_0000_0000_0000`.
2. **Promote secret locators.** A string that is reachable only through a secret
   node (a secret is a barrier: its locator material is not public) and is not a
   root is re-encoded as a `Secret` node, so the literal — an env fallback, an
   interpolated part — moves out of the public string heap. Every literal the
   locator reaches is covered, including one inside an expression such as
   `secret(pw + "-suffix")`; a plain string becomes a `Secret` node and an
   interpolated part becomes a new `Secret` referenced from the interpolation.
3. **Number nodes.** Pre-order depth-first from the roots — the module root,
   then bindings in name order, then annotation subjects and their constraint
   expressions. Children are visited in node order (§3.1), which is itself
   canonical after step 1. Nodes unreachable from the roots are **dropped**; a
   canonical image never carries hidden data. An annotation root is ordered by a
   content key: the exact render of its subtree while it fits in 1 MiB, a
   Blake3 digest of the same content past it (INF-10); one key is kept per
   distinct subject and all of them together are capped at
   `MAX_ANNOTATION_KEY_BYTES` (64 MiB), refused with `infinity/limit` past it.
   One ordering pass also has a cumulative work budget of 80 MiB
   (`MAX_KEY_WORK_BYTES`), refused with `infinity/limit`
   ("annotation key work") past it. Aborted render attempts are charged up to the 1 MiB render budget
   each, and every subtree node walked and every secret/payload byte
   hashed is charged as well. A successful render is charged too when
   it is computed for an annotation signature (rework 5 finding #3):
   the framed expression render is transient there -- hashed into the
   subtree-annotation digest and dropped, or copied into the tie key
   while the render work itself is never counted as a kept key -- so
   only a render whose bytes ARE the kept key (a subject's own primary
   key) stays uncharged, and those bytes are already capped by
   `MAX_ANNOTATION_KEY_BYTES` (rework 3 finding #4). The retained
   annotation parts themselves are capped incrementally at
   `MAX_ANNOTATION_KEY_BYTES` as they are built (rework 5 finding
   #1): one node with 200 x 900 KiB annotation expressions is refused
   at ~64 MiB of parts, not after allocating all of them. A subtree
   digest walk shares its nodes with later walks through a pass memo
   capped at 1 MiB of stored digests (`MAX_PASS_DIGEST_MEMO_BYTES`):
   past the cap a later walk re-walks the un-memoised nodes, charged
   to the same budget (rework 4 finding #3). The 80 MiB value is
   calibrated so a single 64 MiB string with one annotation (~65 MiB
   of real work) and two tied subjects sharing one 16 MiB string
   encode, while 40 tied subjects sharing one 2 MiB string still
   refuse; it is not derived from `Limits`.
   Subjects whose primary keys are equal are ordered by a framed tie-break
   key: the same render with length prefixes, which carries each secret's
   Blake3 digest at its position (R2-INF-CANON-01) -- the primary key folds
   every secret to one constant, so without the tie-break two subjects
   differing only in which secret sits where would fall back to arena
   order. Past 1 MiB the framed key is the Blake3 digest of the same framed
   content, so the tie-break stays position-sensitive for large subjects
   too. The annotation signature (the redacted annotation multiset) is
   appended to the framed key, and then the subtree-annotation digest:
   a Blake3 tree hash of every node's own canonicalized annotation
   parts over the whole subject subtree (rework 4 finding #1), so two
   subjects that render identically and carry the same own annotation
   still order by their descendants' annotations instead of falling
   back to arena id. The digest is closed over annotation-expression
   edges too (rework 5 finding #2): each constraint part binds the
   expression node's annotation digest, computed by the same
   explicit-stack machine that evaluates the signature (rework 8
   finding #1), so two subjects differing only in an expression
   node's own annotations still order by the digest instead of
   falling back to arena id.
   The sharing-structure digest is appended before the
   incoming-annotation-reference digest (rework 6 finding #2): a
   Blake3 hash of the subject's combined graph walked once per
   occurrence, marking each node first-visit or repeat with the
   position of its first visit, so two subjects that differ only in
   which node is shared -- `Array[W, W]` vs `Array[P, Q]` with W/P/Q
   equal -- still order by structure instead of falling back to arena
   id. The incoming-annotation-reference digest is appended after it
   (rework 11 finding #1): a Blake3 hash of the sorted (source,
   referring-subject framed key) pairs for every constraint
   annotation whose expression is the subject, skipping the subject's
   own annotations, so two subjects that differ only in which
   annotations point AT them -- two content-equal, annotation-equal
   expression nodes referenced asymmetrically -- still order by their
   referrers instead of falling back to arena id. Only subjects
   identical in framed render, own annotations, descendant
   annotations, annotation-expression annotations, sharing structure
   AND incoming annotation references are canonicalised over the
   symmetric group instead of falling back to arena id (rework 12
   finding F2): the annotation table is enumerated over the tied
   subjects' permutations and the lexicographically smallest table
   wins, bounded to 4096 joint permutations and 256 MiB of search
   work; past the bound the encode fails closed with
   `infinity/encode` instead of ordering by arena id. Subjects that
   survive that canonicalisation are interchangeable. An annotation-expression
   cycle is refused with `infinity/cycle` at encode time. No path may
   carry more than 128 annotation edges
   (`MAX_ANNOTATION_SIGNATURE_DEPTH`); see §6.1 for the cap and its
   encode-side enforcement.
4. **Sort tables.** Strings (byte order), units (`(discriminant, name)`), types
   (`(code, flags, aux entries)` — content, never the allocator's start/count),
   blobs (`(hash, size)`, where `size` is the payload length for a payload entry and the declared size for a payload-less entry, keyed by `(hash, size, payload presence)` with adjacent byte-identical emitted records merged -- see §4.3), hashes,
   numbers, annotations, provenance entries, extensions (tag) and edges are
   sorted and deduplicated. Secrets are ordered by node order and not
   deduplicated; node order itself is canonical, but the framed tie-break
   in step 3 can order tied subjects by `blake3(secret)` (see step 3).
5. **Refuse a stored fragment.** Structural text (every string the
   image stores verbatim and never redacts -- see §3.1) is refused at
   encode with `infinity/encode` (R2-INF-CANON-03) when it contains a
   stored fragment of at least 4 bytes, or at least two counted
   fragment matches from one interpolation, each at least 2 bytes; a
   1-byte fragment never counts toward a combination. The ordered
   concatenation of an interpolation's literal parts is itself a
   fragment (the skeleton): a text containing it refuses when it is
   at least 4 bytes, and it counts as a fragment of its own length
   in the chunk rule. The chunk rule is applied per text and per
   image: when one interpolation contributes at least two counted
   matches, each at least 3 bytes, anywhere in the collected string
   heap -- even split across two heap entries -- the encode is
   refused; 2-byte fragments are excluded from the per-image
   aggregation (see §3.1 for the false-positive policy).
   Stored metadata prose (annotation text and constraint sources,
   provenance, schema-field deprecation notes) is refused when it
   contains a stored fragment of any length, with no floor, because a
   fragment in prose breaks the canonical fixed point on re-encode
   (see §3.1). Only fragments the image actually stores veto the
   encode: a fragment whose source interpolation is dropped by
   canonical numbering cannot refuse it. Only `Interpolate` literal
   parts are fragment sources; a `Binary` / `Unary` locator operand is
   stored only as a whole `Secret` node and is not fragment-checked
   (see §3.1, CAND-CANON03-RW1-B1). Because the refusal runs inside
   `prepare()`, it is part of the canonicality proof. Every
   comparison the veto makes charges one shared fragment-scan budget
   (CAND-CANON03-NF-R1-F1), so the veto's work is bounded by the
   budget, not by labels x fragments; when the budget is spent the
   encode is refused with `infinity/limit` (kind "fragment scan"),
   which the proof propagates instead of answering not-canonical.
   The fragment list is capped too, and encode is bounded on top of
   the veto: the node ceiling is the default `Limits::max_nodes` on
   the default path (`encode_with_limits` enforces the caller's
   `Limits::max_nodes` instead) and an image past the default
   `Limits::max_total_bytes` is refused before it is allocated
   (past the caller's `Limits::max_total_bytes` under
   `encode_with_limits`). The canonical proof's re-encode uses the caller's
   limits too: it calls `encode_into_with_opts_limits` with `validated.limits`
   (src/validate.rs:180-193), so a canonical image admitted under raised
   ceilings is not refused by its own proof; a non-canonical re-encode that
   grows or exhausts a fixed cap still refuses with that ceiling.
6. **Refuse a whole secret stored as a label.** After the string heap is
   collected, every heap entry is checked against the secrets the image
   actually stores (the `Secret` nodes in the canonical node set): an entry
   equal to a whole stored secret refuses the encode with
   `infinity/encode` (R2-INF-CANON-02). A label is a structural identifier,
   so it is refused, not redacted. The check is whole-secret equality only:
   a heap entry that merely contains a secret as a substring is stored
   verbatim (see §3.1). Because the refusal runs inside `prepare()`, it is
   part of the canonicality proof: a 1.2 image whose heap holds such an
   entry is non-canonical (see §1.2, sixth no-migration class) and is
   recovered with `redact_image`, not re-encoded.
7. **Derive edges.** For every node, each child contributes `(child, node)`.
   The resulting table is sorted and deduplicated. It must equal the stored
   edge table exactly (`infinity/edge`).
8. **Lay out.** Sections in §2 order, zero padding, then hash.

Byte-level, not text-level (R2-INF-CANON-04). Canonicality is defined over
the exact UTF-8 bytes of every string: strings are compared, sorted and
hashed as bytes, and nothing anywhere in the pipeline normalises text --
no NFC/NFD handling in `normalize()`, the string heap, or the interop
boundary (`from_active_source`). Two modules whose only difference is the
Unicode normalisation form of a string -- NFC `é` (U+00E9) vs NFD `e` +
U+0301, canonically equivalent under Unicode -- therefore encode to
different bytes and different content hashes, and each form round-trips
in its own form. Text-level identity (dedup, caching, cross-platform
identity where input arrives in different normalisation forms, e.g.
macOS filenames or user input) does not hold unless the producer
normalises to one form before encoding; that normalisation is the
producer's job, not the encoder's.

Consequences, all tested:

- logically equal modules have identical bytes and identical hashes;
- construction order, arena order and field insertion order are irrelevant;
- a decoded canonical module re-encodes to the same bytes; a 1.2 image
  whose heap holds an entry equal to a secret-table entry is the one
  exception — it is non-canonical and re-encoding is refused (§1.2);
- every node in a valid image is reachable from a root (`infinity/node`,
  reason `unreachable node`).
- two modules differing only in the Unicode normalisation form of a
  string (NFC vs NFD) have different bytes and different content hashes;
  each form round-trips in its own form (R2-INF-CANON-04).

### 6.1 Proving canonical form

The `canonical` flag is a **claim by the writer**, not a fact a parser can take
on trust. Canonicality is proved by decoding and re-encoding and comparing
bytes; the proof is on by default (INF-02), so the default entry points
(`decode`, `validate`, `decode_provenance`, `decode_annotations`,
`content_hash`) refuse a structurally valid image that is not exactly the
canonical encoding of its own content (`infinity/not-canonical`). The
`_with` variants (`decode_with`, `validate_with`,
`decode_provenance_with`, `decode_annotations_with`) run the same proof
under the caller's `DecodeOpts` instead of the defaults (R2-INF-DEC-03).
The re-encoded image itself is bounded by `Limits::max_total_bytes`
(INF-01), but the proof's annotation-key work is bounded separately:
retained tie-break parts are capped incrementally at 64 MiB and the
ordering pass's work at 80 MiB (rework 5 finding #1). The envelope
is 64 MiB parts / 80 MiB work + memo envelope, so a ~1 MiB image can
still spend up to ~64 MiB of parts and ~80 MiB of key work during
the proof, and `max_decoded_bytes` alone does not bound the proof.
The extra work an attacker can force with a single request is capped
by that envelope instead of open. The fragment veto's scans carry
their own bound on top of that envelope: every fragment, label, heap
and prose comparison charges one shared fragment-scan budget
(CAND-CANON03-NF-R1-F1; see section 6, step 5), so the veto cannot
be made to scan labels x fragments without limit. Encode itself is
bounded the same way: the node ceiling is the default
`Limits::max_nodes` on the default path (`encode_with_limits`
enforces the caller's `Limits::max_nodes` instead) and an image
past the default `Limits::max_total_bytes` is refused before it
is allocated (past the caller's `Limits::max_total_bytes` under
`encode_with_limits`). The canonical proof's re-encode uses the caller's
limits too: it calls `encode_into_with_opts_limits` with `validated.limits`
(src/validate.rs:180-193), so a canonical image admitted under raised
ceilings is not refused by its own proof; a non-canonical re-encode that
grows or exhausts a fixed cap still refuses with that ceiling.
The structural validation underneath the proof is bounded by
`Limits::max_working_bytes` (INF-06).

- `validate` proves structure, ranges, ordering, reachability, acyclicity,
  depth, the content hash, and the canonical form.
- `validate_with` with `DecodeOpts { verify_canonical: false, .. }` is the
  lenient structural-only check, for trusted or migration input that must
  accept slack. It accepts a structurally valid image whose bytes are not the
  canonical encoding of their own content.
- `validate_canonical` (or `DecodeOpts { verify_canonical: true, .. }`) is the
  explicit form of the proof. A declared-canonical image that differs is
  `infinity/not-canonical`. `DecodeOpts::paranoid()` enables the proof together
  with the strict limits, and is the profile for untrusted network input.

An image produced by this crate's encoder is always canonical, so a receiver
that re-encodes before storing or forwarding never propagates a lie. A receiver
that uses the flag for deduplication, caching or signatures must prove it first;
the content hash alone is computed over the bytes actually received and is
therefore safe without the proof.

The annotation graph has one hard cap the encoder enforces before the
order is derived: no path through the combined content+annotation
graph may carry more than 128 annotation edges
(`MAX_ANNOTATION_SIGNATURE_DEPTH`), counting constraint-expression
edges only -- a content edge between two annotation edges does not
count -- and the encoder refuses a module past the cap with
`infinity/limit` (kind `annotation depth`, limit 128), or a module
whose combined graph is cyclic with `infinity/cycle`. The validator
enforces the same cap (§7 step 10), so a foreign encoder's 129-edge
chain is refused here even though §6 permits arbitrary annotation
graphs in every other respect. The cap is fixed; raising `Limits`
does not raise it. This agreement covers the annotation graph only:
`prepare` enforces the caller's `max_annotations` (via
`prepare_with_limits` -> `check_prepared_limits`) and
`exact_image_size` refuses an image past the caller's
`Limits::max_total_bytes` (via `check_total_bytes`) before the image
is allocated -- on the default path the caller's profile is
`Limits::default()`, and under `encode_with_limits` it is the limits
the caller passed -- so a module whose *canonical* annotation table is past the caller's `max_annotations`
ceiling is refused at encode, not encoded: the 128-edge cap is fixed
regardless of profile, while every other ceiling is enforced under
the profile each side was given -- so an image this encoder produces
is one this decoder accepts as far as its annotation graph is
concerned, and in no other respect.

### 6.2 Proof sidecars

A proof sidecar (`active-infinity/proof/1`, ADR-0014) is a JSON document next to
an image. It carries the content hash, size, node/edge/secret counts, the AINF
version, the dialect hash, a canonical flag and an optional schema hash. Rules a
verifier may rely on:

- `Proof::verify` runs `validate_canonical`, so a verified image is canonical by
  construction. A sidecar whose `canonical` flag is `false` is refused
  (`infinity/proof`) even when every other field matches: the flag can only be
  a lie about an image that already proved itself.
- The sidecar is capped at 16 KiB. It is a fixed set of scalar fields, so the
  ceiling bounds a hostile parse; nesting is bounded by the JSON parser.
- `issue_with_schema` records the schema's own content hash, and
  `verify_with_schema` requires those exact schema bytes and re-runs the schema
  against the image.
- A sidecar is a claim about an image, never an image: `validate` refuses it.

---

## 7. Validation classes

Validation is total and fail-closed. It runs in this order and stops at the
first failure:

1. magic, versions, header size, header flags, reserved words
   (`infinity/magic`, `infinity/version-major`, `infinity/version-minor`,
   `infinity/header-size`, `infinity/flags`, `infinity/reserved`);
2. dialect (`infinity/dialect`);
3. counts against `Limits` (`infinity/limit`) and against the buffer size
   (`infinity/count`);
4. total size and section ranges, alignment, order, padding
   (`infinity/truncated`, `infinity/trailing-bytes`, `infinity/offset`,
   `infinity/padding`);
5. flag/section agreement;
6. strings (`infinity/utf8`, `infinity/offset`), units
   (`infinity/unknown-unit`, `infinity/unit-ref`), types (`infinity/type`),
   numbers and hashes (ordering), secrets (`infinity/secret-entry`), blobs
   (`infinity/blob`);
7. node records (`infinity/node`, `infinity/string-ref`, `infinity/node-ref`,
   `infinity/duplicate-field`), fields (padding), parts (tags), edges
   (`infinity/edge`), annotations (`infinity/annotation`), provenance
   (`infinity/provenance`), extensions (`infinity/extension`);
8. reachability and binding order (`infinity/node`, `infinity/duplicate-binding`);
9. acyclicity (`infinity/cycle`);
10. annotation depth (`infinity/limit`, kind `annotation depth`);
11. depth (`infinity/depth`);
12. content hash (`infinity/hash-mismatch`);
13. optional canonical re-encode (`infinity/not-canonical`, unless the re-encode refuses with `infinity/limit` or `infinity/depth`, which are propagated as-is).

Traversal is iterative: a 4-million-node chain must not overflow the stack.
Allocation is bounded by the validated counts, never by header claims.

---

## 8. Streaming

See `docs/spec/streaming.md`. Frames carry the canonical sections, so a
reassembled generation is byte-identical to the whole-module encoding and has
the same content hash. Deltas are semantic and re-canonicalize.

---

## 9. Error codes

Codes are permanent and machine-readable; agents branch on them, never on
messages. Every code below is part of the contract.

| Code | Condition |
|------|-----------|
| `infinity/magic` | input does not start with `AINF` |
| `infinity/version-major` | unsupported major version |
| `infinity/version-minor` | unsupported minor version |
| `infinity/header-truncated` | shorter than the fixed header |
| `infinity/header-size` | header size field is not 224 |
| `infinity/flags` | unknown header flag bits |
| `infinity/reserved` | non-zero reserved field |
| `infinity/offset` | section offset/range invalid, misaligned, out of order, or a string heap offset fault |
| `infinity/truncated` | buffer shorter than the declared sections |
| `infinity/trailing-bytes` | bytes after the declared image |
| `infinity/count` | a count field cannot be satisfied by the buffer |
| `infinity/padding` | non-zero padding between sections |
| `infinity/hash-mismatch` | content hash does not match |
| `infinity/dialect` | dialect hash not implemented |
| `infinity/not-canonical` | declared canonical but the canonical proof fails: the re-encode is refused, or its bytes differ |
| `infinity/string-ref` | dangling string id |
| `infinity/node-ref` | dangling node id |
| `infinity/node` | node record violates its kind contract |
| `infinity/utf8` | invalid UTF-8 in the string heap |
| `infinity/unknown-unit` | unit discriminant not implemented |
| `infinity/unit-ref` | dangling unit reference, or a named unit whose name equals a built-in name (§4.7) |
| `infinity/type` | malformed type record |
| `infinity/edge` | invalid, unsorted or forged edge table |
| `infinity/annotation` | malformed annotation record |
| `infinity/provenance` | malformed provenance block |
| `infinity/extension` | malformed or overlapping extension block |
| `infinity/blob` | malformed blob entry or payload mismatch |
| `infinity/secret-entry` | malformed secret entry or flags disagree |
| `infinity/duplicate-field` | repeated table field name |
| `infinity/duplicate-binding` | repeated or unsorted binding name |
| `infinity/cycle` | a node is on a dependency cycle or depends on one; the reported id is the lowest such node |
| `infinity/depth` | nesting deeper than the configured limit |
| `infinity/limit` | a configured `Limits` ceiling was exceeded, or a fixed cap such as the 128 annotation-edge cap (kind `annotation depth`) |
| `infinity/invalid-argument` | caller-supplied argument outside its range |
| `infinity/evaluation` | the Active evaluator refused the module; `Error::sub_code()` carries the evaluator's stable class (`S001`, `T001`, `X00n`, ...) and `Error::Evaluation` carries the first diagnostic's line, column and message |
| `infinity/parse` | Active source failed to parse; `Error::Parse` carries the first diagnostic's line, column and message |
| `infinity/schema` | companion schema rejected the instance shape |
| `infinity/compression` | optional zstd compression failed or exceeded its bound |
| `infinity/store` | local content-addressed store failed |
| `infinity/signature` | detached signature envelope is malformed or invalid |
| `infinity/proof` | a proof sidecar is malformed or does not match its image |
| `infinity/encode` | module cannot be encoded (dangling reference, tainted blob with payload, ...) |
| `infinity/error` | FFI fallback when an error code cannot be represented (never returned by the codec) |
| `infinity/encode-dangling` | encoding referenced a missing node |
| `infinity/too-large` | image exceeds the 4 GiB address space |
| `infinity/stream-magic` | frame does not start with `AINS` |
| `infinity/stream-version` | unsupported frame version |
| `infinity/stream-frame-len` | a stream frame declares more than `MAX_FRAME_PAYLOAD` (permanent; a short read is `infinity/truncated`) |
| `infinity/stream-frame-kind` | unknown frame kind |
| `infinity/stream-flags` | unknown stream frame flag bits |
| `infinity/stream-payload` | a complete stream frame's payload contradicts its kind |
| `infinity/stream-sequence` | frame out of order |
| `infinity/stream-state` | frame illegal in the current stream state |
| `infinity/stream-hash` | the reassembled module's hash, or the `End` size it covers, disagrees (one code on purpose: a distinct size fault would be a one-bit size oracle) |
| `infinity/stream-checksum` | a stream frame's payload checksum disagrees (framing fault; retry the frame) |
| `infinity/stream-delta` | delta cannot be applied |
| `infinity/stream-unterminated` | stream ended without an end frame |

Messages never echo payload bytes, so a malformed buffer cannot turn an error
report into a leak channel.

`Error::is_fatal()` classifies a failure for a caller that holds the input
buffer: a *fatal* error (framing, structure, hash, canonical form, stream frame)
means the bytes cannot be trusted and must be dropped; a *non-fatal* one
(`limit`, `invalid-argument`, `evaluation`, `schema`, `compression`, `store`,
`signature`, `proof`, `encode`, `stream-delta`, `stream-state`) says the
operation failed for a reason a different limit, a different companion file or a
retry may fix. The classification is a convenience for callers; branching on
`code()` is always correct.

### 9.1 C ABI annex

The FFI shim (`ffi/active-infinity-ffi`) adds codes for conditions only a C
caller can create. They never replace a codec code; a refusal from the codec is
forwarded unchanged.

| Code | Condition |
|------|-----------|
| `infinity/ok` | no failing call has occurred on this thread yet |
| `infinity/null-input` | a null input pointer with a non-zero length |
| `infinity/null-output` | a null mandatory output pointer |
| `infinity/null-name` | a null module name |
| `infinity/null-out-len` | a null `out_len` |
| `infinity/out-len-misaligned` | `out_len` is not aligned for `size_t` |
| `infinity/name-too-long` | the module name is not NUL-terminated within 4096 bytes |
| `infinity/buffer-too-small` | the output buffer is smaller than the result; `*out_len` carries the required size |
| `infinity/panic` | an internal panic was caught before it crossed the boundary |

A *hand-built* module whose provenance keys collide after metadata redaction is
refused by the encoder with `infinity/encode` (reason `provenance keys collide
after redaction`): the image it would produce carries duplicate keys, which a
reader rejects with `infinity/provenance`. Redaction happens at encode time, so
this is an encoder-side error rather than a wire error.

---

## 10. Versioning

- The **major** version changes when any documented byte layout changes. Readers
  refuse an unknown major.
- The **minor** version changes for additive features. This reader
  refuses a newer minor with `infinity/version-minor` instead of guessing:
  there is no skipping of unknown minor features, so an older reader
  cannot read a newer-minor image at all.
- Existing kind ids, unit discriminants, aux tags, operator codes and error
  codes are never reused or renumbered.
- New units are added as named units until the built-in table is revised in a
  major version.
- The dialect hash pins the exact semantic tables and the canonical-form rules,
  so a peer refuses a module from an incompatible build before parsing a
  single record.
- The **dialect version** (`DIALECT_VERSION`, covered by the dialect hash)
  changes whenever a hash-affecting canonical-form rule changes. That change
  bumps `FORMAT_MINOR` with it and is never shipped in a patch release: the
  2.4.0/2.4.1/2.4.2 same-day re-addressing (INF-03) is the failure this rule
  exists to prevent.
- A reader accepts the current dialect and the legacy 1.1 and 1.0 dialects;
  the legacy acceptance is removed only at a future major version.

---

## 11. Limits

`Limits` bounds nodes, edges, children, fields, parts, strings, string bytes,
blobs, blob bytes, annotations, units, types, aux, numbers, secrets, secret
bytes, extensions, extension bytes, extension payload bytes, provenance
entries, total bytes and depth. The extension ceilings are twofold
(R2-INF-LAY-01): `max_extension_payload_bytes` caps a single payload and
`max_extension_bytes` caps the sum of all payloads (defaults 64 MiB each;
the strict profile caps both at 1 MiB). `Limits`
additionally bounds decoded output: `max_decoded_bytes` (default 256 MiB)
caps the bytes `decode_validated` may materialise as owned data, charged per
use before any cloning — a string referenced by N nodes is charged N times,
and a type-enum member is charged once per `SchemaField` that names the type
(INF-01, R2-INF-DEC-01). The node arena is not part of this charge: decoded output is bounded by `max_decoded_bytes` plus the node arena
(`max_nodes` entries of `size_of::<Inode>()` each, 104 B on 64-bit, so the arena bound is architecture-dependent). On top of the payload bytes the budget charges one
`Annotation` struct per annotation, one `ProvEntry` struct per provenance
entry, one `(u64, Vec<u8>)` tuple per extension, one `(String, NodeId)` tuple
per table or schema-table field, one `NodeId` per array child, one
`InterpPart` per Interpolate part, the `String` slot of each constraint enum
item, one `String` slot per type-enum member per referencing `SchemaField`,
and one `(&str, NodeId)` tuple plus one `(String, NodeId)` tuple per binding
(charged at their `size_of`, so the per-binding charge is
architecture-dependent) — a record with no string payload still
allocates a full struct or tuple on push. `encode_with_limits`/`encode`
refuse what the same-profile decoder
refuses on `max_decoded_bytes`: the encode side charges the same decoded
budget over the charged slots (`check_prepared_decoded_budget`,
CAND-R2-INF-ENC-02-R3-MIRROR-01), so an image the encoder returns under
the default `EncodeOpts` (`mark_canonical: true`)
decodes under `decode_with` with the same `limits`.
`validate_with(verify_canonical:false)` (no materialisation) and the
zero-copy view accessors are unaffected; default `validate()` and
`InfinityView::new` run the canonical proof, whose decode leg is bounded
by `max_decoded_bytes`. `Limits` additionally bounds
the validator's own
transient working set: `max_working_bytes` (default 512 MiB) caps the bytes
structural validation may allocate — the aux-used bitmap, the type-table
entries held for the canonical-order comparison, the per-node tag scratch,
the derived edge set, one node's children scratch, the reachability
bitmap/stack/roots, the bindings table, and the three Kahn passes
(acyclicity, annotation depth, depth) and their annotation-expression
CSR arrays (24 bytes per node + 12 per annotation) — summed from
the header counts before any of them is allocated, so an image whose worst-case
working set exceeds the ceiling is refused with `infinity/limit` instead of
allocating toward it (INF-06). The derived edge set is built streaming: the
stored table is read back from the buffer and the derived set is capped at the
stored count, so a hostile image whose node references outnumber its edge table
cannot grow the comparison toward the total-reference bound. The provenance
projection guard uses the same budget. The canonical proof's decode+encode is
not in this budget: its decode leg is bounded by `max_decoded_bytes` plus the node arena and its
encode leg builds a second image bounded by the caller's `Limits::max_total_bytes`,
plus the ~64 MiB of retained parts and ~80 MiB of key work proving a ~1 MiB image (§6.1).
The total-byte and
string-heap ceilings are checked before anything is decoded, and the depth
ceiling applies to **every** root (module root, bindings, annotation subjects) —
a second shallow root cannot hide a deep chain. Defaults accept
real modules (millions of nodes) and refuse bombs; `Limits::strict()` is the
profile for adversarial surfaces. There is no unlimited mode: `0` in a ceiling
is rejected with `infinity/invalid-argument`. On the default path,
encoding enforces the same depth ceiling the decoder does: `prepare()`
passes `Limits::default().max_depth` (4096), so when the module is
otherwise valid and no earlier veto fires, and no other ceiling is
exceeded, a module deeper than that is refused at encode with
`infinity/depth` instead of producing an image the default decoder
refuses (INF-09). Under
`encode_with_limits`, `prepare_with_limits` passes the caller's
`max_depth` instead, so the ceiling is the caller's: when the module is
otherwise valid and no earlier veto fires, and no other ceiling is
exceeded, a module deeper than the caller's ceiling is refused at
encode with `infinity/depth`, and a module whose post-promotion depth is within the caller's ceiling
but deeper than 4096 still encodes even though the default decoder
refuses it. That still-encodes half has one fixed-budget exception: the
pass's fixed render-stack valve (below) caps retained `RenderAction`
entries, not levels of depth, so whether an annotated subject trips it
depends on the subject's shape -- a nested single-element `Array` chain
retains about two entries per level and trips the valve past about
32,768 levels (a 32,769-level chain encodes, a 32,770-level chain
trips), and is refused with `infinity/limit` (kind "annotation key
render stack") even though its depth is inside the caller's ceiling.
Canonicalization
may add up to one
node per interpolated locator part (promotion, §6 step 2); a module at
the node ceiling whose promotion would exceed it is therefore refused at encode with `infinity/limit`
(kind "nodes"), by `check_prepared_limits` on the prepared counts
(R2-INF-ENC-02) -- when the module is otherwise valid and no earlier veto
fires, and no other ceiling is exceeded, since the post-promotion depth
sweep runs first and may report `infinity/depth` instead. This encoder
produces no such image; an otherwise-conforming foreign image with that
count is refused by the validator with `infinity/limit` (kind "nodes").

The annotation ordering pass has its own fixed per-pass work budget
(`MAX_KEY_WORK_BYTES`, 80 MiB, refused with `infinity/limit` under the
kind "annotation key work"): it bounds the aborted render attempts
(charged up to the 1 MiB render budget each) and the subtree and secret
hashing one pass does (rework 3 finding #4). Subtree digests are shared
across walks through a pass memo capped at 1 MiB of stored digests
(`MAX_PASS_DIGEST_MEMO_BYTES`); past the cap a later walk re-walks the
un-memoised nodes, charged to the same budget (rework 4 finding #3).
The budget is calibrated (see §6 step 3), not derived from `Limits` --
`encode` takes `EncodeOpts`, not `Limits` (the caller-limits entry
points are `encode_with_limits` and `encode_into_with_limits`), and
`prepare()` uses `Limits::default()` -- so raising `Limits` does not
raise it, and a module refused under this kind is refused even though
its strings and total bytes are inside `Limits`. The pass has a second
fixed budget besides the work budget: the render-stack valve
(`MAX_RENDER_STACK`, 65,536 entries) in `render_key_exact`
(src/canonical.rs). The valve refuses a render whose retained stack
passes 65,536 entries: a nested single-element `Array` chain retains
about two entries per level of depth, so such a chain deeper than about
32,768 levels trips the valve and is refused with `infinity/limit`
(kind "annotation key render stack", limit 65,536) however high the
caller's `max_depth` is -- raising `Limits` does not raise it. A
`Unary` chain, by contrast, retains almost no entries per level -- each
`Unary` pushes only a `Visit` for its operand, popped before the length
check -- so a 70,000-deep annotated `Unary` chain encodes under the
same ceiling. A 70,000-deep annotated `Array` chain under `max_depth:
100,000` is refused this way, while the same chain unannotated, and a
30,000-deep annotated `Array` chain, both encode.

---

## 12. What a valid image guarantees

For a buffer that passes `validate`:

1. every byte is accounted for, and slack is zero;
2. no reference is dangling and no count can over-allocate;
3. the dependency graph is acyclic, every node is reachable, and the stored edge
   table is exactly the derived one;
4. the content hash matches the payload;
5. no secret is reachable through `Debug`, `Display`, `Serialize`, a diagnostic
   or a projection;
6. a zero-copy view can hand out borrowed strings, blobs and records without
   copying, without alignment requirements and without `unsafe`.
