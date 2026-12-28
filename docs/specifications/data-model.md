# Data Model Specification

> Status: **Definitive**. Features F01, F02, F03, F19 (event format), F20, F21, F22, F23. Crates: `rustegon-doc`, `rustegon-catalog`, `rustegon-timeseries`, `rustegon-cdc`.

## 1. Collection kinds
| Kind | Unit | Key | Created by |
|---|---|---|---|
| `document` | document | `_id` | `CREATE COLLECTION` or implicit on insert |
| `table` | row | (partition key, clustering key) | `CREATE TABLE` (explicit only) |
| `timeseries` | measurement (stored in buckets) | (meta, time) | `CREATE TIMESERIES` (explicit only) |

## 2. Type system

| Type tag | Name | RDoc encoding | JSON (canonical / extended) | Notes |
|---|---|---|---|---|
| 0x00 | `missing` | — (never stored) | — | Value of an absent path in expressions |
| 0x01 | `null` | tag only | `null` | |
| 0x02 | `bool` | 1 byte | `true/false` | |
| 0x03 | `int64` | zigzag varint | number / `{"$int64":"…"}` for |v| > 2^53 | JSON integers within i64 parse as int64 |
| 0x04 | `float64` | 8 bytes LE | number / `{"$float":"NaN"|"Infinity"|"-Infinity"}` | |
| 0x05 | `decimal128` | 16 bytes IEEE 754-2008 BID | `{"$decimal":"12.50"}` | |
| 0x06 | `string` | varint len + UTF-8 | string | NUL allowed in values, not in field names |
| 0x07 | `binary` | subtype byte + varint len + bytes | `{"$binary":{"base64":"…","subType":"00"}}` | subtypes: 0 generic, 4 uuid, 0x80+ user |
| 0x08 | `datetime` | i64 ms since epoch UTC (zigzag varint) | `{"$date":"2026-01-01T00:00:00.000Z"}` | range ±292 My |
| 0x09 | `timestamp` | 12 bytes HLC | `{"$ts":"<wall>.<logical>"}` | system-generated mostly |
| 0x0A | `objectId` | 12 bytes | `{"$oid":"…24 hex…"}` | 4 B seconds, 5 B random per process, 3 B counter |
| 0x0B | `uuid` | 16 bytes | `{"$uuid":"…"}` | |
| 0x0C | `array` | varint count + offsets table + elements | array | |
| 0x0D | `object` | varint count + sorted field index + fields in insertion order | object | field order preserved |
| 0x0E | `vector_f32` | varint dims + dims×4 bytes LE | `{"$vector":[…]}` (plain arrays accepted where a vector index is defined) | |
| 0x0F | `counter` | read-only projection of counters | `{"$counter":123}` | never accepted as input |
| 0x10 | `minKey` / 0x11 `maxKey` | tag only | `{"$minKey":1}` / `{"$maxKey":1}` | for range bounds |

**Type-system notes (M2 implementation, `rustegon-doc`; DEC-018).**
- `missing` is an expression-level value only: it is not a variant of the in-memory `Value` (so it cannot leak into documents); code uses "absent" (`Option::None`) and the comparator / key encoder place it per §2.1 / §3.1.
- JSON output has two modes. **Canonical**: plain JSON wherever lossless — `int64` as a number when |v| ≤ 2^53, `float64` as its shortest round-trip number always containing `.` or an exponent (`1.0`, `1e300`) so it parses back as `float64` — and the `$` wrappers otherwise; compact, fields in stored order, only `"`, `\` and C0 controls escaped (`\b \f \n \r \t`, others `\u00xx`), non-ASCII verbatim; the same document always yields the same bytes. **Extended**: as canonical, but every `int64` is `{"$int64":"…"}` and every `float64` is `{"$float":"…"}`. Parsers accept both.
- JSON numbers: integers within i64 → `int64`; integers beyond i64 → `float64` (nearest, as MongoDB and JavaScript do; send `{"$int64":…}` or `{"$decimal":…}` for exact values); a fraction or exponent → `float64`; magnitudes beyond the float64 range are rejected (`RGN-1001`). `-0` is the integer 0, `-0.0` the float −0.0.
- Wrapper syntax details: `$float` takes `NaN`, `Infinity`, `-Infinity` or a JSON number string; `$decimal` takes the IEEE 754 decimal string syntax and must be exact (≤ 34 significant digits after dropping trailing zeros; the exponent is brought into range only by adding or removing zeros, as IEEE clamping does); output is IEEE "to-scientific-string", which preserves the cohort (e.g. `12.50`); `$date` is `YYYY-MM-DDTHH:MM:SS[.f{1,3}]Z`, years outside 0000–9999 in ISO 8601 expanded form (`±YYYYYY`, ≥ 6 digits), output always with 3 fraction digits; `$ts` is `"<wall>.<logical>"` (decimal u64.u32); `$oid` 24 hex digits; `$uuid` 8-4-4-4-12 hex (output lowercase); `$binary.subType` is 2 hex digits, base64 is RFC 4648 with padding and zero unused bits. Binary subtypes other than 0, 4 and 0x80–0xFF are rejected, and subtype 4 must be 16 bytes. `vector_f32` elements must be finite (`RGN-1040`).
- A `$`-prefixed name is valid only as the single key of a wrapper; anywhere else, at any level, it is `RGN-1004`, as are duplicate names within an object and `{"$counter":…}` as input. The top-level names `_rev`, `_createdAt`, `_updatedAt`, `_conflict`, `_origin` are rejected in user-written documents (`RGN-1004`, FR-DOC-005); `_id` and `_expiresAt` are writable.
- Comparison details (§2.1): `counter` projections compare as numbers; all NaNs are equal; `-0.0 = 0`; vectors compare by (dims, elements in IEEE totalOrder) — exactly the §3.1 byte order.

- (PD-038, converged; query-language.md §4.3): `_id` cannot be an array (`RGN-1001` on write, as in MongoDB): with multikey query semantics an array `_id` would make `_id = v` differ from the primary-key lookup.

### 2.1 Total ordering (comparisons, sort, index keys)
`minKey < missing < null < numbers (int64, float64, decimal128 compared numerically; NaN lowest) < string (binary UTF-8 byte order; collations PD-015) < object (field-wise) < array (element-wise) < binary (len, subtype, bytes) < objectId < uuid < bool (false<true) < datetime < timestamp < vector < maxKey`.
Equality `=`: same order class and equal value; `1 = 1.0` is true. `null = missing` is **false**, but `IS NULL` matches both null and missing (documented, as in MongoDB `{f: null}`).

### 2.2 Field paths
Dot notation `a.b.c`; array elements by index `a.0.b`; backticks for names with dots/spaces: `` `my.field` ``. Field names: 1–1024 bytes UTF-8, no NUL, cannot start with `$` at any level of stored documents, `_` prefixed names `_id`, `_rev`, `_createdAt`, `_updatedAt`, `_expiresAt`, `_conflict`, `_origin` reserved at top level.

### 2.3 Update operators (FR-DOC-006) — *Provisional (PD-030)*
Operators of query-language.md §3 `update_ops` (plus `pullAll` and array filters), implemented by `rustegon_doc::update::apply_updates` (M3, TC-DOC-009…012). Edge-case semantics are not otherwise specified; the provisional rules below follow MongoDB where safe and are stricter where MongoDB pads or promotes silently.
- **Atomic**: an operator list applies all-or-nothing. Error order: per operator (in list order) field names (`RGN-1004`) → server-maintained top-level fields `_rev`, `_createdAt`, `_updatedAt`, `_conflict`, `_origin` (`RGN-1004`) → `_id` (`RGN-1001`; `SET _id` to an equal value is a no-op) → operands (stored values: valid names, no `counter`, `RGN-1004`; `INC`/`MUL` operand numeric, `RGN-1011`; `RENAME` without positional segments, `RGN-1001`); then **conflicting paths** (one target equal to or a prefix of another; positional segments match any element) `RGN-1001`; then application in list order.
- **Paths**: creating operators (`SET`, `INC`, `MUL`, `MIN`, `MAX`, `CURRENT DATE`, `PUSH`, `ADD TO SET`) create missing intermediate objects; the others are no-ops on missing paths. An array index past the end is `RGN-1001` for creating operators (no null padding); a field segment on an array or scalar is `RGN-1011` for creating operators. `UNSET` of an array element sets it to `null`. Positional segments (all elements / elements matching an array filter) require an existing array (`RGN-1011`).
- **Numbers** (`INC`, `MUL`): `int64 ∘ int64` → `int64`, overflow `RGN-1001`; any `decimal128` operand → `decimal128` (`float64` converted via its shortest round-trip decimal string), IEEE 754-2008 round-half-even to 34 digits, ideal exponent, overflow `RGN-1001` instead of ±Infinity; otherwise `float64` (IEEE). Non-numeric target `RGN-1011`. `INC` on a missing field stores the increment, `MUL` stores zero of the factor's type.
- **`MIN`/`MAX`**: §2.1 total order; replaced only when strictly smaller/larger (equal values keep the stored representation). **`CURRENT DATE`**: `datetime` of the statement's transaction timestamp.
- **Arrays**: `PUSH` inserts its values (each), then position (clamped; negative counts from the end), stable sort (whole element or fields; non-objects sort as `missing`), slice (`n ≥ 0` first n, `n < 0` last |n|); `ADD TO SET` and `pullAll` use §2.1 equality (`1 = 1.0`); `POP FIRST|LAST`, `PULL … WHERE` (caller-supplied predicate). Array operators on a non-array target are `RGN-1011`; `PUSH`/`ADD TO SET` create a missing array.
- **`RENAME from TO to`**: object fields only (traversing an array, or a non-object destination parent, is `RGN-1011`); missing `from` is a no-op; an existing `to` is overwritten in place.
- Size/depth limits (`RGN-1002`/`RGN-1003`) apply when the result is encoded.

## 3. Key encoding
Order-preserving, byte-comparable ("memcomparable") encoding of typed values, used for `_id`, index keys, partition/clustering keys.

| Element | Encoding |
|---|---|
| Type prefix | 1 byte order class (matching §2.1) |
| int64/float64/decimal | unified numeric encoding: decimal128 normalized → sign byte + exponent (biased, inverted for negatives) + digit bytes (as in FoundationDB tuple layer for numbers); guarantees `1 == 1.0` encode equal |
| string | bytes with `0x00` escaped as `0x00 0xFF`, terminated `0x00 0x01` |
| descending | all bytes bit-inverted |
| composite | concatenation of encoded elements |

Keyspace layout (prefix bytes abbreviated):

```
/<db_id u32 BE>/<coll_id u32 BE>/D/<hash16?>/<_id enc>                 document (hash16 when hashed shard key)
/<db_id>/<coll_id>/D/<hash16?>/<_id enc>/C/<counter name>              document counter
/<db_id>/<coll_id>/I/<index_id u32>/<index key enc>/<_id enc>          non-unique secondary index entry (value empty or covered fields)
/<db_id>/<coll_id>/U/<index_id>/<index key enc>                        unique index entry (value = _id)
/<db_id>/<coll_id>/F/<index_id>/<field>/<term>/<_id enc>               FTS posting (value = tf, positions)
/<db_id>/<coll_id>/G/<index_id>/<s2 cell u64>/<_id enc>                geo index entry
/<db_id>/<coll_id>/R/<_id enc>/<rev ts desc>                           revision
/<db_id>/<coll_id>/T/<hash16?>/<pk enc>/<ck enc>                       table row
/<db_id>/<coll_id>/T/<hash16?>/<pk enc>/S                              static columns of partition
/<db_id>/<coll_id>/B/<meta enc>/<bucket start ts>                      time-series bucket
/<db_id>/<coll_id>/M/<index_id>/<group key enc>                        map-reduce aggregate row
/sys/...                                                               system keyspace
```
`hash16` = first 2 bytes of xxh3 of the shard key value(s) (65 536 buckets) → spreads sequential ids across ranges. MVCC suffix (timestamp, descending) is appended by `rustegon-mvcc`.

### 3.1 Key encoding v1 — byte-exact (frozen at M2 exit, NFR-MNT-004; DEC-018)
The table above is the intent; these bytes are normative. Every element encoding is **prefix-free** (self-delimiting), so composites are plain concatenations and a descending element is its bytes bit-inverted.

| Order class (§2.1) | Bytes |
|---|---|
| minKey | `0x01` |
| missing | `0x02` |
| null | `0x03` |
| number NaN (float64 NaN and decimal NaN, one class) | `0x10` |
| number −Infinity | `0x11` |
| number < 0, finite | `0x12` + inverted(positive encoding of \|v\|) |
| number = 0 (int 0, ±0.0, decimal 0 with any exponent) | `0x13` |
| number > 0, finite | `0x14` + positive encoding |
| number +Infinity | `0x15` |
| string | `0x20` + UTF-8 with `0x00` → `0x00 0xFF`, terminator `0x00 0x01` |
| object | `0x30` + per field in stored order: (field name as escaped bytes + `0x00 0x01`, value element), terminator `0x00` |
| array | `0x31` + element encodings, terminator `0x00` |
| binary | `0x40` + len u32 BE + subtype u8 + bytes |
| objectId | `0x50` + 12 bytes |
| uuid | `0x58` + 16 bytes |
| bool | `0x60` false, `0x61` true |
| datetime | `0x70` + i64 ms, big endian with the sign bit flipped |
| timestamp | `0x78` + wall u64 BE + logical u32 BE |
| vector_f32 | `0x80` + dims u32 BE + each f32 as u32 BE (sign bit flipped if ≥ 0, all bits flipped if < 0) |
| maxKey | `0xFF` |
| counter | not encodable (read-only projection) → `RGN-1004` |

- **Numbers are exact** (gap 1 of the M2 review, DEC-018): int64, float64 and decimal128 values compare by their exact mathematical value, so a finite non-zero number is written as `0.D × 10^E` (D = decimal digits without leading or trailing zeros; every finite float64 has a finite exact decimal expansion). Positive encoding = E as i16 big endian with the sign bit flipped, then D padded with one `0` digit to an even length, two digits per byte: byte = `2 × pair + 1` for every pair except the last, `2 × pair` for the last (the even final byte terminates; a shorter D sorts first). Equal values encode equal (`1`, `1.0`, `{"$decimal":"1.00"}`), the type is not recoverable from the key (the document keeps it). Cost: a float64 with a fractional part can take up to ~385 bytes (typically 20–30).
- Object and array terminators `0x00` sort below every field name (names are non-empty, no NUL) and every element (class bytes ≥ `0x01`).

### 3.2 Keyspace layout v1 — byte-exact (frozen at M2 exit; PD-003 → DEC-017)
```
user     0x03 tenant(u8 = 0x00) db_id(u32 BE) coll_id(u32 BE) family(u8 ASCII: D C I U F G R T B M) …
           D: [hash16 (u16 BE) if the shard key is hashed] _id element            document
           C: document key ‖ 'C' ‖ counter name (string element)                 document counter
           E: document key ‖ 'E'                                                 delete reason (tombstones only; §9, PD-337)
           other families as in the table above, each component an element of §3.1 or a fixed-width BE integer
system   0x02 …                                                                  /sys (catalog, settings, sequences)
         0x02 'm' range end key (0x04 for the end of the key space)              meta1 entry → range descriptor v2 (meta slot only; PD-442)
         0x02 'l' node_id(u64 BE)                                                 liveness record v1 (MVCC, system transactions; PD-630)
         0x02 'h' record_id(16 bytes)                                             protected timestamp record v1 (MVCC, serializable transactions; ADR-048, `embedded/protect.rs`, fixture `crates/rustegon-engine/tests/fixtures/formats/protected_ts/1/record.bin`)
local    0x01 'r' range_id(u64 BE) tag(u8) …                                     range-id-local (RangeAppliedState 'a', group membership 'm', range descriptor 'd' (v1 or v2), lease 'l', closed timestamp 'c', GC floor 'f' (GC floor v1, ADR-048))
         0x01 'k' anchor key (escaped as a string element body) 't' txn_id(16)  transaction record (§ transaction-management §3)
```
- `tenant` is reserved (`0x00` = default tenant); there is no tenant API in 1.0 (DEC-017).
- **Delete-reason key `E`** (added 2026-12-02 by M8a lane CS, *Provisional (PD-337)*; an additive key kind, no existing key or record changes): a TTL delete writes, in its own transaction, an MVCC tombstone at `document key ‖ 'E'`. The key never holds a value, so no read, scan, dump or statistic sees it (scans of the document span keep document keys only, `keyspace::is_document_key`, as for counters); MVCC GC collects it with the history it annotates. A store written before this change has none of these keys and needs no migration; a binary older than this change reading a store that has them sees only tombstones under a key it never reads.
- **Meta1 entries `0x02 'm'`** (added 2026-12-05 by M6 lane MD, *Provisional (PD-442, PD-470)*; an additive key kind, no existing key or record changes): one entry per range, at the meta slot of `0x02 'm' ‖ end`, the range's end key (an empty end, the end of the key space, written as `0x04`, which sorts after every user key), value = the range's descriptor v2 (replication.md §2 "Range descriptor v2"). Meta slots keep the order of their logical keys, so the entries are in end-key order and the range holding a key `k` is the first entry whose end is past `k`. The sub-namespace byte `'m'` is free among the `0x02` users (database-engine.md "System keys"); system keys are below every split key, so meta1 always lies in range 1. Unversioned (like the range descriptor): written outside the transaction layer, in the same engine batch as the descriptors (`range_desc::put_descriptor`), never read through an MVCC reader; nothing scans the whole `0x02` namespace. Migration: a store created before this change has descriptors and no meta entries; the open writes them (`range_desc::init_descriptors`). A binary older than this change never reads `0x02 'm'`. Since M6 wave 3 (lane SP, PD-540) splits and merges write them in the batch of their trigger command (replication.md §2 "Splits and merges"). **Since M6 wave 4 (lane ML, PD-540 (d), PD-620)** they are written only through range 1's log, by meta1 update commands applied with the generation rule (`meta1::resolve`: an entry is never replaced by an older generation), not by split or merge commands nor by snapshots of other ranges; the value format is unchanged (descriptor v2). The meta1 update record travels in range 1's log under the range-id-local meta slot `0x01 'r' 1 'M'` (format v1, fixture `meta1_update/1`), which the apply replaces and never stores.
- **Liveness records `0x02 'l'`** (added 2026-12-07 by M6 lane LV, *Provisional (PD-630)*; an additive key kind, no existing key or record changes): one MVCC key per node, `0x02 'l' ‖ node_id (u64 BE)`, value = liveness record v1 (distributed-architecture.md §2 "Liveness, implemented"; fixture `crates/rustegon-cluster/tests/fixtures/formats/liveness/1/record.bin`), read and written only through system transactions, collected by MVCC GC like any system key. A store written before this change has none; a node that finds none writes epoch 1.
- **Range-id-local keys of splits and merges** (added 2026-12-06 by M6 lane SP, *Provisional (PD-540, PD-543, PD-544)*; additive key kinds under `0x01 'r' range_id`, inside the range's own span, so its snapshots carry them; format and fixtures in replication.md §2 "Splits and merges"): tag `'T'` the last split, freeze or merge the range applied (trigger record v1); `'x' ‖ right_range_id (u64 BE)` a split-off record (descriptor v2 of a range split off); `'n'` the needs-snapshot marker (`version u8 = 1`). All meta slots, unversioned, written only by trigger commands or by the store itself; a binary older than this change has no splits and never reads them. Split points inside a collection: `keyspace::is_valid_split_in` (a document key of the `D` family or a `hash16` bucket start; never inside a document's family, so a document, its counters `C` and its delete reason `E` stay in one range).
- **Replica tombstones `0x01 'r' 0 'g' range_id (u64 BE)`** (added 2026-12-09, PD-741, PD-700; an additive key kind, no existing key or record changes): a meta slot under the range-id-local area of range id 0, which no range has, so the key lies in no range's spans (no snapshot clears or carries it, no destruction deletes it): it belongs to the store. Value v1 (fixture `replica_tombstone/1`): `version u8 = 1 ‖ kind u8 ‖ term u64 BE`, kind 1 = merged away (never created again, term 0), kind 2 = removed (created again only for a leader's message of `term` or later; 0 = any). Written in the engine batch that deletes the replica's keys, flushed before its Raft log is dropped; deleted (and flushed) before a removed replica created again writes to its log. Readers of the range-id-local area match exact keys and skip it. A binary older than this change never reads it.
- Default shard key of a document collection: **hashed(`_id`)** (FR-SHD-002), so `hash16` is present by default.
- **No logical key is a strict prefix of another one whose next byte is `0x00`**: every component that may follow a complete logical key (`'C'`, `'E'`, family tags, elements) starts with a non-zero byte. `rustegon-mvcc` relies on this for its `0x00` separator (transaction-management.md §3).

## 4. RDoc binary format (v1)
Intent: a field index gives O(log n) lookup without decoding siblings (lazy access, O(depth · log fields)); the canonical form (`flags.canonical`), produced by the server, makes equal documents give identical bytes → used for `_rev` hashing and XDC byte-equality checks; the size limit is checked on the encoded size (16 MiB). The byte layout below is normative (frozen at M2 exit, DEC-018; fixtures in `crates/rustegon-doc/tests/fixtures/formats/rdoc/1/`).

### RDoc v1 byte layout
```
RDoc        := magic(u8 = 0xD7) version(u8 = 0x01) flags(u8) total_len(u32 LE) object
value       := tag(u8, §2) payload
object      := 0x0D varint(n) varint(fields_len) index_entry[n] fields
index_entry := name_hash16(u16 LE) offset(u32 LE)
fields      := field[n]                     -- exactly fields_len bytes, insertion order
field       := varint(name_len) name(UTF-8) value
array       := 0x0C varint(n) varint(elems_len) offset(u32 LE)[n] elements
elements    := value[n]                     -- exactly elems_len bytes
```
| Tag | Payload |
|---|---|
| 0x01 null, 0x10 minKey, 0x11 maxKey | none |
| 0x02 bool | 1 byte: `0x00` false, `0x01` true (anything else invalid) |
| 0x03 int64, 0x08 datetime, 0x0F counter | zigzag(i64) as varint |
| 0x04 float64 | 8 bytes, IEEE 754 binary64 LE |
| 0x05 decimal128 | 16 bytes, IEEE 754-2008 BID, u128 LE |
| 0x06 string | varint(len) + UTF-8 bytes (NUL allowed) |
| 0x07 binary | subtype(u8) + varint(len) + bytes; subtypes 0, 4 (exactly 16 bytes), 0x80–0xFF |
| 0x09 timestamp | wall(u64 LE) + logical(u32 LE) |
| 0x0A objectId | 12 bytes (4 B seconds BE, 5 B per-process random, 3 B counter BE) |
| 0x0B uuid | 16 bytes |
| 0x0C array, 0x0D object | as above |
| 0x0E vector_f32 | varint(dims) + dims × f32 LE; every element finite |

- `varint` = unsigned LEB128, at most 10 bytes (the 10th ≤ 1). `zigzag(v) = (v << 1) ^ (v >> 63)`.
- `total_len` = length of the whole RDoc including the 7-byte header; it must equal the input length. The 16 MiB limit (FR-DOC-004, `RGN-1002`) applies to `total_len`: 16 777 216 bytes are accepted, one more is not.
- `flags`: bit 0 = canonical; all other bits must be zero (rejected otherwise). A `version` other than 1 is rejected by a v1 reader. No checksum: integrity is provided by the storage and transport layers; a standalone-file wrapper (with crc32c) is not part of RDoc v1.
- The root is an object at **depth 1**; every nested object or array adds 1; depth > 100 → `RGN-1003`.
- Object: `name_hash16` = low 16 bits of `xxh3_64(name bytes)` (seed 0). `offset` = position of the field's `name_len` relative to the first byte of `fields`. Index entries are sorted by (`name_hash16`, name bytes), strictly ascending: names are unique (duplicates → `RGN-1004`), every entry points at a distinct field start and carries that field's hash. Field names follow §2.2 (1–1024 bytes, no NUL, no leading `$`; `RGN-1004`). Lookup = binary search on (hash, name), reading only the probed names.
- Array: `offset[i]` = position of element *i* relative to the first byte of `elements`; `offset[0] = 0` and each offset is the end of the previous element.
- Containers carry their body length, so any value is skippable in O(1).
- **Canonical form** (what the server writes, flag bit 0 set): minimal varints everywhere; float64 NaN as `0x7FF8000000000000`; decimal128 in canonical BID (coefficient ≤ 10^34−1 in the small-coefficient form; NaN = `0x7C00…00` without payload or sign; infinities with zero trailing bits); fields in insertion order (field order is part of the document, so `{"x":1,"y":2}` and `{"y":2,"x":1}` differ); index order as above. Decimal cohort members (`1.0` vs `1.00`) and `-0.0` vs `0.0` are distinct values and keep their encodings. A reader rejects non-canonical encodings when the flag is set, and accepts and normalizes them (re-encoding gives canonical bytes) when it is clear.
- A decoder rejects every malformed input (truncation, lengths past the enclosing value, unknown tags, invalid UTF-8, inconsistent index or offsets, trailing bytes) with an error and never panics.

## 5. Schema flexibility and validation
- No schema required (FR-SCH-001). Validator definition (stored in collection descriptor):
```json
{ "validator": { "$jsonSchema": { "type": "object", "required": ["email"],
    "properties": { "email": { "type": "string", "pattern": "^[^@]+@[^@]+$" },
                    "age":   { "type": "int64", "minimum": 0 } } } },
  "validationLevel": "strict", "validationAction": "error" }
```
- Supported keywords: `type` (Rustegon type names plus JSON Schema `integer`=int64, `number`=any numeric), `required`, `properties`, `additionalProperties`, `enum`, `const`, `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`, `minLength`, `maxLength`, `pattern` (Rust `regex` syntax, linear time), `items`, `minItems`, `maxItems`, `uniqueItems`, `allOf`, `anyOf`, `oneOf`, `not`.
- `validationLevel`: `off`; `strict` (all inserts/updates); `moderate` (updates of already-invalid documents are not validated).
- Storage: the validator is kept in the collection descriptor as verbatim JSON text, because `$`-prefixed names are not valid RDoc field names (database-engine.md §2.5, PD-027).
- `validationAction`: `error` (`RGN-1006` with `{path, keyword, message}`) or `warn` (write accepted, warning in response + log).
- **Validator details (M3 implementation, `rustegon-catalog::validator`; *Provisional — PD-031*).** The definition must be exactly `{"$jsonSchema": <schema>}` (≤ 256 KiB, nesting ≤ 32); it is compiled when the collection is created or its options are changed (`RGN-1001` if invalid), so a stored validator always compiles. Boolean schemas (`true`/`false`) are supported (JSON Schema 2020-12). Annotations (`$schema`, `$comment`, `title`, `description`, `default`, `examples`, `deprecated`, `readOnly`, `writeOnly`) are ignored; **any other keyword outside the list above is rejected** rather than ignored, so nothing looks enforced that is not. Type names: the §2 names (`null`, `bool`, `int64`, `float64`, `decimal128`, `string`, `binary`, `datetime`, `timestamp`, `objectId`, `uuid`, `array`, `object`, `vector_f32`, `minKey`, `maxKey`) plus JSON Schema `boolean` (= `bool`), `integer` (= `int64` only: `1.0` is a `float64`, unlike JSON Schema) and `number` (any numeric type); a `vector_f32` is not an `array`. `enum`/`const`/bounds take extended JSON (`{"$date": …}`, `{"$decimal": …}`); equality is JSON Schema equality (numbers by value across numeric types, object fields in any order); bounds compare numerically across numeric types, ignore non-numbers, and NaN satisfies none. `minLength`/`maxLength` count Unicode code points; `pattern` is unanchored. Validators do not see the server-maintained fields `_rev`, `_createdAt`, `_updatedAt`, `_conflict`, `_origin` (`_id` and `_expiresAt` are validated). Reports: RFC 6901 JSON pointer (`""` = document root; for `required` the pointer names the missing property) + keyword + a message that never contains document values; at most 16 violations are listed, all are counted; combinators (`allOf`/`anyOf`/`oneOf`/`not`) report their own keyword, not per-branch detail. `RGN-1006` details: `path`, `keyword`, `message` (first violation), `violations` (count), `errors` (JSON array of the listed ones). `moderate`: inserts are validated; an update is exempt only if the new document fails **and** the old one fails too. `warn`: the write is accepted, the report is returned and a `warn` event (collection id, keyword, count — no pointer, since field names are document contents) is logged. Changing a collection's validator options does not check existing documents.
- **Tests.** TC-SCH-002: selected JSON-Schema-Test-Suite subset (draft 2020-12 files of the keywords above + `boolean_schema`, vendored in `crates/rustegon-catalog/tests/fixtures/json-schema-test-suite/`); TC-SCH-003: Rustegon type names and non-JSON values; TC-SCH-004: reports (pointer, keyword, bounds, `RGN-1006` details) and rejection of invalid validators; TC-SCH-005: `validationLevel`/`validationAction` semantics; TC-SCH-006: end to end through the write path.

## 6. Wide-column tables
```sql
CREATE TABLE metrics.sensor_readings (
  PARTITION KEY (sensor_id string, day datetime),
  CLUSTERING KEY (ts datetime DESC),
  STATIC (location object),
  DISTRIBUTION hashed,            -- default; or range
  DEFAULT TTL 2592000
);
```
- Row value = RDoc object of **cells**: `{ column: { v: value, ts: write_ts, ttl_exp?: datetime } }` (internal), exposed to users as plain `{column: value}` with `WRITETIME(col)` / `TTL(col)` functions.
- Column-level writes merge into the row (read-modify-write inside the txn on the same key; conflicts only within same row).
- Partition limits: warning at 1 GiB, writes rejected at 4 GiB (`RGN-1007`).
- Deletes: `DELETE col FROM t WHERE pk.. AND ck..` (cell), row delete, `DELETE FROM t WHERE pk.. AND ck > x` (range tombstone over clustering prefix), partition delete.
- Local secondary index: `CREATE LOCAL INDEX ... ON t (col)` stored under the partition prefix (same range, no distributed commit; usable only when the partition key is fully restricted).
- Counter columns: `col counter` declared in `COLUMNS (...)` clause; only `UPDATE t SET col = col + n` allowed.

## 7. Time-series collections
```sql
CREATE TIMESERIES iot.telemetry (TIME FIELD ts, META FIELD device, GRANULARITY minutes,
                                 BUCKET MAX POINTS 1000, RETENTION 90 DAYS);
```
- Bucket span by granularity: `seconds` → 1 h, `minutes` → 24 h, `hours` → 30 d, or `BUCKET SPAN <duration>`.
- Bucket document (internal): `{meta, min_ts, max_ts, count, control: {min:{…}, max:{…}}, columns: {ts: <dod-encoded>, temp: <gorilla>, ...}}` compressed per column; user-visible API exposes individual measurements.
- Writes append to the open bucket for (meta, window) via read-modify-write inside the txn; when a bucket is full a new one starts at the same window (suffix seq).
- Out-of-order points: inserted into the matching bucket (decode/re-encode).
- Retention → TTL on `max_ts`. Downsampling: `CREATE CONTINUOUS AGGREGATE` = map-reduce index over the timeseries with `time_bucket()` group key.

## 8. TTL
Effective expiry of a document = min of: `_expiresAt` field; TTL index `field + expireAfterSeconds`; collection default TTL (`_createdAt + ttl`, or `_updatedAt` if `ttl.reset_on_update=true`). Read path: hidden if `expiry ≤ read_ts.wall`. Physical delete by `ttl_delete` job (delete event with `reason:"ttl"`, §9 "Delete reasons"). For tables: per-cell `USING TTL n` stored as `ttl_exp`; expired cells hidden; a row with all cells expired is hidden and purged.

*Definitive (DEC-027, closes PD-280), implemented in M8a for document collections* (`rustegon-engine` `embedded/ttl.rs`):
- TTL is a collection option (catalog format 2, PD-281): `CREATE COLLECTION c WITH (ttl = '30 days')` / `ALTER COLLECTION c SET (ttl = …)` with a duration (interval text or seconds ≥ 1) = default TTL, `true` = `_expiresAt` only, `false`/`null` = off; `ttl_reset_on_update = true|false`. With TTL off, `_expiresAt` is ordinary data. `_expiresAt` values that are not `datetime` are ignored.
- TTL indexes (`CREATE TTL INDEX … EXPIRE AFTER d`, indexing.md §5.4, PD-297) are a further expiry source of a collection with TTL on (`RGN-1001` with TTL off; with TTL turned off later they expire nothing); they count from the moment the index is public.
- Hidden documents: point reads, collection scans, index scans (covered ones included), the targets of `UPDATE`/`REPLACE`/`DELETE`; an insert whose `_id` belongs to an expired, not yet deleted document deletes it first (indexes, expiry entry) and succeeds. Likewise a write whose unique-index key is held by an expired, not yet deleted document deletes that document first instead of failing `RGN-1005` (PD-297).
- Expiry index: per expiring document one entry `I ‖ index_id 0 (u32 BE, reserved: catalog ids start at 100) ‖ enc(datetime expiry) ‖ enc(_id)`, empty value, written in the document's transaction. The `ttl_delete` job (`EmbeddedDb::ttl_sweep`; `rustegond` every 60 s, ≤ 10 000 documents per pass) scans entries ≤ its read timestamp, re-checks each document and deletes the expired ones through the ordinary write path in transactions of ≤ 1000 documents; stale entries (document gone or expiring later) are removed; the entries of public TTL indexes are swept the same way (indexing.md §5.4). A TTL change re-indexes the existing documents in batches after it commits: the DDL transaction writes an index build record for index id 0 (index build record format 1, unchanged: `{index_id: 0, phase: "build", cursor, …}`), each batch advances its cursor and the last one deletes it; `ttl_sweep` first finishes any such record, so a crash in between delays the physical deletion to the next pass instead of losing it (TC-TTL-011). `resume_index_builds` leaves index-0 records alone. `rustegond` keeps the sweeper within `ttl.rate` (10 000 docs/s) by pausing between passes, and bounds the physical deletion by `ttl.max_lag_secs` (600 s): a pass that leaves nothing due deleted every document due at its start, so once the start of the last such pass is half of `max_lag` ago the sweeper stops pausing until a pass leaves nothing due (PD-390, TC-TTL-013). The `[ttl]` keys are in system-overview.md §8.
- Not yet: table cell TTL.
- Logical dumps (format v2, PD-340; backup-restore.md "Logical dump format v2") carry the TTL options and the TTL index kind, and every stored document including expired ones not yet swept: after a restore the same documents are hidden and the sweeper deletes them.

## 9. Change events
```json
{
  "op": "insert|update|replace|delete|invalidate|drop|rename",
  "ns": {"db": "shop", "coll": "orders"},
  "key": {"_id": 42},
  "commitTs": "1767225600000000000.3",
  "txnId": "6f1c…",                     // present for multi-key transactions
  "txnSeq": 2, "txnSize": 5,            // position within the transaction's events (when known)
  "updateDescription": {"updated": {"status":"paid"}, "removed": ["tmp"], "truncatedArrays": []},
  "fullDocument": { … },                // per subscription option
  "fullDocumentBeforeChange": { … },    // requires pre-images enabled
  "reason": "user|ttl|xdc",
  "resumeToken": "base64…"
}
```
Resolved event: `{ "op": "resolved", "resolvedTs": "…", "resumeToken": "…" }` — guarantees no future event with `commitTs ≤ resolvedTs` on the stream.
Delivery: at-least-once; duplicates (after resumption) share `(key, commitTs)` → consumers dedupe. Ordering: per key by `commitTs`; across keys only up to resolved timestamps (consumers wanting global order buffer until resolved).
Data subscriptions: server-side durable cursor `{name, query, start_from, ack_frontier}`; workers receive batches (≤ 4096 events), must `ack(batch_id)`; unacked batches redelivered after `ack_timeout` (60 s); concurrency modes `single` (one active worker, failover) and `concurrent` (key-partitioned across workers).

*Provisional (PD-311), implemented in M8a* (`rustegon-cdc`, `rustegon-engine` `embedded/cdc.rs`, `rustegon-mvcc` `changes.rs`):
- **Source.** Events are the committed MVCC versions of document keys (data-model §3.2 family `D`, counters excluded) in a window `(position, R]`, each with the version it replaced (the pre-image; no collection option is needed while the history is retained). This is the applied state of the replica, the same on a single node and on any Raft replica and after any crash; intents never produce events. Ops: `insert` (no previous live version), `update` (with `updateDescription` = top-level difference: `updated` new/changed fields, `removed`, `truncatedArrays` always empty), `delete`; `replace` is not distinguished from `update`, and `invalidate`/`drop`/`rename`, `reason: "xdc"` and `txnId`/`txnSeq`/`txnSize` are not produced yet. `commitTs` is `"<wall ns>.<logical>"`. Versions of collections that are not public at R (dropped, a bulk import's invisible target) produce nothing; bulk fast imports (FR-BLK-002) emit no events.
- **Resolved timestamps.** R = `TxnCoordinator::resolved_timestamp(lag)`: under the range latch the timestamp-cache low-water mark is raised to `HLC now − lag`, R is held just below the write timestamp of every transaction still holding an intent at or below it, and every applied command is made durable before R is handed out — so no commit at or below R can follow and nothing undurable is ever emitted. `lag` = `closed_ts.target_duration_ms`, **3 s by default on a single node and in cluster mode** (owner decision 2026-12-02, *Provisional (PD-335)*; it was 0 on a single node, where every open stream then pushed any serializable transaction older than one poll): a transaction that writes within `lag` of its start is never pushed by a change stream, and events are delivered `lag` (plus the polling interval) after their commit. 0–60000 ms, static; 0 = events at once and the push; cluster mode refuses less than 1000 ms (2 × `max_clock_offset`) at startup. Embedders set it with `EmbeddedDb::set_cdc_lag`. In cluster mode R is the smallest **closed timestamp** the serving node applied over every range of the store (replication.md §5 "Closed timestamps as implemented", PD-372, PD-578 (a), PD-583): each poll publishes, for every range the node leads, a closed timestamp `lag` behind the clock bounded by that range's own intents (whichever gateway coordinates them) through the range's log under the lease, then reads the applied ones, so no later leaseholder ever commits at or below an R a stream handed out, even one a deposed leader resolved. A store of one range serves streams on the replica leading it with its own term applied only (`RGN-3001` on a follower); a store of several ranges on any node. A range without a closed timestamp yet answers retryable `RGN-3001`. "From now" (an empty resume token, a subscription without `start_from`) is the resolved timestamp at that moment, i.e. `now − lag`: changes committed in the last `lag` before the stream opened are delivered. A stream emits a resolved event at the end of every window (every `resolved_interval`, default 1 s); during a backlog larger than one poll it resolves just below the last delivered event.
- **Delete reasons** (*Provisional (PD-337)*, TC-TTL-008). A delete made by TTL — the sweeper, and the eviction of an expired owner of a unique key by a write — also writes the delete-reason tombstone of §3.2 (`E`) in the same transaction; a delete event whose document has an `E` version at exactly its `commitTs` has `reason: "ttl"`, every other event `"user"`. Being a committed MVCC version of the same transaction and range as the delete, the reason is atomic with it, the same on every replica and after any crash, and a filter may test it (`reason = 'ttl'`). An insert over an expired `_id` stays an `update` event with `reason: "user"` (the expired version is its pre-image; nothing was deleted). The marker is looked up only for delete events (one point read each).
- **Order and delivery.** Inside a window events come in `(commitTs, key)` order; a window starts strictly after the last delivered position, so resuming from the token of the last received item yields neither gaps nor duplicates (older tokens give duplicates sharing `(key, commitTs)`).
- **Resume token format 1** (`rustegon-cdc::position`, fixtures `crates/rustegon-cdc/tests/fixtures/formats/resume_token/1/`): `version u8 (= 1) ‖ kind u8 (1 resolved, 2 event) ‖ wall u64 BE ‖ logical u32 BE` and, for kind 2, `key_len u32 BE ‖ engine key`; JSON carries it as unpadded base64url. A resolved event's token is the stream's position when it was emitted.
- **Retention** is the MVCC history: a window starting below the GC threshold (`gc.ttl`, default 4 h; longer for subscriptions, below) fails with `RGN-1032` (restart from now).
- **Filters**: an RGQL predicate (as for partial indexes: no parameters, no volatile functions) over the event document with both images present, e.g. `op = 'update' AND fullDocument.status = 'paid'`; the images are then included per request.
- *Shortcut*: each window scans the whole span of its scope; an apply-fed buffer for the tail of the stream comes when measured to matter (PD-311).
- **Data subscriptions** (*Provisional (PD-313)*, `rustegon-cdc::subscription`): `P` partitions (`single` = 1; `concurrent` = `partitions`, default 8, ≤ 256; a document belongs to `xxh3(engine key) mod P`), each with an acknowledged frontier (a resume token) persisted in subscription record format 1 (database-engine.md §2.5); `start_from` = a resume token or now. A partition has at most one outstanding batch, so a key's changes are delivered in order; an acknowledgement persists the partition's frontier before it returns (an acknowledged batch is never delivered again, also after a restart); a batch not acknowledged within `ack_timeout` (default 60 s) goes to the next worker asking, with the same `batch_id`; a worker that disconnects releases its batches at once; in `single` mode one worker holds the partition, in `concurrent` mode a worker holds at most `⌈P / workers⌉` partitions. **Protected timestamps** (*Provisional (PD-338)*, TC-CDC-015): a subscription holds MVCC GC back at its oldest acknowledged frontier. Every GC pass reads the persisted records and advances the threshold to `min(now − gc.ttl, oldest frontier that is not older than now − cdc.subscription_retention_secs)` (default 24 h; storage-engine.md §11), so no version or pre-image a protected partition still has to deliver is collected, also across restarts (the frontiers are the durable state; the pass and the creation of a subscription record exclude each other, and a record whose start is already below the threshold is refused with `RGN-1032` at `CreateSubscription`). A partition whose frontier is older than the retention is no longer protected — a forgotten subscription cannot hold GC forever — and fails with `RGN-1032` once the threshold has passed it, as before; with `cdc.subscription_retention_secs` ≤ `gc.ttl_secs` subscriptions hold nothing. Plain `Watch` streams hold nothing. In cluster mode the GC pass runs on the leader, which reads the replicated records. **RGQL** (*Provisional (PD-336)*, TC-CDC-014): `CREATE CHANGE SUBSCRIPTION name ON coll [WHERE filter]` creates the same durable subscription as `CreateSubscription` with its defaults (query-language.md §11).

## 10. Counters
- Document counters: `INCREMENT COUNTER views ON shop.products WHERE _id = 'p1' BY 1`; API `counters.increment(coll, id, name, delta)`; `GET COUNTERS (views, likes) FROM shop.products WHERE _id='p1'`; projection `counter(name)`.
- Stored as MVCC merge operands under the document key family (§3) → same range as document, deleting the document deletes its counters.
- Value semantics: sum of operands since last base value; computed in i128; out-of-range → `RGN-1009` at read.
- XDC (active-active): each site increments its own component key `/C/<name>/<site_id>`; value = Σ components (PN-counter: deltas may be negative, components stored as separate P and N sums to remain monotonic per site).
- *Provisional (PD-282), implemented in M8a* (`rustegon-engine` `embedded/counters.rs`): engine API `increment_counter(db, coll, id, name, delta)`, `get_counters(db, coll, id, names)` (all counters in name order when `names` is empty; `None` for an absent counter), `delete_counter`. The document must exist and not be expired (`RGN-1030`); names have 1–1024 bytes. An increment reads the document but never the counter, so increments never conflict with each other (TC-CNT-001: zero aborts, zero restarts). Deleting the document deletes its counters in the same transaction; a replace keeps them; deleting a counter writes a tombstone (a later increment restarts at 0). Every scan of the document span (queries, index builds, statistics, logical dumps, TTL re-index) skips the counter keys (`keyspace::is_document_key`). Surface (M8a lane CV): RGQL `INCREMENT COUNTER` / `GET COUNTERS` (query-language.md §6.1), `DocumentService.Counters` and REST `GET|POST …/documents/{id}/counters` (protocol.md §2, §4). M8a lane CR: `DELETE COUNTER` and `CountersRequest.deletes` (PD-320), the `counter(name)` projection in the `SELECT` list (PD-321), several writes of one counter in one transaction adding up (the MVCC intent folds a merge operand into the transaction's own earlier write, PD-322), the six drivers and the GUI Counters tab. Logical dumps carry each counter's value at the dump timestamp, restored as its base value (dump format v2, PD-340).

## 11. Revisions
- Config: `ALTER COLLECTION c SET REVISIONS (ENABLED, MAX 50, MAX AGE 30 DAYS, PURGE ON DELETE false)`.
- On update/replace/delete of document *d* (committed version *v_old* with ts *t_old*): write `/R/<_id>/<t_old desc>` = *v_old* in the same txn; prune oldest beyond `MAX` in the same txn (delete intents).
- Deleted documents keep their revisions (revision bin) unless `PURGE ON DELETE`.
- API: `GET REVISIONS FROM c WHERE _id = x [LIMIT n]`, `GET REVISION FROM c WHERE _id = x AT '<rev>'`, `REVERT c WHERE _id = x TO '<rev>'` (writes revision content as new version), `LIST DELETED REVISIONS FROM c`.
- *Provisional (PD-283), implemented in M8a* (`rustegon-engine` `embedded/revisions.rs`): configured with the collection options `revisions = {enabled, max, max_age, purge_on_delete}` / `true` / `false` (RGQL `CREATE COLLECTION … WITH (…)`, `ALTER COLLECTION … SET (…)`; catalog format 2, PD-281). The key timestamp is the one encoded in the old version's `_rev`, so `GET REVISION … AT '<rev>'` takes the `_rev` the version had. Every replace (also behind `UPDATE`) and delete (also a TTL delete) records the previous version through the shared write path; retention in the same transaction keeps the newest `max` and drops those superseded more than `max_age` ago (age counts from when a revision was superseded, not from when its version was written); the hourly `revisions_prune` pass (`EmbeddedDb::prune_revisions`) applies `max_age` to unwritten documents. Engine API: `revisions(db, coll, id, limit)` (newest first; the current version is not a revision), `revision(db, coll, id, rev)`, `revert(db, coll, id, rev)` (replace, or insert for a deleted document; new `_rev`, `_createdAt` kept for a replace), `deleted_revisions(db, coll)` (bin: newest revision of each document without a live version). Surface (M8a lane CV): RGQL `GET REVISIONS`, `GET REVISION … AT`, `REVERT … TO`, `LIST DELETED REVISIONS`, `ALTER COLLECTION … SET REVISIONS (…)` (query-language.md §6.1, §11), `DocumentService.ListRevisions` / `GetRevision` / `Revert` / `ListDeletedRevisions` and their REST endpoints (protocol.md §2, §4); a revert needs `update` and `insert`. Logical dumps carry every stored revision (bin included) under its original `_rev`; only the current version gets a new `_rev` at restore (dump format v2, PD-340).
- `_rev` value: base32 of `commit_ts ‖ site_id` (XDC) — monotonic per document per site; used for optimistic concurrency (`IF _rev = '…'` precondition → `RGN-2009 PreconditionFailed`). *Provisional (PD-029)*: timestamp source and exact encoding (alphabet, `site_id` width) not frozen; the M2 embedded test API uses a write-time timestamp and base32hex over 12-byte ts ‖ u16 BE site_id.

## 12. Tests
TC-DOC-001 JSON↔RDoc round trip (proptest), TC-DOC-002 ordering vs reference comparator, TC-DOC-003 key encoding order-preservation (proptest: `cmp(a,b) == cmp(enc(a),enc(b))`), TC-DOC-004 limits, TC-DOC-005 lazy access equals full decode, TC-DOC-006 canonical form determinism, TC-DOC-007 `_id` generation and immutability (AC-DOC-003), TC-DOC-008 system fields (AC-DOC-004), TC-DOC-009…012 update operators (AC-DOC-005, M3 with FR-DOC-006; DEC-018); TC-WCL-001…010; TC-SCH-001…006 (keyword-by-keyword JSON Schema test suite subset); TC-TS-001…010 (codecs round-trip, out-of-order inserts, retention); TC-TTL-001…012 (M8a, collections; `rustegon-sim/tests/ttl.rs`, `embedded/ttl.rs` units: 001 expiry sources and the `expiry ≤ read_ts` instant, 002 invisibility on every read path and insert over an expired `_id`, 003 sweeper deletes physically in batches, 004 updating `_expiresAt` / `reset_on_update`, 005 TTL changes on existing documents, 006 seeded simulation against a model on the simulated clock; 007 table cell TTL waits for tables; 008 CDC `reason:"ttl"` on swept and evicted documents, also after a crash in every `CrashMode`, and over gRPC (`rustegon-sim/tests/cdc_followups.rs`, `rustegon-server/tests/grpc_cdc.rs`); 009 TTL indexes: expiry by the earliest datetime (arrays, fan-out, non-datetime values), hiding once public, sweeping from the index entries in limited passes, the `CREATE TTL INDEX` rules, with the bind unit test `fr_ttl_001_create_ttl_index_binds_expire_after` and the gRPC end-to-end test `fr_ttl_001_ttl_index_over_grpc`; 010 expired documents release their unique keys; 011 crash at every file-system operation of a TTL change and its re-index (`ttl_crash.rs`); 012 the `rustegond` TTL loop's rate pause; index descriptor format 2 fixtures in `rustegon-catalog/tests/index_formats.rs`); TC-CDC-001…016 (M8a, PD-312; `rustegon-sim/tests/cdc.rs` unless noted: 001 seeded simulation of single-key writes, multi-key `UPDATE`s, rolled-back transactions, consumers restarting from older tokens and node crashes in every `CrashMode` (some mid-write): after dedup by `(key, commitTs)` every committed change exactly once, per-key commit order, nothing uncommitted, no event at or below an earlier resolved timestamp (AC-CDC-001); 002 event documents vs the fixture `tests/fixtures/cdc/events_v1.ndjson` with pre/post images (AC-CDC-002); 003 resume from every token without gap or duplicate, `RGN-1032` below the GC threshold, plus the token fixtures in `rustegon-cdc/tests/formats.rs` (AC-CDC-003); 004 resolved checkpoints held below open intents (also `rustegon-txn/tests/resolved.rs`, the stream unit test in `rustegon-cdc`, and the gRPC interval test) (AC-CDC-004); 005 acked batches never redelivered, 006 unacked batches redelivered after `ack_timeout`, 007 worker failover, 008 `concurrent` mode and resumption after a restart (AC-CDC-005); 009 scopes and filters; 010 dropped collections and scopes created later; 011 on a Raft leader, refused on a follower, resumed on the next leader (`rustegon-engine` `embedded/cluster.rs`); 012 Kafka/webhook sinks (M15); M8a lane CS, `rustegon-sim/tests/cdc_followups.rs` and `rustegon-server/tests/grpc_cdc.rs`: 013 with the default lag an open stream does not push a serializable transaction of 2 s, and events arrive once the configured lag has passed (PD-335); 014 `CREATE CHANGE SUBSCRIPTION` creates the durable subscription of `CreateSubscription`, with its errors (PD-336); 015 a subscription holds GC at its frontier up to the retention, then `RGN-1032` (PD-338); 016 the `rustegon_cdc_*` metrics (PD-339)); TC-CNT-001…008 (M8a, `rustegon-sim/tests/counters.rs`: 001 concurrent increments exact with zero aborts (AC-CNT-001, scaled 16 × 250), 002 overflow `RGN-1009` at read only, also after compaction, 003 counters live and die with the document, scans skip them, 004 get / list / delete / negative deltas; 005 active-active PN counters wait for M10); TC-REV-001…008 (M8a, `rustegon-sim/tests/revisions.rs`: 001 max, 002 max age on write and in the prune pass, 003 purge on delete / revision bin / TTL deletes, 004 random workload vs model (AC-REV-001), 005 get by `_rev` and limit, 006 revert writes a new version, 007 revert of a deleted document, 008 bin listing (in 003 and 007)).
