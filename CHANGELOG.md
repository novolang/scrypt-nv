# Changelog

All notable changes to scrypt-nv are recorded here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
package follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
with the pre-1.0 rule that a breaking change bumps the MINOR number.

## 0.1.2 — 2026-12-02

### Changed

- `scrpbkdf2` takes the length of the last block with `math.min`; the private `min_len` is gone. No signature changed. The embedded probe does not name `scrpbkdf2`, a host module. This release requires novo 0.26.10 or later.

## 0.1.1 — 2026-11-29

### Changed

- `scrsalsa.rotl` is a thin wrapper over `bits.rotate_left32`.  No signature and no answer changes.
- The toolchain floor is 0.26.3, the release that has these calls.

## 0.1.0 — 2026-11-01

The first implementation: every body is real, `stability = "experimental"`.

### Added

- Every function of the 0.0.x interface, checked against RFC 7914 section 11
  vectors 1 to 3, section 8's two PBKDF2 vectors, section 7's Salsa20/8 vector
  and four OpenSSL vectors at parameter sets the RFC does not print.
- `scrmix.romix_in_scratch_into`: ROMix over one scratch buffer laid out as
  `B`, `V`, `XY`. The interface had no way to split one buffer without copying
  `V` (`bytes.slice` copies, and the language refuses one variable given to two
  `var` parameters), so `derive_with_scratch_into` needs it.
- `tests/scrypt_edge_tests.nv` and `tests/coverage.sh`: the refusals, the
  limits and the second oracle; the measured line coverage of `src/` is 100%
  apart from three regions excused by `cov: skip`.
- `host_modules = ["scrmix", "scrpbkdf2", "scrkdf"]`, so the embedded probe is
  built without the three modules that speak `Bytes`.

### Changed

- **Breaking, signatures.** The parameters a function writes into are now
  `var`: `scrmix.put_salsa` (`dst`), `scrmix.xor_into` (`dst`),
  `scrmix.block_mix_into` (`dst`), `scrmix.romix_into` (`b`, `v`, `xy`),
  `scrpbkdf2.block_into` and `scrpbkdf2.derive_into` (`out`),
  `scrkdf.derive_into` (`b`, `v`, `xy`, `out`) and
  `scrkdf.derive_with_scratch_into` (`scratch`, `out`). The compiler refuses a
  write through a parameter that is not `var` (E2036). A caller passing a fresh
  value (`bytes.zeros(n)`) is unaffected; a caller passing its own variable
  writes `var name` at the call.
- `scrparams.check`, `scrparams.check_memory`, `screrr.describe`,
  `screrr.is_cost_refusal` and `ScrError.message` are `@tier(app)`: they build
  or match payload-carrying values, which are heap cells at the embedded tier.
  Every other function of `scrsalsa` and `scrparams` is `@tier(embedded)`.
- `scrparams.log_n_most` answers at most 62, and the size functions saturate at
  the largest `Int` (see the README, "Limits this package adds").
- `tests/scrparams_tests.nv`: one assertion corrected. It expected
  `memory_bytes(params(30, 8, 1))` to be 137438953472 (2^37) under a comment
  saying 128 GiB. 128 * r * N at r = 8 and N = 2^30 is 2^40 = 1099511627776
  (1 TiB), which is what `v_bytes` is everywhere else in the suite (16 MiB at
  N = 2^14, 1 GiB at N = 2^20).
- The "RED ON PURPOSE" stamps are removed from the suites.

### Known

- ROMix's second loop reads `V` at an index the data chooses, so scrypt is not
  constant time against a co-resident attacker (README, "Timing behaviour").
- Nothing zeroes `B`, `V` or the scratch on return; wiping is the caller's.
- RFC 7914 sections 9 and 10's BlockMix and ROMix tables are not transcribed;
  the end-to-end vectors cover both.
- The fourth section 11 vector (a gibibyte of `V`) is priced, not run.

This release requires novo 0.23.0 or later.

## 0.0.2 — 2026-09-12

### Changed — The README is rewritten in plain technical-writer prose; no signature changed.

## 0.0.1 — 2026-09-12

The **interface**: every signature and every effect row, and no bodies.
`stability = "draft"`, and the release is recorded `implemented = false`.

### Added

- `scrparams` — RFC 7914 § 6's three parameters as a `@value` holding
  `log_n` rather than `N`, the two published parameter sets, the five
  buffer-size functions, the `r`-dependent legality limits, and the two
  checks a reader of an untrusted file makes before it allocates.
- `scrsalsa` — the Salsa20/8 core in word algebra: sixteen 32-bit words
  in a `@value`, the left rotation, the columns-then-rows double round,
  and the feed-forward addition that makes the core one-way.
- `scrmix` — BlockMix and ROMix over the caller's `B`, `V` and `XY`,
  with offsets so `p` blocks share one buffer, `integerify` and the
  masked `index_of`.
- `scrpbkdf2` — PBKDF2-HMAC-SHA256 over crypto-nv's HMAC: the
  one-based block function, the derive loop, and the two limits.
- `scrkdf` — scrypt itself, in a three-buffer form and a one-scratch
  form, with the checks a caller runs first.
- `screrr` — one error type whose arms are almost all about memory, an
  `Error` impl, and the predicate that tells a cost refusal from a
  mistake.

### Known

- **The load-bearing interface is that the memory is priced before it
  is spent.**  A work factor is a request for memory that arrives in
  the clear from whoever wrote the file, and RFC 7914 puts no ceiling
  on it; because a `core` package allocates nothing, the sizing is a
  total function and the attack becomes a comparison of two integers.
- **`ScrParams` holds the exponent, not `N`**, so an illegal N cannot
  be written down and the `V` index is a mask rather than a division by
  a number out of a file.
- **The largest legal work factor is a function of `r`** — 15 at r = 1
  — so it is published as `log_n_most(r)` and not as a constant.
- **The device claim covers `scrsalsa` and `scrparams`**, and it is
  narrower than "scrypt on a microcontroller" on purpose: an nRF52840
  can hold N = 2^10 at r = 1 and cannot hold the 16 MiB a desktop uses,
  which is exactly why the arithmetic runs first.
  `tests/embedded_probe.nv` builds it for a Cortex-M4.
- **scrypt is not constant time and that is the mechanism.**  The `V`
  lookup is data-dependent; a caller whose threat model includes a
  co-resident attacker wants argon2-nv's `Argon2i` or `Argon2id`.
- **Nothing zeroes anything**: `B` and `V` still hold key material when
  a call returns, and wiping is the caller's.
- **A `pbkdf2` row belongs in crypto-nv** — 0.1.2 publishes
  `hmac_sha256` and no KDF over it — so `scrpbkdf2` is published here
  under `Scr`-prefixed names rather than kept private.
- **scrypt's two PBKDF2 calls both use ONE iteration**, which surprises
  people; `SCR_PBKDF2_ITERATIONS` is that 1 written down.
- § 11's fourth test vector is **priced rather than run**: a gibibyte
  per sweep buys nothing the other three do not say.
- The `scrypt(1)` file format, a PHC string, the salt's domain
  separation and a default work factor are deliberately outside.
