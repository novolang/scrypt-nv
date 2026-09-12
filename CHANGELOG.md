# Changelog

All notable changes to scrypt-nv are recorded here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
package follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
with the pre-1.0 rule that a breaking change bumps the MINOR number.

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
