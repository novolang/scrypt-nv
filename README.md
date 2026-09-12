# scrypt-nv

RFC 7914's scrypt for novo-lang: the memory-hard passphrase KDF, with
the memory supplied by the caller and **priced before it is spent**.

**Status: NOT IMPLEMENTED — interface only.**

Every `pub fn` body is a `todo()`.  The signatures, the effect rows and
the types are published so the design can be reviewed and depended on
before anyone writes a mixing loop; the first implementation is the
`0.1.0` published over this.

## What this is

scrypt turns a passphrase into a key, and it is *deliberately
expensive* — not in time, which a faster machine buys its way out of,
but in **memory**, which is the resource custom hardware cannot make
cheap.  A work factor of 2^14 at r = 8 means the derivation touches 16
MiB and an attacker guessing passwords has to have 16 MiB per guess.

This package publishes:

| module | what it is | in the device claim |
| --- | --- | --- |
| `scrparams` | the three parameters and the arithmetic that prices them | yes |
| `scrsalsa` | the Salsa20/8 core, sixteen words in a `@value` | yes |
| `scrmix` | BlockMix and ROMix over the caller's buffers | no |
| `scrpbkdf2` | PBKDF2-HMAC-SHA256 over crypto-nv's HMAC | no |
| `scrkdf` | scrypt itself: § 6, assembled | no |
| `screrr` | one error type, and almost every arm is about memory | yes |

It exists because **age-nv named it**.  age's passphrase recipient is
an scrypt stanza, `orbit/age-nv`'s `agescrypt` module says in its first
paragraph that the derivation "exists nowhere on the grid", and
argon2-nv — which shares the phrase "password hashing" and nothing else
— does not carry it.  Argon2 is BLAKE2b and a data-dependent memory
pass; scrypt is PBKDF2-HMAC-SHA256 and Salsa20/8.

## Install

```
novo pkg add scrypt-nv
```

## The one example that will work

```novo
use std.bytes
use scrkdf
use scrparams

fn main() [io]
    let p = scrparams.interactive()           // N = 2^14, r = 8, p = 1

    // Ask what it costs BEFORE allocating anything.  This is
    // arithmetic: nothing is derived and nothing is reserved.
    match scrkdf.check_affordable(p, 67108864)
        Some(e) => println("declined")
        None =>
            let scratch = bytes.zeros(scrparams.total_bytes(p))
            match scrkdf.derive_with_scratch_into(p, bytes.from_str("hunter2"),
                                                  bytes.from_str("sixteen-byte-slt"),
                                                  scratch, bytes.zeros(32))
                Ok(key) => println(bytes.to_hex(key))
                Err(e)  => println("refused")
```

Build and test it with:

```
novo pkg build
novo test
```

`novo test` is red today, on purpose: every assertion reaches
`not implemented: scrypt-nv.<module>.<fn>`.

## The load-bearing interface: the memory is priced before it is spent

`scrparams.ScrParams` plus its five size functions and two checks are
the interface the rest of the package hangs from, and the argument for
them is a threat, not a convenience.

**A work factor is a request for memory, and it arrives from whoever
wrote the file.**  Every format that stores scrypt parameters stores
them in the clear: age's stanza, the `scrypt(1)` file header, a PHC
string.  RFC 7914 puts no ceiling on N.  So a library that derives
first and asks questions later can be handed a header saying
`work factor 40` and will try to allocate a terabyte — a denial of
service with a specification behind it, reachable by anyone who can
hand a program a file.

A `core` package cannot allocate, which turns out to be exactly the
right constraint.  Since every byte is the caller's, the package has to
be able to say how many there are — in advance, cheaply, and as a total
function.  `block_bytes`, `b_bytes`, `v_bytes`, `xy_bytes` and
`total_bytes` are that, `check` says whether the parameters are legal
at all, and `check_memory` says whether they fit a ceiling the caller
chose.  The attack becomes a comparison of two integers.

age-nv's `agescrypt.check_work_factor` is this rule at that package's
layer; it exists because the primitive did not.

Two smaller decisions follow from the same place:

- **`ScrParams` stores `log_n`, not `N`.**  § 6 requires N to be a
  power of two greater than one, so storing the exponent makes an
  illegal N unwritable — and it is what every format on disk stores
  anyway.  It also makes the `V` index a **mask** rather than a
  remainder, so the inner loop never divides by a number that came out
  of somebody's file.
- **The largest legal work factor is a function of `r`.**  § 6's
  constraint is N < 2^(16r), so `log_n_most(1)` is 15 and a program
  that hard-coded "up to 20" produces an illegal parameter set at small
  r.  It is a function here rather than a constant for that reason.

## Two halves, and which one a device gets

`scrsalsa` and `scrparams` take **no `Bytes`, no `Str` and no list at
all**.  A Salsa block is `[Int; 16]` inside a `@value` — 128 bytes of
the caller's frame for the two blocks BlockMix holds at once — and the
sizing is integer arithmetic.  `tests/embedded_probe.nv` builds them
for a Cortex-M4.

The claim is narrower than "scrypt on a microcontroller", because that
claim would not be true.  An nRF52840 has 256 KiB of RAM, so N = 2^10
at r = 1 costs 128 KiB of `V` and fits, while the 16 MiB every desktop
uses does not.  Which is the point: **the first thing such a device
does is the arithmetic** — price the parameters, compare against the
buffer it has, refuse before it tries — and that is `scrparams`, in its
own stack frame, with no allocator behind it.

`scrmix`, `scrpbkdf2` and `scrkdf` speak `Bytes`, and `scrpbkdf2`
reaches crypto-nv.  They are the host's half.

## What this promises about timing, and what it does not

**scrypt is not constant time, on purpose.**  ROMix's second loop reads
`V` at an index the data itself chooses; that data-dependent access is
what forces an attacker to hold the memory, and it is the whole
mechanism.  The cost is that the access pattern leaks through a cache
on a machine an attacker shares.

That is the same property Argon2d has and the reason Argon2i exists.
If your threat model includes a co-resident attacker — a shared host, a
multi-tenant container — **argon2-nv's `Argon2i` or `Argon2id` is the
right choice and this package is not**.  If you are opening a file
format that specifies scrypt, you do not have a choice and this is it.

Everything in `scrsalsa` *is* constant time: addition, XOR, and
rotation by a constant, with no branch on data.

## Nothing here zeroes anything

`B` holds key material for the whole derivation and `V` holds N mixing
blocks derived from the password.  When a call returns, both still do.

A `core` package cannot know whether the caller's buffer is on a stack
about to be overwritten, in a pool about to be reused, or in a file the
kernel has mapped — so wiping is the caller's job, and it is said here
rather than left to be discovered.  A caller that cares zeroes the
scratch buffer after `derive_with_scratch_into` returns.

## PBKDF2 is published here and belongs in crypto-nv

RFC 7914 § 6 calls PBKDF2-HMAC-SHA256 twice, and **crypto-nv 0.1.2
publishes `hashing.hmac_sha256` and no key derivation over it**.  So
the loop had to live somewhere, and `scrpbkdf2` is it.

**That is a missing row, and this package names it rather than hiding
it.**  PBKDF2 is RFC 8018 § 5.2 — the KDF behind WPA2, PKCS#12, LUKS
and a large fraction of the world's stored passwords — and every one of
those consumers would otherwise reach it through a package about
scrypt.  It belongs beside HMAC in crypto-nv.  It is published here, as
`scrpbkdf2` with `Scr`-prefixed names, so that a caller who needs plain
PBKDF2 today has one and so that the eventual move is a deprecation
pointing at a name rather than a discovery.

One number in it surprises people: **scrypt's two PBKDF2 calls both use
one iteration.**  The cost is the mixing, and stretching PBKDF2 would
add time without adding memory — which is the property scrypt exists to
have and PBKDF2 does not.
`scrparams.SCR_PBKDF2_ITERATIONS` is that 1, written down.

## The layer, and why

`core`, and the budget is `[]` throughout.

scrypt is a hash, a mixing function over 32-bit words, and an
addressing rule.  The password, the salt, the parameters **and the
memory** all arrive as arguments.  One dependency, crypto-nv, for
HMAC-SHA-256 — named only by `scrpbkdf2`, so the device claim's modules
do not reach it.

## What is outside, and named

- **The salt's domain separation.**  scrypt defines none, and the
  formats that use it add their own — age prefixes the literal
  `age-encryption.org/v1/scrypt` to its sixteen random bytes, which is
  what stops an age passphrase hash being usable as any other scrypt
  hash.  That prefixing is `agescrypt.kdf_salt`'s; this package takes
  the finished salt.
- **The `scrypt(1)` file format** — the 96-byte header with its logN,
  r, p, salt and two checksums.  It is a file format, not a primitive,
  and it wants its own row if anything ever needs it.
- **A PHC string** (`$scrypt$ln=…,r=…,p=…$salt$hash`).  argon2-nv's
  `phcstring` is the shape it would take, and nothing has asked.
- **Choosing a work factor for the caller.**  `interactive()` and
  `sensitive()` are the paper's own two figures, published as functions
  so a first-time reader is not left to guess which of the numbers in
  the literature are still current; neither is a default, because the
  right answer depends on a machine this package cannot see.
- **Zeroing.**  See above.

## The reference implementation

RFC 7914 is the oracle.  Colin Percival's `scrypt` — the author's own
implementation, which the RFC was written from — is the second opinion,
and RustCrypto's `scrypt` crate is the third.

The tests carry:

- **RFC 7914 § 11's first three vectors**, end to end: the empty
  password at N = 16, `password`/`NaCl` at N = 1024, r = 8, **p = 16**
  (the only published vector with p above 1, so the only one that
  exercises ROMix running more than once over the same `B`), and
  `pleaseletmein`/`SodiumChloride` at the interactive set.
- **§ 11's fourth vector priced rather than run.**  It asks for a
  gibibyte, and a suite that allocated one on every sweep would be
  spending real money to learn what the other three already say.  What
  is asserted is its cost — which is this package's own claim working.
- **§ 8's two PBKDF2-HMAC-SHA256 vectors**, which the RFC prints for
  exactly this reason: so an implementation can find a wrong PBKDF2
  before it goes looking for a wrong ROMix.
- The structure of the Salsa20/8 core — the left rotation, the
  columns-then-rows order, and the feed-forward addition — each
  asserted separately, because those are the three things a port from
  ChaCha20 or BLAKE2 gets wrong and § 7's table alone does not say
  which.

**§ 7, § 9 and § 10's intermediate tables are not transcribed here.**
They are four hundred bytes of hexadecimal, and a mistyped constant in
a test file is worse than a missing one — it sends an implementer
hunting for a bug in correct code.  The implementation lane copies them
from the RFC text as its first step.

## Status

| item | implemented |
| --- | --- |
| the nine `SCR_*` constants | yes — they are constants |
| `scrparams.ScrParams`, `scrsalsa.ScrSalsa`, `screrr.ScrError` | declared |
| `scrparams.params`, `.with_log_n`, `.interactive`, `.sensitive` | no |
| `scrparams.log_n`, `.n`, `.r`, `.parallelism` | no |
| `scrparams.block_bytes`, `.b_bytes`, `.v_bytes`, `.xy_bytes`, `.total_bytes`, `.memory_bytes` | no |
| `scrparams.log_n_most`, `.parallelism_most`, `.check`, `.check_memory` | no |
| `scrsalsa.zero`, `.word`, `.with_word`, `.byte`, `.with_byte` | no |
| `scrsalsa.mask`, `.rotl`, `.quarter_round`, `.double_round`, `.core8`, `.xor`, `.add` | no |
| `scrmix.salsa_at`, `.put_salsa`, `.xor_into` | no |
| `scrmix.block_mix_into`, `.integerify`, `.index_of`, `.romix_into`, `.check_buffers` | no |
| `scrpbkdf2.blocks_for`, `.check_dk_len`, `.check_iterations`, `.block_into`, `.derive_into` | no |
| `scrkdf.derive_into`, `.derive_with_scratch_into` | no |
| `scrkdf.check_buffers`, `.check_scratch`, `.check_affordable` | no |
| `screrr.describe`, `.is_cost_refusal`, `ScrError.message` | no |
| **PBKDF2 as a crypto-nv row** | **named, not filed here** |

## Three more primitives are missing, and none of them is a new package

Three packages staged on 2026-09-12 — tls-nv, acme-nv and keyring-nv —
each named a crypto primitive the registry does not carry.  All three
belong on packages that already exist, so they are recorded here and as
plan notes on those packages rather than staged as rows of their own:

| primitive | where it belongs | why it is not its own package |
| --- | --- | --- |
| **ECDSA sign and verify over P-256** | **p256-nv** | p256-nv 0.0.2 is ECDH-only, and the field arithmetic, the point arithmetic and the key types are already there.  A separate `ecdsa-nv` would duplicate them or depend on p256-nv for all of them.  Without it a TLS client cannot verify the certificate chain of most of the public web. |
| **an AES block cipher, with GCM over it** | **crypto-nv** | crypto-nv's own plan row names AES-GCM and 0.1.2 carries no block cipher, so tls-nv's `suite_is_available` answers false for `TLS_AES_128_GCM_SHA256` — the one suite RFC 8446 § 9.1 makes mandatory.  keyring-nv names AES again for the Secret Service's `dh-ietf1024` session. |
| **SHA-384** | **crypto-nv** | crypto-nv publishes SHA-256 and SHA-512 and nothing between, so tls-nv's `suite_hash` answers `?HkdfHash`.  It is SHA-512's compression function with a different IV and a truncation — a module in the package that already has the compression function, not a package. |

## Licence

Apache-2.0.  See `LICENSE`.
