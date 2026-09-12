# scrypt-nv

scrypt is a password-based key derivation function, specified in
[RFC 7914](https://www.rfc-editor.org/rfc/rfc7914). It turns a passphrase into a
key, and it is deliberately expensive in memory. This package brings it to
novo-lang, with the memory supplied by the caller and priced before it is spent.

**Status: NOT IMPLEMENTED — interface only.** Every function is declared with
its full signature, but every body is a `todo()` that panics when called. The
package is published so its design can be reviewed and depended on before it is
implemented. Version 0.1.0 will be the first working release.

## What scrypt is

A key derivation function that is merely slow can be outrun by a faster machine.
scrypt is instead *memory-hard*: it fills a large table with pseudorandom
blocks, then walks that table in an order the data itself decides. An attacker
guessing passwords in parallel needs the whole table for every guess at once,
and memory is the resource custom hardware cannot make cheap.

Three parameters set the cost.

| Parameter | What it is | Constraint |
| --- | --- | --- |
| `N` | The work factor: how many blocks the table holds. | A power of two greater than 1, below 2^(16·r) (RFC 7914 section 6). |
| `r` | The block-size factor. One block is 128·r bytes. | At least 1. |
| `p` | The parallelism: how many independent mixes are performed. | At least 1, at most ((2³² − 1) · 32) / (128·r). |

The memory a derivation touches is `128 · N · r` bytes. N = 2¹⁴ at r = 8 is
16 MiB, which is the figure most desktop software uses.

The construction has three layers, and RFC 7914 names them.

- **Salsa20/8 core**: eight rounds of the Salsa20 permutation over sixteen
  32-bit words (section 3).
- **BlockMix**: a pass over one 128·r-byte block, built from that core
  (section 4).
- **ROMix**: fill a table of N blocks, then make N data-dependent reads back
  into it (section 5).

Around them, PBKDF2-HMAC-SHA256 is called twice (section 6): once to expand the
passphrase into the `p` mixing blocks, and once to squeeze them back down into
the derived key.

## Install

```
novo pkg add scrypt-nv
```

## Example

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

Build and test with:

```
novo pkg build
novo test
```

Today `novo test` fails on purpose: every assertion reaches
`not implemented: scrypt-nv.<module>.<fn>`. The tests are the specification the
implementation will have to satisfy.

## What the package contains

| Module | Contents | Builds for a microcontroller |
| --- | --- | --- |
| `scrparams` | The three parameters as a value, two named presets, and the arithmetic that prices them. | yes |
| `scrsalsa` | The Salsa20/8 core: sixteen words in a plain value struct, and the arithmetic over them. | yes |
| `screrr` | The error type `ScrError`, its message, and the two questions `describe` and `is_cost_refusal`. | yes |
| `scrmix` | BlockMix and ROMix over buffers the caller supplies, and the `V` index computation. | no |
| `scrpbkdf2` | PBKDF2-HMAC-SHA256, over crypto-nv's HMAC. | no |
| `scrkdf` | scrypt itself: RFC 7914 section 6 assembled, with the buffer checks and the affordability check. | no |

No function in this package reads a clock, draws randomness or performs input or
output. The password, the salt, the parameters and the memory all arrive as
arguments.

## How to choose an entry point

**Most programs call `scrkdf.check_affordable`, then
`scrkdf.derive_with_scratch_into`.** The first is integer arithmetic and
allocates nothing. The second takes one scratch buffer of
`scrparams.total_bytes(p)` and does the work.

**Call `scrkdf.derive_into` when you want to hand over the three buffers
separately** — `B`, `V` and `XY`, by the names RFC 7914 gives them — rather than
one combined scratch area. `scrkdf.check_buffers` and `scrkdf.check_scratch`
check either form before use.

**Call `scrparams.interactive()` or `scrparams.sensitive()` for a parameter
set.** `interactive` is N = 2¹⁴, r = 8, p = 1, which is 16 MiB. `sensitive` is
N = 2²⁰, r = 8, p = 1, which is 1 GiB, for a key a person unlocks rarely. Both
are the figures from the scrypt paper, published as functions so a first-time
reader is not left to guess which of the numbers in the literature are still
current. Neither is a default, because the right answer depends on a machine
this package cannot see.

**Call `scrpbkdf2.derive_into` for plain PBKDF2-HMAC-SHA256.** See "What is not
included".

## The rules a user needs

1. **Price the parameters before allocating.** A work factor is a request for
   memory, and it arrives from whoever wrote the file. Every format that stores
   scrypt parameters stores them in the clear: age's stanza, the `scrypt(1)`
   file header, a PHC string. RFC 7914 puts no ceiling on N. A program that
   derives first and asks questions later can be handed a header saying work
   factor 40 and will try to allocate a terabyte. `scrparams.memory_bytes`,
   `scrparams.check_memory` and `scrkdf.check_affordable` turn that into a
   comparison of two integers.
2. **`ScrParams` stores the exponent, not `N`.** Section 6 requires N to be a
   power of two greater than one, so storing `log_n` makes an illegal N
   unwritable. It is also what every format on disk stores. And it makes the
   table index a bit mask rather than a remainder, so the inner loop never
   divides by a number that came out of somebody's file.
3. **The largest legal work factor depends on `r`.** Section 6's constraint is
   N < 2^(16·r), so `scrparams.log_n_most(1)` is 15. A program that hard-coded
   "up to 20" would produce an illegal parameter set at small `r`. It is a
   function here for that reason, and `scrparams.parallelism_most(r)` is its
   counterpart for `p`.
4. **Nothing here zeroes anything.** `B` holds key material for the whole
   derivation and `V` holds N mixing blocks derived from the password. When a
   call returns, both still do. This package cannot know whether the caller's
   buffer is on a stack about to be overwritten, in a pool about to be reused,
   or in a file the kernel has mapped, so wiping is the caller's job. A caller
   that cares zeroes the scratch buffer after `derive_with_scratch_into`
   returns.
5. **Both PBKDF2 calls use one iteration.** The cost is in the mixing.
   Stretching PBKDF2 would add time without adding memory, which is the property
   scrypt exists to have and PBKDF2 does not.
   `scrparams.SCR_PBKDF2_ITERATIONS` is that 1, written down.
6. **A buffer smaller than the parameters need is refused** with
   `ScrBufferTooSmall(which, want, have)`, where `which` names the buffer by the
   RFC's own letter.
7. **`ScrMemoryTooLarge(want, most)` is not an error about the data.** The
   parameters are legal and ask for more memory than the caller allowed. A
   caller that catches it reports its own limit, not somebody else's file.

The remaining refusals are `ScrWorkFactorOutOfRange(got, most)`,
`ScrBlockFactorOutOfRange(got)`, `ScrParallelismOutOfRange(got, most)`,
`ScrDerivedKeyLengthOutOfRange(got, most)` — PBKDF2's ceiling of
(2³² − 1) · 32 bytes rather than scrypt's — and `ScrIterationsOutOfRange(got)`,
which only a caller reaching `scrpbkdf2` directly can trip.

## Running on a microcontroller

novo-lang lets a package state which of its modules can run on a device with no
heap allocator, and the registry checks that claim by compiling a probe program
for a Cortex-M4. Here the claim covers `scrparams`, `scrsalsa` and `screrr`.

Those modules take no `Bytes`, no `Str` and no list at all. A Salsa block is
`[Int; 16]` inside a plain value struct — 128 bytes of the caller's own frame
for the two blocks BlockMix holds at once — and the sizing is integer
arithmetic. `tests/embedded_probe.nv` builds them for the device.

The claim is narrower than "scrypt on a microcontroller", because that claim
would not be true. An nRF52840 has 256 KiB of RAM, so N = 2¹⁰ at r = 1 costs
128 KiB for the table and fits, while the 16 MiB every desktop uses does not.
That is the point: the first thing such a device does is the arithmetic — price
the parameters, compare against the buffer it has, refuse before it tries — and
that is `scrparams`, in its own stack frame, with no allocator behind it.

`scrmix`, `scrpbkdf2` and `scrkdf` speak `Bytes`, and `scrpbkdf2` reaches
crypto-nv. Those three are the host's half.

## Timing behaviour

**scrypt is not constant time, by design.** ROMix's second loop reads the table
at an index the data itself chooses. That data-dependent access is what forces
an attacker to hold the memory, and it is the whole mechanism. The cost is that
the access pattern is visible through a cache to an attacker sharing the
machine.

If your threat model includes a co-resident attacker — a shared host, a
multi-tenant container — then Argon2i or Argon2id in
[argon2-nv](https://novo-lang.org/packages/argon2-nv) is the right choice and
this package is not. If you are opening a file format that specifies scrypt, you
have no choice and this is it.

Everything in `scrsalsa` *is* constant time: addition, XOR, and rotation by a
constant, with no branch on data.

Nothing here zeroes a buffer after use. See rule 4.

## What is not included

- **Domain separation of the salt.** scrypt defines none, and the formats that
  use it add their own. age prefixes the literal `age-encryption.org/v1/scrypt`
  to its sixteen random bytes, which is what stops an age passphrase hash being
  usable as any other scrypt hash. That prefixing belongs to
  [age-nv](https://novo-lang.org/packages/age-nv); this package takes the
  finished salt.
- **The `scrypt(1)` file format**, the 96-byte header with its `logN`, `r`, `p`,
  salt and two checksums. It is a file format, not a primitive.
- **A PHC string** of the form `$scrypt$ln=…,r=…,p=…$salt$hash`. argon2-nv's
  `phcstring` is the shape it would take.
- **A default work factor.** See "How to choose an entry point".
- **Zeroing.** See rule 4.
- **A random number generator.** Draw the salt yourself and pass it in.

## Related packages

- [crypto-nv](https://novo-lang.org/packages/crypto-nv) is the only dependency,
  and supplies HMAC-SHA-256. Only `scrpbkdf2` names it, so the three modules
  that build for a device do not reach it.
- [age-nv](https://novo-lang.org/packages/age-nv) uses scrypt for its passphrase
  recipient.
- [argon2-nv](https://novo-lang.org/packages/argon2-nv) is the other
  memory-hard password hash, and shares nothing with this one but the phrase.
  Argon2 is BLAKE2b and a data-dependent memory pass; scrypt is
  PBKDF2-HMAC-SHA256 and Salsa20/8. See "Timing behaviour" for which to choose.
- **PBKDF2 is published here and belongs beside HMAC.** RFC 7914 section 6 calls
  PBKDF2-HMAC-SHA256 twice, and crypto-nv 0.1.2 publishes `hashing.hmac_sha256`
  and no key derivation over it, so the loop is written here, in `scrpbkdf2`,
  with `Scr`-prefixed names. PBKDF2 is RFC 8018 section 5.2, the function behind
  WPA2, PKCS#12, LUKS and a large fraction of the world's stored passwords, and
  none of those consumers should have to reach it through a package about
  scrypt. It is public here so that a caller who needs plain PBKDF2 today has
  one, and so that the eventual move to crypto-nv is a deprecation pointing at a
  name rather than a discovery.

## Test vectors

RFC 7914 is the reference. Colin Percival's `scrypt`, the author's own
implementation and the one the RFC was written from, is the second check, and
RustCrypto's `scrypt` crate is the third.

The suite carries:

- **RFC 7914 section 11's first three vectors**, end to end: the empty password
  at N = 16; `password` and `NaCl` at N = 1024, r = 8, p = 16, which is the only
  published vector with `p` above 1 and therefore the only one that exercises
  ROMix running more than once over the same block; and `pleaseletmein` and
  `SodiumChloride` at the interactive parameter set.
- **Section 11's fourth vector priced rather than run.** It asks for a gibibyte.
  What is asserted is its cost, which is this package's own sizing arithmetic
  working.
- **Section 8's two PBKDF2-HMAC-SHA256 vectors**, which the RFC prints so that
  an implementation can find a wrong PBKDF2 before it goes looking for a wrong
  ROMix.
- **The structure of the Salsa20/8 core** — the left rotation, the column round
  before the diagonal one, and the feed-forward addition — each asserted
  separately. Those are the three things a port from ChaCha20 or BLAKE2 gets
  wrong, and section 7's table alone does not say which.

Sections 7, 9 and 10's intermediate tables are not transcribed here. They are
four hundred bytes of hexadecimal, and a mistyped constant in a test file sends
an implementer hunting for a bug in correct code. The implementation copies them
from the RFC text as its first step.

## Implementation status

| Item | Implemented |
| --- | --- |
| The nine `SCR_*` constants | yes (they are constants) |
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

## Licence

Apache-2.0. See `LICENSE`.
