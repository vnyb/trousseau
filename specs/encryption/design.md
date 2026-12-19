# Encryption, design

## 1. Decisions

### D-1: XChaCha20-Poly1305 is the default algorithm

- **Context**: nonces are random (FR-3), and the caller does not have to count
  encryptions (NFR-2).
- **Rejected**:
  - AES-256-GCM: with random nonces, NIST limits a key to 2^32 encryptions ([SP
    800-38D](https://doi.org/10.6028/NIST.SP.800-38D), section 8.3). The caller
    would have to count them;
  - AES-256-GCM-SIV: its nonce of 96 bits is too short for NFR-2. A repeated
    nonce does little harm with it, but 2^64 messages are safe only up to 128
    KiB each ([RFC 8452](https://www.rfc-editor.org/rfc/rfc8452), section 9).
    With longer ones the limit is lower, so it depends on the size of the data.
- **Decision**: XChaCha20-Poly1305. Its nonce of 192 bits can be drawn at random
  without counting: after 2^80 messages, the probability of a repeated nonce is
  about 2^-32
  ([draft-irtf-cfrg-xchacha-03](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03),
  section 2.1).
- **Consequences**:
  - a repeated nonce under the same key is serious: it reveals the XOR of the
    two plaintexts, and can allow forgeries under that nonce. AES-256-GCM-SIV
    would only reveal that two messages are equal. Security relies on the random
    source of the operating system never repeating its output, for example after
    a virtual machine is cloned. The library cannot detect it;
  - the draft has expired and never became an RFC, so `format.md` restates the
    construction;
  - the algorithm does not commit to its key: someone who knows two keys can
    make a ciphertext that is valid under both ([Partitioning Oracle
    Attacks](https://eprint.iacr.org/2020/1491)). Decryption uses only the key
    that the key ID names, and must never try several keys in turn.

### D-2: One subkey for each use, from HKDF-SHA-256 without a salt

- **Context**: one key serves several algorithms and gives the key ID (FR-11).
- **Rejected**:
  - using the key directly: two algorithms would share the same key, and nothing
    shows that they are safe together;
  - a salt: [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869), section 3.1,
    encourages one. A salt for each key would have to be stored and distributed
    with it. A fixed one would not, but adds little for a key that is already
    uniformly random;
  - skipping the extract step: section 3.3 of the RFC allows it for a key that
    is already strong, but not every library offers the expand step alone.
- **Decision**: extract then expand, without a salt, and a different `info` for
  each use. The whole of HKDF is the easiest to write again in another language.
- **Consequences**: every new use of a key, in this feature or another, needs
  its own `info`. This relies on a uniformly random key (`keyring#D-3`).

### D-3: Re-encryption always makes a new ciphertext

- **Context**: re-encryption moves data to the current key (FR-10).
- **Rejected**: returning the input unchanged if it already uses the current
  key. The same key does not mean that the algorithm and the format version are
  the current ones.
- **Decision**: the input is always decrypted and encrypted again. An
  application that wants to skip some data can already select it by key ID,
  algorithm and format version.
- **Consequences**:
  - without that selection, a migration writes all the data again;
  - that selection relies on fields that are not authenticated (`keyring#FR-7`).
    Someone who can write to the storage can make a migration skip an item. Only
    decrypting everything shows that an old key is no longer needed.

### D-4: XAES-256-GCM is the algorithm for those who have to use AES

- **Context**: some callers have to use AES, usually with constructions that
  NIST approves (FR-11). Nonces are random and not counted (FR-3, NFR-2).
- **Rejected**:
  - AES-256-GCM and AES-256-GCM-SIV: see D-1;
  - AES-256-GCM with a subkey derived by HKDF for each message: a construction
    of our own, without a published specification, analysis or vectors;
  - AEGIS-256 ([RFC 10032](https://www.rfc-editor.org/rfc/rfc10032)): it has a
    longer nonce and commits to its key better (section 9.1.2). But it uses only
    the AES round function, in a mode that NIST has not approved, so it does not
    meet the need;
  - DNDK-GCM: very similar, but it does not claim to comply with FIPS 140,
    according to the [XAES-256-GCM
    specification](https://c2sp.org/XAES-256-GCM);
  - KC-XAES ([ePrint 2025/758](https://eprint.iacr.org/2025/758)): it commits to
    its key, but only a paper describes it, and no established library
    implements it.
- **Decision**: XAES-256-GCM. It derives a key from the first half of the nonce
  with a KDF of NIST SP 800-108, then applies AES-256-GCM. Its nonce of 192 bits
  has the same collision bound as that of D-1. Deriving that many keys with AES
  is also safe: an [analysis](https://eprint.iacr.org/2025/878) finds it safe
  with more than 2^64 distinct nonces.
- **Consequences**:
  - a repeated nonce under the same key is as serious as with
    XChaCha20-Poly1305. The forgeries that it allows also extend to any other
    message whose nonce starts with the same 12 bytes, which is negligible with
    random nonces;
  - it does not commit to its key, so what D-1 says of this applies;
  - NFR-2 covers only repeated nonces. As with AES-GCM, the security margin also
    depends on the volume of data. By our own calculation, an attacker's
    advantage stays within 2^-32 up to about 2^33 messages of the longest size,
    or 2^64 messages of 1 MiB, far beyond real use;
  - its longest plaintext is shorter. A longer one, encrypted with
    XChaCha20-Poly1305, cannot be re-encrypted with it (FR-10).

### D-5: XAES-256-GCM comes from the RustCrypto crate

- **Context**: the library implements no primitive itself (NFR-1), erases what
  it derives from keys (`crate-baseline#NFR-4`), and authenticates in constant
  time (`crate-baseline#NFR-6`).
- **Rejected**:
  - `aws-lc-rs`: widely used, and it has a variant validated for FIPS 140. But
    it needs a C compiler, its licences would have to be added to those allowed,
    and the derivation of XAES-256-GCM would have to be written here;
  - `xaes-gcm`: despite its name, it implements DNDK-GCM.
- **Decision**: `xaes-256-gcm`, from the same project as `chacha20poly1305`. It
  has the same interface, erases its keys with its `zeroize` feature, and only
  adds the derivation to `aes` and `aes-gcm`, which are widely used.
- **Consequences**:
  - the crate is young, has not been audited, and its documentation does not
    guarantee constant time. It is short enough to be read in full, as NFR-1
    asks. That review covers only the version read: an application can receive a
    later one before anyone here has read it;
  - without AES instructions, `aes` uses a constant-time implementation. Without
    carry-less multiplication instructions, `polyval` needs a processor that
    multiplies in constant time, which some 32-bit PowerPC processors and
    microcontrollers do not. `poly1305` needs the same for XChaCha20-Poly1305;
  - applications ignore the `Cargo.lock` of this crate, so they can use another
    version of `aes`, with other code for recent processors. The tests have to
    run with the latest dependencies too;
  - `aes` requires Rust 1.89 from version 0.9.3. An application on Rust 1.88
    whose Cargo does not take this into account has to select 0.9.2 itself. A
    security fix could also force this crate to raise its own minimum.

### D-6: Every algorithm is always compiled

- **Context**: a keyring decrypts every supported algorithm (FR-4), and a
  release every algorithm published before it (FR-9).
- **Rejected**: a Cargo feature for XAES-256-GCM. Those who keep the default
  algorithm would avoid its dependencies. But an instance built without it would
  report an unsupported algorithm for valid data, and each combination of
  features would have to be tested and audited.
- **Decision**: no feature selects the algorithms. What an instance can decrypt
  depends only on its release.
- **Consequences**: everyone compiles and has to trust the dependencies of every
  algorithm, even unused: 7 more crates for XAES-256-GCM. Measured on one x86-64
  machine, they add about 0.3 s to a release build and 28 kB to a small program.

## 2. Requirements without a test

- FR-3, for the source of the nonce and the absence of any way to influence it:
  the tests show only that nonces look random. Checked in review.
- FR-3, FR-6, FR-10 and FR-11, for what the API documentation says: checked in
  review.
- FR-4, for what the API documentation says: checked in review.
- NFR-1: each algorithm is authenticated and uses 256-bit keys by definition.
  That its library is maintained, and that its primitives come from widely used
  ones, is checked when an algorithm is added, and before each release. The code
  of `xaes-256-gcm` is read when it is added, and again before a release whose
  `Cargo.lock` holds another version.
- NFR-2: this is a property of each algorithm, and D-1 and D-4 give its source.
  Checked again when an algorithm is added.
- NFR-7: no test can show that an option does not exist. Checked in review of
  the public API.
- NFR-10, for the time itself: a test of duration would not be reliable. The
  lookup is that of `keyring#D-5`.
- `crate-baseline#NFR-6`, for encryption, decryption and derivation, with the
  authentication check: a test of duration would not be reliable. It relies on
  the constant-time code of the cryptographic libraries, and is checked in
  review.
- FR-9, for what a release may change: checked before each release.

## 3. Open questions

None.

## 4. Proposal

### Public interface

One variant is added to `Algorithm`, which is already `#[non_exhaustive]`:

```rust
/// XAES-256-GCM, with a random 192-bit nonce, for those who have to use AES.
Xaes256Gcm,
```

`Algorithm::default()` stays XChaCha20-Poly1305. No function or error is added.
The documentation gains what FR-3, FR-4 and FR-11 ask for.

### Changes to `format.md`

Format version 1 does not change. The algorithm is added to it:

| Item | Value |
|---|---|
| Algorithm identifier | `0x02` |
| `info` of the subkey | `"trousseau/subkey/xaes-256-gcm"` |
| After the header | Nonce of 24 bytes, encrypted content, tag of 16 bytes |
| Longest plaintext | 68,719,476,704 bytes, the limit of AES-GCM |
| Length of a ciphertext | 58 to 68,719,476,762 bytes |

- A section restates the construction, as for XChaCha20-Poly1305.
- Step 5 of decryption gives the limits of each algorithm.
- The source of the nonce, and the permission to refuse data that a platform
  cannot hold, move from the section on XChaCha20-Poly1305 to where they apply
  to every algorithm.
- The test vectors gain the subkey of each key, and valid ciphertexts under keys
  `a` and `b`: their subkeys take the two different branches of the derivation.
- The invalid vectors gain one encrypted with the key itself in place of the
  subkey, one whose stated algorithm was changed, in each direction, and those
  of AC-9.2: the version, the algorithm and the key ID, each omitted from the
  authenticated data or changed in it.
- The existing values do not change.

### Steps

1. Compute the vectors with the Python package `cryptography`, from its AES-CMAC
   and AES-GCM. Check that code against the vectors of the C2SP specification,
   including its accumulated test of 10,000 iterations.
2. Amend `format.md` and `test-vectors/v1.json`.
3. Add the dependency, without its default features and with `zeroize`. Keep
   Rust 1.88 as the minimum: `Cargo.lock` then holds `aes` 0.9.2, because later
   versions need Rust 1.89. Read the code of `xaes-256-gcm` in full.
4. Add the algorithm, and derive its subkey when the keyring is built
   (`keyring#D-4`). Add its cipher to the test that dependencies erase their
   secrets on drop.
5. Run the existing tests with both algorithms, above all those on erasing the
   stack: the depth used depends on the processor, and has to be measured on one
   with AVX-512 too, also with the latest `aes`.
6. Add a CI job on stable Rust, also run every week, that updates the
   dependencies, then runs the vectors and the stack tests in debug and release.
   It sets `CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=allow`, without which
   Cargo keeps `aes` 0.9.2, and checks that `aes` is later than that.
7. Add tests for AC-3.5, AC-4.4, AC-4.5, AC-6.8 and AC-10.5, and for the C2SP
   vectors (NFR-1).
8. Update the README, with the selection of `aes` on Rust 1.88, and the
   changelog. Correct the documentation of `Algorithm`, which says that the
   default suits every use.
