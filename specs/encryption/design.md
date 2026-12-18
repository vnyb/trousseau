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

## 2. Requirements without a test

- FR-3, for the source of the nonce and the absence of any way to influence it:
  the tests show only that nonces look random. Checked in review.
- FR-3, FR-6, FR-10 and FR-11, for what the API documentation says: checked in
  review.
- NFR-1: the algorithm is authenticated and uses 256-bit keys by definition.
  That its library is maintained and widely used is checked when an algorithm is
  added, and before each release.
- NFR-2: this is a property of the algorithm, and D-1 gives its source. Checked
  again when an algorithm is added.
- NFR-7: no test can show that an option does not exist. Checked in review of
  the public API.
- NFR-10, for the time itself: a test of duration would not be reliable. The
  lookup is that of `keyring#D-5`.
- `crate-baseline#NFR-6`, for the authentication check: it relies on the
  constant-time comparison of the cryptographic library, and is checked in
  review.
- FR-9, for what a release may change: checked before each release.

## 3. Open questions

None.
