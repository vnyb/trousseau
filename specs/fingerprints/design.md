# Keyed fingerprints, design

## 1. Decisions

### D-1: HMAC-SHA-256 is the default algorithm

- **Context**: the result has to look random to anyone without the key (NFR-1),
  and other implementations have to be able to compute it (FR-8).
- **Rejected**:
  - a hash of the key followed by the value: with SHA-256, someone who sees a
    result can compute that of a longer value without the key;
  - keyed BLAKE3: it is mainly faster, which matters little for short values,
    and it adds a dependency;
  - KMAC256: it is less widely available in other languages, and adds a
    dependency.
- **Decision**: HMAC-SHA-256 ([RFC
  2104](https://www.rfc-editor.org/rfc/rfc2104)). Nearly every language has it,
  and HKDF already depends on its library.
- **Consequences**: it is fast, so anyone who holds the key, or can have
  fingerprints computed, can test many guesses.

### D-2: The result is not truncated

- **Context**: two different values must not be taken for the same one (FR-1).
- **Rejected**: a result of 128 bits. It makes indexes smaller, and an
  accidental collision would still be very unlikely, but the caller would have
  to think about it.
- **Decision**: the full 256 bits. Collisions are never a concern, whatever the
  number of values.
- **Consequences**: a fingerprint takes 50 bytes, or 67 characters, in each
  index.

### D-3: A fingerprint states its algorithm and its key

- **Context**: an application has to find the records that still depend on an
  old key or algorithm (FR-4).
- **Rejected**:
  - the result alone, with the key ID given apart: the application would have to
    store it, and one that does not can never know when an old key is no longer
    needed;
  - the key ID without the algorithm: it could not be added later, because a
    published format never changes.
- **Decision**: the version, the algorithm and the key ID come before the
  result, in the same order as in a ciphertext.
- **Consequences**: fingerprints show which records share a key. These fields
  are not authenticated: someone who can write to the storage can make a record
  look already up to date.

### D-4: The usage has its own type

- **Context**: a fingerprint is bound to a usage, without a record identifier
  (FR-2).
- **Rejected**: accepting the context used to encrypt. Its record identifier
  would have to be ignored, so that a caller believes in a protection that does
  not exist, or refused when the program runs.
- **Decision**: a separate type that cannot hold a record identifier. The
  mistake does not compile.
- **Consequences**: an application that encrypts a value and computes its
  fingerprint builds two objects.

### D-5: A search covers every key and every supported algorithm

- **Context**: a record stored before a change of key or algorithm has to be
  found (FR-3).
- **Rejected**:
  - only the current key and algorithm, leaving the others to the caller:
    forgetting them loses records without any error;
  - every key, but only the algorithm of the keyring: choosing another algorithm
    would lose records in the same way.
- **Decision**: one function returns all of them, and another returns only the
  one to store.
- **Consequences**: the number of fingerprints grows with the keys and the
  supported algorithms. Each search then costs more (see Q-1 of the spec). An
  attacker who writes to the storage gains nothing from a longer list, unless
  they hold one of the keys or an algorithm is broken: they can then make a
  fingerprint that a search accepts.

### D-6: `ctutils` compares fingerprints

- **Context**: the time of a comparison must not depend on where two
  fingerprints differ (FR-6).
- **Rejected**: `subtle`. It would be a second library for the same purpose.
- **Decision**: `ctutils`, at least 0.4.9. The cryptographic libraries already
  use it to check tags.
- **Consequences**: it has had no independent audit, and its recent versions fix
  constant-time defects, so its updates have to be followed.

## 2. Requirements without a test

- NFR-1 and FR-7, for what a fingerprint reveals: these are properties of
  HMAC-SHA-256 and HKDF-SHA-256. The vectors show only that they are the
  functions used.
- FR-6 and `crate-baseline#NFR-6`, for the time taken: a test of duration would
  not be reliable. Checked in review.
- FR-3, FR-5, FR-6 and FR-9, for what the API documentation says: checked in
  review.
- FR-8, for what a release may change: checked before each release.
- NFR-2: checked in review.

## 3. Open questions

None.

## 4. Proposal

### Public interface

```rust
#[non_exhaustive]
pub enum FingerprintAlgorithm {
    HmacSha256, // the default
}

impl KeyringBuilder {
    // Replaces `decryption_only`, which is removed.
    pub fn secondary(self, key: Key) -> Self;
    pub fn fingerprint_algorithm(self, algorithm: FingerprintAlgorithm) -> Self;
}

impl FingerprintUsage {
    pub fn new(usage: impl AsRef<[u8]>) -> Result<Self, FingerprintUsageError>;
}

impl Keyring {
    /// The fingerprint to store.
    pub fn fingerprint(
        &self,
        value: &(impl AsRef<[u8]> + ?Sized),
        usage: &FingerprintUsage,
    ) -> Fingerprint;

    /// The fingerprints to search for, in no particular order.
    /// Never store one of these: use `fingerprint`.
    pub fn fingerprints(
        &self,
        value: &(impl AsRef<[u8]> + ?Sized),
        usage: &FingerprintUsage,
    ) -> Vec<Fingerprint>;
}

impl Fingerprint {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FingerprintError>;
    pub fn from_text(text: &str) -> Result<Self, FingerprintError>;
    pub fn as_bytes(&self) -> &[u8; 50];
    pub fn to_text(&self) -> String;
    pub fn version(&self) -> u8;
    pub fn algorithm(&self) -> FingerprintAlgorithm;
    pub fn key_id(&self) -> KeyId;
}

#[non_exhaustive]
pub enum FingerprintUsageError {
    Empty,
    TooLong,
}

#[non_exhaustive]
pub enum FingerprintError {
    UnsupportedVersion(u8),
    UnsupportedAlgorithm(u8),
    Malformed,
}
```

`Fingerprint` implements `Clone`, `PartialEq` and `Eq`, in constant time, and a
`Debug` that shows only the version, the algorithm and the key ID. It implements
neither `Hash` nor `Ord`, whose use does not take a constant time. An
application that needs them uses the bytes.

### Format

`format.md` gets a new section, so that all the `info` values stay in one list.
Version 1 of the ciphertext format and its vectors do not change.

- Layout: version `0x01`, algorithm identifier, key ID, result. The text form
  follows the rules of that of ciphertexts.
- Fingerprint versions are a separate series from ciphertext versions. `0x00`
  and `0xff` are never assigned in it either.
- Fingerprint algorithms have their own identifiers: `0x01` for HMAC-SHA-256.
  `0x00` and `0xff` are never assigned.
- `info` of the subkey: `"trousseau/subkey/fingerprint/hmac-sha-256"`.
- Text that cannot be encoded in UTF-8 is refused, never replaced, in a value as
  in a usage.
- Text is decoded entirely. Data shorter than 2 bytes is malformed. Then the
  version, the algorithm and the length are checked, in that order.
- The vectors are in a new file, `test-vectors/fingerprints-v1.json`, computed
  with an independent implementation. They include the subkey, an empty value,
  usages of 1 and 255 bytes, an input longer than one SHA-256 block, non-ASCII
  text, and inputs to refuse with their error, including the single byte `0x02`,
  which is malformed.

### Steps

1. Rename `decryption_only` to `secondary` in the API, the documentation and the
   tests (`keyring#FR-2`).
2. Write the format and its vectors (FR-4, FR-8, FR-10).
3. Derive the subkey when the keyring is built (FR-7, `keyring#D-4`).
4. Add the usage and the fingerprint types, with reading and comparison (FR-2,
   FR-4, FR-5, FR-6).
5. Compute the fingerprints (FR-1, FR-3), and erase what the computation leaves
   in memory (`crate-baseline#NFR-4`).
6. Write the documentation (FR-9), the README and the changelog.
