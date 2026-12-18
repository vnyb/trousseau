# Keys and keyring, design

## 1. Decisions

### D-1: The key ID is derived from the key

- **Context**: a ciphertext states which key it needs (FR-7).
- **Rejected**:
  - a random ID stored with the key: one more value to store, which can end up
    attached to the wrong key;
  - a name chosen by the application: it has to be kept unique and in step
    everywhere;
  - a shorter ID: it saves a few bytes per ciphertext, but makes accidental
    collisions more likely.
- **Decision**: an ID derived from the key, long enough for an accidental
  collision to be negligible. There is nothing to store or synchronise, and an
  ID cannot be attached to the wrong key.
- **Consequences**:
  - the ID is the same wherever the key is used, so it shows which data share a
    key;
  - it reveals nothing usable only because the key is uniformly random (see
    D-3);
  - someone who chooses the keys can find two with the same ID in about 2^64
    derivations. An ID therefore does not prove which key is meant, and a
    keyring refuses such a pair (FR-2).

### D-2: The text form of a key has no checksum

- **Context**: people copy keys by hand, and each key has exactly one text form
  (FR-1).
- **Rejected**: a checksum at the end of the text. It detects most typing
  mistakes, but it is one more rule for every implementation, and comparing the
  key ID of a copy with that of the original already checks it.
- **Decision**: a prefix and the encoded key, nothing more.
- **Consequences**: a mistyped key can be read as another key, without an error.
  As the current key, it encrypts data that no other instance can read, and that
  is lost if the mistyped text is not kept. Only comparing key IDs detects it,
  and the library cannot force this. The text form never changes once published
  (`encryption#FR-9`), so a checksum cannot be added later.

### D-3: No key from raw bytes

- **Context**: a key is uniformly random, which the library cannot check.
- **Rejected**: a constructor that takes 32 bytes. It is convenient for keys
  that come from a key management service, but it also accepts a password or a
  padded string.
- **Decision**: a key is generated, or read from its text form. The easiest way
  to get one is then also the safe one.
- **Consequences**: an application that imports a key has to write it in the
  text form first. Erasing the copies that this makes, and encoding in constant
  time, are then up to the application. A guessable key is less likely, not
  impossible. With one, the key ID alone, even from a log, is enough to test
  guesses offline.

### D-4: A keyring keeps subkeys, not keys

- **Context**: keys are erased when no longer used (`crate-baseline#NFR-4`), and
  algorithms only use subkeys (`encryption#FR-11`).
- **Rejected**: keeping the keys and deriving at each operation. A secret that
  gives every subkey would stay in memory, and the same work would be repeated.
- **Decision**: everything is derived when the keyring is built, then the keys
  are erased.
- **Consequences**:
  - a feature or an algorithm that needs its own subkey has to derive it when
    the keyring is built;
  - a keyring cannot give its keys back;
  - a leaked subkey is as serious as a leaked key for its own use. That of an
    encryption algorithm decrypts and forges. That of a fingerprint algorithm
    tests guesses and makes fingerprints. It gives neither the key nor the other
    subkeys.

### D-5: Keys are found by an ordered search on their ID

- **Context**: the number of keys has no noticeable effect on decryption time
  (`encryption#NFR-10`).
- **Rejected**:
  - a list searched in order: its cost grows with the number of keys;
  - the standard `HashMap`: it reads the random source to seed its hashes, and
    can panic if that fails. Building a keyring would then have a failure that
    the library cannot report as an error.
- **Decision**: an ordered search, such as that of a `BTreeMap`. Its cost grows
  very slowly with the number of keys, and it needs no randomness.
- **Consequences**: the lookup time depends on the key IDs. This is safe because
  they are public.

### D-6: Keys other than the current one are "secondary"

- **Context**: such a key decrypts and finds fingerprints, and can be older or
  newer than the current key (FR-2).
- **Rejected**:
  - "decryption-only": wrong, because the key also serves to find fingerprints;
  - "previous": wrong for a new key that is deployed before it becomes current.
- **Decision**: "secondary", in the specs and in the API.
- **Consequences**: the name does not say what the key is for, so the
  documentation has to.

## 2. Requirements without a test

- FR-2, for two different keys with the same key ID: finding such a pair takes
  about 2^64 derivations, too many for a test. Checked in review.
- FR-7, that a key ID reveals nothing usable about its key: this relies on
  HKDF-SHA-256 and on a uniformly random key (see D-3). The vectors show only
  that the derivation is the specified one.
- `crate-baseline#NFR-6`, for the encoding and decoding of keys: a test of
  duration would not be reliable. It relies on the constant-time code of
  `base64ct`, and is checked in review.
- `crate-baseline#NFR-8` and `crate-baseline#NFR-13`, for the whole crate:
  checked in review.

## 3. Open questions

None.
