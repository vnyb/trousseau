---
depends-on: [crate-baseline, keyring, encryption]
---

# Keyed fingerprints

## 1. Purpose

Recognise a value without storing it, and without being able to read it back. An
application can then count failed sign-in attempts by email address, or find a
record by a value that it stores only encrypted.

A plain hash does not fit: such values are often guessable, so whoever reads the
storage can hash candidates and find matches. A fingerprint depends on a key of
the keyring, and follows its rotation.

## 2. Non-goals

- Normalising values (case, Unicode form, spaces): the application decides what
  counts as the same value.
- Password hashing: a fingerprint is fast to compute by design.
- Protecting a guessable value against someone who holds the key.
- Searching by a part of a value, by similarity or by order.
- Proving that a stored fingerprint belongs to its record.

## 3. Terms

- **Value**: the bytes or the string to recognise.
- **Usage**: what a fingerprint is for, such as finding an account by email
  address. It is the first part of a context (`encryption#FR-5`), without a
  record identifier: a fingerprint bound to a record could not be used to find
  it.
- **Fingerprint algorithm**: the keyed function that computes the result of a
  fingerprint.
- **Fingerprint**: a format version, an identifier of its algorithm and the key
  ID of its key, which are public, then a result that depends on the value, the
  usage and the key.

## 4. Threat model

This adds to the threat model in
[`crate-baseline`](../crate-baseline/spec.md#4-threat-model).

Apart from what is listed below, an attacker who reads the stored fingerprints
without holding a key learns neither the values nor the keys. They cannot test a
guess, nor match fingerprints of different usages.

The library does not protect against:

- the disclosure of which values are equal, for the same usage, key and
  algorithm, and how often each occurs. Someone who knows how common the values
  are can sometimes deduce them. Someone who knows the value of one record
  recognises it in the others. A fingerprint stored beside a ciphertext reveals
  this about its plaintext, which the ciphertext alone hides;
- an attacker who can make the application compute a fingerprint for a value
  that they choose, and see the result or its effect: they can test guesses;
- an attacker who holds a configured key, who can test guesses offline and make
  the fingerprint of any value. Adding a new key does not protect the
  fingerprints made under the old one;
- an attacker who can write to the storage, who can copy, move or delete
  fingerprints, so that a search finds the wrong record or none.

## 5. Functional requirements

### FR-1: Computation

The library MUST compute the fingerprint of bytes or of a string, possibly
empty, for a usage, under the current key and with the fingerprint algorithm of
the keyring (see FR-10). A string gives the same fingerprint as its UTF-8 bytes.
Nothing is normalised, trimmed or changed in case.

The same value, usage, key and algorithm MUST always give the same fingerprint,
in every process and on every platform. Once the usage is accepted, the
computation MUST NOT fail.

- AC-1.1: **Given** two keyrings built separately with the same current key,
  **when** each computes the fingerprint of the same value for the same usage,
  **then** the two are equal.
- AC-1.2: **Given** two different values, **when** their fingerprints are
  computed for the same usage and key, **then** they differ.
- AC-1.3: **Given** B as the current key and A as a secondary key, **when** a
  fingerprint is computed, **then** it equals that of a keyring holding only B,
  and differs from that of a keyring holding only A.
- AC-1.4: **Given** an empty value, **when** its fingerprint is computed,
  **then** it is accepted and differs from that of a value of one zero byte.
- AC-1.5: **Given** a string and its UTF-8 bytes, **when** their fingerprints
  are computed, **then** they are equal.

### FR-2: Usage

A usage MUST be 1 to 255 bytes long and is compared byte for byte, without
Unicode normalisation. An invalid one is refused with its own error, before any
computation. The library MUST NOT accept a record identifier with it, rather
than ignore one. Two different usages MUST never be treated as equal, and the
same value under two usages MUST give unrelated results.

- AC-2.1: **Given** one value and one key, **when** its fingerprint is computed
  for two usages, **then** the results differ.
- AC-2.2: **Given** the usage `ab` with the value `c`, **when** its fingerprint
  is compared with that of the usage `a` with the value `bc`, **then** they
  differ.
- AC-2.3: **Given** a usage of 1 or 255 bytes, **when** it is built, **then** it
  is accepted. An empty one, or one of 256 bytes, is refused.

### FR-3: Fingerprints for a search

The library MUST be able to compute the fingerprints of a value for a usage
under every key of the keyring, current and secondary, with every supported
algorithm. An application can then find a record stored before a change of key
or algorithm, or by an instance that already uses a newer one. Each fingerprint
states its key and its algorithm.

The API documentation MUST tell the caller not to expect a given number of
fingerprints, because a release can support another algorithm.

- AC-3.1: **Given** a keyring with one current key and two secondary keys,
  **when** the fingerprints of a value are computed under every key, **then**
  there is exactly one for each key ID of the keyring and each supported
  algorithm.
- AC-3.2: **Given** a fingerprint computed when A was the current key, **when**
  the fingerprints of the same value are computed under every key of a keyring
  with B as the current key and A as a secondary key, **then** one of them
  equals it.
- AC-3.3: **Given** the fingerprints of a value under every key, **when** the
  one with the current key ID and the algorithm of the keyring is selected,
  **then** it equals the fingerprint computed under the current key.

### FR-4: Content and forms

A fingerprint MUST have a fixed length of 50 bytes: a format version of 1 byte,
an identifier of its algorithm of 1 byte, the key ID of 16 bytes, and a result
of 32 bytes. This is the same for every algorithm. It MUST be available as bytes
and as text. The text form is 67 characters long, and MUST be usable unescaped
in JSON, in a URL and as a key of a key-value store. Each fingerprint has
exactly one text form.

The format version, the algorithm and the key ID of a fingerprint that the
library can read (see FR-5) MUST be readable without any key, so that an
application can find the records that still depend on a given key or algorithm.
They are not authenticated.

- AC-4.1: **Given** values of 0 bytes and of 1 MiB, **when** their fingerprints
  are computed, **then** each is 50 bytes long, and 67 characters long as text.
- AC-4.2: **Given** a fingerprint and no key, **when** its key ID and algorithm
  are read, **then** they are those used to compute it.

### FR-5: Reading

The library MUST be able to read a fingerprint from its bytes and from its text
form, and MUST refuse anything else. It MUST distinguish these errors, and
report the first that applies:

1. an unsupported format version, stating that version;
2. an unsupported algorithm, stating its identifier;
3. malformed data.

Text that cannot be decoded is malformed, and so is data too short to state its
version and algorithm. An implementation MAY report data that its platform
cannot hold as malformed, whatever its version. The first two errors may be
temporary during a deployment. They come from data that is not authenticated,
and the API documentation MUST say so.

Reading a fingerprint does not prove that a key of the keyring produced it.

- AC-5.1: **Given** a fingerprint, **when** it is converted to bytes or to text
  and read back, **then** the same fingerprint is obtained.
- AC-5.2: **Given** the bytes or the text of a fingerprint, truncated or
  extended by one byte or character, **when** they are read, **then** they are
  malformed.
- AC-5.3: **Given** a text that differs from the text form of a fingerprint only
  in unused bits or padding, **when** it is read, **then** it is malformed.
- AC-5.4: **Given** at least 2 bytes, or text that decodes to them, with an
  unsupported format version and a length other than 50 bytes, **when** it is
  read, **then** the error is an unsupported format version.
- AC-5.5: **Given** data of a supported format version with an unknown
  algorithm, **when** it is read, **then** the error is an unsupported
  algorithm.

### FR-6: Comparison

The library MUST compare two fingerprints for equality in a time that does not
depend on where they differ. The API documentation MUST say that a search in a
database or a key-value store does not have this property.

- AC-6.1: **Given** a fingerprint, **when** it is compared with itself read back
  from storage, **then** they are equal. With any single byte of the result or
  of the key ID changed, they are not.

### FR-7: Independence from encryption

The same key MUST be able to serve fingerprints and encryption. Each fingerprint
algorithm MUST use its own subkey, derived as `encryption#FR-11` describes with
its own `info`. Apart from revealing which values are equal, knowing
fingerprints MUST NOT help against ciphertexts or key IDs, nor the reverse.

- AC-7.1: **Given** the published vectors of a key and its subkey for each
  fingerprint algorithm, computed with an independent implementation, **when**
  the library derives the subkey, **then** it obtains the same value.

### FR-8: Stability

The fingerprint format MUST be fully documented, so that another implementation
can compute the same fingerprints. A published version MUST never change. Adding
an algorithm does not change a published version. The text encoding, and the
position and encoding of the format version, MUST be the same in every version.

The result MUST be computed from an unambiguous encoding of the usage and the
value: two different pairs never give the same input. A format version that
computes the result in another way MUST use another `info`.

A fingerprint that changes can no longer be found. For the same value, usage,
key and algorithm, a release MUST therefore give the same fingerprint as every
release before it. It MUST support every algorithm published before it, unless
the removal of one was announced at least one major release earlier.

The default algorithm MUST change only in a major release, and only to one that
the last release of the previous major version supports. The release notes MUST
tell the caller to deploy that release everywhere first. If a published
vulnerability makes an algorithm unsafe, any release MAY change the default
algorithm, and a major release MAY remove the unsafe one without earlier notice.
The release notes MUST then tell the caller:

- to keep choosing the previous algorithm explicitly until every instance runs a
  release that supports the new one;
- to change any explicit choice of the unsafe algorithm after that;
- to replace the stored fingerprints before deploying a release that removes it;
- that a search does not report the fingerprints of an algorithm that it does
  not support.

- AC-8.1: **Given** the published test vectors, computed with an independent
  implementation of the documented format, **when** the fingerprints are
  computed, **then** each equals its expected value.

### FR-9: Documentation

The API documentation MUST tell the caller:

- never to use a fingerprint to store a password;
- to normalise values before computing their fingerprints, always in the same
  way;
- that all empty values have the same fingerprint for a usage and key;
- to limit how often an untrusted party can have a fingerprint computed for a
  value that they choose;
- to limit the size of untrusted values;
- to check the record found by a search, because fingerprints are not bound to
  their record: decrypt the value that it stores, with a context that contains
  the identifier of that record, and compare it with the value searched for;
- that two fingerprints of the same value under different keys or algorithms
  differ, so that a uniqueness constraint in a database does not hold during a
  change of either;
- that a counter or a limit has to add up what is stored under every key and
  algorithm, or a change of either splits or resets it;
- to store only the fingerprint made under the current key, and always to search
  with the fingerprints under every key, even with a single key: a search with
  the first alone loses records at the next rotation, without an error;
- how to rotate: first make every instance search under every key, then deploy
  the new key everywhere as a secondary key, then make it current, then store
  each fingerprint again under the current key;
- to replace a stored fingerprint only if its record has not changed since it
  was read, or the record could no longer be found;
- that the key ID and the algorithm of a stored fingerprint are not
  authenticated, so they do not prove that an old key is no longer needed;
- that a fingerprint cannot be computed again without its value, so that an old
  key has to stay configured while stored fingerprints depend on it;
- that an algorithm is changed like a key: choose it only once every running
  instance supports it and searches with every algorithm, then store each
  fingerprint again;
- that replacing a compromised key does not protect the copies of fingerprints
  made under it: their values can still be guessed offline.

### FR-10: Algorithm choice

The caller MUST be able to choose the fingerprint algorithm when building a
keyring, and only then. This choice is separate from that of the encryption
algorithm. If the caller chooses none, the algorithm is HMAC-SHA-256. It is the
only supported algorithm for now.

With HMAC-SHA-256 (RFC 2104), the key is the subkey for that algorithm, and the
result is the full output of 32 bytes. Its input is the length of the usage on
one byte, the usage, then the value.

- AC-10.1: **Given** a keyring built without choosing a fingerprint algorithm,
  **when** a fingerprint is computed, **then** it states HMAC-SHA-256.
- AC-10.2: **Given** a keyring built with a supported fingerprint algorithm
  chosen explicitly, **when** a fingerprint is computed, **then** it states that
  algorithm.

## 6. Security requirements

- NFR-1: With every supported algorithm, and without the key, the results cannot
  be told apart from random bits, except that they are equal for the same value,
  usage and key. Each algorithm is published, and implemented by a maintained,
  widely used library.

## 7. Quality requirements

- NFR-2: The memory needed to compute a fingerprint does not depend on the
  length of the value.

## 8. Open questions

- [ ] Q-1: Can a keyring restrict the algorithms that it searches with? Without
  this, each algorithm added makes every search longer, even for an application
  that never used it. Deferred: this MUST be settled before a second algorithm
  is added.
- [ ] Q-2: How would another format version be introduced, given that a release
  gives the same fingerprints as those before it? Deferred: this MUST be settled
  before a second version is added.
