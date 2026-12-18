---
depends-on: [crate-baseline]
---

# Keys and keyring

## 1. Purpose

Hold the keys of an application: one for new data, others for older or newer
data, each with a public identifier.

## 2. Non-goals

- Reading keys from files, environment variables or a key management service.
- Deriving keys from passwords or passphrases.

## 3. Terms

- **Key**: 256 uniformly random bits, supplied by the application.
- **Current key**: the only key used to encrypt, and to make the fingerprints to
  store.
- **Secondary key**: a key used only for data that was made under it: to decrypt
  it, or to find its fingerprints. It may be older or newer than the current
  key, so that a new key can be deployed everywhere before it becomes current.
- **Keyring**: one current key, zero or more secondary keys, and the algorithms
  used to encrypt and to compute fingerprints.
- **Key ID**: a public identifier derived from a key.

## 4. Threat model

See the threat model in
[`crate-baseline`](../crate-baseline/spec.md#4-threat-model).

## 5. Functional requirements

### FR-1: Keys

A key MUST be exactly 256 bits; any other length is refused. The library MUST
be able to generate a key from the operating system's random source, and to
write and read a key in a single text form. Each key has exactly one text form,
and any other text is refused. If the random source fails, an error MUST be
reported and no key is returned.

- AC-1.1: **Given** a generated key, **when** it is written as text and read
  back, **then** the same key is obtained.
- AC-1.2: **Given** a key that is too short, too long or not in the text form,
  **when** it is read, **then** it is refused.
- AC-1.3: **Given** a random source that fails, **when** a key is generated,
  **then** an error is reported and no key is returned.

### FR-2: Keyring

A keyring MUST have exactly one current key and MAY have secondary keys,
whose order has no effect. A keyring holding the same key twice, or two keys
with the same key ID, MUST be refused.

- AC-2.1: **Given** a current key repeated as a secondary key, **when**
  the keyring is built, **then** it is refused.
- AC-2.2: **Given** the same key twice among the secondary keys, **when**
  the keyring is built, **then** it is refused.

### FR-7: Key identification

The format version, algorithm and key ID of a ciphertext MUST be readable
without any key, and the key IDs of a keyring MUST be readable, so that an
application can find the data still using a given version, algorithm or key.
What is read from a ciphertext is not authenticated until decryption succeeds.
The format version is readable even if it is unsupported. In a supported
version, the key ID is readable even if the algorithm is unsupported.

A key ID MUST NOT reveal anything usable about its key. It MUST be 128 bits long
and derived from the key as described in `encryption#FR-11`.

- AC-7.1: **Given** data encrypted under a key, **when** its key ID is read,
  **then** it equals the key ID of that key.
- AC-7.2: **Given** a ciphertext and no key, **when** its format version and
  algorithm are read, **then** they are those used to encrypt it.

## 6. Security requirements

Those of `crate-baseline`.

## 7. Quality requirements

- NFR-9: A keyring can be shared between threads.

## 8. Open questions

None.
