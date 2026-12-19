---
depends-on: [crate-baseline, keyring]
---

# Encryption

## 1. Purpose

Encrypt a secret before an application stores it, bind it to its intended use,
and decrypt it or encrypt it again under the current key.

## 2. Non-goals

- Finding the stored data to re-encrypt, or replacing it in the storage: the
  application does both, one ciphertext at a time (see FR-10).
- Streaming: a plaintext is held entirely in memory.
- Expiry of ciphertexts.
- FIPS 140 validation. Some algorithms are built only from NIST-approved
  components, but the library is not a validated module, and choosing one of
  them does not make an application compliant.

## 3. Terms

- **Algorithm**: the authenticated encryption algorithm that protects a
  plaintext.
- **Context**: what a ciphertext is for. It is authenticated but not stored,
  and must be supplied again to decrypt.

## 4. Threat model

See the threat model in
[`crate-baseline`](../crate-baseline/spec.md#4-threat-model).

An attacker who can write to the storage can choose which supported algorithm a
decryption uses, because the ciphertext states it. This does not help them while
every supported algorithm is safe. If one became unsafe, they could use it
against every application whose release still decrypts it, even one that never
chose it. Re-encryption would then turn a forged ciphertext into a valid one
under the algorithm of the keyring.

## 5. Functional requirements

### FR-3: Encryption

The library MUST encrypt bytes or a string, possibly empty, under the current
key and a context, with the algorithm of the keyring (see FR-11). Encrypting the
same plaintext twice MUST give different ciphertexts. A failure of the random
source MUST be reported as an error.

Each encryption MUST use a new nonce, taken entirely from the operating system's
random source. The caller can neither supply nor influence it.

The library sets no plaintext size limit of its own. A plaintext longer than the
algorithm can safely encrypt in one message (about 256 GiB for
XChaCha20-Poly1305 and 64 GiB for XAES-256-GCM) is refused with its own error.
The API documentation MUST say that the plaintext and the ciphertext are held
entirely in memory, and tell the caller to limit the size of untrusted data
before passing it.

- AC-3.1: **Given** B as the current key and A as a secondary key,
  **when** data is encrypted, **then** a keyring holding only B decrypts it and
  a keyring holding only A does not.
- AC-3.2: **Given** one plaintext and one context, **when** it is encrypted
  twice, **then** the two ciphertexts differ.
- AC-3.3: **Given** a random source that fails, **when** data is encrypted or
  re-encrypted, **then** an error is reported and no ciphertext is returned.
  Only the library's own tests can replace the random source.
- AC-3.4: **Given** a plaintext of 16 MiB, **when** it is encrypted then
  decrypted, **then** the same plaintext is obtained.
- AC-3.5: **Given** each supported algorithm and a 64-bit platform, **when** the
  length of a plaintext is checked before encryption, **then** the longest one
  that `format.md` allows for that algorithm is accepted, and one a byte longer
  is refused as too long. Only the library's own tests can check this.

### FR-4: Decryption

The library MUST decrypt data encrypted under any key of the keyring, and
return it as bytes or as a string. It MUST use the algorithm stated in the
ciphertext, whatever the algorithm of the keyring. It MUST NOT return any
plaintext before authentication succeeds.

A keyring decrypts every supported algorithm, and the caller cannot restrict
them. The API documentation MUST say so, and tell a caller who accepts only some
algorithms to read the algorithm of a ciphertext before decrypting or
re-encrypting it (`keyring#FR-7`).

- AC-4.1: **Given** any plaintext, **when** it is encrypted then decrypted with
  the same keyring and context, **then** the same plaintext is obtained.
- AC-4.2: **Given** A as the current key and B as a secondary key,
  **when** data encrypted under B is decrypted, **then** it succeeds.
- AC-4.3: **Given** a ciphertext, as bytes or as text, with any single byte
  changed, or truncated, or extended, **when** it is decrypted, **then** it
  fails and no plaintext is returned.
- AC-4.4: **Given** two keyrings with the same key, one for each supported
  algorithm, **when** each decrypts a ciphertext made by the other with the same
  context, **then** the plaintext is obtained.
- AC-4.5: **Given** a ciphertext made with XChaCha20-Poly1305 and altered to
  state XAES-256-GCM, or the reverse, of a length that both allow, and a keyring
  with the right key, **when** it is decrypted, **then** the error is failed
  authentication.

### FR-5: Context

Encryption and decryption MUST require a context, made of a non-empty usage
(the kind of data) and an optional record identifier (the item the data belongs
to). Two different contexts MUST never be treated as equal. They are compared
byte for byte, without Unicode normalisation.

The usage MUST be 1 to 255 bytes long. The record identifier, if present, MUST
be 1 to 1,024 bytes long: an empty one is refused, not treated as absent. An
invalid context is refused with its own error when it is built, before any
encryption or decryption. These limits belong to the format version: raising
them requires a new format version, written only as FR-9 allows. No release may
lower them.

- AC-5.1: **Given** a ciphertext made for one usage, **when** it is decrypted
  for another, **then** it fails.
- AC-5.2: **Given** a ciphertext made for one record, **when** it is decrypted
  for another record or without a record identifier, **then** it fails.
- AC-5.3: **Given** the usage `ab` with the record `c`, **when** the ciphertext
  is decrypted with the usage `a` and the record `bc`, **then** it fails.
- AC-5.4: **Given** a ciphertext made without a record identifier, **when** it
  is decrypted with one, **then** it fails.
- AC-5.5: **Given** a usage of 255 bytes and a record identifier of 1,024 bytes,
  **when** the context is built, **then** it is accepted. With either one empty
  or a byte longer, it is refused.

### FR-6: Decryption errors

Decryption MUST distinguish these errors, and report the first that applies:

1. an unsupported format version;
2. an unsupported algorithm;
3. malformed data;
4. an unknown key, stating its key ID;
5. failed authentication, without telling altered data from a wrong context;
6. a plaintext that is not valid text, when a string was requested.

Text that is not in the text form is malformed, whatever version it seems to
state. The order above applies once the text is decoded. Data too short to state
its version and algorithm is malformed. So is a ciphertext longer than its
algorithm can produce. An implementation MAY report data that its platform
cannot hold as malformed, whatever its version.

An unknown key, version or algorithm may be temporary during a deployment,
whereas failed authentication is not: the caller needs the difference to decide
whether to retry. These temporary errors come from data that is not yet
authenticated, so an attacker who can write to the storage can cause them. The
API documentation MUST say so, and tell the caller to limit retries.

- AC-6.1: **Given** a keyring without the key of a ciphertext, **when** it is
  decrypted, **then** the error is an unknown key and states its key ID.
- AC-6.2: **Given** a keyring with the right key and altered encrypted content,
  **when** it is decrypted, **then** the error is failed authentication.
- AC-6.3: **Given** a ciphertext with both an unknown algorithm and an unknown
  key, **when** it is decrypted, **then** the error is an unsupported algorithm.
- AC-6.4: **Given** a ciphertext with both an unsupported version and an unknown
  algorithm, **when** it is decrypted, **then** the error is an unsupported
  version.
- AC-6.5: **Given** a ciphertext with both a malformed length and an unknown
  key, **when** it is decrypted, **then** the error is malformed data.
- AC-6.6: **Given** a ciphertext a byte shorter than that of an empty plaintext,
  **when** it is decrypted, **then** the error is malformed data.
- AC-6.7: **Given** encrypted bytes that are not valid text, **when** they are
  decrypted as a string, **then** the error is invalid text, and neither its
  message nor its debug output contains the plaintext.
- AC-6.8: **Given** each supported algorithm and a 64-bit platform, **when** the
  length of a ciphertext is checked before decryption, **then** the longest one
  that `format.md` allows for that algorithm is accepted, and one a byte longer
  is malformed. Only the library's own tests can check this.

### FR-8: Ciphertext forms

A ciphertext MUST be available as bytes and as text. The text form MUST be
usable unescaped in JSON and in a URL. Each ciphertext has exactly one text
form, and any other text is malformed.

- AC-8.1: **Given** a ciphertext, **when** it is converted to text and read
  back, **then** the same ciphertext is obtained.
- AC-8.2: **Given** a text that differs from the text form of a ciphertext only
  in unused bits or padding, **when** it is read, **then** it is malformed.

### FR-9: Format stability

The ciphertext format MUST be versioned and fully documented, so that another
implementation can read it. A published version MUST never change. Adding an
algorithm does not change a published version. The text form of keys and the
derivation of key IDs MUST never change once published.

Each ciphertext MUST carry its format version, an identifier of its algorithm
and its key ID. All three MUST be authenticated together with the context, in an
unambiguous encoding.

The text form of ciphertexts, and the position and encoding of the format
version, MUST be the same in every version. Within a version, the position and
encoding of the algorithm identifier and of the key ID MUST NOT depend on the
algorithm.

A release MUST decrypt every version and algorithm published before it, unless
the removal of one was announced at least one major release earlier.

The format version written, and the default algorithm, MUST change only in a
major release, and only to ones that the last release of the previous major
version can decrypt. The release notes MUST tell the caller to deploy that
release everywhere first.

There are two exceptions if a published vulnerability makes a version or an
algorithm unsafe. Any release MAY stop encrypting with it, and change the
version written or the default algorithm. A major release MAY stop decrypting it
without earlier notice, and its release notes MUST explain how to re-encrypt the
data first.

- AC-9.1: **Given** the published test vectors of every supported version and
  algorithm, computed with an independent implementation of the documented
  format, **when** they are decrypted, **then** each gives its expected
  plaintext.
- AC-9.2: **Given** test vectors whose authenticated data omits or changes the
  format version, the algorithm or the key ID, while the ciphertext states
  supported values and a known key, **when** they are decrypted, **then** the
  error is failed authentication.

### FR-10: Re-encryption

The library MUST be able to turn a ciphertext, given its context, into a new
ciphertext of the same plaintext, under the current key and the same context.
The input is decrypted as in FR-4 and the result is encrypted as in FR-3, even
if the input already uses the current key. The plaintext MUST NOT be returned
to the caller. Failures are those of FR-6, except invalid text, a failure of the
random source, a plaintext too long for the algorithm of the keyring, and a
context too long for the format version written.

The API documentation MUST warn the caller that re-encryption does not repair a
key compromise (see the threat model in `crate-baseline`). It MUST also tell the
caller to replace the stored ciphertext only if it has not changed since it was
read, or a newer secret could be lost.

- AC-10.1: **Given** B as the current key and A as a secondary key,
  **when** data encrypted under A is re-encrypted, **then** a keyring holding
  only B decrypts the result, with the same context, to the same plaintext.
- AC-10.2: **Given** a ciphertext already under the current key, **when** it is
  re-encrypted, **then** the result differs from it and decrypts to the same
  plaintext.
- AC-10.3: **Given** a keyring with the right key, and either altered encrypted
  content or another context, **when** re-encryption is attempted, **then** the
  error is failed authentication and no ciphertext is returned.
- AC-10.4: **Given** a keyring without the key of a ciphertext, **when** it is
  re-encrypted, **then** the error is an unknown key and states its key ID.
- AC-10.5: **Given** a ciphertext made with one supported algorithm and a
  keyring that uses another, **when** it is re-encrypted, **then** the result
  states the algorithm of the keyring and decrypts to the same plaintext.

### FR-11: Algorithm choice

The caller MUST be able to choose the algorithm when building a keyring, and
only then. The supported algorithms are:

- XChaCha20-Poly1305, the default if the caller chooses none;
- XAES-256-GCM, as specified by [C2SP](https://c2sp.org/XAES-256-GCM), for a
  caller who has to use AES.

The API documentation MUST tell the caller:

- to keep the default unless they have to use AES;
- that choosing XAES-256-GCM does not provide FIPS 140 validation;
- to choose a new algorithm only once every running instance can decrypt it.

A key MUST NOT be used directly by an algorithm. The library MUST derive from it
a separate subkey for each algorithm, so that the same key can safely serve
several algorithms. The key ID does not depend on the algorithm.

Subkeys and key IDs MUST be derived with HKDF-SHA-256 (RFC 5869), using both
its extract and expand steps, without a salt. Each use MUST have its own fixed
`info` value, documented with the format that uses it: one for each encryption
algorithm, one for each fingerprint algorithm (`fingerprints#FR-10`), and one
for the key ID. A subkey is 256 bits long.

- AC-11.1: **Given** a keyring built without choosing an algorithm, **when**
  data is encrypted, **then** the ciphertext states XChaCha20-Poly1305.
- AC-11.2: **Given** a keyring built with a supported algorithm chosen
  explicitly, **when** data is encrypted, **then** the ciphertext states that
  algorithm.
- AC-11.3: **Given** a ciphertext of a supported version that states an unknown
  algorithm, **when** it is decrypted, **then** the error is an unsupported
  algorithm.
- AC-11.4: **Given** the published vectors of a key, its key ID and its subkey
  for each algorithm, computed with an independent HKDF implementation, **when**
  the library derives them, **then** it obtains the same values.

## 6. Security requirements

- NFR-1: Every supported algorithm is authenticated, uses 256-bit keys, and is
  published. A maintained library implements it, and the primitives that it is
  built from, such as AES and GCM, come from maintained, widely used libraries.
  If the library that implements the algorithm is not itself widely used, its
  code is reviewed in full, and the tests of this crate check it against the
  vectors of the algorithm's specification. This crate implements neither the
  algorithms nor their primitives.
- NFR-2: With every supported algorithm, the number of encryptions under one key
  needs no tracking by the caller: after 2^64 encryptions, the probability of a
  repeated nonce is at most 2^-32.
- NFR-7: No option weakens the encryption or skips authentication.

## 7. Quality requirements

- NFR-10: The number of configured keys has no noticeable effect on decryption
  time.

## 8. Open questions

None.

Retired: Q-1.
