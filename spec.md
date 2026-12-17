# Secret encryption crate: specification

## 1. Purpose

A Rust library that encrypts secrets before an application stores them, and
decrypts them when it reads them back. It supports key rotation and binds each
ciphertext to its intended use. It must be hard to misuse: the only
cryptographic parameter the caller can choose is the algorithm, from a closed
list of safe ones, and it has a default.

## 2. Non-goals

- Finding the stored data to re-encrypt, or replacing it in the storage: the
  application does both, one ciphertext at a time (see FR-10).
- Reading keys from files, environment variables or a key management service.
- Deriving keys from passwords or passphrases.
- Password hashing, public-key encryption, signatures.
- Streaming: a plaintext is held entirely in memory.
- Expiry of ciphertexts.

## 3. Terms

- **Key**: 256 uniformly random bits, supplied by the application.
- **Current key**: the only key used to encrypt.
- **Decryption-only key**: a key used only to decrypt. It may be older or newer
  than the current key, so that a new key can be deployed everywhere before it
  becomes current.
- **Algorithm**: the authenticated encryption algorithm that protects a
  plaintext.
- **Keyring**: one current key, zero or more decryption-only keys, and the
  algorithm used to encrypt.
- **Key ID**: a public identifier derived from a key.
- **Context**: what a ciphertext is for. It is authenticated but not stored,
  and must be supplied again to decrypt.

## 4. Threat model

The library protects against:

- an attacker who reads the stored data without holding a key;
- an attacker who can also write to the storage: they can neither alter a
  ciphertext undetected, nor move it to a place that has another context.

It does not protect against:

- an attacker who holds a configured key, who can read and forge ciphertexts;
- the replay of an older ciphertext under the same context;
- the deletion of data;
- a past key compromise, which re-encryption does not repair: a ciphertext
  forged under a compromised key becomes valid under the current key, and copies
  made earlier stay readable with the old key;
- the disclosure of the plaintext length, the format version, the algorithm or
  the key ID;
- a compromised application process.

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

A keyring MUST have exactly one current key and MAY have decryption-only keys,
whose order has no effect. A keyring holding the same key twice, or two keys
with the same key ID, MUST be refused.

- AC-2.1: **Given** a current key repeated as a decryption-only key, **when**
  the keyring is built, **then** it is refused.
- AC-2.2: **Given** the same key twice among the decryption-only keys, **when**
  the keyring is built, **then** it is refused.

### FR-3: Encryption

The library MUST encrypt bytes or a string, possibly empty, under the current
key and a context, with the algorithm of the keyring (see FR-11). Encrypting the
same plaintext twice MUST give different ciphertexts. A failure of the random
source MUST be reported as an error.

Each encryption MUST use a new nonce, taken entirely from the operating system's
random source. The caller can neither supply nor influence it.

The library sets no plaintext size limit of its own. A plaintext longer than the
algorithm can safely encrypt in one message (about 256 GiB for
XChaCha20-Poly1305) is refused with its own error. The API documentation MUST
say that the plaintext and the ciphertext are held entirely in memory, and tell
the caller to limit the size of untrusted data before passing it.

- AC-3.1: **Given** B as the current key and A as a decryption-only key,
  **when** data is encrypted, **then** a keyring holding only B decrypts it and
  a keyring holding only A does not.
- AC-3.2: **Given** one plaintext and one context, **when** it is encrypted
  twice, **then** the two ciphertexts differ.
- AC-3.3: **Given** a random source that fails, **when** data is encrypted or
  re-encrypted, **then** an error is reported and no ciphertext is returned.
  Only the library's own tests can replace the random source.
- AC-3.4: **Given** a plaintext of 16 MiB, **when** it is encrypted then
  decrypted, **then** the same plaintext is obtained.

### FR-4: Decryption

The library MUST decrypt data encrypted under any key of the keyring, and
return it as bytes or as a string. It MUST use the algorithm stated in the
ciphertext, whatever the algorithm of the keyring. It MUST NOT return any
plaintext before authentication succeeds.

- AC-4.1: **Given** any plaintext, **when** it is encrypted then decrypted with
  the same keyring and context, **then** the same plaintext is obtained.
- AC-4.2: **Given** A as the current key and B as a decryption-only key,
  **when** data encrypted under B is decrypted, **then** it succeeds.
- AC-4.3: **Given** a ciphertext, as bytes or as text, with any single byte
  changed, or truncated, or extended, **when** it is decrypted, **then** it
  fails and no plaintext is returned.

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

### FR-7: Key identification

The format version, algorithm and key ID of a ciphertext MUST be readable
without any key, and the key IDs of a keyring MUST be readable, so that an
application can find the data still using a given version, algorithm or key.
What is read from a ciphertext is not authenticated until decryption succeeds.
The format version is readable even if it is unsupported. In a supported
version, the key ID is readable even if the algorithm is unsupported.

A key ID MUST NOT reveal anything usable about its key. It MUST be 128 bits long
and derived from the key as described in FR-11.

- AC-7.1: **Given** data encrypted under a key, **when** its key ID is read,
  **then** it equals the key ID of that key.
- AC-7.2: **Given** a ciphertext and no key, **when** its format version and
  algorithm are read, **then** they are those used to encrypt it.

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
key compromise (see section 4). It MUST also tell the caller to replace the
stored ciphertext only if it has not changed since it was read, or a newer
secret could be lost.

- AC-10.1: **Given** B as the current key and A as a decryption-only key,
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

### FR-11: Algorithm choice

The caller MUST be able to choose the algorithm when building a keyring, and
only then. If the caller chooses none, the algorithm is XChaCha20-Poly1305. It
is the only supported algorithm for now. The API documentation MUST tell the
caller to choose a new algorithm only once every running instance can decrypt
it.

Undecided: whether a keyring can restrict the algorithms it decrypts. This MUST
be settled before a second algorithm is added.

A key MUST NOT be used directly by an algorithm. The library MUST derive from it
a separate subkey for each algorithm, so that the same key can safely serve
several algorithms. The key ID does not depend on the algorithm.

Subkeys and key IDs MUST be derived with HKDF-SHA-256 (RFC 5869), using both
its extract and expand steps, without a salt. Each use MUST have its own fixed
`info` value, documented with the ciphertext format: one for each algorithm, and
one for the key ID. A subkey is 256 bits long.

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
  published and implemented by a maintained, widely used library.
- NFR-2: With every supported algorithm, the number of encryptions under one key
  needs no tracking by the caller: after 2^64 encryptions, the probability of a
  repeated nonce is at most 2^-32.
- NFR-3: No error, debug output or log contains a key, a secret value derived
  from one, a plaintext, a ciphertext or a context. The format version,
  algorithm and key ID of a ciphertext are allowed.
- NFR-4: Keys, every value derived from them except key IDs, and plaintexts held
  by the library are erased from memory when no longer used, except copies it
  does not control.
- NFR-5: No input causes a panic, whatever its content or length.
- NFR-6: Authentication checks, key encoding and key decoding take a time
  independent of the secret values.
- NFR-7: No option weakens the encryption or skips authentication.

## 7. Quality requirements

- NFR-8: The library performs no I/O other than reading the random source,
  reads no clock, keeps no global state and needs no async runtime.
- NFR-9: A keyring can be shared between threads.
- NFR-10: The number of configured keys has no noticeable effect on decryption
  time.
- NFR-11: The library contains no `unsafe` code of its own.
- NFR-12: The library is licensed `MIT OR Apache-2.0`, and all its dependencies
  have permissive licences.
