# Secret encryption crate: specification

## 1. Purpose

A Rust library that encrypts secrets before an application stores them, and
decrypts them when it reads them back. It supports key rotation and binds each
ciphertext to its intended use. It must be hard to misuse: the caller has no
cryptographic parameter to choose.

## 2. Non-goals

- Re-encrypting existing data.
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
- **Keyring**: one current key and zero or more decryption-only keys.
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
- the disclosure of the plaintext length, the format version or the key ID;
- a compromised application process.

## 5. Functional requirements

### FR-1: Keys

A key MUST be exactly 256 bits; any other length is refused. The library MUST
be able to generate a key from the operating system's random source, and to
write and read a key in a single text form.

- AC-1.1: **Given** a generated key, **when** it is written as text and read
  back, **then** the same key is obtained.
- AC-1.2: **Given** a key that is too short, too long or not in the text form,
  **when** it is read, **then** it is refused.

### FR-2: Keyring

A keyring MUST have exactly one current key and MAY have decryption-only keys,
whose order has no effect. A keyring holding the same key twice MUST be
refused.

- AC-2.1: **Given** a current key repeated as a decryption-only key, **when**
  the keyring is built, **then** it is refused.

### FR-3: Encryption

The library MUST encrypt bytes or a string, possibly empty, under the current
key and a context. Encrypting the same plaintext twice MUST give different
ciphertexts. A failure of the random source MUST be reported as an error.

- AC-3.1: **Given** B as the current key and A as a decryption-only key,
  **when** data is encrypted, **then** a keyring holding only B decrypts it and
  a keyring holding only A does not.
- AC-3.2: **Given** one plaintext and one context, **when** it is encrypted
  twice, **then** the two ciphertexts differ.

### FR-4: Decryption

The library MUST decrypt data encrypted under any key of the keyring, and
return it as bytes or as a string. It MUST NOT return any plaintext before
authentication succeeds.

- AC-4.1: **Given** any plaintext, **when** it is encrypted then decrypted with
  the same keyring and context, **then** the same plaintext is obtained.
- AC-4.2: **Given** A as the current key and B as a decryption-only key,
  **when** data encrypted under B is decrypted, **then** it succeeds.
- AC-4.3: **Given** a ciphertext with any single byte changed, **when** it is
  decrypted, **then** it fails and no plaintext is returned.

### FR-5: Context

Encryption and decryption MUST require a context, made of a non-empty usage
(the kind of data) and an optional record identifier (the item the data belongs
to). The lengths of both MUST be bounded. Two different contexts MUST never be
treated as equal.

- AC-5.1: **Given** a ciphertext made for one usage, **when** it is decrypted
  for another, **then** it fails.
- AC-5.2: **Given** a ciphertext made for one record, **when** it is decrypted
  for another record or without a record identifier, **then** it fails.
- AC-5.3: **Given** the usage `ab` with the record `c`, **when** the ciphertext
  is decrypted with the usage `a` and the record `bc`, **then** it fails.

### FR-6: Decryption errors

Decryption MUST distinguish:

- malformed data;
- an unsupported format version;
- an unknown key, stating its key ID;
- failed authentication, without telling altered data from a wrong context;
- a plaintext that is not valid text, when a string was requested.

An unknown key or version may be temporary during a deployment, whereas failed
authentication is not: the caller needs the difference to decide whether to
retry.

- AC-6.1: **Given** a keyring without the key of a ciphertext, **when** it is
  decrypted, **then** the error is an unknown key and states its key ID.
- AC-6.2: **Given** a keyring with the right key and altered encrypted content,
  **when** it is decrypted, **then** the error is failed authentication.

### FR-7: Key identification

The key ID of a ciphertext MUST be readable without any key, and the key IDs of
a keyring MUST be readable, so that an application can find the data still
using a given key. A key ID MUST NOT reveal anything usable about its key.

- AC-7.1: **Given** data encrypted under a key, **when** its key ID is read,
  **then** it equals the key ID of that key.

### FR-8: Ciphertext forms

A ciphertext MUST be available as bytes and as text. The text form MUST be
usable unescaped in JSON and in a URL.

- AC-8.1: **Given** a ciphertext, **when** it is converted to text and read
  back, **then** the same ciphertext is obtained.

### FR-9: Format stability

The ciphertext format MUST be versioned and fully documented, so that another
implementation can read it. A published version MUST never change. A release
MUST decrypt every version published before it, unless the removal of one was
announced at least one major release earlier.

- AC-9.1: **Given** the published test vectors of every supported version,
  **when** they are decrypted, **then** each gives its expected plaintext.

## 6. Security requirements

- NFR-1: Encryption is authenticated, uses 256-bit keys, and relies on a
  published algorithm implemented by a maintained, widely used library.
- NFR-2: The number of encryptions under one key needs no tracking by the
  caller.
- NFR-3: No error, debug output or log contains a key, a plaintext, a
  ciphertext or a context.
- NFR-4: Keys and plaintexts held by the library are erased from memory when no
  longer used, except copies it does not control.
- NFR-5: No input causes a panic, whatever its content or length.
- NFR-6: Authentication checks and key decoding take a time independent of the
  secret values.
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
