---
depends-on: []
---

# Crate baseline

## 1. Purpose

A Rust library that encrypts secrets before an application stores them, and
decrypts them when it reads them back. It also computes keyed fingerprints,
which recognise a value without storing it. It supports key rotation, and binds
each ciphertext and fingerprint to its intended use. It must be hard to misuse:
the only cryptographic parameters the caller can choose are the algorithms, from
closed lists of safe ones, and each has a default.

## 2. Non-goals

- Password hashing, public-key encryption, signatures.

## 3. Terms

None.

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
- the disclosure of the length of a context, of a fingerprint usage or of a
  value to fingerprint, to an attacker who can measure the time that the library
  takes;
- a compromised application process.

The threat model of [`fingerprints`](../fingerprints/spec.md#4-threat-model)
adds what fingerprints protect and reveal.

## 5. Functional requirements

None.

## 6. Security requirements

- NFR-3: No error, debug output or log contains a key, a secret value derived
  from one, a plaintext, a ciphertext, a context, a value to fingerprint, its
  usage or the result of a fingerprint. The format version, algorithm and key ID
  of a ciphertext or fingerprint are allowed.
- NFR-4: Keys, every value derived from them except key IDs and fingerprints,
  plaintexts, and values to fingerprint held by the library are erased from
  memory when no longer used, except copies it does not control.
- NFR-5: No input causes a panic, whatever its content or length.
- NFR-6: Encryption, decryption, authentication checks, the derivation of
  subkeys and key IDs, key encoding, key decoding and the computation of
  fingerprints take a time independent of the secret values, and of the content
  of contexts and fingerprint usages. That time MAY depend on the length of a
  plaintext, of a value to fingerprint, of a context and of a fingerprint usage.
  This assumes a processor that multiplies in constant time. It does not cover
  checking that a decrypted plaintext is valid text.

## 7. Quality requirements

- NFR-8: The library performs no I/O other than reading the random source,
  reads no clock, keeps no global state and needs no async runtime.
- NFR-11: The library contains no `unsafe` code of its own.
- NFR-12: The library is licensed `MIT OR Apache-2.0`, and all its dependencies
  have permissive licences.
- NFR-13: The API documentation states how much free stack the library needs,
  and what happens with less.

## 8. Open questions

None.
