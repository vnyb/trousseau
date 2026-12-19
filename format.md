# Ciphertext format

This document describes format version 1 byte by byte, so that another
implementation can read and write it (encryption#FR-9). The
[specifications](specs/README.md) give the requirements, the terms and the
threat model.

It also describes the format of [fingerprints](#fingerprints), which has its own
series of versions.

> **Status: final.** Version 1 never changes. New algorithms can be added to it.

MUST, MUST NOT and MAY are to be interpreted as described in RFC 2119 and RFC
8174.

## Conventions

- Offsets and lengths are in bytes. Offsets start at 0.
- Integers are unsigned and big-endian.
- `||` joins byte strings.
- Text between double quotes stands for its ASCII bytes, without a terminator.
- `0x` starts a hexadecimal value.

## Binary form

| Offset | Length | Field | Version 1 |
|---|---|---|---|
| 0 | 1 | Format version | `0x01` |
| 1 | 1 | Algorithm identifier | See [identifiers](#identifiers) |
| 2 | 16 | Key ID | See [key ID](#key-id) |
| 18 | 24 | Nonce | Random bytes |
| 42 | n | Encrypted content | As long as the plaintext |
| 42 + n | 16 | Authentication tag | Output of the algorithm |

The first three fields are the header. Every version keeps the format version at
offset 0, on one byte. In version 1, the header is the same for every algorithm.
What follows it depends on the algorithm. The two algorithms described here have
the same layout.

A ciphertext is 58 bytes longer than its plaintext. There is no length field:
the encrypted content is what lies between the nonce and the tag.

## Text form

The text form is the binary form in base64url (RFC 4648, section 5), without
padding. It is the same for every version.

A reader MUST refuse as malformed:

- a character outside `A-Z`, `a-z`, `0-9`, `-` and `_`, including `=`, spaces
  and line breaks;
- a length that leaves a remainder of 1 when divided by 4;
- a last character whose unused bits are not zero.

## Identifiers

| Format version | Meaning |
|---|---|
| `0x00` | Never assigned |
| `0x01` | This document |
| `0xff` | Never assigned |

| Algorithm identifier | Algorithm | `info` of the subkey |
|---|---|---|
| `0x00` | Never assigned | None |
| `0x01` | XChaCha20-Poly1305 | `"trousseau/subkey/xchacha20-poly1305"` |
| `0x02` | XAES-256-GCM | `"trousseau/subkey/xaes-256-gcm"` |
| `0xff` | Never assigned | None |

Fingerprints have separate series. The same value in two series has two
unrelated meanings.

| Fingerprint version | Meaning |
|---|---|
| `0x00` | Never assigned |
| `0x01` | The section [fingerprints](#fingerprints) |
| `0xff` | Never assigned |

| Fingerprint algorithm identifier | Algorithm | `info` of the subkey |
|---|---|---|
| `0x00` | Never assigned | None |
| `0x01` | HMAC-SHA-256 | `"trousseau/subkey/fingerprint/hmac-sha-256"` |
| `0xff` | Never assigned | None |

All other values are unassigned and unsupported. The test vectors use `0xff` as
the unknown value, so that they stay correct when others are assigned. The
identifier of a removed version or algorithm MUST NOT be used again.

## Keys

### Key text form

The text form of a key is `trousseau_key_` followed by the 32 bytes of the key
in base64url without padding. It is always 57 characters long: 14 for the prefix
and 43 for the key. Any other text MUST be refused (keyring#FR-1).

The decoding rules are those of the [text form](#text-form) of ciphertexts. The
prefix is case-sensitive. Its purpose is to let people and secret scanners
recognise a leaked key. Encoding and decoding MUST take a time independent of
the key (crate-baseline#NFR-6).

The text form has no checksum, so a mistyped key can be read as another key.
Compare the key IDs after copying a key.

### Derivation

Subkeys and key IDs are derived from the 32 bytes of the key with HKDF-SHA-256
(RFC 5869), extract then expand:

- the input keying material is the key;
- the salt is absent, which RFC 5869 defines as 32 zero bytes;
- `info` and the output length depend on the use.

| Use | `info` | Output length |
|---|---|---|
| Key ID | `"trousseau/key-id"` | 16 |
| Subkey | Given with the algorithm in [identifiers](#identifiers) | 32 |

### Key ID

The key ID is the same in every format version. Where it is shown as text, such
as in an error, it is written as 32 lowercase hexadecimal digits.

## Context

| Part | Length | Encoding |
|---|---|---|
| Usage | 1 to 255 | Raw bytes, UTF-8 if it is text |
| Record identifier | Absent, or 1 to 1,024 | Raw bytes, UTF-8 if it is text |

A part outside these limits MUST be refused. An empty record identifier is not
an absent one. Nothing is normalised, trimmed or changed in case. Text that
cannot be encoded in UTF-8, such as a lone surrogate in a JavaScript string,
MUST be refused, never replaced: two contexts would become the same.

## Authenticated data

The algorithm authenticates this additional data, which is not stored as such:

```text
header || usage length || usage || record length || record identifier
```

| Part | Length |
|---|---|
| Header: format version, algorithm identifier, key ID | 18 |
| Usage length | 1 |
| Usage | 1 to 255 |
| Record length, or 0 if the record identifier is absent | 2 |
| Record identifier | 0 to 1,024 |

The encoding is unambiguous: every variable part follows its length, and 0 can
only mean an absent record identifier, because an empty one is refused.

## Nonces and lengths

The nonce MUST be 24 bytes from the operating system's random source, new for
each encryption (encryption#FR-3).

| Algorithm | Longest plaintext | Longest ciphertext |
|---|---|---|
| XChaCha20-Poly1305 | 274,877,906,816 | 274,877,906,874 |
| XAES-256-GCM | 68,719,476,704 | 68,719,476,762 |

An implementation MAY refuse shorter data that its platform cannot hold, such as
1 GiB on a 32-bit system. The error is then a plaintext that is too long, or
malformed data for a ciphertext, whatever its version. Such a ciphertext can
still be valid on another platform.

## XChaCha20-Poly1305

Algorithm `0x01` is AEAD_XChaCha20_Poly1305, as described in
[draft-irtf-cfrg-xchacha-03](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03).
That draft has expired and never became an RFC, so the construction is restated
here. From a 32-byte subkey and a 24-byte nonce:

1. Compute a 32-byte key with HChaCha20, from the subkey and the first 16 bytes
   of the nonce.
2. Build a 12-byte nonce: 4 zero bytes, then the last 8 bytes of the nonce.
3. Apply AEAD_CHACHA20_POLY1305 (RFC 8439, section 2.8) with that key, that
   nonce, the authenticated data and the plaintext.

The longest plaintext is 64 bytes shorter than RFC 8439 allows, because some
libraries cannot reach its last block.

HChaCha20 runs the 20 rounds of the ChaCha20 block function (RFC 8439, section
2.3) on a state of 16 little-endian 32-bit words:

- words 0 to 3 are the ChaCha20 constants;
- words 4 to 11 are the subkey;
- words 12 to 15 are the 16 bytes of the nonce, in place of the counter and the
  nonce.

Unlike in ChaCha20, the initial state is not added at the end. The output is
words 0 to 3, then words 12 to 15, in little-endian.

## XAES-256-GCM

Algorithm `0x02` is [XAES-256-GCM](https://c2sp.org/XAES-256-GCM), as specified
by C2SP. The construction is restated here. From a 32-byte subkey and a 24-byte
nonce:

1. Build two blocks of 16 bytes, where `0x58` is the letter `X`:
   - M1 is `0x00 0x01 0x58 0x00`, then the first 12 bytes of the nonce;
   - M2 is `0x00 0x02 0x58 0x00`, then the same 12 bytes.
2. Compute a 32-byte key: the AES-256-CMAC (NIST SP 800-38B) of M1 under the
   subkey, then that of M2.
3. Apply AES-256-GCM (NIST SP 800-38D) with that key, the last 12 bytes of the
   nonce, the authenticated data and the plaintext. The tag is 16 bytes long.

The longest plaintext is the longest that NIST SP 800-38D allows.

## Encrypting

The context is checked before these steps, when it is built. An invalid one has
its own error (encryption#FR-5).

1. Refuse a plaintext that is too long for the algorithm.
2. Build the header from the version, the algorithm of the keyring and the key
   ID of the current key.
3. Draw a nonce.
4. Encrypt with the subkey of the current key for that algorithm, the nonce and
   the [authenticated data](#authenticated-data).
5. Output the header, the nonce, the encrypted content and the tag.

## Decrypting

As for encryption, the context is already checked. A keyring never holds two
keys with the same key ID (keyring#FR-2), so step 6 finds at most one.

Apply these steps in order and stop at the first error. The errors are those of
encryption#FR-6.

1. If the input is text, decode it. If that fails: malformed data.
2. If there are fewer than 2 bytes: malformed data.
3. If the format version is not supported: unsupported format version.
4. If the algorithm identifier is not supported: unsupported algorithm.
5. If there are fewer than 58 bytes, or more than the longest
   [ciphertext](#nonces-and-lengths) of the algorithm: malformed data.
6. If no key of the keyring has the key ID: unknown key.
7. Decrypt with the subkey of that key for that algorithm. If the tag is wrong:
   failed authentication. No plaintext is returned.
8. If a string was requested and the plaintext is not valid UTF-8: invalid text.
   Otherwise the string is the plaintext unchanged, even if it starts with a byte
   order mark.

The limits of step 5 are those of the two algorithms described here. Another
algorithm has its own.

## Reading without a key

The header can be read without a key (keyring#FR-7), but it is not
authenticated. Text is decoded entirely first, and text that cannot be decoded
is malformed.

| Field | Error if it cannot be read |
|---|---|
| Format version | Malformed data, with fewer than 2 bytes |
| Algorithm | The same, then unsupported format version, then unsupported algorithm |
| Key ID | Malformed data with fewer than 2 bytes, then unsupported format version, then malformed data with fewer than 18 bytes |

The format version can be read even if it is unsupported, and the key ID even if
the algorithm is unsupported. The length limits of the algorithm are not
checked.

## Example

This is the vector `record` of the [test vectors](#test-vectors). Binary values
are in hexadecimal. The key and the nonce are fixed, fake values: never use
them.

```text
key                000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
key as text        trousseau_key_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8
key ID             eec80030debc29a549d6841c1caa16cd
subkey             1c92694d5adf60a8ae2df9e4dffdbf8023e5121e7ce8d5fcf25c5768d4b0881e

usage              "api-token"
record identifier  "user-42"
plaintext          "not a real secret"
nonce              58595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f

authenticated data
  header           0101eec80030debc29a549d6841c1caa16cd
  usage            09 6170692d746f6b656e
  record           0007 757365722d3432

HChaCha20 output   47d96d760bb7be87ee8e4b7924577c4f1a7af6f75b2fae652f87f1fb3a23aa08

ciphertext
  header           0101eec80030debc29a549d6841c1caa16cd
  nonce            58595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f
  content          f0acf6812db40de18255fea506dcc85f2c
  tag              2d555d30b42005bbf12ee74f4ad81524

ciphertext as text
  AQHuyAAw3rwppUnWhBwcqhbNWFlaW1xdXl9gYWJjZGVmZ2hpamtsbW5v8Kz2gS20DeGCVf6lBtzIXywtVV0wtCAFu_Eu509K2BUk
```

The vector `xaes-record` has the same key, context, plaintext and nonce, with
XAES-256-GCM:

```text
subkey             cfbf13040e97d81e4b5fa1248a5523d72015f8823ccd809da2cca43ec4eaf0dd
derived key        c082d90080b81d4b91fa38298e3149ec8f65c2401b5ce16bdd6004685fae699c

ciphertext
  header           0102eec80030debc29a549d6841c1caa16cd
  nonce            58595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f
  content          1f9481bb347536ae78544a5f12bbc5221f
  tag              6a68faf5b21e255738e3928853a34a74

ciphertext as text
  AQLuyAAw3rwppUnWhBwcqhbNWFlaW1xdXl9gYWJjZGVmZ2hpamtsbW5vH5SBuzR1Nq54VEpfErvFIh9qaPr1sh4lVzjjkohTo0p0
```

## Test vectors

[`test-vectors/v1.json`](test-vectors/v1.json) holds the vectors of version 1.
They were computed without any code of this library, by a separate Python
implementation. Its derivations match the Python package `cryptography`. For
XChaCha20-Poly1305, its encryption matches both that package and libsodium. For
XAES-256-GCM, it uses the AES-256-CMAC and AES-256-GCM of that package, and
gives the results of the vectors of the C2SP specification.

The existing values never change. New vectors can be added to the file, and the
subkeys of a new algorithm to `keys`.

| List | Content | Expected result |
|---|---|---|
| `keys` | Keys, with their text form, key ID and subkeys | The same derived values (encryption#AC-11.4) |
| `valid` | Ciphertexts, with everything used to make them | The plaintext (encryption#AC-9.1) |
| `invalid` | Ciphertexts to refuse, with a keyring and a context | The error in `error` (encryption#FR-6, encryption#AC-9.2) |
| `invalid_keys` | Texts that are not the text form of a key | Refused (keyring#AC-1.2) |
| `invalid_contexts` | Contexts outside the limits | Refused when built (encryption#AC-5.5) |
| `headers` | Ciphertexts read without a key | Each field, or its `error` (keyring#FR-7) |

- `key`, `key_id`, `subkeys`, `nonce`, `plaintext`, `bytes` and
  `authenticated_data` are in hexadecimal. In `valid`, `key` is the name of a
  key in `keys`. A `valid` plaintext in UTF-8 can also be read as a string.
- `usage` and `record` are text. A `record` of `null` is absent.
- A vector of `invalid` or `headers` has either `bytes`, for the binary form, or
  `text`.
- `keyring` lists names of keys. `read_as` says whether the plaintext is
  requested as bytes or as a string.
- `authenticated_data` is the wrong authenticated data used to make an `invalid`
  vector. A correct reader computes other data, and so refuses it.
- `raw-key-used` and `xaes-raw-key-used` were encrypted with the key itself in
  place of the subkey, and `xaes-subkey-of-xchacha20-used` with the subkey of
  the other algorithm.
- `xchacha20-stated-as-xaes` and `xaes-stated-as-xchacha20` are valid
  ciphertexts whose algorithm identifier was changed to that of the other.
- `context-boundary-moved` was encrypted for usage `ab` and record `c`.
- `key_id` in an `invalid` vector is the one that the unknown key error states.

The names in `error` stand for the errors of encryption#FR-6:

| Name | Error |
|---|---|
| `unsupported-version` | Unsupported format version |
| `unsupported-algorithm` | Unsupported algorithm |
| `malformed` | Malformed data |
| `unknown-key` | Unknown key |
| `authentication` | Failed authentication |
| `invalid-text` | Invalid text |

Applications cannot choose a nonce (encryption#FR-3). Only the library's own
tests can use the `valid` vectors to check encryption.

## Adding an algorithm or a version

A new algorithm needs, in this document:

- an unassigned identifier and its own `info`;
- the layout after the header, and the longest plaintext;
- test vectors, including some to refuse, and its subkey for each key of `keys`.

It MUST meet encryption#NFR-1 and encryption#NFR-2. It does not change the
format version.

Subkeys do not depend on the format version. For that to stay safe, these rules
apply to every version:

- the authenticated data starts with the format version, on one byte;
- a version that uses an algorithm with another construction, or makes nonces in
  another way, gives it a new `info`;
- the `info` and the length of the key ID never change.

Any other change to the binary form, the authenticated data or the context
limits needs a new format version. encryption#FR-9 says when a release may write
it.

## Fingerprints

A fingerprint recognises a value without storing it
([specification](specs/fingerprints/spec.md)). This section describes version 1
of its format, so that another implementation can compute the same ones
(fingerprints#FR-8). Version 1 is final: it never changes. New algorithms can be
added to it.

The [conventions](#conventions) and the [keys](#keys) are those of ciphertexts.

### Fingerprint layout

A fingerprint is always 50 bytes long, whatever its algorithm.

| Offset | Length | Field | Version 1 with HMAC-SHA-256 |
|---|---|---|---|
| 0 | 1 | Fingerprint version | `0x01` |
| 1 | 1 | Fingerprint algorithm identifier | `0x01` |
| 2 | 16 | Key ID | See [key ID](#key-id) |
| 18 | 32 | Result | Full output of the algorithm |

The versions and algorithms are in [identifiers](#identifiers). The first three
fields are public and not authenticated.

The text form is always 67 characters long. Its encoding and decoding rules are
those of the [text form](#text-form) of ciphertexts.

### Usage and value

| Part | Length | Encoding |
|---|---|---|
| Usage | 1 to 255 | Raw bytes, UTF-8 if it is text |
| Value | 0 or more | Raw bytes, UTF-8 if it is text |

A usage outside these limits MUST be refused before any computation. Nothing is
normalised, trimmed or changed in case. Text that cannot be encoded in UTF-8,
such as a lone surrogate in a JavaScript string, MUST be refused, never
replaced, in a value as in a usage: two different texts would have the same
fingerprint.

A usage is not a [context](#context). It has no record identifier, and an
implementation MUST NOT accept one with it (fingerprints#FR-2).

### Computing a fingerprint

1. Derive the 32-byte subkey of the key for the fingerprint algorithm, as in
   [derivation](#derivation), with the `info` given in
   [identifiers](#identifiers). The key is never used directly.
2. Compute HMAC-SHA-256 (RFC 2104) with the subkey as its key, over this input:

   ```text
   usage length || usage || value
   ```

   The usage length is on 1 byte. The value comes last, without its length.
3. Output the version, the algorithm identifier, the key ID and the 32 bytes of
   the result, which is not truncated.

The encoding is unambiguous: the usage follows its length, and the value is all
that remains. The version, the algorithm identifier and the key ID are not part
of the input.

The fingerprint to store is made under the current key, with the algorithm of
the keyring. A search uses those made under every key of the keyring, with every
supported algorithm (fingerprints#FR-3).

### Reading a fingerprint

Apply these steps in order and stop at the first error. The errors are those of
fingerprints#FR-5. No key is needed.

1. If the input is text, decode it entirely. If that fails: malformed data,
   whatever version the text seems to state. An implementation MAY also report
   data that its platform cannot hold as malformed, whatever its version.
2. If there are fewer than 2 bytes: malformed data, whatever the first one is.
3. If the fingerprint version is not supported: unsupported format version,
   stating that version.
4. If the algorithm identifier is not supported: unsupported algorithm, stating
   that identifier.
5. If the length is not 50 bytes: malformed data.

Reading does not show that a key of the keyring produced the fingerprint. Two
fingerprints MUST be compared in a time that does not depend on where they
differ (fingerprints#FR-6).

### Fingerprint example

This is the vector `email`. The key is fixed and fake: never use it.

```text
key                000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
key ID             eec80030debc29a549d6841c1caa16cd
subkey             13ff48a7a22ccedcd9b0b01a35e624f84ba342468cb7ee2afab38cfd783b1288

usage              "account-by-email"
value              "user@example.com"

HMAC input
  usage            10 6163636f756e742d62792d656d61696c
  value            75736572406578616d706c652e636f6d

fingerprint
  version          01
  algorithm        01
  key ID           eec80030debc29a549d6841c1caa16cd
  result           beeb523dd50951c0011d3504cb51b7443cff6f7129304d3ee33a3da79296253e

fingerprint as text
  AQHuyAAw3rwppUnWhBwcqhbNvutSPdUJUcABHTUEy1G3RDz_b3EpME0-4zo9p5KWJT4
```

### Fingerprint test vectors

[`test-vectors/fingerprints-v1.json`](test-vectors/fingerprints-v1.json) holds
the vectors of version 1. They were computed without any code of this library,
by a separate Python implementation that uses only the standard modules
`hashlib`, `hmac` and `base64`. Its subkeys, key IDs and results match the
Python package `cryptography`. The keys are those of `test-vectors/v1.json`.

The existing values never change once published. New vectors can be added to the
file, and the subkeys of a new algorithm to `keys`.

| List | Content | Expected result |
|---|---|---|
| `keys` | Keys, with their text form, key ID and fingerprint subkeys | The same derived values (fingerprints#AC-7.1) |
| `valid` | Fingerprints, with everything used to make them | The same fingerprint (fingerprints#AC-8.1) |
| `invalid` | Data that is not a fingerprint | The error in `error` (fingerprints#FR-5) |
| `invalid_usages` | Usages outside the limits | Refused when built (fingerprints#AC-2.3) |

- `key`, `key_id`, `subkeys`, `value` and `bytes` are in hexadecimal. In
  `valid`, `key` is the name of a key in `keys`, and `usage` is text.
- A vector of `invalid` has either `bytes`, for the binary form, or `text`.
- `error` is `unsupported-version`, `unsupported-algorithm` or `malformed`. With
  the first two, `stated` is the version or the identifier that the error
  states.

### Adding a fingerprint algorithm or version

A new algorithm needs, in this document, an unassigned identifier, its own
`info`, its exact input, and test vectors with its subkey for each key of
`keys`. Its result is 32 bytes long. It MUST meet fingerprints#NFR-1. It does
not change the fingerprint version.

Every version keeps the text encoding, and the version at offset 0 on one byte.
Anything else can change in a new version, including the length. A version that
computes the result in another way MUST use another `info`. No version or
algorithm reuses an `info` that has another purpose.

The [open questions](specs/fingerprints/spec.md#8-open-questions) of the
specification have to be settled before a second algorithm or version is added.
fingerprints#FR-8 says when a release may change the default algorithm or remove
one.
