# Moving parts of the core to C#

A map of what the Rust core does, and which parts moved or could move to C#, using stable libraries. Each item is evaluated on its own: it may move, or it may stay in Rust. Removing Rust is not a goal.

The public API, `serverSetup`, registration records, protocol messages and sealed states stay the same.

## Operations

| Operation | Runs in | Needs in C# | Status |
| --- | --- | --- | --- |
| `GetPublicKey` | Rust | ristretto255 | Candidate |
| `CreateSetup` | Rust | ristretto255, random numbers | Candidate |
| `FinishSealedLogin` | C# | XChaCha20-Poly1305, HKDF, HMAC | Moved |
| `CreateRegistrationResponse` | Rust | ristretto255, HKDF, SHA-512 | Candidate |
| `StartSealedLogin` | Rust | OPAQUE key exchange | Stays in Rust for now |
| `OpaqueClient`, all methods | Rust | OPAQUE client, Argon2id | Stays in Rust for now |

Status is one of: **Candidate** (to be evaluated), **In progress**, **Moved**, or **Stays in Rust**.

## Building blocks

| Building block | In Rust | In C# |
| --- | --- | --- |
| SHA-512, HMAC, HKDF | `sha2`, `hmac`, `hkdf` | .NET |
| Random numbers, constant-time comparison | `rand`, `subtle` | .NET |
| ristretto255 | `curve25519-dalek` | libsodium |
| XChaCha20-Poly1305 | `chacha20poly1305` | BouncyCastle |
| Argon2id | `argon2` | BouncyCastle |
| OPAQUE protocol | `opaque-ke` | No established library found |

## For each operation

1. Write the C# version next to the Rust one, with no cryptographic primitives of our own.
2. Test it against the [RFC 9807](https://www.rfc-editor.org/rfc/rfc9807) vectors and mixed with the Rust version.
3. Decide: move it, or keep it in Rust. Update the table above.
