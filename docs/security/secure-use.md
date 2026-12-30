# Secure use and known limits

OPAQUE keeps the password away from your server. Everything around it is still your job. To report a vulnerability, see the [security policy](policy.md).

## Who protects what

| The library | Your application |
| --- | --- |
| Keeps the password on the client | Keeps `serverSetup` in a secret store |
| Encrypts the login state and binds it to the user | Provides TLS and limits the attempts |
| Answers the same way for unknown users | Shows one generic error for every failure |
| Wipes secrets from native memory | Keeps records, states and keys out of logs |

## Secure use requirements

| Requirement | Why |
| --- | --- |
| Keep `serverSetup` in a secrets manager, with restricted access | With it and the database, an attacker can guess passwords offline |
| Protect registration records and keep them out of logs | They are the other half of that attack |
| Use TLS, and tie the login to the intended account | OPAQUE does not protect the rest of your traffic |
| [Limit login attempts](../guide/aspnet-core.md#limit-the-attempts) per account and per source | Each attempt tests one password |
| Give [one generic answer](../guide/errors.md#failure-handling) for every failure | Details reveal which accounts exist |
| Treat export keys and session keys as secrets | They decrypt data and authenticate sessions |
| Provide a real `tryConsume` | It is what stops a replayed login |
| Pin the server public key, if your threat model needs it | It detects a replaced server |

## Sealed login state

Between the two login steps, the server has to remember its state. The library encrypts that state before returning it, because in clear it would let whoever holds it finish the login without the password.

```mermaid
stateDiagram-v2
    [*] --> Sealed: StartSealedLogin
    Sealed --> Used: FinishSealedLogin, first time
    Sealed --> Expired: after 2 minutes
    Used --> [*]
    Expired --> [*]
```

| Property | How |
| --- | --- |
| Confidential and authentic | XChaCha20-Poly1305. The key is derived from `serverSetup` with HKDF-SHA512, so there is no other secret to configure |
| Bound to the user | The user identifier is authenticated with the state, which opens only for that user |
| Short-lived | A fixed window of two minutes, enough for Argon2id and the network |
| Single use | `tryConsume` records each state and refuses it the second time |
| Uniform failure | Altered, expired, foreign and wrong-user states all give the same error |

**Clocks.** The expiry uses the local clock, so keep every server synchronized with NTP. A state that expires more than 2 minutes and 30 seconds ahead is refused, and a clock before 1970 fails the operation.

**Replay window.** Because of those 30 seconds, a state can be accepted slightly after its two minutes on another server. Keep the ids passed to `tryConsume` for 5 minutes.

**Rotation.** The key cannot be rotated alone. A new `serverSetup` also replaces the keys behind every registration record.

**Format.** `version(1) || nonce(24) || XChaCha20-Poly1305(expiry_be(8) || state)`, with `version || user_identifier` as associated data and the HKDF info `cyphra-opaque/login-state/v1`. The current version is 2, and version 1 states are refused.

## Design notes and known limits

### Account existence and timing

For an unknown user the server answers with a dummy response, and a record that cannot be decoded takes the same path. The answer does not say whether the account exists.

The two paths are not constant-time. In the same process they differ by about 1%, around 10 µs. That is far below network noise, but measurable with many local samples. Padding the faster path overshoots by about as much, so it is not done. Where this matters, limit login starts per client and per account.

### Secrets in memory

`FinishSealedLogin` runs in .NET. Its buffers for the setup, the derived key and the unsealed state are pinned and zeroed after use, but BouncyCastle keeps a copy of the derived key until the garbage collector reclaims it.

On the native side, this library wipes its own copies of passwords, states, keys, `serverSetup` and the Argon2id memory after use. Wiping the Argon2id memory costs about 25% of the client's login time. Copies made inside dependencies are wiped only where the dependency does it: `opaque-ke` 3.0, for example, does not wipe the OPRF seed of a parsed `serverSetup`.

Passwords and `serverSetup` cross into native code through pinned buffers that are zeroed after the call. The .NET strings themselves are immutable, so this library cannot wipe them. Keep session and export keys for as short a time as possible.

### Failures without a cause

Protocol failures return `false` with no reason, so the application cannot leak which step failed by accident. A missing or wrong native library is different: it throws, and never looks like a failed login.

Every native entry point catches internal faults. An unexpected one gives an empty result and does not end your process.

### Argon2id

- It runs only on the client, so a login request cannot make the server allocate that memory.
- The salt is fixed at 16 zero bytes, as the draft defines. The per-user randomness comes from the OPRF step before it, so this is not a weakness.
- If the memory cannot be allocated, `FinishRegistration` or `FinishLogin` returns `false`. The process is not ended.
- Custom settings stop at 256 MiB, 10 iterations and parallelism 16. See [Argon2id settings](../guide/argon2id.md).

### Native library loading

The library is loaded only from [directories resolved by .NET](../guide/platforms.md#how-the-native-library-is-loaded), never by the search of the operating system. The Windows builds link the C runtime statically, so `opaque.dll` imports only system DLLs.

## Dependencies and advisories

CI runs `cargo audit`, which fails on vulnerable, unsound or yanked crates, and `cargo deny check`, which enforces licenses and sources. GitHub Actions are pinned by commit, and the Linux build tools are installed from hash-pinned packages.

Two advisories are ignored on purpose. Both are removed when `opaque-ke` is updated.

| Advisory | Crate | Why the published library is not affected |
| --- | --- | --- |
| RUSTSEC-2026-0387 | `crypto-bigint` 0.5.5, timing variability | The default Ristretto255 build does no arithmetic through it |
| RUSTSEC-2026-0620 | `curve25519-dalek` 4.1.3, wrong results with AVX-512 | Only a nightly compiler builds that code, and the toolchain is pinned to stable |

> [!WARNING]
> This matters if you build the library yourself. Avoid the optional `p256` feature where an attacker can time operations. Do not use a nightly compiler, or set `--cfg curve25519_dalek_backend="serial"`.
