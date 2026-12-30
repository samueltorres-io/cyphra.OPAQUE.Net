# Architecture

How the .NET API and the Rust core fit together, for people who change the library. The protocol itself is in [how OPAQUE works](../guide/concepts.md).

Some operations may move to C#: see the [map](csharp-migration.md).

## Layers

```mermaid
flowchart LR
    App["Your application"] --> API
    API[".NET API<br/>OpaqueClient, OpaqueServer"]
    API -- "C ABI" --> Bridge
    API -- "FinishSealedLogin" --> CS["C# core<br/>Protocol/SealedLogin.cs"]
    Bridge["C ABI bridge<br/>ffi.rs, types.rs, csharp.rs"]
    Bridge --> Impl
    Impl["OPAQUE core<br/>client.rs, server.rs, ksf.rs, seal.rs"]
```

| File | Responsibility |
| --- | --- |
| `.Net/OPAQUE.Net` | Public classes, argument checks, ownership of native handles, library loading |
| `.Net/OPAQUE.Net/Protocol/SealedLogin.cs` | `FinishSealedLogin`: opens the sealed state and checks the client's MAC |
| `src/ffi.rs` | The exported functions, one per operation |
| `src/types.rs` | Result objects and the registry of their handles |
| `src/csharp.rs` | Strings across the boundary |
| `src/client.rs`, `src/server.rs` | The protocol steps of each side |
| `src/ksf.rs` | Argon2id |
| `src/seal.rs` | The sealed login state |
| `src/lib.rs` | The cipher suite and shared helpers |

Every export runs inside a panic boundary.

## Native boundary

### Loading

The C# wrapper calls the native library with `DllImport("opaque", CallingConvention = CallingConvention.Cdecl)`. The library is loaded by `NativeLibraryResolver`, only from the directories the .NET host resolved for the application (see [native library loading](../guide/platforms.md#how-the-native-library-is-loaded)).

- The resolver is registered from a module initializer, so it is in place before the first P/Invoke of any type without an init call. This is the case analyzer rule CA2255 allows for, and its suppression is scoped to that method.
- Search entries that are not fully qualified are skipped, because they would resolve against the current working directory.
- As defense in depth (CA5392), the assembly sets `DefaultDllImportSearchPaths(AssemblyDirectory)`: if the resolver ever did not run, the runtime's own probing stays limited to the assembly directory.
- The csproj gives every RID's binary the same canonical name in the build output and in `runtimes/<rid>/native`, so the resolver looks for one name.

### Ownership

Native strings and result objects come back through `SafeHandle`-based wrappers and are released by the matching Rust functions. A NULL result handle is the native failure value and is never passed to a getter.

- **Result handles** are never-reused tokens that own their result, not memory addresses. Once a result is freed, its handle stays dead even after the allocator reuses the memory: a repeated or stale release, or a token presented as the wrong result type, finds nothing. Tokens come from a `usize` counter, which would need 2^64 results (2^32 on a 32-bit host) to wrap.
- **String handles** are tracked in a registry of live strings, so a repeated release is ignored instead of freeing memory twice. Strings are wiped before they are freed, because they may carry session or export keys.
- **Locks.** Each registry lock is held while a handle is read or released, so a concurrent release cannot free it mid-read. Getters copy the field under the lock and build the C string after releasing it, so the lock is held only for the copy. The locks recover from poisoning: a panic while one is held cannot leave the registry in a state that matters, whereas treating poison as fatal would make every later call fail for the rest of the process.
- **.NET side.** `StringHandle` decodes straight from native memory, so there is no intermediate managed buffer. An empty native string is the failure value and becomes `null`. The returned .NET string is immutable and cannot be wiped.

### Inputs

- Input strings must be valid UTF-8, NUL-terminated values no larger than 64 KiB. The native side scans with `strnlen` bounded at 64 KiB + 1, so an unterminated value cannot cause an unbounded read; the caller must still pass a readable pointer, which portable Rust cannot verify.
- Protocol messages are base64url without padding, decoded canonically (no padding, no spare bits), so each value has exactly one string form.
- Registration requests must be canonical: opaque-ke 3.0 accepts trailing bytes only for `RegistrationRequest` (voprf `take_ext`), so the bridge rejects them there. Every other message it parses is exact-size.
- Passwords and identifiers have a 1 KiB (UTF-8 bytes) limit, and the C# wrapper rejects embedded NUL and unpaired surrogates.
- Passwords and `serverSetup` are passed as UTF-8 buffers allocated on the pinned object heap and zeroed after the call (`FunctionHelper.TryExecuteWithSecret`). The garbage collector never moves them, so it cannot leave a copy behind.
- `KSFConfig` crosses as numbers: the profile as `i32` and the costs as `u32`.
- `null`, invalid UTF-8, oversized values and null result handles fail the operation instead of being interpreted as empty strings.

Any change to an exported function, string encoding, ownership rule, or result layout must update both sides and include tests.

### Packaging

The package stores platform-specific binaries under `runtimes/<rid>/native/`. The .NET project maps the repository file names (see [native assets](building.md#native-assets)) to the name P/Invoke probes for on each OS. The managed assembly targets `net8.0` and `net10.0`; .NET 11 applications use the `net10.0` one.

## State and secrets

Protocol state is carried between individual client and server calls. Server login state is sealed (authenticated encryption keyed from `serverSetup`, bound to the user identifier; see `src/seal.rs` and [sealed login state](../security/secure-use.md#sealed-login-state)), which keeps the server stateless. The Rust core seals the state and `Protocol/SealedLogin.cs` opens it, so the unsealed state never crosses the native boundary. A change of the format must update both. The Rust export `finish_server_login_sealed` is no longer called by the package; the tests compare the C# code with it.

The library does not provide a database, session store, transport, account service, or secret manager. The application owns:

- protecting `serverSetup`;
- associating `RegistrationRecord` with the correct account;
- authenticating the transport and authorizing the resulting session;
- limiting login attempts and monitoring abuse;
- securely handling `ExportKey` and session keys;
- providing atomic first-use storage for `tryConsume` when it runs more than one instance.

### Replay cache

`LoginStateReplayCache` follows the wall clock, the same one the native library uses to expire states. If the clock steps back, ids are kept longer instead of being dropped while their state is still valid. Expired ids are swept at most once a minute, so each call stays cheap.

## Error boundary

Managed validation rejects empty required inputs, oversized or malformed strings, and unsafe custom KSF values before invoking native code. A password or identifier with more chars than the byte limit is rejected without encoding it, since every char takes at least one UTF-8 byte.

Native protocol failures become a failed operation (`false` and a null result). The Rust error type is deliberately payload-free: a cause attached to it could reach callers and tell an attacker which protocol step rejected their input, so every failure is the same value and becomes an empty result. A failed login finish (wrong password, identifiers, tampered response) is an expected outcome and is reported the same way.

The unknown-user path is kept the same shape as the real one. A stored record that does not decode (corrupt, legacy, placeholder, trailing bytes) takes the same dummy path as an absent record, and the absent-record check compares the exact length instead of re-serializing the key, so it adds no work that only real records do (see [account existence and timing](../security/secure-use.md#account-existence-and-timing)). `FunctionHelper.TryExecute` rethrows process-level faults (out of memory, stack overflow, marshalling, SEH) instead of reporting them as a failed login. Server login additionally exposes an infrastructure exception through an output parameter, so applications can keep internal diagnostics separate from externally safe authentication responses.

When modifying this boundary, test invalid inputs, incorrect passwords, identifier mismatches, KSF mismatches, native failures, and native resource cleanup.

## Dependency constraints

- **BouncyCastle** provides XChaCha20-Poly1305, which .NET does not have. HKDF, HMAC and SHA-512 come from .NET.
- **`generic-array` 0.14.** Version 0.14.9 and later deprecate the whole 0.14 API in favour of 1.x, but opaque-ke 3.0's `Ksf` trait is defined over 0.14 types. The `#[allow(deprecated)]` is therefore scoped to the `Ksf` implementation, not the crate, so deprecations elsewhere still fail the build. It goes away with the opaque-ke upgrade (5.x uses `generic-array` 1 and `hybrid-array`).
- **`KSFConfigType` values** (`0`, `1`, `2`) are part of the ABI: do not reorder or renumber them.

## ABI evolution

The current ABI is kept for compatibility with released native assets. Its `char*` inputs require a readable NUL-terminated buffer, a limitation of the original contract. Result handles are already opaque tokens. A future versioned ABI should also use `(pointer, length)` input pairs, explicit status codes, and a status-to-public-error mapping in .NET. New functionality belongs on that versioned surface rather than changing existing symbols in place.
