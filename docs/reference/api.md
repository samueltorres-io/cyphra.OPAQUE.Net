# API reference

| Namespace | Contents |
| --- | --- |
| `OPAQUE.Net` | [`OpaqueClient`](#opaqueclient), [`OpaqueServer`](#opaqueserver), [`LoginStateReplayCache`](#loginstatereplaycache) |
| `OPAQUE.Net.Types.Results` | [Result objects](#result-objects) |
| `OPAQUE.Net.Types.Parameters` | [`KSFConfig`, `KSFConfigType`](#ksfconfig) |
| `OPAQUE.Net.Types.Exceptions` | [`StringParamIsEmptyException`](#exceptions-and-limits) |

Every method returns `true` on success. On failure it returns `false` and its output is `null`. Invalid arguments throw an `ArgumentException`, including messages received from the other side. See [errors](../guide/errors.md).

## `OpaqueClient`

Runs on the user's device. It has no state, so one instance can be reused.

### `StartRegistration`

```csharp
bool StartRegistration(string password, out StartClientRegistrationResult? result)
```

Starts a registration. Send `RegistrationRequest` to the server and keep `ClientRegistrationState`.

### `FinishRegistration`

```csharp
bool FinishRegistration(string password, string registrationResponse, string clientRegistrationState,
    out FinishClientRegistrationResult? result)

bool FinishRegistration(string password, string registrationResponse, string clientRegistrationState,
    string? clientIdentifier, string? serverIdentifier, KSFConfig? config,
    out FinishClientRegistrationResult? result)
```

| Parameter | Description |
| --- | --- |
| `registrationResponse` | The answer of `CreateRegistrationResponse` |
| `clientRegistrationState` | From `StartRegistration` |
| `clientIdentifier`, `serverIdentifier` | Optional [extra context](../guide/usage.md#bind-extra-context). The login must use the same values |
| `config` | Optional [Argon2id settings](../guide/argon2id.md). `null` is the default profile. The login must use the same ones |

Runs Argon2id and creates the `RegistrationRecord` to send to the server.

### `StartLogin`

```csharp
bool StartLogin(string password, out StartClientLoginResult? result)
```

Starts a login. Send `StartLoginRequest` to the server and keep `ClientLoginState`.

### `FinishLogin`

```csharp
bool FinishLogin(string clientLoginState, string serverLoginResponse, string password,
    out FinishClientLoginResult? result)

bool FinishLogin(string clientLoginState, string serverLoginResponse, string password,
    string? clientIdentifier, string? serverIdentifier, KSFConfig? config,
    out FinishClientLoginResult? result)
```

Runs Argon2id, checks the server and derives the session key. Returns `false` for a wrong password and for an unknown user.

> [!NOTE]
> The order of the parameters differs: `FinishRegistration` takes the password first, `FinishLogin` takes it third.

## `OpaqueServer`

Runs on your server. It has no state, so one instance can be reused.

### `CreateSetup`

```csharp
bool CreateSetup(out string? serverSetup)
```

Creates the long-term secret of the server. Call it [once per deployment](../guide/usage.md#server-setup).

### `GetPublicKey`

```csharp
bool GetPublicKey(string serverSetup, out string? publicKey)
```

Derives the public key of the server. Call it at startup to check a stored `serverSetup`.

### `CreateRegistrationResponse`

```csharp
bool CreateRegistrationResponse(string serverSetup, string userIdentifier, string registrationRequest,
    out string? registrationResponse)
```

Answers a registration request. Send the result to the client.

### `StartSealedLogin`

```csharp
bool StartSealedLogin(string serverSetup, string startLoginRequest, string userIdentifier,
    string? registrationRecord, out StartSealedServerLoginResult? result, out Exception? e)

bool StartSealedLogin(string serverSetup, string startLoginRequest, string userIdentifier,
    string? registrationRecord, string? clientIdentity, string? serverIdentity,
    out StartSealedServerLoginResult? result, out Exception? e)
```

| Parameter | Description |
| --- | --- |
| `registrationRecord` | The record of the user, or `null` if the user does not exist. An absent record, or one that cannot be decoded, still gets an ordinary answer, and the login fails at the finish step |
| `clientIdentity`, `serverIdentity` | The values the client passes as `clientIdentifier` and `serverIdentifier` |
| `e` | Set only when the call to the native library throws. An invalid setup, a clock before 1970 or a sealing error return `false` with `e` null |

Send only `LoginResponse` to the client. Keep `SealedLoginState` for the finish step.

### `FinishSealedLogin`

```csharp
bool FinishSealedLogin(string serverSetup, string userIdentifier, string sealedLoginState,
    string finishLoginRequest, Func<string, bool> tryConsume, out string? serverSessionKey)
```

| Parameter | Description |
| --- | --- |
| `userIdentifier` | The one passed to `StartSealedLogin`. Success authenticates exactly this user |
| `sealedLoginState` | Fails if it was altered, is older than two minutes, or was made with another setup or for another user |
| `tryConsume` | Receives the id of the state. It must record it atomically and return `true` only the first time |

Completes the login, once.

- **One server:** pass [`LoginStateReplayCache.TryConsume`](#loginstatereplaycache).
- **Several servers:** use [shared storage](../guide/aspnet-core.md#more-than-one-server) that keeps each id for 5 minutes.
- The id is the SHA-256 of the sealed state, in hexadecimal. Each state has exactly one string form, so encoding it again does not give a new id.
- `tryConsume` runs only after the message verifies, so a bad message does not use up the state.
- If `tryConsume` returns `false` or throws, there is no session key. An exception reaches the caller.

The overloads without `userIdentifier` were removed in 2.0: calling them is a compile error.

## `LoginStateReplayCache`

```csharp
bool TryConsume(string id)
```

Returns `true` the first time it sees an id and `false` afterwards, for 5 minutes. It is thread-safe and keeps the ids in memory, so it fits a single server and forgets them on restart.

Create one per process, in a static field or as a singleton, and never one per request.

## Result objects

| Type | Returned by | Values |
| --- | --- | --- |
| `StartClientRegistrationResult` | `StartRegistration` | `RegistrationRequest` (send), `ClientRegistrationState` (keep) |
| `FinishClientRegistrationResult` | `FinishRegistration` | `RegistrationRecord` (send), `ExportKey`, `ServerStaticPublicKey` |
| `StartClientLoginResult` | `StartLogin` | `StartLoginRequest` (send), `ClientLoginState` (keep) |
| `StartSealedServerLoginResult` | `StartSealedLogin` | `LoginResponse` (send), `SealedLoginState` (keep) |
| `FinishClientLoginResult` | `FinishLogin` | `FinishLoginRequest` (send), `SessionKey`, `ExportKey`, `ServerStaticPublicKey` |

`ToString()` prints only the type name, but the properties are plain strings. Do not serialize a result object or log its values, and do not keep it longer than the step that needs it.

## `KSFConfig`

The Argon2id settings. How to choose them is in [Argon2id settings](../guide/argon2id.md).

```csharp
static KSFConfig Create(KSFConfigType type, int? iterations = null, int? memory = null, int? parallelism = null)
static KSFConfig CreateRfcDraftRecommended(bool allowHighMemoryProfile)
```

| Member | Description |
| --- | --- |
| `Create` | For `MemoryConstrained` or `Custom`. `Custom` needs all three values. Throws for `RfcDraftRecommended` |
| `CreateRfcDraftRecommended` | Throws unless the argument is `true` |
| `Type` | The `KSFConfigType` |
| `Iterations`, `Memory`, `Parallelism` | Set only for `Custom`. Memory is in KiB |

| Limit for `Custom` | Minimum | Maximum |
| --- | --- | --- |
| Iterations | `MinimumIterations` = 1 | `MaximumIterations` = 10 |
| Memory, in KiB | `MinimumMemoryKiB` = 65536 | `MaximumCustomMemoryKiB` = 262144 |
| Parallelism | `MinimumParallelism` = 1 | `MaximumParallelism` = 16 |

`KSFConfigType` is `RfcDraftRecommended` (0), `MemoryConstrained` (1) or `Custom` (2).

## Exceptions and limits

| Exception | Thrown when |
| --- | --- |
| `StringParamIsEmptyException` | A required string is null or empty |
| `ArgumentOutOfRangeException` | A password or identifier is over 1024 UTF-8 bytes, or a message is over 64 KiB |
| `ArgumentException` | A string has a NUL character or an unpaired surrogate |
| `DllNotFoundException`, `BadImageFormatException`, `EntryPointNotFoundException` | The [native library](../guide/platforms.md#how-the-native-library-is-loaded) is missing or wrong |

The first two derive from `ArgumentException`.

Passwords are not normalized. The NFC and NFD forms of the same text are different passwords, so normalize them in your application if users can type accents on different systems.
