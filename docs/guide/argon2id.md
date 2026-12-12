# Argon2id settings

Argon2id makes every password guess expensive. It runs on the client, when registration and login finish. The server never runs it.

## Profiles

| Profile | Iterations | Memory | Parallelism | Use it when |
| --- | --- | --- | --- | --- |
| `MemoryConstrained` (default) | 3 | 64 MiB | 4 | You have no reason to change it |
| `Custom` | 1 to 10 | 64 to 256 MiB | 1 to 16 | You measured it on your users' devices |
| `RfcDraftRecommended` | 1 | 2 GiB | 4 | Every client has 2 GiB to spare per login |

## Choose a profile

Pass the configuration to the overloads of `FinishRegistration` and `FinishLogin` that take it. `null` means the default.

```csharp
using OPAQUE.Net.Types.Parameters;

// Memory is in KiB: this is 128 MiB.
var custom = KSFConfig.Create(KSFConfigType.Custom, iterations: 3, memory: 131072, parallelism: 4);

// Needs an explicit opt-in, because it allocates about 2 GiB.
var recommended = KSFConfig.CreateRfcDraftRecommended(allowHighMemoryProfile: true);
```

```csharp
client.FinishRegistration(password, response, state, clientIdentifier: null, serverIdentifier: null, custom, out var finish);
```

Values out of range throw before any native call.

## Change it later

> [!CAUTION]
> The settings are part of the credential. A record works only with the settings it was registered with, so changing them makes every existing login fail.

The library does not store the settings in the record. To change them:

1. Store the settings, or a version number for them, with each account.
2. Tell the client which version to use at login. Accept only versions you define, and give unknown users a constant answer, so it does not reveal which accounts exist.
3. After a successful login, register the password again with the new settings and replace the record.

Never take the settings from untrusted input: they decide how much memory and time the client spends.

> [!NOTE]
> Since 1.6.0 `RfcDraftRecommended` uses exactly 2^21 KiB, as in the draft. Before, it used 2^21 − 1, and records registered with that value must be registered again.
