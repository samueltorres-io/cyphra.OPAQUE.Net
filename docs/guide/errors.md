# Errors and troubleshooting

## Failure handling

A call can end in three ways:

```mermaid
flowchart TD
    A["Call a method"] --> B{"Result"}
    B -- "true" --> C["Use the output"]
    B -- "false" --> D["Failed attempt:<br/>one generic answer"]
    B -- "ArgumentException" --> D
    B -- "Native library exception" --> E["Deployment fault:<br/>let it surface and log it"]
```

| Outcome | Cause | What to do |
| --- | --- | --- |
| Returns `false` | Wrong password, unknown user, altered or expired message, different identifiers or Argon2id settings, or not enough memory for Argon2id | Give the generic answer |
| Throws `ArgumentException` | Input that is empty, too long, or has a NUL or an unpaired surrogate | If it came from a remote user, give the same generic answer |
| `StartSealedLogin` returns `false` and sets its `Exception` output | Fault in the call to the native library | Log it on the server, give the generic answer |
| Throws `DllNotFoundException`, `BadImageFormatException`, `EntryPointNotFoundException` or `FileNotFoundException` | The native library or `BouncyCastle.Cryptography.dll` is missing, or is for another platform | Do not turn it into a failed login. Fix the deployment |
| `KSFConfig` throws | Argon2id values out of range, or a missing opt-in | Fix the configuration |

`StringParamIsEmptyException` and `ArgumentOutOfRangeException` are both `ArgumentException`s, so one `catch` covers every argument check:

```csharp
bool ok;
string? sessionKey = null;
try
{
    ok = server.FinishSealedLogin(serverSetup, user, state, request, tryConsume, out sessionKey);
}
catch (ArgumentException)
{
    ok = false; // invalid input from the client is a failed attempt
}
```

> [!IMPORTANT]
> Give remote users one answer for every failure. Saying which step failed, or that the user does not exist, helps an attacker.

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| `DllNotFoundException` or `BadImageFormatException` on the first call | The platform is [not supported](platforms.md#unsupported-platforms), or the native file was not deployed with the application |
| Build warning `OPAQUE001` | The project targets a platform with no native library |
| Every login fails at `FinishLogin` | `serverSetup`, the user identifier, the extra identifiers or the Argon2id settings are not the ones used at registration |
| `FinishSealedLogin` returns `false` after a good `FinishLogin` | The state is older than two minutes, was already used, or belongs to another user. Or the server clocks are not synchronized |
| `FinishLogin` fails only on some devices, with `RfcDraftRecommended` or a large `Custom` profile | The device could not allocate the Argon2id memory. Use a [smaller profile](argon2id.md#change-it-later) |
| Every login fails after a deployment | A new `serverSetup` was generated. Restore the old one |
| Login fails only for passwords with accents | The two devices encode the same text differently. Normalize the password to NFC before both registration and login |
| The interface freezes for a moment | Argon2id is running on the UI thread. [Move it to the background](aspnet-core.md#keep-the-client-responsive) |

## Input limits

| Input | Limit |
| --- | --- |
| Password and identifiers | 1024 UTF-8 bytes |
| Protocol messages | 64 KiB |
| All of them | No NUL character and no unpaired surrogate |
