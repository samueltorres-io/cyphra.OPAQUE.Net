# Registration and login

The complete flow with every return value checked. The messages and values are explained in [how OPAQUE works](concepts.md), and every method is in the [API reference](../reference/api.md).

| Step | Client | Server | Sent |
| --- | --- | --- | --- |
| Registration, start | `StartRegistration` | `CreateRegistrationResponse` | `RegistrationRequest`, then the response |
| Registration, finish | `FinishRegistration` | Stores the record | `RegistrationRecord` |
| Login, start | `StartLogin` | `StartSealedLogin` | `StartLoginRequest`, then `LoginResponse` |
| Login, finish | `FinishLogin` | `FinishSealedLogin` | `FinishLoginRequest` |

Every message is a string, so any transport works. Keep the state values of one attempt together and never mix them with another attempt.

> [!WARNING]
> `OpaqueClient` must run where the user types the password. Posting the password to the server and running `OpaqueClient` there defeats the protocol.

## Server setup

Create the server setup once per deployment, and store it in a secrets manager:

```csharp
var server = new OpaqueServer();

if (!server.CreateSetup(out string? serverSetup) || serverSetup is null)
    throw new InvalidOperationException("Unable to create server setup.");
```

> [!CAUTION]
> `serverSetup` is a long-term secret. Never generate it at application startup: a new one makes every registration record unusable.

When the application starts, load it and check that it is valid:

```csharp
if (!server.GetPublicKey(serverSetup, out string? serverPublicKey))
    throw new InvalidOperationException("The server setup is not valid.");
```

The client receives the same public key as `ServerStaticPublicKey`. Pin it there if your threat model requires it.

## Registration

### Choose the user identifier

The identifier is part of the credential. Pick it before you write any code, because changing it later requires a new registration.

- **Use the canonical login name**, for example the trimmed, lower-case email.
- **It must be derivable from what the user typed, even when no account exists.** The same identifier and request always produce the same value in the response. If you made one up at random for unknown users, the answer would change between attempts and reveal that the account does not exist.
- **The limit is 1024 UTF-8 bytes.**

### Register the user

```csharp
var client = new OpaqueClient();
const string password = "user password";
const string userIdentifier = "user-123";

if (!client.StartRegistration(password,
    out StartClientRegistrationResult? start) || start is null)
    throw new InvalidOperationException("Client registration could not start.");

if (!server.CreateRegistrationResponse(
    serverSetup, userIdentifier, start.RegistrationRequest,
    out string? response) || response is null)
    throw new InvalidOperationException("Server registration could not start.");

if (!client.FinishRegistration(
    password, response, start.ClientRegistrationState,
    out FinishClientRegistrationResult? finish) || finish is null)
    throw new InvalidOperationException("Client registration could not finish.");

// Store with the account, never in logs:
string registrationRecord = finish.RegistrationRecord;
string exportKey = finish.ExportKey;
string serverStaticPublicKey = finish.ServerStaticPublicKey;
```

The client sends only `registrationRecord` to the server. The export key stays on the client.

> [!CAUTION]
> Never let an anonymous request overwrite an existing record. Replacing a record is a password change, and it needs an authenticated session or a verified recovery flow.

## Login

Login produces the same session key on both sides. `replayCache` is one [`LoginStateReplayCache`](../reference/api.md#loginstatereplaycache) for the whole process.

```csharp
if (!client.StartLogin(password,
    out StartClientLoginResult? clientStart) || clientStart is null)
    throw new InvalidOperationException("Client login could not start.");

if (!server.StartSealedLogin(
    serverSetup,
    clientStart.StartLoginRequest,
    userIdentifier,
    registrationRecord,
    out StartSealedServerLoginResult? serverStart,
    out Exception? infrastructureError) || serverStart is null)
{
    throw new AuthenticationException("Login could not start.", infrastructureError);
}

if (!client.FinishLogin(
    clientStart.ClientLoginState,
    serverStart.LoginResponse,
    password,
    out FinishClientLoginResult? clientFinish) || clientFinish is null)
    throw new AuthenticationException("Invalid credentials.");

if (!server.FinishSealedLogin(
    serverSetup,
    userIdentifier,
    serverStart.SealedLoginState,
    clientFinish.FinishLoginRequest,
    replayCache.TryConsume,
    out string? serverSessionKey) || serverSessionKey is null)
    throw new AuthenticationException("Login could not be completed.");

// clientFinish.SessionKey and serverSessionKey must be equal.
```

### Rules for the server

- **Send only `LoginResponse` to the client.** Keep `SealedLoginState` on the server, in a cache or database, for two minutes.
- **Take the user from the stored login, not from the finish request.** The state finishes only for the `userIdentifier` it was started with.
- **Continue the flow for unknown users.** Pass `null` as `registrationRecord`. The server answers with a dummy response and the login fails at the end, so the answer does not reveal whether the account exists.
- **Never create a replay cache per request.** With several server instances, use [shared storage](aspnet-core.md#more-than-one-server) instead.

## Bind extra context

The overloads that take `clientIdentifier` and `serverIdentifier` bind the exchange to more context, such as a tenant or a host name. Use stable values and pass exactly the same ones at registration and at login. A mismatch fails the login.

## Next steps

- [ASP.NET Core](aspnet-core.md): this flow over HTTP.
- [Argon2id settings](argon2id.md): how much work each password guess costs.
- [Errors and troubleshooting](errors.md): what to do when a step fails.
