# Cyphra OPAQUE.Net: guide for AI agents

Instructions for a coding agent that has to add password login to a .NET application with the NuGet package `Cyphra.OPAQUE.Net`. Follow the steps in order. The code compiles as written against version 2.x.

## What you are building

OPAQUE is a password login in which the password never leaves the client. The server stores a *registration record* instead of a password hash, and each login gives both sides the same session key.

- `OpaqueClient` takes the password. It runs on the user's device.
- `OpaqueServer` takes `serverSetup` and the record. It runs on the server.
- Every protocol message is a string. Your application moves the strings between the two sides.

## Step 0: check that the library fits

Stop and tell the user if any of these is true:

| Situation | Why it does not work |
| --- | --- |
| The password is typed in a browser (JavaScript, Blazor WebAssembly) | There is no WebAssembly build. |
| The client is an Android or iOS app | There is no native library for them. |
| The server or the client runs on Alpine or another musl system | Linux support is glibc only. Use a Debian-based image. |
| The password would be posted to the server, which would run `OpaqueClient` (MVC forms, Razor Pages, Blazor Server) | The server would see the password, which is the one thing OPAQUE prevents. |
| The other side uses a different OPAQUE library | Interoperability is not guaranteed: this is draft-irtf-cfrg-opaque-16, not RFC 9807. |

It fits .NET 8, .NET 10 or .NET 11 clients (desktop, command line, service) on Windows, Linux or macOS, x64 or arm64.

## Rules

1. Never send the password to the server and never log it.
2. Never log, return in an error, or serialize as a whole object: `serverSetup`, `RegistrationRecord`, any `...State`, `SessionKey`, `ExportKey`.
3. Never send `SealedLoginState` to the client. Send only `LoginResponse`.
4. Never generate `serverSetup` at application startup. Generate it once and load it from a secret store.
5. Check the return value of every call. `false` means failure and a null result.
6. Give remote users one generic failure for everything: wrong password, unknown user, expired state, invalid input.
7. For an unknown user, pass `null` as the record and continue the flow. Do not return early.
8. Use the same user identifier, `clientIdentifier`, `serverIdentifier` and `KSFConfig` at registration and at login.
9. Create one `LoginStateReplayCache` per process, or use shared storage when there is more than one server instance. Never create one per request.
10. Let `DllNotFoundException`, `BadImageFormatException` and `EntryPointNotFoundException` surface. They are deployment faults, not failed logins.

## Step 1: install

In both the server and the client project:

```sh
dotnet add package Cyphra.OPAQUE.Net
```

## Step 2: create the server setup, once

Run this one time, outside the application, and put the output in the secret store of the deployment. Every server instance must use the same value. A new value invalidates every registration record.

```csharp
using OPAQUE.Net;

if (!new OpaqueServer().CreateSetup(out string? serverSetup))
    throw new InvalidOperationException("Could not create the server setup.");

Console.WriteLine(serverSetup);
```

## Step 3: choose the user identifier

The identifier is bound into the record and into each login. Use the canonical login name (for example, the trimmed, lower-case email).

- It must not change. If the login name changes, the user has to register the password again.
- It must be derivable from what the user typed, even when no account exists. If you use a random or database id for existing accounts and something else for unknown ones, repeated requests get different answers for unknown users, which reveals that the account does not exist.
- The limit is 1024 UTF-8 bytes.

## Step 4: write the server

This is a complete ASP.NET Core `Program.cs`. Replace `InMemoryRecords` with the application's database, and issue the application's own session where indicated.

```csharp
using System.Collections.Concurrent;
using System.Security.Cryptography;
using Microsoft.Extensions.Caching.Memory;
using OPAQUE.Net;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddMemoryCache();
builder.Services.AddSingleton<OpaqueServer>();
builder.Services.AddSingleton<LoginStateReplayCache>();
builder.Services.AddSingleton<IRecords, InMemoryRecords>();
var app = builder.Build();

string serverSetup = app.Configuration["Opaque:ServerSetup"]
    ?? throw new InvalidOperationException("Opaque:ServerSetup is not configured.");
if (!app.Services.GetRequiredService<OpaqueServer>().GetPublicKey(serverSetup, out _))
    throw new InvalidOperationException("Opaque:ServerSetup is not valid.");

var opaque = app.MapGroup("/opaque");

// Invalid remote input throws ArgumentException. It gets the same answer as any other failure.
opaque.AddEndpointFilter(async (context, next) =>
{
    try { return await next(context); }
    catch (ArgumentException) { return Results.Unauthorized(); }
});

opaque.MapPost("/register/start", (RegisterStart body, OpaqueServer server) =>
    server.CreateRegistrationResponse(serverSetup, Canonical(body.User), body.Request, out string? response)
        ? Results.Ok(new RegisterStarted(response!))
        : Results.Unauthorized());

// TryAdd must never overwrite: replacing a record is a password change, and that needs an
// authenticated session or a verified recovery flow.
opaque.MapPost("/register/finish", (RegisterFinish body, IRecords records) =>
    records.TryAdd(Canonical(body.User), body.Record) ? Results.Ok() : Results.Unauthorized());

opaque.MapPost("/login/start", (LoginStart body, OpaqueServer server, IRecords records, IMemoryCache pending) =>
{
    string user = Canonical(body.User);

    // Find returns null for an unknown user. The flow continues and fails at the finish step.
    if (!server.StartSealedLogin(serverSetup, body.Request, user, records.Find(user), out var started, out _))
        return Results.Unauthorized();

    string loginId = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    pending.Set(loginId, new PendingLogin(user, started!.SealedLoginState), TimeSpan.FromMinutes(2));
    return Results.Ok(new LoginStarted(loginId, started.LoginResponse));
});

opaque.MapPost("/login/finish", (LoginFinish body, OpaqueServer server, LoginStateReplayCache replay, IMemoryCache pending) =>
{
    // The user comes from the pending login, never from this request.
    if (!pending.TryGetValue(body.LoginId, out PendingLogin? login)
        || !server.FinishSealedLogin(serverSetup, login!.User, login.SealedState, body.Request, replay.TryConsume, out string? sessionKey))
        return Results.Unauthorized();

    pending.Remove(body.LoginId);

    // login.User is now authenticated. Issue the application's session here (cookie, token).
    // sessionKey equals the client's SessionKey: use it only to derive keys, never return it.
    return Results.Ok();
});

app.Run();

static string Canonical(string user) => (user ?? "").Trim().ToLowerInvariant();

record RegisterStart(string User, string Request);
record RegisterStarted(string Response);
record RegisterFinish(string User, string Record);
record LoginStart(string User, string Request);
record LoginStarted(string LoginId, string Response);
record LoginFinish(string LoginId, string Request);
record PendingLogin(string User, string SealedState);

interface IRecords
{
    string? Find(string user);
    bool TryAdd(string user, string record);
}

sealed class InMemoryRecords : IRecords
{
    private readonly ConcurrentDictionary<string, string> _records = new();
    public string? Find(string user) => _records.GetValueOrDefault(user);
    public bool TryAdd(string user, string record) =>
        user.Length > 0 && !string.IsNullOrEmpty(record) && _records.TryAdd(user, record);
}
```

Add what the sample leaves out:

- **Rate limits** on all four endpoints, per account and per source. Each login attempt tests one password, and each start stores a pending login in memory.
- **TLS**, always.
- **Proof of ownership of the login name** (for example, an email confirmation) before the account becomes active. Registration also answers differently for a name that is already taken, so it can reveal accounts unless it is part of that confirmation.

### More than one server instance

Replace the two in-memory pieces with shared storage such as Redis:

- Pending logins: store `PendingLogin` under `loginId` for 2 minutes.
- Replay check: pass your own function as `tryConsume`. It must atomically record the id and return `true` only the first time. With StackExchange.Redis: `id => db.StringSet("opaque:" + id, "1", TimeSpan.FromMinutes(5), When.NotExists)`. Keep the ids for 5 minutes, not 2, because clocks differ between instances.

Keep the clocks synchronized (NTP): states expire after 2 minutes.

## Step 5: write the client

```csharp
using System.Net.Http.Json;
using OPAQUE.Net;

public sealed class OpaqueLoginClient(HttpClient http)
{
    private readonly OpaqueClient _opaque = new();

    public async Task<bool> RegisterAsync(string user, string password)
    {
        if (!_opaque.StartRegistration(password, out var start))
            return false;

        using var started = await http.PostAsJsonAsync("/opaque/register/start", new { user, request = start!.RegistrationRequest });
        if (!started.IsSuccessStatusCode || await started.Content.ReadFromJsonAsync<RegisterStarted>() is not { } answer)
            return false;

        if (!_opaque.FinishRegistration(password, answer.Response, start.ClientRegistrationState, out var finish))
            return false;

        using var finished = await http.PostAsJsonAsync("/opaque/register/finish", new { user, record = finish!.RegistrationRecord });
        return finished.IsSuccessStatusCode;
    }

    /// <summary>Returns the session key, or null if the login failed.</summary>
    public async Task<string?> LoginAsync(string user, string password)
    {
        if (!_opaque.StartLogin(password, out var start))
            return null;

        using var started = await http.PostAsJsonAsync("/opaque/login/start", new { user, request = start!.StartLoginRequest });
        if (!started.IsSuccessStatusCode || await started.Content.ReadFromJsonAsync<LoginStarted>() is not { } answer)
            return null;

        // False here means a wrong password or an unknown user. Do not tell them apart.
        if (!_opaque.FinishLogin(start.ClientLoginState, answer.Response, password, out var finish))
            return null;

        using var finished = await http.PostAsJsonAsync("/opaque/login/finish", new { loginId = answer.LoginId, request = finish!.FinishLoginRequest });
        return finished.IsSuccessStatusCode ? finish.SessionKey : null;
    }

    private sealed record RegisterStarted(string Response);
    private sealed record LoginStarted(string LoginId, string Response);
}
```

- `FinishRegistration` and `FinishLogin` run Argon2id on the client with 64 MiB of memory. In a user interface, call them from a background thread (`Task.Run`).
- An empty password, or one longer than 1024 UTF-8 bytes, throws an `ArgumentException`. Validate the field before calling.
- Do not change `KSFConfig` unless the user asks. Existing records work only with the configuration they were registered with.
- `ExportKey` is the same at every login and the server never learns it. Use it to encrypt data that only the user can read. A password change replaces it.

## Step 6: test

Write at least these tests:

| Case | Expected |
| --- | --- |
| Register, then log in with the right password | Success, and the session keys on both sides are equal |
| Wrong password | `FinishLogin` returns `false` |
| Unknown user | The start step answers normally, and the login then fails |
| Same `SealedLoginState` and `FinishLoginRequest` sent twice | The second one fails |
| Finish with another user's identifier | Fails |
| Registering a name that already has a record | The existing record is unchanged |

## API summary

Namespaces: `OPAQUE.Net` (classes), `OPAQUE.Net.Types.Results` (results), `OPAQUE.Net.Types.Parameters` (`KSFConfig`). Every method returns `bool` and writes its result to `out` parameters.

| Call | Side | Output |
| --- | --- | --- |
| `OpaqueServer.CreateSetup(out serverSetup)` | Server, once | `string` |
| `OpaqueServer.GetPublicKey(serverSetup, out publicKey)` | Server | `string` |
| `OpaqueClient.StartRegistration(password, out result)` | Client | `ClientRegistrationState` (keep), `RegistrationRequest` (send) |
| `OpaqueServer.CreateRegistrationResponse(serverSetup, userIdentifier, registrationRequest, out response)` | Server | `string` (send) |
| `OpaqueClient.FinishRegistration(password, registrationResponse, clientRegistrationState, out result)` | Client | `RegistrationRecord` (send), `ExportKey`, `ServerStaticPublicKey` |
| `OpaqueClient.StartLogin(password, out result)` | Client | `ClientLoginState` (keep), `StartLoginRequest` (send) |
| `OpaqueServer.StartSealedLogin(serverSetup, startLoginRequest, userIdentifier, registrationRecord, out result, out exception)` | Server | `SealedLoginState` (keep), `LoginResponse` (send) |
| `OpaqueClient.FinishLogin(clientLoginState, serverLoginResponse, password, out result)` | Client | `FinishLoginRequest` (send), `SessionKey`, `ExportKey`, `ServerStaticPublicKey` |
| `OpaqueServer.FinishSealedLogin(serverSetup, userIdentifier, sealedLoginState, finishLoginRequest, tryConsume, out serverSessionKey)` | Server | `string` |

Mistakes to avoid:

- `StartLogin` and `FinishLogin` on `OpaqueServer` were removed in 2.0. Use the `Sealed` methods.
- `FinishSealedLogin` overloads without `userIdentifier` do not compile.
- The argument order differs: `FinishRegistration` takes the password first, `FinishLogin` takes it third.

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| `DllNotFoundException` or `BadImageFormatException` | Unsupported platform (see step 0), or the native file was not deployed with the application |
| Build warning `OPAQUE001` | The project targets a runtime identifier with no native library |
| Every login fails at `FinishLogin` | Different user identifier, `KSFConfig` or identifiers than at registration, or a different `serverSetup` |
| `FinishSealedLogin` returns `false` after a good `FinishLogin` | State older than 2 minutes, already used, another user or setup, or clocks out of sync |

## More detail

- [How OPAQUE works](docs/guide/concepts.md)
- [Registration and login](docs/guide/usage.md)
- [ASP.NET Core: rate limits and several servers](docs/guide/aspnet-core.md)
- [Errors and troubleshooting](docs/guide/errors.md)
- [API reference](docs/reference/api.md)
- [Secure use and known limits](docs/security/secure-use.md)
- [Supported platforms](docs/guide/platforms.md)
