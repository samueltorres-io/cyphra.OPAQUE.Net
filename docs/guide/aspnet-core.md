# ASP.NET Core

How to expose the flow over HTTP. The complete server and client, ready to paste, are in the [guide for AI agents](../../llm.md#step-4-write-the-server). This page explains the design and covers what you add for production.

## The parts

```mermaid
flowchart LR
    C["Client<br/>OpaqueClient"] -- "HTTPS" --> E
    subgraph App["ASP.NET Core"]
        E["/opaque endpoints"] --> O["OpaqueServer"]
        E --> L["Pending logins<br/>2 minutes"]
        O --> T["Replay check<br/>5 minutes"]
    end
    E --> DB[("Accounts<br/>registration records")]
    K["Secret store<br/>serverSetup"] --> App
```

| Endpoint | Receives | Calls | Returns |
| --- | --- | --- | --- |
| `POST /opaque/register/start` | User, `RegistrationRequest` | `CreateRegistrationResponse` | The response |
| `POST /opaque/register/finish` | User, `RegistrationRecord` | Your database | Nothing |
| `POST /opaque/login/start` | User, `StartLoginRequest` | `StartSealedLogin` | A login id, `LoginResponse` |
| `POST /opaque/login/finish` | Login id, `FinishLoginRequest` | `FinishSealedLogin` | Your own session |

The **login id** is a random value that points to the pending login on the server. The finish request carries it instead of the user name, so nobody can finish or overwrite the login of another person.

## Issue your session

When `FinishSealedLogin` succeeds, the user is authenticated. Issue the session your application already uses, such as a cookie or a token. Use the session key only to derive keys, and never return it.

## Limit the attempts

Every login attempt tests one password, so limit them per source and per account. ASP.NET Core has what you need:

```csharp
using System.Threading.RateLimiting;

builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.AddPolicy("opaque", context => RateLimitPartition.GetFixedWindowLimiter(
        context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 20, Window = TimeSpan.FromMinutes(1) }));
});
```

```csharp
app.UseRateLimiter();

var opaque = app.MapGroup("/opaque").RequireRateLimiting("opaque");
```

The account is in the request body, so check it inside the `login/start` handler:

```csharp
var perAccount = PartitionedRateLimiter.Create<string, string>(user =>
    RateLimitPartition.GetFixedWindowLimiter(user,
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 5, Window = TimeSpan.FromMinutes(1) }));
```

```csharp
if (!perAccount.AttemptAcquire(user).IsAcquired)
    return Results.StatusCode(StatusCodes.Status429TooManyRequests);
```

Apply the limit to unknown users too. If only real accounts were limited, the 429 would reveal them.

> [!NOTE]
> Behind a reverse proxy, configure forwarded headers. Otherwise every client has the address of the proxy. These limiters count per process, so with several instances use a shared limiter.

## More than one server

Two things live in memory in the single-server version: the pending logins and the replay check. Move both to shared storage.

```mermaid
flowchart LR
    C["Client"] --> B["Load balancer"]
    B --> A1["Server 1"]
    B --> A2["Server 2"]
    A1 --> R[("Redis<br/>pending logins, used states")]
    A2 --> R
    K["Secret store<br/>same serverSetup"] --> A1
    K --> A2
```

With StackExchange.Redis, pass your own function as `tryConsume`:

```csharp
using StackExchange.Redis;

bool TryConsume(string id) =>
    db.StringSet("opaque:used:" + id, "1", TimeSpan.FromMinutes(5), When.NotExists);
```

- **Keep used states for 5 minutes, not 2.** A state is accepted with up to 30 seconds of clock difference between servers, so it can outlive a shorter record.
- **Keep pending logins for 2 minutes**, under the login id.
- **Use the same `serverSetup` everywhere**, and keep the clocks synchronized with NTP.

## Keep the client responsive

`FinishRegistration` and `FinishLogin` run Argon2id with 64 MiB of memory. In a user interface, call them from a background thread:

```csharp
var finish = await Task.Run(() =>
    client.FinishLogin(state, response, password, out var result) ? result : null);
```

## Before you go live

- [ ] `serverSetup` comes from a secret store, and startup fails if it is not valid.
- [ ] All traffic uses TLS.
- [ ] Attempts are limited per source and per account.
- [ ] Every failure gives the same answer ([errors](errors.md#failure-handling)).
- [ ] A registration never overwrites an existing record.
- [ ] The user proves they own the login name before the account becomes active.
- [ ] No log contains request bodies, records, states or keys.

The reasons are in [secure use and known limits](../security/secure-use.md).
