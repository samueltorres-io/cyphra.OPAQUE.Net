# Cyphra OPAQUE.Net

**Password login for .NET where the server never sees the password.**

[![NuGet](https://img.shields.io/nuget/v/Cyphra.OPAQUE.Net?logo=nuget&label=NuGet)](https://www.nuget.org/packages/Cyphra.OPAQUE.Net)
[![Downloads](https://img.shields.io/nuget/dt/Cyphra.OPAQUE.Net?label=downloads)](https://www.nuget.org/packages/Cyphra.OPAQUE.Net)
[![.NET 8 | 10 | 11](https://img.shields.io/badge/.NET-8%20%7C%2010%20%7C%2011-512BD4?logo=dotnet)](https://github.com/samueltorres-io/cyphra.OPAQUE.Net/blob/main/docs/guide/platforms.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](https://github.com/samueltorres-io/cyphra.OPAQUE.Net/blob/main/LICENSE)

[Website](https://samueltorres-io.github.io/cyphra.OPAQUE.Net/) · [Documentation](https://github.com/samueltorres-io/cyphra.OPAQUE.Net/blob/main/docs/README.md) · [API reference](https://github.com/samueltorres-io/cyphra.OPAQUE.Net/blob/main/docs/reference/api.md) · [Secure use](https://github.com/samueltorres-io/cyphra.OPAQUE.Net/blob/main/docs/security/secure-use.md) · [Guide for AI agents](https://github.com/samueltorres-io/cyphra.OPAQUE.Net/blob/main/llm.md) · [Português](https://github.com/samueltorres-io/cyphra.OPAQUE.Net/blob/main/README.pt-BR.md)

![How OPAQUE works: the client blinds the password locally, client and server exchange a blinded token, an OPRF response and a key exchange, and both end up with the same session key. The server stores no password.](site/img.jpeg)

Cyphra OPAQUE.Net implements OPAQUE, a password-authenticated key exchange: the client proves it knows the password without sending it, and both sides end up with the same session key. It is a .NET API over a Rust native library built on [opaque-ke](https://github.com/facebook/opaque-ke).

## Why OPAQUE

| | Password hash on the server (bcrypt, Argon2) | OPAQUE |
| --- | --- | --- |
| Server receives the password | At every login | Never, not even at registration |
| Password can leak through server logs or memory | Yes | No |
| Stolen database | Offline guessing can start at once | Offline guessing also needs `serverSetup`, and cannot be precomputed |
| Result of a login | Yes or no | Yes or no, plus a session key shared by both sides |

OPAQUE does not make weak passwords strong, and it does not replace TLS or rate limiting.

## How a login works

```text
  CLIENT  has the password                  SERVER  has serverSetup and the record

  StartLogin(password)
        ------------- StartLoginRequest ------------->  StartSealedLogin
                                                        keeps SealedLoginState
        <-------------- LoginResponse ----------------
  FinishLogin(password)
        ------------- FinishLoginRequest ------------>  FinishSealedLogin

  SessionKey                        ==                  serverSessionKey
```

## Quick start

```sh
dotnet add package Cyphra.OPAQUE.Net
```

This program registers a user and logs in. Both sides run in one process only to keep the example short: in a real application `OpaqueClient` runs on the user's device and `OpaqueServer` on your server.

```csharp
using OPAQUE.Net;

var client = new OpaqueClient();
var server = new OpaqueServer();
var replayCache = new LoginStateReplayCache(); // one per process

const string user = "user-123";
const string password = "correct horse battery staple";

// Once per deployment. A long-term secret: keep it in a secrets manager.
server.CreateSetup(out var serverSetup);

// Registration, once per user
client.StartRegistration(password, out var regStart);
server.CreateRegistrationResponse(serverSetup!, user, regStart!.RegistrationRequest, out var regResponse);
client.FinishRegistration(password, regResponse!, regStart.ClientRegistrationState, out var regFinish);
string record = regFinish!.RegistrationRecord; // the server stores this with the account

// Login, every time
client.StartLogin(password, out var loginStart);
server.StartSealedLogin(serverSetup!, loginStart!.StartLoginRequest, user, record, out var serverStart, out _);

if (!client.FinishLogin(loginStart.ClientLoginState, serverStart!.LoginResponse, password, out var loginFinish))
    throw new Exception("Invalid credentials.");

if (!server.FinishSealedLogin(serverSetup!, user, serverStart.SealedLoginState,
        loginFinish!.FinishLoginRequest, replayCache.TryConsume, out var serverSessionKey))
    throw new Exception("Login failed.");

Console.WriteLine(loginFinish.SessionKey == serverSessionKey); // True
```

Every method returns `false` on failure, so check each one in production. The [usage guide](https://github.com/samueltorres-io/cyphra.OPAQUE.Net/blob/main/docs/guide/usage.md) shows the checked version, and [llm.md](https://github.com/samueltorres-io/cyphra.OPAQUE.Net/blob/main/llm.md) has a complete ASP.NET Core server and client.

## Supported platforms

| | x64 | arm64 |
| --- | :---: | :---: |
| Linux (glibc 2.17 or newer) | ✅ | ✅ |
| Windows | ✅ | ✅ |
| macOS | ✅ | ✅ |

The client needs the native library too, so **browsers (WebAssembly), Android, iOS and Alpine/musl are not supported**. Building for an unsupported runtime emits warning `OPAQUE001`. See [supported platforms](https://github.com/samueltorres-io/cyphra.OPAQUE.Net/blob/main/docs/guide/platforms.md).

## Before you deploy

- Protect `serverSetup`. Losing it invalidates every registration record.
- Run `OpaqueClient` where the user types the password. Sending the password to the server to run it there defeats the protocol.
- Use TLS, and rate-limit login attempts per account and per source.
- Return the same error for every failure, and never log passwords, records, states or keys.

The full list is in [secure use and known limits](https://github.com/samueltorres-io/cyphra.OPAQUE.Net/blob/main/docs/security/secure-use.md). This library does not replace a threat model or a security review of your application.

## Verify a release

Every package carries signed build provenance. Download the `.nupkg` from the [GitHub release](https://github.com/samueltorres-io/cyphra.OPAQUE.Net/releases) (NuGet.org adds its own signature, which changes the file) and run:

```sh
gh attestation verify Cyphra.OPAQUE.Net.<version>.nupkg -R samueltorres-io/cyphra.OPAQUE.Net
```

## Background

- **Paper:** S. Jarecki, H. Krawczyk and J. Xu, [*OPAQUE: An Asymmetric PAKE Protocol Secure Against Pre-Computation Attacks*](https://eprint.iacr.org/2018/163), 2018.
- **Specification:** [RFC 9807](https://www.rfc-editor.org/rfc/rfc9807), July 2025.
- **What this library implements:** draft-irtf-cfrg-opaque-16, through opaque-ke 3.0. Records and messages are not guaranteed to interoperate with RFC 9807 or with other drafts.

This is a maintained, security-focused fork of [Vaultic-LLC/OPAQUE.Net](https://github.com/Vaultic-LLC/OPAQUE.Net).

## Contributing

Read [CONTRIBUTING.md](https://github.com/samueltorres-io/cyphra.OPAQUE.Net/blob/main/CONTRIBUTING.md) before opening a pull request. Report vulnerabilities privately, as described in the [security policy](https://github.com/samueltorres-io/cyphra.OPAQUE.Net/blob/main/docs/security/policy.md).

Licensed under the [MIT License](https://github.com/samueltorres-io/cyphra.OPAQUE.Net/blob/main/LICENSE).
