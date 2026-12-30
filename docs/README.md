# Introduction

Cyphra OPAQUE.Net adds password login to .NET applications in which the server never receives the password, not even during registration. It implements OPAQUE, a password-authenticated key exchange: the client proves it knows the password, and both sides end up with the same session key.

```mermaid
flowchart LR
    subgraph D["User's device"]
        U["Password"] --> C["OpaqueClient"]
    end
    subgraph S["Your server"]
        O["OpaqueServer"] --> R["Registration record<br/>(instead of a password hash)"]
    end
    C <-- "protocol messages, never the password" --> O
```

The library is a .NET API over a Rust core built on [opaque-ke](https://github.com/facebook/opaque-ke). Your application keeps its own database, transport and sessions.

> [!IMPORTANT]
> `OpaqueClient` runs where the user types the password, and it needs a native library. Browsers, Android, iOS and Alpine are not supported. Check [supported platforms](guide/platforms.md) first.

## Start here

| I want to | Read |
| --- | --- |
| See it work in five minutes | [Quick start](guide/quick-start.md) |
| Understand the protocol | [How OPAQUE works](guide/concepts.md) |
| Add it to my application | [Registration and login](guide/usage.md), then [ASP.NET Core](guide/aspnet-core.md) |
| Let a coding agent add it | [Guide for AI agents](../llm.md) |
| Look up a method | [API reference](reference/api.md) |
| Prepare for production | [Secure use and known limits](security/secure-use.md) |
| Upgrade from 1.x | [Migration notes](../CHANGELOG.md#migrating-from-1x) |

## Requirements

| | Supported |
| --- | --- |
| Frameworks | .NET 8, .NET 10 and .NET 11 |
| Operating systems | Windows, macOS and Linux with glibc 2.17 or newer |
| Architectures | x64 and arm64 |
| Memory on the client | 64 MiB per registration or login, with the default settings |

## About the project

This is a security-focused fork of [Vaultic-LLC/OPAQUE.Net](https://github.com/Vaultic-LLC/OPAQUE.Net), under the MIT license. To take part, read [how to contribute](../CONTRIBUTING.md). To report a vulnerability, follow the [security policy](security/policy.md).

Também há um [índice em português](README.pt-BR.md).
