# How OPAQUE works

With a password hash, the server sees the password at every login and has to be trusted to forget it. OPAQUE removes that moment: the server helps the client check the password without learning anything about it.

## The idea

1. The client **blinds** the password, which turns it into a random-looking value.
2. The server combines that value with a secret of its own and returns it. It cannot tell which password is inside.
3. The client removes the blinding, runs the result through **Argon2id**, and gets a key that depends on both the password and the server's secret.
4. That key opens an **envelope** created at registration. With its contents, the client and the server run a key exchange.

A wrong password produces a wrong key, the envelope does not open, and the login fails on the client.

## Registration

Registration takes one round trip plus the delivery of the record.

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    Note over C: StartRegistration
    C->>S: RegistrationRequest (blinded password)
    Note over S: CreateRegistrationResponse
    S->>C: registration response
    Note over C: FinishRegistration<br/>runs Argon2id
    C->>S: RegistrationRecord
    Note over S: stores the record<br/>with the account
```

## Login

Login takes two round trips. Both sides authenticate each other, and both derive the session key.

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    Note over C: StartLogin
    C->>S: StartLoginRequest
    Note over S: StartSealedLogin<br/>keeps SealedLoginState
    S->>C: LoginResponse
    Note over C: FinishLogin runs Argon2id<br/>and gets SessionKey
    C->>S: FinishLoginRequest
    Note over S: FinishSealedLogin<br/>gets serverSessionKey
    Note over C,S: Both sides have the same session key
```

## Who holds what

| Value | Where it lives | For how long | Secret |
| --- | --- | --- | --- |
| Password | Client only | While the user logs in | Yes |
| `serverSetup` | Server secret store | The life of the deployment | Yes |
| Registration record | Server database | The life of the password | Yes |
| Client state | Client memory | Until the finish step | Yes |
| Sealed login state | Server cache | Two minutes, single use | Encrypted, but keep it on the server |
| Session key | Both sides | One login | Yes |
| Export key | Client only | Until the password changes | Yes |
| Server public key | Client | The life of `serverSetup` | No |

- **`serverSetup`** holds the server's long-term keys. Changing it invalidates every registration record.
- **The registration record** replaces the password hash in your database. It is not the password.
- **The export key** is the same at every login, and the server never learns it. Use it to encrypt data that only the user can read.

## What an attacker gets

| The attacker has | What they can do |
| --- | --- |
| Recorded traffic | Nothing useful for guessing the password offline |
| The database | No offline guessing without `serverSetup` |
| The database and `serverSetup` | Offline guessing, one Argon2id run per guess, with no precomputed tables |
| Access to your login endpoint | One guess per login attempt, so limit the attempts |
| The user's device | The password, as with any login method |

## What OPAQUE does not do

- It does not make a weak password strong.
- It does not replace TLS, rate limiting or account recovery.
- It does not protect a device that is already compromised.

Read [secure use and known limits](../security/secure-use.md) before you deploy.

## Paper and specification

- S. Jarecki, H. Krawczyk and J. Xu, [*OPAQUE: An Asymmetric PAKE Protocol Secure Against Pre-Computation Attacks*](https://eprint.iacr.org/2018/163), 2018.
- [RFC 9807](https://www.rfc-editor.org/rfc/rfc9807), July 2025: the published specification.
- [draft-irtf-cfrg-opaque-16](https://datatracker.ietf.org/doc/draft-irtf-cfrg-opaque/16/): what this library implements, through `opaque-ke` 3.0, with Ristretto255, Triple Diffie-Hellman and Argon2id.

> [!NOTE]
> Interoperability with RFC 9807 or with other OPAQUE libraries is not guaranteed. Use this library on both sides.
