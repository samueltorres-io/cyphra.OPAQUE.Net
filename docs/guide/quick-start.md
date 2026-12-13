# Quick start

Register a user and log in, in one console program. You need the .NET 8 or .NET 10 SDK on Windows, macOS or Linux (glibc).

## 1. Create a project

```sh
dotnet new console -o OpaqueDemo
cd OpaqueDemo
dotnet add package Cyphra.OPAQUE.Net
```

## 2. Write the program

Replace `Program.cs` with:

```csharp
using OPAQUE.Net;

var client = new OpaqueClient();
var server = new OpaqueServer();
var replayCache = new LoginStateReplayCache(); // one per process

const string user = "ana@example.com";
const string password = "correct horse battery staple";

// Once per deployment. A long-term secret.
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

Console.WriteLine(loginFinish.SessionKey == serverSessionKey);
```

## 3. Run it

```sh
dotnet run
```

```text
True
```

Both sides derived the same session key, and no call on `server` received the password.

> [!WARNING]
> Both sides share a process here only to keep the example short. In a real application `OpaqueClient` runs on the user's device and `OpaqueServer` on your server. The sample also skips most return values: every method returns `false` on failure, and production code must check each one.

## Next steps

- [How OPAQUE works](concepts.md): what each message and value is for.
- [Registration and login](usage.md): the same flow with every check in place.
- [ASP.NET Core](aspnet-core.md): the flow over HTTP.
