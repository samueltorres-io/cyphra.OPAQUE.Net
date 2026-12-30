# Supported platforms

The package targets `net8.0` and `net10.0` and ships a native library for six platforms. .NET picks the right one, so there is nothing to configure. .NET 11 applications use the `net10.0` assembly, and the tests run on .NET 8, 10 and 11.

| Runtime identifier | System | Notes |
| --- | --- | --- |
| `linux-x64` | Linux, x64 | glibc 2.17 or newer |
| `linux-arm64` | Linux, arm64 | glibc 2.17 or newer |
| `win-x64` | Windows, x64 | No Visual C++ runtime needed |
| `win-arm64` | Windows, arm64 | No Visual C++ runtime needed |
| `osx-x64` | macOS, Intel | |
| `osx-arm64` | macOS, Apple silicon | |

> [!NOTE]
> Microsoft support for .NET 8 ended on 2026-11-10. The package still includes it, but prefer .NET 10 or .NET 11.

.NET itself can need a newer system than this library does. .NET 11, for example, requires [glibc 2.27](https://github.com/dotnet/core/blob/main/release-notes/11.0/supported-os.md) and, on x64, a processor with [x86-64-v2](https://learn.microsoft.com/en-us/dotnet/core/compatibility/jit/11/minimum-hardware-requirements).

## Unsupported platforms

The client needs the native library too, so this applies to both sides.

| Platform | Alternative |
| --- | --- |
| Browsers, including Blazor WebAssembly | None in this library |
| Android, iOS and tvOS | None in this library |
| Alpine and other musl systems | Use a Debian-based image, such as the default `mcr.microsoft.com/dotnet/aspnet` |
| 32-bit systems (`win-x86`, `linux-x86`, `linux-arm`) | None in this library |

Building with `-r` for one of them emits the warning `OPAQUE001`. To make it fail the build, add this to your project:

```xml
<PropertyGroup>
  <WarningsAsErrors>$(WarningsAsErrors);OPAQUE001</WarningsAsErrors>
</PropertyGroup>
```

If such an application runs anyway, the first call throws `DllNotFoundException` or `BadImageFormatException`. It never looks like a failed login.

To add a platform, see [building and testing](../development/building.md#adding-a-platform).

## How the native library is loaded

The library is loaded only from the directories that .NET resolved for your application:

1. the `runtimes/<rid>/native` assets of the package;
2. the application directory;
3. the directory of the assembly.

`LD_LIBRARY_PATH`, `PATH` and the working directory are never searched, so a library planted there is not picked up. If no directory has it, the `DllNotFoundException` lists the ones that were tried.

> [!WARNING]
> Keep the application directory unwritable by untrusted users. And if another component registers a `DllImport` resolver for this assembly first, that resolver decides where the library comes from. A trace warning is written when this happens.

## Verifying a release

Every release has signed build provenance (SLSA) and a SHA-256 file. Download the package from the [GitHub release](https://github.com/samueltorres-io/cyphra.OPAQUE.Net/releases) and run:

```sh
gh attestation verify Cyphra.OPAQUE.Net.<version>.nupkg -R samueltorres-io/cyphra.OPAQUE.Net
```

The copy on NuGet.org does not verify this way, because NuGet.org adds its own signature to the file.
