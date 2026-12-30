using OPAQUE.Net;
using OPAQUE.Net.Helpers;
using System.Runtime.InteropServices;

namespace Test.Native;

[TestClass]
public class NativeLibraryResolverTests
{
    [TestMethod]
    public void ResolverLoadsFromHostDirectoriesAndIgnoresOtherLibraries()
    {
        Assert.AreEqual(IntPtr.Zero, NativeLibraryResolver.Resolve("something-else", typeof(OpaqueServer).Assembly, null));
        Assert.IsTrue(File.Exists(Path.Combine(AppContext.BaseDirectory, NativeLibraryResolver.FileName())));
    }

    [TestMethod]
    public void PInvokeFallbackProbingIsLimitedToTheAssemblyDirectory()
    {
        var attribute = typeof(OpaqueServer).Assembly
            .GetCustomAttributes(typeof(DefaultDllImportSearchPathsAttribute), false)
            .Cast<DefaultDllImportSearchPathsAttribute>()
            .SingleOrDefault();
        Assert.IsNotNull(attribute, "CA5392: the assembly must restrict the default P/Invoke search paths");
        Assert.AreEqual(DllImportSearchPath.AssemblyDirectory, attribute.Paths);
    }

    [TestMethod]
    public void ResolverNeverFallsBackToTheOperatingSystemSearch()
    {
        string empty = Directory.CreateTempSubdirectory().FullName;
        string broken = Directory.CreateTempSubdirectory().FullName;
        try
        {
            File.WriteAllText(Path.Combine(broken, NativeLibraryResolver.FileName()), "not a library");

            var missing = Assert.ThrowsExactly<DllNotFoundException>(() => NativeLibraryResolver.Load(NativeLibraryResolver.FileName(), new[] { empty }));
            StringAssert.Contains(missing.Message, empty);
            StringAssert.Contains(missing.Message, RuntimeInformation.RuntimeIdentifier);

            var unloadable = Assert.ThrowsExactly<DllNotFoundException>(() => NativeLibraryResolver.Load(NativeLibraryResolver.FileName(), new[] { empty, broken }));
            StringAssert.Contains(unloadable.Message, "could not be loaded");
            StringAssert.Contains(unloadable.Message, broken);
        }
        finally
        {
            Directory.Delete(empty, true);
            Directory.Delete(broken, true);
        }
    }
}
