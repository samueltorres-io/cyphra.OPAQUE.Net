using OPAQUE.Net.Helpers;

namespace Test.Native;

[TestClass]
public class FunctionHelperTests
{
    [TestMethod]
    public void DeploymentFaultsAreNotSwallowed()
    {
        Assert.ThrowsExactly<DllNotFoundException>(() => FunctionHelper.TryExecute<string>(() => throw new DllNotFoundException()));
        Assert.ThrowsExactly<EntryPointNotFoundException>(() => FunctionHelper.TryExecute<string>(() => throw new EntryPointNotFoundException(), out _));
        Assert.ThrowsExactly<BadImageFormatException>(() => FunctionHelper.TryExecute<string>(() => throw new BadImageFormatException()));
        Assert.ThrowsExactly<FileNotFoundException>(() => FunctionHelper.TryExecute<string>(() => throw new FileNotFoundException()), "a managed dependency is missing");
        Assert.ThrowsExactly<FileLoadException>(() => FunctionHelper.TryExecute<string>(() => throw new FileLoadException()));
        Assert.ThrowsExactly<MissingMethodException>(() => FunctionHelper.TryExecute<string>(() => throw new MissingMethodException()));
        Assert.ThrowsExactly<OutOfMemoryException>(() => FunctionHelper.TryExecute<string>(() => throw new OutOfMemoryException(), out _));
    }

    [TestMethod]
    public void ProtocolFaultsBecomeNull()
    {
        Assert.IsNull(FunctionHelper.TryExecute<string>(() => throw new InvalidOperationException()));
        Assert.IsNull(FunctionHelper.TryExecute<string>(() => throw new InvalidOperationException(), out Exception? e));
        Assert.IsInstanceOfType(e, typeof(InvalidOperationException));
    }

    [TestMethod]
    public void SecretBufferIsPinnedNulTerminatedAndZeroedEvenWhenTheCallFails()
    {
        byte[]? seen = null;
        byte[] during = [];
        Assert.IsNull(FunctionHelper.TryExecuteWithSecret<string>("pw", buffer =>
        {
            seen = buffer;
            during = buffer.ToArray();
            throw new InvalidOperationException();
        }));
        CollectionAssert.AreEqual(new byte[] { (byte)'p', (byte)'w', 0 }, during);
        CollectionAssert.AreEqual(new byte[3], seen);
        Assert.AreEqual(GC.MaxGeneration, GC.GetGeneration(seen!), "pinned object heap: the GC never moves it");
    }
}
