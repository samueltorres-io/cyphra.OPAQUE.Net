using System.Runtime.InteropServices;

namespace Test.CSharpCore;

/// <summary>What docs/development/csharp-migration.md needs from libsodium, on every platform. The package does not use it.</summary>
[TestClass]
public class LibsodiumTests
{
    [ClassInitialize]
    public static void Initialize(TestContext _) => Assert.IsGreaterThanOrEqualTo(0, sodium_init());

    [TestMethod]
    public void MultipliesTheGeneratorAsInRfc9496()
    {
        byte[] point = new byte[32];
        Assert.AreEqual(0, crypto_scalarmult_ristretto255_base(point, Scalar(2)));
        Assert.AreEqual("6A493210F7499CD17FECB510AE0CEA23A110E8D5B901F8ACADD3095C73A3B919", Convert.ToHexString(point));
    }

    [TestMethod]
    public void RejectsInvalidPoints()
    {
        byte[] point = new byte[32], notCanonical = Enumerable.Repeat((byte)0xff, 32).ToArray(), identity = new byte[32];
        Assert.AreNotEqual(0, crypto_scalarmult_ristretto255(point, Scalar(2), notCanonical));
        Assert.AreNotEqual(0, crypto_scalarmult_ristretto255(point, Scalar(2), identity));
    }

    private static byte[] Scalar(byte value)
    {
        byte[] scalar = new byte[32];
        scalar[0] = value;
        return scalar;
    }

    [DllImport("libsodium", CallingConvention = CallingConvention.Cdecl)]
    private static extern int sodium_init();

    [DllImport("libsodium", CallingConvention = CallingConvention.Cdecl)]
    private static extern int crypto_scalarmult_ristretto255_base(byte[] q, byte[] n);

    [DllImport("libsodium", CallingConvention = CallingConvention.Cdecl)]
    private static extern int crypto_scalarmult_ristretto255(byte[] q, byte[] n, byte[] p);
}
