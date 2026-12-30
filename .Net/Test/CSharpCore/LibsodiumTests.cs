using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using static Test.Support.Encoding;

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

    [TestMethod]
    public void OpensAStateSealedByTheRustCore()
    {
        byte[] sealedState = Decode(Rfc9807Vector.SealedLoginState);
        byte[] key = HKDF.DeriveKey(HashAlgorithmName.SHA512, ikm: Decode(Rfc9807Vector.Setup), outputLength: 32,
            info: "cyphra-opaque/login-state/v1"u8.ToArray());
        byte[] plaintext = new byte[8 + 192];

        Assert.AreEqual(0, Open([2, .. "1234"u8]));
        Assert.AreEqual(Rfc9807Vector.SealedAt + 120, BinaryPrimitives.ReadUInt64BigEndian(plaintext));
        Assert.AreEqual(Rfc9807Vector.SessionKey, Encode(plaintext[^64..]));
        Assert.AreNotEqual(0, Open([2, .. "1235"u8]), "bound to the user");

        int Open(byte[] associatedData) => crypto_aead_xchacha20poly1305_ietf_decrypt(plaintext, out _, IntPtr.Zero,
            sealedState[25..], (ulong)sealedState.Length - 25, associatedData, (ulong)associatedData.Length, sealedState[1..25], key);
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

    [DllImport("libsodium", CallingConvention = CallingConvention.Cdecl)]
    private static extern int crypto_aead_xchacha20poly1305_ietf_decrypt(byte[] m, out ulong mlen, IntPtr nsec,
        byte[] c, ulong clen, byte[] ad, ulong adlen, byte[] npub, byte[] k);
}
