using OPAQUE.Net.Types.Exceptions;
using static Test.Support.Encoding;
using static Test.Support.TestFlow;

namespace Test.Server;

[TestClass]
public class GetPublicKeyTests
{
    private const string Zero = "0000000000000000000000000000000000000000000000000000000000000000";
    private const string GroupOrder = "EDD3F55C1A631258D69CF7A2DEF9DE1400000000000000000000000000000010";
    private const string AllOnes = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF";

    [TestMethod]
    public void MatchesTheRfc9807Vector()
    {
        Assert.IsTrue(TestFlow.Server.GetPublicKey(Rfc9807Vector.Setup, out string? publicKey));
        Assert.AreEqual(Rfc9807Vector.ServerPublicKey, publicKey);
    }

    [TestMethod]
    [DataRow(64, Zero, DisplayName = "server key = 0")]
    [DataRow(64, GroupOrder, DisplayName = "server key = group order")]
    [DataRow(64, AllOnes, DisplayName = "server key = all ones")]
    [DataRow(96, Zero, DisplayName = "fake key = 0")]
    [DataRow(96, GroupOrder, DisplayName = "fake key = group order")]
    [DataRow(96, AllOnes, DisplayName = "fake key = all ones")]
    public void PrivateKeyOutOfRangeIsRejected(int offset, string key)
    {
        byte[] setup = Decode(Rfc9807Vector.Setup);
        Convert.FromHexString(key).CopyTo(setup, offset);
        AssertRejected(Encode(setup));
    }

    [TestMethod]
    public void WrongSizeIsRejected()
    {
        byte[] setup = Decode(Rfc9807Vector.Setup);
        AssertRejected(Encode(setup[..^1]));
        AssertRejected(Encode([.. setup, 0]));
    }

    [TestMethod]
    public void NonCanonicalEncodingIsRejected()
    {
        foreach (string setup in NonCanonicalForms(Rfc9807Vector.Setup))
        {
            AssertRejected(setup);
        }
    }

    [TestMethod]
    public void EmptyAndOversizedSetupsThrow()
    {
        Assert.ThrowsExactly<StringParamIsEmptyException>(() => TestFlow.Server.GetPublicKey("", out _));
        string huge = new('A', ParamGuard.MaximumProtocolMessageLength + 1);
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => TestFlow.Server.GetPublicKey(huge, out _));
    }

    private static void AssertRejected(string setup)
    {
        Assert.IsFalse(TestFlow.Server.GetPublicKey(setup, out string? publicKey));
        Assert.IsNull(publicKey);
    }
}
