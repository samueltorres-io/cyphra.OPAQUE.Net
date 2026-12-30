using OPAQUE.Net.Types.Exceptions;

namespace Test.Native;

[TestClass]
public class ParamGuardTests
{
    private const int Limit = ParamGuard.MaximumPasswordLength;

    [TestMethod]
    [DataRow("p", 1)]
    [DataRow("\u4e2d", 3)]
    [DataRow("\U0001F600", 4)]
    public void LimitIsMeasuredInUtf8Bytes(string character, int bytes)
    {
        string longest = string.Concat(Enumerable.Repeat(character, Limit / bytes));
        Check(longest);
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => Check(longest + character));
        Assert.IsTrue(TestFlow.Client.StartRegistration(longest, out _), "the native limit is the same");
    }

    [TestMethod]
    [DataRow("abc\0TAIL", DisplayName = "NUL inside")]
    [DataRow("\0", DisplayName = "only NUL")]
    public void NulIsRejected(string value) => Assert.ThrowsExactly<ArgumentException>(() => Check(value));

    [TestMethod]
    public void UnpairedSurrogatesAreRejected()
    {
        Assert.ThrowsExactly<ArgumentException>(() => Check("pw\uD800"));
        Assert.ThrowsExactly<ArgumentException>(() => Check("\uDC00pw"));
    }

    [TestMethod]
    public void EmptyIsRejectedOnlyWhenRequired()
    {
        ParamGuard.ThrowIfInvalid(null, Limit, "value");
        ParamGuard.ThrowIfInvalid("", Limit, "value");
        var error = Assert.ThrowsExactly<StringParamIsEmptyException>(() => Check(""));
        Assert.AreEqual("value", error.ParamName);
    }

    [TestMethod]
    public void EveryPasswordEntryPointIsGuarded()
    {
        const string bad = "abc\0TAIL";
        Assert.ThrowsExactly<ArgumentException>(() => TestFlow.Client.StartRegistration(bad, out _));
        Assert.ThrowsExactly<ArgumentException>(() => TestFlow.Client.FinishRegistration(bad, "a", "a", out _));
        Assert.ThrowsExactly<ArgumentException>(() => TestFlow.Client.StartLogin(bad, out _));
        Assert.ThrowsExactly<ArgumentException>(() => TestFlow.Client.FinishLogin("a", "a", bad, out _));
    }

    private static void Check(string value) => ParamGuard.ThrowIfInvalid(value, Limit, "value", required: true);
}
