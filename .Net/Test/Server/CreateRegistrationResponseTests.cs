using OPAQUE.Net.Types.Exceptions;
using static Test.Support.Encoding;
using static Test.Support.TestFlow;

namespace Test.Server;

[TestClass]
public class CreateRegistrationResponseTests
{
    [TestMethod]
    public void MatchesTheRfc9807Vector() =>
        Assert.AreEqual(Rfc9807Vector.RegistrationResponse, Respond(Rfc9807Vector.Setup, Rfc9807Vector.User, Rfc9807Vector.RegistrationRequest));

    [TestMethod]
    public void EachUserAndEachSetupGetsItsOwnOprfKey()
    {
        string request = NewRegistrationRequest(), setup = NewSetup();
        string response = Respond(setup, "alice", request);

        Assert.AreEqual(response, Respond(setup, "alice", request));
        CollectionAssert.AreNotEqual(Decode(response)[..32], Decode(Respond(setup, "bob", request))[..32]);
        CollectionAssert.AreNotEqual(Decode(response)[..32], Decode(Respond(NewSetup(), "alice", request))[..32]);
    }

    [TestMethod]
    public void InvalidGroupElementsAreRejected()
    {
        AssertRejected(Encode(new byte[32]));
        AssertRejected(Encode(Enumerable.Repeat((byte)0xff, 32).ToArray()));
    }

    [TestMethod]
    public void RequestMustHaveTheExactSizeAndEncoding()
    {
        string request = NewRegistrationRequest();
        AssertRejected(request + "AAAA");
        AssertRejected(Encode(Decode(request)[..^1]));
        foreach (string form in NonCanonicalForms(request))
        {
            AssertRejected(form);
        }
    }

    [TestMethod]
    public void InvalidArgumentsThrow()
    {
        Assert.ThrowsExactly<StringParamIsEmptyException>(() => TestFlow.Server.CreateRegistrationResponse("", "Value", "Value", out _));
        Assert.ThrowsExactly<StringParamIsEmptyException>(() => TestFlow.Server.CreateRegistrationResponse("Value", "", "Value", out _));
        Assert.ThrowsExactly<StringParamIsEmptyException>(() => TestFlow.Server.CreateRegistrationResponse("Value", "Value", "", out _));

        string longIdentifier = new('u', ParamGuard.MaximumIdentifierLength + 1);
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => TestFlow.Server.CreateRegistrationResponse("a", longIdentifier, "a", out _));
        Assert.ThrowsExactly<ArgumentException>(() => TestFlow.Server.CreateRegistrationResponse("a", "u\0x", "a", out _));
    }

    private static string Respond(string setup, string user, string request)
    {
        Assert.IsTrue(TestFlow.Server.CreateRegistrationResponse(setup, user, request, out string? response));
        return response!;
    }

    private static void AssertRejected(string request)
    {
        Assert.IsFalse(TestFlow.Server.CreateRegistrationResponse(Rfc9807Vector.Setup, User, request, out string? response));
        Assert.IsNull(response);
    }
}
