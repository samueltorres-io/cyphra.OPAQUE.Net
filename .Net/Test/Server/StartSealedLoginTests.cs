using OPAQUE.Net.Types.Exceptions;
using OPAQUE.Net.Types.Results;
using static Test.Support.Encoding;
using static Test.Support.TestFlow;

namespace Test.Server;

[TestClass]
public class StartSealedLoginTests
{
    [TestMethod]
    public void SealedStateDoesNotContainTheSessionKey()
    {
        LoginMessages login = LogIn(Register());

        byte[] state = Decode(login.Server.SealedLoginState);
        byte[] sessionKey = Decode(login.Client.SessionKey);
        Assert.IsLessThan(0, state.AsSpan().IndexOf(sessionKey.AsSpan(0, 16)));
    }

    [TestMethod]
    public void UnknownUserLooksLikeAnyOtherButCannotLogIn()
    {
        Registration registration = Register();
        StartClientLoginResult start = StartLogin();
        StartSealedServerLoginResult known = Respond(registration, start);

        foreach (string? record in new[] { null, "", "-", "null", registration.Record[..64], registration.Record + "AAAA" })
        {
            Assert.IsTrue(TestFlow.Server.StartSealedLogin(registration.Setup, start.StartLoginRequest, User, record,
                out StartSealedServerLoginResult? unknown, out Exception? error));
            Assert.IsNull(error);
            Assert.AreEqual(known.LoginResponse.Length, unknown!.LoginResponse.Length);
            Assert.AreEqual(known.SealedLoginState.Length, unknown.SealedLoginState.Length);
            Assert.IsFalse(TestFlow.Client.FinishLogin(start.ClientLoginState, unknown.LoginResponse, Password, out FinishClientLoginResult? result));
            Assert.IsNull(result);
        }
    }

    [TestMethod]
    public void RepeatedRequestGetsAFreshResponseAndState()
    {
        Registration registration = Register();
        StartClientLoginResult start = StartLogin();
        StartSealedServerLoginResult first = Respond(registration, start), second = Respond(registration, start);

        Assert.AreNotEqual(first.LoginResponse, second.LoginResponse);
        Assert.AreNotEqual(first.SealedLoginState, second.SealedLoginState);
    }

    [TestMethod]
    public void MalformedRequestIsRejected()
    {
        byte[] request = Decode(StartLogin().StartLoginRequest);
        byte[] identityPoint = [.. new byte[32], .. request[32..]];
        string[] malformed = [Encode(identityPoint), Encode(request[..^1]), Encode([.. request, 0]), .. NonCanonicalForms(Encode(request))];

        foreach (string value in malformed)
        {
            Assert.IsFalse(TestFlow.Server.StartSealedLogin(Rfc9807Vector.Setup, value, User, null, out StartSealedServerLoginResult? result, out Exception? error));
            Assert.IsNull(result);
            Assert.IsNull(error);
        }
    }

    [TestMethod]
    public void InvalidArgumentsThrow()
    {
        Assert.ThrowsExactly<StringParamIsEmptyException>(() => TestFlow.Server.StartSealedLogin("", "Value", "Value", null, null, null, out _, out _));
        Assert.ThrowsExactly<StringParamIsEmptyException>(() => TestFlow.Server.StartSealedLogin("Value", "", "Value", null, null, null, out _, out _));
        Assert.ThrowsExactly<StringParamIsEmptyException>(() => TestFlow.Server.StartSealedLogin("Value", "Value", "", null, null, null, out _, out _));

        string longIdentifier = new('u', ParamGuard.MaximumIdentifierLength + 1);
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => TestFlow.Server.StartSealedLogin("a", "a", "u", null, longIdentifier, null, out _, out _));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => TestFlow.Server.StartSealedLogin("a", "a", "u", null, null, longIdentifier, out _, out _));
        Assert.ThrowsExactly<ArgumentException>(() => TestFlow.Server.StartSealedLogin("a", "a", "u\0x", null, out _, out _));
        Assert.ThrowsExactly<ArgumentException>(() => TestFlow.Server.StartSealedLogin("a", "a", "u", null, "c\0x", null, out _, out _));
    }
}
