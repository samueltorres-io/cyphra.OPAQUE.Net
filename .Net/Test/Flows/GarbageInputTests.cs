using static Test.Support.TestFlow;

namespace Test.Flows;

[TestClass]
public class GarbageInputTests
{
    [TestMethod]
    [DataRow("x")]
    [DataRow("!!!")]
    [DataRow("AAAA")]
    [DataRow("////")]
    [DataRow("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    public void EveryOperationReturnsFalseAndNoResult(string garbage)
    {
        string setup = Rfc9807Vector.Setup;

        Assert.IsFalse(TestFlow.Server.GetPublicKey(garbage, out string? publicKey));
        Assert.IsNull(publicKey);
        Assert.IsFalse(TestFlow.Server.CreateRegistrationResponse(garbage, User, garbage, out string? response));
        Assert.IsNull(response);
        Assert.IsFalse(TestFlow.Server.CreateRegistrationResponse(setup, User, garbage, out response));
        Assert.IsNull(response);
        Assert.IsFalse(TestFlow.Server.StartSealedLogin(setup, garbage, User, null, out var started, out _));
        Assert.IsNull(started);
        Assert.IsFalse(TestFlow.Server.FinishSealedLogin(setup, User, garbage, garbage, _ => true, out string? sessionKey));
        Assert.IsNull(sessionKey);
        Assert.IsFalse(TestFlow.Client.FinishRegistration(Password, garbage, garbage, out var registration));
        Assert.IsNull(registration);
        Assert.IsFalse(TestFlow.Client.FinishLogin(garbage, garbage, Password, out var login));
        Assert.IsNull(login);
    }
}
