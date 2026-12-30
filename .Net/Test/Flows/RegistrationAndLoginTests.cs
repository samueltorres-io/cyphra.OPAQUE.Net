using OPAQUE.Net.Types.Parameters;
using static Test.Support.TestFlow;

namespace Test.Flows;

[TestClass]
public class RegistrationAndLoginTests
{
    [TestMethod]
    public void DefaultKsf() => AssertBothSidesAgree(null);

    [TestMethod]
    public void HighMemoryKsf() => AssertBothSidesAgree(KSFConfig.CreateRfcDraftRecommended(true));

    [TestMethod]
    public void CustomKsf() => AssertBothSidesAgree(KSFConfig.Create(KSFConfigType.Custom, 1, KSFConfig.MinimumMemoryKiB, 4));

    [TestMethod]
    [DataRow("client-1", "server-1")]
    [DataRow("client-1", null)]
    [DataRow(null, "server-1")]
    public void Identifiers(string? client, string? server) => AssertBothSidesAgree(null, client, server);

    [TestMethod]
    public void EachLoginHasItsOwnSessionKeyAndTheSameExportKey()
    {
        Registration registration = Register();
        LoginMessages first = LogIn(registration), second = LogIn(registration);

        Assert.AreNotEqual(first.Client.SessionKey, second.Client.SessionKey);
        Assert.AreEqual(first.Client.ExportKey, second.Client.ExportKey);
    }

    private static void AssertBothSidesAgree(KSFConfig? config, string? clientIdentifier = null, string? serverIdentifier = null)
    {
        Registration registration = Register(clientIdentifier, serverIdentifier, config);
        LoginMessages login = LogIn(registration, clientIdentifier, serverIdentifier, config);

        Assert.AreEqual(registration.ExportKey, login.Client.ExportKey);
        Assert.AreEqual(registration.ServerPublicKey, login.Client.ServerStaticPublicKey);
        Assert.IsTrue(TestFlow.Server.FinishSealedLogin(registration.Setup, User, login.Server.SealedLoginState,
            login.Client.FinishLoginRequest, _ => true, out string? sessionKey));
        Assert.AreEqual(login.Client.SessionKey, sessionKey);
    }
}
