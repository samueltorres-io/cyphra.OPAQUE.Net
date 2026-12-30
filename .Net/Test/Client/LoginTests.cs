using OPAQUE.Net.Types.Exceptions;
using OPAQUE.Net.Types.Parameters;
using OPAQUE.Net.Types.Results;
using static Test.Support.Encoding;
using static Test.Support.TestFlow;

namespace Test.Client;

[TestClass]
public class LoginTests
{
    private const string ClientId = "client-1";
    private const string ServerId = "server-1";

    private static Registration s_registration = null!;

    [ClassInitialize]
    public static void RegisterOnce(TestContext _) => s_registration = Register(ClientId, ServerId);

    [TestMethod]
    [DataRow("wrong", "wrong", DisplayName = "in both steps")]
    [DataRow(Password, "wrong", DisplayName = "in the second step")]
    [DataRow("wrong", Password, DisplayName = "in the first step")]
    public void WrongPasswordIsRejected(string atStart, string atFinish) => AssertRejected(atStart, atFinish);

    [TestMethod]
    [DataRow("client-2", ServerId, DisplayName = "client")]
    [DataRow(null, ServerId, DisplayName = "no client")]
    [DataRow(ClientId, "server-2", DisplayName = "server")]
    [DataRow(ClientId, null, DisplayName = "no server")]
    [DataRow(ServerId, ClientId, DisplayName = "swapped")]
    public void IdentifierThatDiffersOnOneSideIsRejected(string? client, string? server)
    {
        AssertRejected(clientIdentifier: client, serverIdentifier: server);
        AssertRejected(serverSideClientIdentifier: client, serverSideServerIdentifier: server);
    }

    [TestMethod]
    public void DifferentKsfConfigurationIsRejected() =>
        AssertRejected(config: KSFConfig.Create(KSFConfigType.Custom, 1, KSFConfig.MinimumMemoryKiB, 4));

    [TestMethod]
    public void TamperedServerResponseIsRejected() => AssertRejected(alterResponse: FlipOneBit);

    [TestMethod]
    public void ResponseFromAnotherServerIsRejected()
    {
        StartClientLoginResult start = StartLogin();
        StartSealedServerLoginResult response = Respond(s_registration with { Setup = NewSetup() }, start, ClientId, ServerId);
        Assert.IsFalse(TestFlow.Client.FinishLogin(start.ClientLoginState, response.LoginResponse, Password, ClientId, ServerId, null, out FinishClientLoginResult? result));
        Assert.IsNull(result);
    }

    [TestMethod]
    public void EmptyArgumentsThrow()
    {
        Assert.ThrowsExactly<StringParamIsEmptyException>(() => TestFlow.Client.StartLogin("", out _));
        Assert.ThrowsExactly<StringParamIsEmptyException>(() => TestFlow.Client.FinishLogin("", "Value", "Value", out _));
        Assert.ThrowsExactly<StringParamIsEmptyException>(() => TestFlow.Client.FinishLogin("Value", "", "Value", out _));
        Assert.ThrowsExactly<StringParamIsEmptyException>(() => TestFlow.Client.FinishLogin("Value", "Value", "", out _));
    }

    private static void AssertRejected(string atStart = Password, string atFinish = Password,
        string? clientIdentifier = ClientId, string? serverIdentifier = ServerId,
        string? serverSideClientIdentifier = ClientId, string? serverSideServerIdentifier = ServerId,
        KSFConfig? config = null, Func<string, string>? alterResponse = null)
    {
        StartClientLoginResult start = StartLogin(atStart);
        string response = Respond(s_registration, start, serverSideClientIdentifier, serverSideServerIdentifier).LoginResponse;
        Assert.IsFalse(TestFlow.Client.FinishLogin(start.ClientLoginState, alterResponse?.Invoke(response) ?? response, atFinish,
            clientIdentifier, serverIdentifier, config, out FinishClientLoginResult? result));
        Assert.IsNull(result);
    }
}
