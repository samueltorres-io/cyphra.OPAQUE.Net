using OPAQUE.Net.Types.Exceptions;
using OPAQUE.Net.Types.Results;
using static Test.Support.Encoding;
using static Test.Support.TestFlow;

namespace Test.Client;

[TestClass]
public class RegistrationTests
{
    [TestMethod]
    public void RequestsForTheSamePasswordAreUnlinkable() =>
        Assert.AreNotEqual(NewRegistrationRequest(), NewRegistrationRequest());

    [TestMethod]
    public void RecordHasTheDocumentedSizeAndServerKeyIsReported()
    {
        Registration registration = Register();
        Assert.HasCount(192, Decode(registration.Record));
        Assert.IsTrue(TestFlow.Server.GetPublicKey(registration.Setup, out string? publicKey));
        Assert.AreEqual(publicKey, registration.ServerPublicKey);
    }

    [TestMethod]
    public void MalformedResponseIsRejected()
    {
        Assert.IsTrue(TestFlow.Client.StartRegistration(Password, out StartClientRegistrationResult? start));
        Assert.IsTrue(TestFlow.Server.CreateRegistrationResponse(NewSetup(), User, start!.RegistrationRequest, out string? response));
        byte[] bytes = Decode(response!);

        foreach (string bad in new[] { Encode([.. new byte[32], .. bytes[32..]]), Encode(bytes[..^1]), Encode([.. bytes, 0]), response + "=" })
        {
            Assert.IsFalse(TestFlow.Client.FinishRegistration(Password, bad, start.ClientRegistrationState, out FinishClientRegistrationResult? result));
            Assert.IsNull(result);
        }
    }

    [TestMethod]
    public void EmptyArgumentsThrow()
    {
        Assert.ThrowsExactly<StringParamIsEmptyException>(() => TestFlow.Client.StartRegistration("", out _));
        Assert.ThrowsExactly<StringParamIsEmptyException>(() => TestFlow.Client.FinishRegistration("", "Value", "Value", out _));
        Assert.ThrowsExactly<StringParamIsEmptyException>(() => TestFlow.Client.FinishRegistration("Value", "", "Value", out _));
        Assert.ThrowsExactly<StringParamIsEmptyException>(() => TestFlow.Client.FinishRegistration("Value", "Value", "", out _));
    }
}
