using OPAQUE.Net;
using OPAQUE.Net.Types.Exceptions;
using OPAQUE.Net.Types.Results;
using static Test.TestFlow;

namespace Test
{
    [TestClass]
    public class InputValidationTests
    {
        [TestMethod]
        public void ClientMethodsThrowsOnInvalidParams()
        {
            OpaqueClient client = new OpaqueClient();

            Assert.ThrowsExactly<StringParamIsEmptyException>(() => client.StartRegistration("", out _));

            Assert.ThrowsExactly<StringParamIsEmptyException>(() => client.FinishRegistration("", "Value", "Value", null, null, null, out _));
            Assert.ThrowsExactly<StringParamIsEmptyException>(() => client.FinishRegistration("Value", "", "Value", null, null, null, out _));
            Assert.ThrowsExactly<StringParamIsEmptyException>(() => client.FinishRegistration("Value", "Value", "", null, null, null, out _));

            Assert.ThrowsExactly<StringParamIsEmptyException>(() => client.StartLogin("", out _));

            Assert.ThrowsExactly<StringParamIsEmptyException>(() => client.FinishLogin("", "Value", "Value", null, null, null, out _));
            Assert.ThrowsExactly<StringParamIsEmptyException>(() => client.FinishLogin("Value", "", "Value", null, null, null, out _));
            Assert.ThrowsExactly<StringParamIsEmptyException>(() => client.FinishLogin("Value", "Value", "", null, null, null, out _));
        }

        [TestMethod]
        public void ServerMethodsThrowsOnInvalidParams()
        {
            OpaqueServer server = new OpaqueServer();

            Assert.ThrowsExactly<StringParamIsEmptyException>(() => server.GetPublicKey("", out _));

            Assert.ThrowsExactly<StringParamIsEmptyException>(() => server.CreateRegistrationResponse("", "Value", "Value", out _));
            Assert.ThrowsExactly<StringParamIsEmptyException>(() => server.CreateRegistrationResponse("Value", "", "Value", out _));
            Assert.ThrowsExactly<StringParamIsEmptyException>(() => server.CreateRegistrationResponse("Value", "Value", "", out _));

            Assert.ThrowsExactly<StringParamIsEmptyException>(() => server.StartSealedLogin("", "Value", "Value", null, null, null, out _, out _));
            Assert.ThrowsExactly<StringParamIsEmptyException>(() => server.StartSealedLogin("Value", "", "Value", null, null, null, out _, out _));
            Assert.ThrowsExactly<StringParamIsEmptyException>(() => server.StartSealedLogin("Value", "Value", "", null, null, null, out _, out _));
        }

        [TestMethod]
        public void GarbageProtocolInputReturnsFalseInsteadOfThrowingOrCrashing()
        {
            OpaqueServer server = new OpaqueServer();
            OpaqueClient client = new OpaqueClient();
            Assert.IsTrue(server.CreateSetup(out string? setup));

            foreach (string garbage in new[] { "x", "!!!", "AAAA", new string('A', 200), "////" })
            {
                Assert.IsFalse(server.GetPublicKey(garbage, out string? publicKey));
                Assert.IsNull(publicKey);
                Assert.IsFalse(server.CreateRegistrationResponse(garbage, User, garbage, out string? response));
                Assert.IsNull(response);
                Assert.IsFalse(server.CreateRegistrationResponse(setup!, User, garbage, out _));
                Assert.IsFalse(server.StartSealedLogin(setup!, garbage, User, null, out _, out _));
                Assert.IsFalse(server.FinishSealedLogin(setup!, User, garbage, garbage, _ => true, out _));
                Assert.IsFalse(client.FinishRegistration(Password, garbage, garbage, out _));
                Assert.IsFalse(client.FinishLogin(garbage, garbage, Password, out _));
            }
        }

        [TestMethod]
        public void OversizedInputsAreRejectedBeforeNativeInvocation()
        {
            OpaqueServer server = new OpaqueServer();
            string huge = new string('A', ParamGuard.MaximumProtocolMessageLength + 1);
            string longId = new string('u', ParamGuard.MaximumIdentifierLength + 1);

            Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => server.GetPublicKey(huge, out _));
            Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => server.CreateRegistrationResponse("a", longId, "a", out _));
            Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => server.StartSealedLogin("a", "a", "u", null, longId, null, out _, out _));
            Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new OpaqueClient().StartRegistration(new string('p', ParamGuard.MaximumPasswordLength + 1), out _));
        }

        [TestMethod]
        public void NulAndUnpairedSurrogatesAreRejected()
        {
            var client = new OpaqueClient();
            var server = new OpaqueServer();
            foreach (string bad in new[] { "abc\0TAIL", "\0", "pw\uD800", "\uDC00pw" })
            {
                Assert.ThrowsExactly<ArgumentException>(() => client.StartRegistration(bad, out _));
                Assert.ThrowsExactly<ArgumentException>(() => client.StartLogin(bad, out _));
                Assert.ThrowsExactly<ArgumentException>(() => server.CreateRegistrationResponse("a", bad, "a", out _));
                Assert.ThrowsExactly<ArgumentException>(() => server.StartSealedLogin("a", "a", "u", null, bad, null, out _, out _));
            }
        }

        [TestMethod]
        public void LengthLimitIsMeasuredInUtf8Bytes()
        {
            var client = new OpaqueClient();
            Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => client.StartRegistration(new string('\u4e2d', 342), out _));
            Assert.IsTrue(client.StartRegistration(new string('\u4e2d', 341), out _));
        }

        [TestMethod]
        public void ValidBoundaryInputsStillAccepted()
        {
            var client = new OpaqueClient();
            Assert.IsTrue(client.StartRegistration(new string('p', 1024), out _));
            Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => client.StartRegistration(new string('p', 1025), out _));
            Assert.IsTrue(client.StartRegistration(string.Concat(Enumerable.Repeat("\U0001F600", 256)), out _));
            Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => client.StartRegistration(string.Concat(Enumerable.Repeat("\U0001F600", 257)), out _));
            Assert.IsTrue(client.StartRegistration("cafe\u0301", out _));
        }

        [TestMethod]
        public void ResultsDoNotRevealSecretsInToString()
        {
            object[] results =
            [
                new StartSealedServerLoginResult("SECRET", "SECRET"),
                new StartClientRegistrationResult("SECRET", "SECRET"),
                new FinishClientRegistrationResult("SECRET", "SECRET", "SECRET"),
                new StartClientLoginResult("SECRET", "SECRET"),
                new FinishClientLoginResult("SECRET", "SECRET", "SECRET", "SECRET"),
            ];
            foreach (var result in results)
            {
                Assert.AreEqual(result.GetType().Name, result.ToString());
            }
        }
    }
}
