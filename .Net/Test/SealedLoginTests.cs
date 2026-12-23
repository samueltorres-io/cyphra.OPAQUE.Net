using OPAQUE.Net;
using OPAQUE.Net.Types.Exceptions;
using OPAQUE.Net.Types.Results;
using static Test.TestFlow;

namespace Test
{
    [TestClass]
    public class SealedLoginTests
    {
        [TestMethod]
        public void SealedLoginAgreesOnSessionKeyAndHidesIt()
        {
            SetupAndRegister(User, Password, null, null, null, out string setup, out string record, out _, out _);
            SealedLogin(setup, record, out StartSealedServerLoginResult server, out FinishClientLoginResult client);

            Assert.IsTrue(new OpaqueServer().FinishSealedLogin(setup, User, server.SealedLoginState, client.FinishLoginRequest, _ => true, out string? key));
            Assert.AreEqual(client.SessionKey, key);

            byte[] blob = FromBase64Url(server.SealedLoginState);
            byte[] sessionKey = FromBase64Url(client.SessionKey);
            Assert.IsFalse(blob.AsSpan().IndexOf(sessionKey.AsSpan(0, 16)) >= 0, "session key must not appear in the sealed state");
        }

        [TestMethod]
        public void SealedStateRejectsTamperingAndForeignSetup()
        {
            SetupAndRegister(User, Password, null, null, null, out string setup, out string record, out _, out _);
            SealedLogin(setup, record, out StartSealedServerLoginResult server, out FinishClientLoginResult client);
            var s = new OpaqueServer();

            Assert.IsFalse(s.FinishSealedLogin(setup, User, Flip(server.SealedLoginState), client.FinishLoginRequest, _ => true, out _));
            Assert.IsTrue(s.CreateSetup(out string? otherSetup));
            Assert.IsFalse(s.FinishSealedLogin(otherSetup!, User, server.SealedLoginState, client.FinishLoginRequest, _ => true, out _));
        }

        [TestMethod]
        public void SealedStateCanBeConsumedOnlyOnce()
        {
            SetupAndRegister(User, Password, null, null, null, out string setup, out string record, out _, out _);
            SealedLogin(setup, record, out StartSealedServerLoginResult server, out FinishClientLoginResult client);
            var s = new OpaqueServer();
            var cache = new LoginStateReplayCache();

            Assert.IsTrue(s.FinishSealedLogin(setup, User, server.SealedLoginState, client.FinishLoginRequest, cache.TryConsume, out string? key));
            Assert.IsNotNull(key);
            Assert.IsFalse(s.FinishSealedLogin(setup, User, server.SealedLoginState, client.FinishLoginRequest, cache.TryConsume, out string? replayKey));
            Assert.IsNull(replayKey);
        }

        [TestMethod]
        public void ReencodedSealedStateIsNotAReplayBypass()
        {
            SetupAndRegister(User, Password, null, null, null, out string setup, out string record, out _, out _);
            SealedLogin(setup, record, out StartSealedServerLoginResult server, out FinishClientLoginResult client);

            Assert.IsFalse(new OpaqueServer().FinishSealedLogin(setup, User, server.SealedLoginState + "=", client.FinishLoginRequest, _ => true, out _));
        }

        [TestMethod]
        public void ThrowingConsumerNeverReleasesTheKey()
        {
            SetupAndRegister(User, Password, null, null, null, out string setup, out string record, out _, out _);
            SealedLogin(setup, record, out StartSealedServerLoginResult server, out FinishClientLoginResult client);
            string? key = "x", seenByConsumer = "x";

            Assert.ThrowsExactly<InvalidOperationException>(() =>
                new OpaqueServer().FinishSealedLogin(setup, User, server.SealedLoginState, client.FinishLoginRequest, _ =>
                {
                    seenByConsumer = key;
                    throw new InvalidOperationException();
                }, out key));
            Assert.IsNull(seenByConsumer, "the key must not be visible before the state is consumed");
            Assert.IsNull(key);
        }

        [TestMethod]
        public void BadFinishDoesNotBurnTheState()
        {
            SetupAndRegister(User, Password, null, null, null, out string setup, out string record, out _, out _);
            SealedLogin(setup, record, out StartSealedServerLoginResult server, out FinishClientLoginResult client);
            var s = new OpaqueServer();
            var cache = new LoginStateReplayCache();

            Assert.IsFalse(s.FinishSealedLogin(setup, User, server.SealedLoginState, Flip(client.FinishLoginRequest), cache.TryConsume, out _));
            Assert.IsTrue(s.FinishSealedLogin(setup, User, server.SealedLoginState, client.FinishLoginRequest, cache.TryConsume, out _));
        }

        [TestMethod]
        public void SealedStateIsBoundToItsUserIdentifier()
        {
            SetupAndRegister(User, Password, null, null, null, out string setup, out string record, out _, out _);
            SealedLogin(setup, record, out StartSealedServerLoginResult server, out FinishClientLoginResult client);
            var s = new OpaqueServer();

            Assert.IsFalse(s.FinishSealedLogin(setup, "victim", server.SealedLoginState, client.FinishLoginRequest, _ => true, out string? key));
            Assert.IsNull(key);
            Assert.IsTrue(s.FinishSealedLogin(setup, User, server.SealedLoginState, client.FinishLoginRequest, _ => true, out key));
            Assert.AreEqual(client.SessionKey, key);
        }

        [TestMethod]
        public void SealedStateFromAnotherSessionIsRejected()
        {
            SetupAndRegister(User, Password, null, null, null, out string setup, out string record, out _, out _);
            SealedLogin(setup, record, out StartSealedServerLoginResult serverA, out _);
            SealedLogin(setup, record, out _, out FinishClientLoginResult clientB);

            Assert.IsFalse(new OpaqueServer().FinishSealedLogin(setup, User, serverA.SealedLoginState, clientB.FinishLoginRequest, _ => true, out _));
        }

        [TestMethod]
        public void SealedLoginValidatesArguments()
        {
            var s = new OpaqueServer();
            Assert.ThrowsExactly<StringParamIsEmptyException>(() => s.FinishSealedLogin("", User, "a", "a", _ => true, out _));
            Assert.ThrowsExactly<StringParamIsEmptyException>(() => s.FinishSealedLogin("a", User, "", "a", _ => true, out _));
            Assert.ThrowsExactly<StringParamIsEmptyException>(() => s.FinishSealedLogin("a", User, "a", "", _ => true, out _));
            Assert.ThrowsExactly<StringParamIsEmptyException>(() => s.FinishSealedLogin("a", "", "a", "a", _ => true, out _));
            Assert.ThrowsExactly<ArgumentException>(() => s.StartSealedLogin("a", "a", "u\0x", null, out _, out _));
            Assert.IsFalse(s.FinishSealedLogin("a", User, "a", "a", _ => true, out _));
        }

        [TestMethod]
        public void SealedLoginBindsClientAndServerIdentifiers()
        {
            const string clientId = "client-1", serverId = "server-1";
            SetupAndRegister(User, Password, clientId, serverId, null, out string setup, out string record, out _, out _);
            var c = new OpaqueClient();
            var s = new OpaqueServer();

            Assert.IsTrue(c.StartLogin(Password, out StartClientLoginResult? start));
            Assert.IsTrue(s.StartSealedLogin(setup, start!.StartLoginRequest, User, record, clientId, serverId, out StartSealedServerLoginResult? ok, out _));
            Assert.IsTrue(c.FinishLogin(start.ClientLoginState, ok!.LoginResponse, Password, clientId, serverId, null, out FinishClientLoginResult? finished));
            Assert.IsTrue(s.FinishSealedLogin(setup, User, ok.SealedLoginState, finished!.FinishLoginRequest, _ => true, out string? key));
            Assert.AreEqual(finished.SessionKey, key);

            Assert.IsTrue(c.StartLogin(Password, out StartClientLoginResult? start2));
            Assert.IsTrue(s.StartSealedLogin(setup, start2!.StartLoginRequest, User, record, clientId, "server-2", out StartSealedServerLoginResult? bad, out _));
            Assert.IsFalse(c.FinishLogin(start2.ClientLoginState, bad!.LoginResponse, Password, clientId, serverId, null, out FinishClientLoginResult? none));
            Assert.IsNull(none);
        }
    }
}
