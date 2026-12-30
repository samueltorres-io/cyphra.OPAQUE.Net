using OPAQUE.Net;
using OPAQUE.Net.Types.Exceptions;
using static Test.Support.Encoding;
using static Test.Support.TestFlow;

namespace Test.Server;

[TestClass]
public class FinishSealedLoginTests
{
    private static Registration s_registration = null!;
    private LoginMessages _login = null!;

    [ClassInitialize]
    public static void RegisterOnce(TestContext _) => s_registration = Register();

    [TestInitialize]
    public void NewLogin() => _login = LogIn(s_registration);

    [TestMethod]
    public void BothSidesGetTheSameSessionKey()
    {
        Assert.IsTrue(Finish(out string? key));
        Assert.AreEqual(_login.Client.SessionKey, key);
    }

    [TestMethod]
    public void TamperedStateIsRejected() => AssertRejected(state: FlipOneBit(_login.Server.SealedLoginState));

    [TestMethod]
    public void StateFromAnotherSetupIsRejected() => AssertRejected(setup: NewSetup());

    [TestMethod]
    public void StateOfAnotherUserIsRejected() => AssertRejected(user: "victim");

    [TestMethod]
    public void StateFromAnotherSessionIsRejected() => AssertRejected(state: LogIn(s_registration).Server.SealedLoginState);

    [TestMethod]
    public void ExpiredStateIsRejected() => AssertRejected(Rfc9807Vector.Setup, Rfc9807Vector.User,
        Rfc9807Vector.SealedLoginState, Rfc9807Vector.FinishLoginRequest);

    [TestMethod]
    public void ReencodedStateIsNotAReplayBypass()
    {
        foreach (string state in NonCanonicalForms(_login.Server.SealedLoginState))
        {
            AssertRejected(state: state);
        }
    }

    [TestMethod]
    public void StateCanBeConsumedOnlyOnce()
    {
        var cache = new LoginStateReplayCache();
        Assert.IsTrue(Finish(out _, tryConsume: cache.TryConsume));
        Assert.IsFalse(Finish(out string? replayed, tryConsume: cache.TryConsume));
        Assert.IsNull(replayed);
    }

    [TestMethod]
    public void OnlyOneConcurrentFinishSucceeds()
    {
        var cache = new LoginStateReplayCache();
        int winners = 0;
        Parallel.For(0, 32, _ =>
        {
            if (Finish(out string? key, tryConsume: cache.TryConsume))
            {
                Interlocked.Increment(ref winners);
                Assert.AreEqual(_login.Client.SessionKey, key);
            }
        });
        Assert.AreEqual(1, winners);
    }

    [TestMethod]
    public void ConsumerGetsAStableIdThatIsUniquePerState()
    {
        var ids = new List<string>();
        bool Record(string id)
        {
            ids.Add(id);
            return true;
        }

        Assert.IsTrue(Finish(out _, tryConsume: Record));
        Assert.IsTrue(Finish(out _, tryConsume: Record));
        _login = LogIn(s_registration);
        Assert.IsTrue(Finish(out _, tryConsume: Record));

        Assert.HasCount(3, ids);
        Assert.AreEqual(ids[0], ids[1]);
        Assert.AreNotEqual(ids[0], ids[2]);
    }

    [TestMethod]
    public void BadFinishDoesNotBurnTheState()
    {
        var cache = new LoginStateReplayCache();
        Assert.IsFalse(Finish(out _, request: FlipOneBit(_login.Client.FinishLoginRequest), tryConsume: cache.TryConsume));
        Assert.IsTrue(Finish(out _, tryConsume: cache.TryConsume));
    }

    [TestMethod]
    public void ThrowingConsumerNeverReleasesTheKey()
    {
        string? key = "x", seenByConsumer = "x";

        Assert.ThrowsExactly<InvalidOperationException>(() => TestFlow.Server.FinishSealedLogin(s_registration.Setup, User,
            _login.Server.SealedLoginState, _login.Client.FinishLoginRequest, _ =>
            {
                seenByConsumer = key;
                throw new InvalidOperationException();
            }, out key));
        Assert.IsNull(seenByConsumer, "the key must not be visible before the state is consumed");
        Assert.IsNull(key);
    }

    [TestMethod]
    public void InvalidArgumentsThrow()
    {
        Assert.ThrowsExactly<StringParamIsEmptyException>(() => Finish(out _, setup: ""));
        Assert.ThrowsExactly<StringParamIsEmptyException>(() => Finish(out _, user: ""));
        Assert.ThrowsExactly<StringParamIsEmptyException>(() => Finish(out _, state: ""));
        Assert.ThrowsExactly<StringParamIsEmptyException>(() => Finish(out _, request: ""));
        Assert.ThrowsExactly<ArgumentNullException>(() => TestFlow.Server.FinishSealedLogin("a", User, "a", "a", null!, out _));
    }

    private bool Finish(out string? key, string? setup = null, string? user = null, string? state = null, string? request = null,
        Func<string, bool>? tryConsume = null) =>
        TestFlow.Server.FinishSealedLogin(setup ?? s_registration.Setup, user ?? User, state ?? _login.Server.SealedLoginState,
            request ?? _login.Client.FinishLoginRequest, tryConsume ?? (_ => true), out key);

    private void AssertRejected(string? setup = null, string? user = null, string? state = null, string? request = null)
    {
        bool consumed = false;
        Assert.IsFalse(Finish(out string? key, setup, user, state, request, _ => consumed = true));
        Assert.IsNull(key);
        Assert.IsFalse(consumed, "a rejected login must not reach tryConsume");
    }
}
