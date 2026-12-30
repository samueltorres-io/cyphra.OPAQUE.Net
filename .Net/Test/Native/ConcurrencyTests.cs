using static Test.Support.TestFlow;

namespace Test.Native;

[TestClass]
public class ConcurrencyTests
{
    [TestMethod]
    public void ParallelCallsDoNotMixResults()
    {
        string[] setups = Enumerable.Range(0, 8).Select(_ => NewSetup()).ToArray();
        string?[] expected = setups.Select(PublicKey).ToArray();

        Parallel.For(0, 512, i =>
        {
            Assert.AreEqual(expected[i % 8], PublicKey(setups[i % 8]));
            Assert.AreNotEqual(StartLogin().ClientLoginState, StartLogin().ClientLoginState);
        });

        static string? PublicKey(string setup) => TestFlow.Server.GetPublicKey(setup, out string? key) ? key : null;
    }
}
