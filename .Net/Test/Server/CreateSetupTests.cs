using static Test.Support.Encoding;
using static Test.Support.TestFlow;

namespace Test.Server;

[TestClass]
public class CreateSetupTests
{
    [TestMethod]
    public void SetupHasTheDocumentedSizeAndIsUsable()
    {
        string setup = NewSetup();
        Assert.HasCount(128, Decode(setup));
        Assert.IsTrue(TestFlow.Server.GetPublicKey(setup, out _));
    }

    [TestMethod]
    public void EverySetupIsDifferent()
    {
        byte[] first = Decode(NewSetup()), second = Decode(NewSetup());
        foreach (Range part in new[] { 0..64, 64..96, 96..128 })
        {
            CollectionAssert.AreNotEqual(first[part], second[part]);
        }
        CollectionAssert.AreNotEqual(first[64..96], first[96..128], "the fake key must not be the real one");
    }
}
