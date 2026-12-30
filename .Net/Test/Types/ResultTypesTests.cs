using OPAQUE.Net.Types.Results;

namespace Test.Types;

[TestClass]
public class ResultTypesTests
{
    [TestMethod]
    public void ToStringNeverRevealsSecrets()
    {
        object[] results =
        [
            new StartSealedServerLoginResult("SECRET", "SECRET"),
            new StartClientRegistrationResult("SECRET", "SECRET"),
            new FinishClientRegistrationResult("SECRET", "SECRET", "SECRET"),
            new StartClientLoginResult("SECRET", "SECRET"),
            new FinishClientLoginResult("SECRET", "SECRET", "SECRET", "SECRET"),
        ];
        foreach (object result in results)
        {
            Assert.AreEqual(result.GetType().Name, result.ToString());
        }
    }
}
