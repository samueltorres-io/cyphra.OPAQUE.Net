using OPAQUE.Net.Types.Results;

namespace Test.Flows;

/// <summary>Data created by published packages, which every later version must accept.</summary>
[TestClass]
public class PublishedPackageTests
{
    [TestMethod]
    [DataRow(
        "DkwCeecFBEvXZS-QG1E3U-5MNDg4YNjJ-C9jrrvsaWsMK3Fm0Bwkf4PVEwfkPcUVvN8xsuMmxB7Ukr4NuhSciu_Bhlp4P6CTYXfPxpRK3MjWjUF2z7B9IP31fdzQsjgGU_BNd4OhcFeUsSz9ttFx3UrcGjZF7p2dINysTHUCMAI",
        "In3TrjlOT5vYtSfSt8U6iI8rswXlEUgMoxQMbEyXc13iipLxMLbexrTlv0XDEbY2IGYs9CxRyXZVMwD9Q9khgkUefK8PrboGPP3gRZf3eRrMazFigyMaQBZ1vasgsQcfhhIb_VKlGu3S4Ptw38nmvO8FEJb9lRA39NKWh3TVe7tuFn_k4oKRY_u0vyHCoytzgbdJyo-JM9j9OdBEfxcXp50j4J6R8gJ8-IAj6QW5KJvStyT3vjiurkvsA-vzUvyM",
        "W7IGqXe_kxGnVMtb-AzSoVJKuYAfnRng9vBd8Tf2uMVjfXl-rQpXN56xcLPg0HuCd5ilDEVZVO6eBftoGFLjKw",
        DisplayName = "2.0.3")]
    public void UserRegisteredWithAnEarlierVersionStillLogsIn(string setup, string record, string exportKey)
    {
        const string user = "user-123", password = "correct horse battery staple";

        Assert.IsTrue(TestFlow.Client.StartLogin(password, out StartClientLoginResult? start));
        Assert.IsTrue(TestFlow.Server.StartSealedLogin(setup, start!.StartLoginRequest, user, record, out StartSealedServerLoginResult? response, out _));
        Assert.IsTrue(TestFlow.Client.FinishLogin(start.ClientLoginState, response!.LoginResponse, password, out FinishClientLoginResult? finish));
        Assert.IsTrue(TestFlow.Server.FinishSealedLogin(setup, user, response.SealedLoginState, finish!.FinishLoginRequest, _ => true, out string? sessionKey));
        Assert.AreEqual(finish.SessionKey, sessionKey);
        Assert.AreEqual(exportKey, finish.ExportKey);
    }
}
