using OPAQUE.Net.Helpers;
using System.Security.Cryptography;
using static Test.Support.Encoding;

namespace Test.CSharpCore;

[TestClass]
public class StrictBase64UrlTests
{
    [TestMethod]
    public void RoundTripsEveryLengthIntoPinnedMemory()
    {
        for (int length = 0; length < 200; length++)
        {
            byte[] bytes = RandomNumberGenerator.GetBytes(length);
            string text = StrictBase64Url.Encode(bytes);
            Assert.AreEqual(Encode(bytes), text);
            byte[]? decoded = StrictBase64Url.Decode(text);
            CollectionAssert.AreEqual(bytes, decoded);
            Assert.AreEqual(GC.MaxGeneration, GC.GetGeneration(decoded!), "pinned object heap");
        }
    }

    [TestMethod]
    [DataRow("A", DisplayName = "impossible length")]
    [DataRow("AAAAA", DisplayName = "impossible length after a full group")]
    [DataRow("AA==", DisplayName = "padding")]
    [DataRow("AB", DisplayName = "spare bits, one byte")]
    [DataRow("AAB", DisplayName = "spare bits, two bytes")]
    [DataRow("+AAA", DisplayName = "standard alphabet +")]
    [DataRow("/AAA", DisplayName = "standard alphabet /")]
    [DataRow("AA AA", DisplayName = "space")]
    [DataRow("AAAA\n", DisplayName = "newline")]
    [DataRow("AAA\u00c1", DisplayName = "not ASCII")]
    [DataRow("\uff21AAA", DisplayName = "full-width letter")]
    public void RefusesAnythingElse(string text) => Assert.IsNull(StrictBase64Url.Decode(text));
}
