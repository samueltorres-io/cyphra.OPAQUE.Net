using OPAQUE.Net.Types.Parameters;

namespace Test.Client;

[TestClass]
public class KSFConfigTests
{
    [TestMethod]
    [DataRow(KSFConfig.MinimumIterations, KSFConfig.MinimumMemoryKiB, KSFConfig.MinimumParallelism)]
    [DataRow(KSFConfig.MaximumIterations, KSFConfig.MaximumCustomMemoryKiB, KSFConfig.MaximumParallelism)]
    public void CustomLimitsAreAccepted(int iterations, int memory, int parallelism)
    {
        KSFConfig config = KSFConfig.Create(KSFConfigType.Custom, iterations, memory, parallelism);
        Assert.AreEqual(KSFConfigType.Custom, config.Type);
        Assert.AreEqual(iterations, config.Iterations);
        Assert.AreEqual(memory, config.Memory);
        Assert.AreEqual(parallelism, config.Parallelism);
    }

    [TestMethod]
    [DataRow(-1, KSFConfig.MinimumMemoryKiB, 1)]
    [DataRow(KSFConfig.MinimumIterations - 1, KSFConfig.MinimumMemoryKiB, 1)]
    [DataRow(KSFConfig.MaximumIterations + 1, KSFConfig.MinimumMemoryKiB, 1)]
    [DataRow(1, KSFConfig.MinimumMemoryKiB - 1, 1)]
    [DataRow(1, KSFConfig.MaximumCustomMemoryKiB + 1, 1)]
    [DataRow(1, KSFConfig.MinimumMemoryKiB, KSFConfig.MinimumParallelism - 1)]
    [DataRow(1, KSFConfig.MinimumMemoryKiB, KSFConfig.MaximumParallelism + 1)]
    public void CustomValuesOutsideTheLimitsThrow(int iterations, int memory, int parallelism) =>
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => KSFConfig.Create(KSFConfigType.Custom, iterations, memory, parallelism));

    [TestMethod]
    [DataRow(null, KSFConfig.MinimumMemoryKiB, 1)]
    [DataRow(1, null, 1)]
    [DataRow(1, KSFConfig.MinimumMemoryKiB, null)]
    public void CustomNeedsEveryValue(int? iterations, int? memory, int? parallelism) =>
        Assert.ThrowsExactly<ArgumentException>(() => KSFConfig.Create(KSFConfigType.Custom, iterations, memory, parallelism));

    [TestMethod]
    public void NamedProfileHasNoCustomValues()
    {
        KSFConfig config = KSFConfig.Create(KSFConfigType.MemoryConstrained);
        Assert.AreEqual(KSFConfigType.MemoryConstrained, config.Type);
        Assert.IsNull(config.Iterations);
        Assert.IsNull(config.Memory);
        Assert.IsNull(config.Parallelism);
    }

    [TestMethod]
    public void HighMemoryProfileNeedsAnExplicitOptIn()
    {
        Assert.ThrowsExactly<InvalidOperationException>(() => KSFConfig.Create(KSFConfigType.RfcDraftRecommended));
        Assert.ThrowsExactly<InvalidOperationException>(() => KSFConfig.CreateRfcDraftRecommended(false));
        Assert.AreEqual(KSFConfigType.RfcDraftRecommended, KSFConfig.CreateRfcDraftRecommended(true).Type);
    }

    [TestMethod]
    public void UnknownProfileThrows() =>
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => KSFConfig.Create((KSFConfigType)99));

    [TestMethod]
    public void ProfileNumbersAreTheOnesTheNativeLibraryExpects()
    {
        Assert.AreEqual(0, (int)KSFConfigType.RfcDraftRecommended);
        Assert.AreEqual(1, (int)KSFConfigType.MemoryConstrained);
        Assert.AreEqual(2, (int)KSFConfigType.Custom);
    }
}
