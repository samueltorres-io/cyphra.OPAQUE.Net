using OPAQUE.Net.Types.Parameters;

namespace Test
{
    [TestClass]
    public class KsfConfigTests
    {
        [TestMethod]
        public void CustomKsfRejectsUnsafeParametersBeforeNativeInvocation()
        {
            Assert.ThrowsExactly<ArgumentOutOfRangeException>(() =>
                KSFConfig.Create(KSFConfigType.Custom, -1, 65536, 4));
            Assert.ThrowsExactly<ArgumentOutOfRangeException>(() =>
                KSFConfig.Create(KSFConfigType.Custom, 1, 65535, 4));
            Assert.ThrowsExactly<ArgumentOutOfRangeException>(() =>
                KSFConfig.Create(KSFConfigType.Custom, 1, 1048577, 4));
            Assert.ThrowsExactly<ArgumentOutOfRangeException>(() =>
                KSFConfig.Create(KSFConfigType.Custom, 1, 65536, 17));
        }

        [TestMethod]
        public void RfcDraftProfileRequiresOptInAndInvalidEnumIsRejected()
        {
            Assert.ThrowsExactly<InvalidOperationException>(() => KSFConfig.Create(KSFConfigType.RfcDraftRecommended));
            Assert.ThrowsExactly<InvalidOperationException>(() => KSFConfig.CreateRfcDraftRecommended(false));
            Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => KSFConfig.Create((KSFConfigType)99));
        }

        [TestMethod]
        public void KsfConfigAcceptsBoundsAndRejectsEverythingOutside()
        {
            KSFConfig min = KSFConfig.Create(KSFConfigType.Custom,
                KSFConfig.MinimumIterations, KSFConfig.MinimumMemoryKiB, KSFConfig.MinimumParallelism);
            Assert.AreEqual(KSFConfigType.Custom, min.Type);
            Assert.AreEqual(KSFConfig.MinimumMemoryKiB, min.Memory);
            Assert.AreEqual(KSFConfigType.Custom, KSFConfig.Create(KSFConfigType.Custom,
                KSFConfig.MaximumIterations, KSFConfig.MaximumCustomMemoryKiB, KSFConfig.MaximumParallelism).Type);
            KSFConfig named = KSFConfig.Create(KSFConfigType.MemoryConstrained);
            Assert.AreEqual(KSFConfigType.MemoryConstrained, named.Type);
            Assert.IsNull(named.Iterations);
            Assert.AreEqual(KSFConfigType.RfcDraftRecommended, KSFConfig.CreateRfcDraftRecommended(true).Type);
            Assert.AreEqual(0, (int)KSFConfigType.RfcDraftRecommended);
            Assert.AreEqual(1, (int)KSFConfigType.MemoryConstrained);
            Assert.AreEqual(2, (int)KSFConfigType.Custom);

            Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => KSFConfig.Create(KSFConfigType.Custom, KSFConfig.MaximumIterations + 1, KSFConfig.MinimumMemoryKiB, 1));
            Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => KSFConfig.Create(KSFConfigType.Custom, 1, KSFConfig.MaximumCustomMemoryKiB + 1, 1));
            Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => KSFConfig.Create(KSFConfigType.Custom, KSFConfig.MinimumIterations - 1, KSFConfig.MinimumMemoryKiB, 1));
            Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => KSFConfig.Create(KSFConfigType.Custom, 1, KSFConfig.MinimumMemoryKiB - 1, 1));
            Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => KSFConfig.Create(KSFConfigType.Custom, 1, KSFConfig.MinimumMemoryKiB, KSFConfig.MinimumParallelism - 1));
            Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => KSFConfig.Create(KSFConfigType.Custom, 1, KSFConfig.MinimumMemoryKiB, KSFConfig.MaximumParallelism + 1));
            Assert.ThrowsExactly<ArgumentException>(() => KSFConfig.Create(KSFConfigType.Custom, 1, KSFConfig.MinimumMemoryKiB, null));
            Assert.ThrowsExactly<InvalidOperationException>(() => KSFConfig.CreateRfcDraftRecommended(false));
        }
    }
}
