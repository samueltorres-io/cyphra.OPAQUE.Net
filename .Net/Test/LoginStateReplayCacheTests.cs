using OPAQUE.Net;

namespace Test
{
    [TestClass]
    public class LoginStateReplayCacheTests
    {
        private sealed class ManualClock : TimeProvider
        {
            public DateTimeOffset Now = new(2030, 1, 1, 0, 0, 0, TimeSpan.Zero);
            public override DateTimeOffset GetUtcNow() => Now;
        }

        [TestMethod]
        public void ReplayCacheAdmitsEachIdOnceEvenUnderContention()
        {
            var cache = new LoginStateReplayCache();
            Assert.ThrowsExactly<ArgumentException>(() => cache.TryConsume(""));
            Assert.ThrowsExactly<ArgumentNullException>(() => cache.TryConsume(null!));

            Assert.IsTrue(cache.TryConsume("a"));
            Assert.IsTrue(cache.TryConsume("b"));
            Assert.IsFalse(cache.TryConsume("a"));

            int winners = 0;
            Parallel.For(0, 256, new ParallelOptions { MaxDegreeOfParallelism = 32 }, _ =>
            {
                if (cache.TryConsume("contended"))
                {
                    Interlocked.Increment(ref winners);
                }
            });
            Assert.AreEqual(1, winners);
        }

        [TestMethod]
        public void ReplayCacheKeepsIdsForTheRetentionWindowThenForgetsThem()
        {
            var clock = new ManualClock();
            var cache = new LoginStateReplayCache(clock);

            Assert.IsTrue(cache.TryConsume("a"));
            clock.Now += TimeSpan.FromMinutes(4);
            Assert.IsFalse(cache.TryConsume("a"), "still inside the 5 minute retention, longer than a state's 120 s");
            clock.Now += TimeSpan.FromMinutes(3);
            Assert.IsTrue(cache.TryConsume("a"), "retention elapsed: the id is pruned and memory stays bounded");
            Assert.IsFalse(cache.TryConsume("a"));
        }

        [TestMethod]
        public void ReplayCacheKeepsIdsWhenTheWallClockStepsBackwards()
        {
            var clock = new ManualClock();
            var cache = new LoginStateReplayCache(clock);

            clock.Now += TimeSpan.FromHours(1);
            Assert.IsTrue(cache.TryConsume("a"));
            clock.Now -= TimeSpan.FromHours(1);
            Assert.IsFalse(cache.TryConsume("a"), "a backward step must not drop ids whose state may still be valid");
            Assert.IsTrue(cache.TryConsume("b"));
        }
    }
}
