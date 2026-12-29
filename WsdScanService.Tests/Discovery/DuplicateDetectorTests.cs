using WsdScanService.Discovery.Utils;

namespace WsdScanService.Tests.Discovery;

public class DuplicateDetectorTests
{
    [Theory]
    [InlineData(0)]
    [InlineData(-5)]
    public void Constructor_ThrowsWhenCapacityIsNotPositive(int capacity)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new DuplicateDetector<string>(capacity));
    }

    [Fact]
    public void AddIfNotDuplicate_RejectsDuplicatesAndAcceptsNewItems()
    {
        var detector = new DuplicateDetector<string>(3);

        Assert.True(detector.AddIfNotDuplicate("msg-1"));
        Assert.False(detector.AddIfNotDuplicate("msg-1"));
        Assert.True(detector.AddIfNotDuplicate("msg-2"));
    }

    [Fact]
    public void AddIfNotDuplicate_EvictsOldestItemWhenCapacityExceeded()
    {
        var detector = new DuplicateDetector<string>(2);

        Assert.True(detector.AddIfNotDuplicate("msg-1"));
        Assert.True(detector.AddIfNotDuplicate("msg-2"));
        Assert.True(detector.AddIfNotDuplicate("msg-3")); // evicts msg-1

        Assert.False(detector.AddIfNotDuplicate("msg-2"));
        Assert.False(detector.AddIfNotDuplicate("msg-3"));
        Assert.True(detector.AddIfNotDuplicate("msg-1")); // re-added after eviction
    }

    [Fact]
    public void Remove_AllowsItemToBeAddedAgain()
    {
        var detector = new DuplicateDetector<string>(2);

        Assert.True(detector.AddIfNotDuplicate("msg-1"));
        Assert.True(detector.Remove("msg-1"));
        Assert.False(detector.Remove("msg-1"));
        Assert.True(detector.AddIfNotDuplicate("msg-1"));
    }

    [Fact]
    public void Clear_RemovesAllTrackedItems()
    {
        var detector = new DuplicateDetector<string>(2);

        Assert.True(detector.AddIfNotDuplicate("msg-1"));
        Assert.True(detector.AddIfNotDuplicate("msg-2"));

        detector.Clear();

        Assert.True(detector.AddIfNotDuplicate("msg-1"));
        Assert.True(detector.AddIfNotDuplicate("msg-2"));
    }

    [Fact]
    public void NullValue_ThrowsArgumentNullException()
    {
        var detector = new DuplicateDetector<string>(2);

        Assert.Throws<ArgumentNullException>(() => detector.AddIfNotDuplicate(null!));
        Assert.Throws<ArgumentNullException>(() => detector.Remove(null!));
    }

    [Fact]
    public async Task ConcurrentAdds_OnlyOneCallerSucceedsPerKey()
    {
        var detector = new DuplicateDetector<string>(100);
        const int workers = 16;

        var tasks = Enumerable.Range(0, workers)
            .Select(_ => Task.Run(() => detector.AddIfNotDuplicate("shared-id")))
            .ToArray();

        var results = await Task.WhenAll(tasks);

        Assert.Equal(1, results.Count(r => r));
    }
}
