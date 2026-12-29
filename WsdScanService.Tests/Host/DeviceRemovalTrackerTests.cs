using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using WsdScanService.Common.Configuration;
using WsdScanService.Host.Services;

namespace WsdScanService.Tests.Host;

public class DeviceRemovalTrackerTests
{
    private static IOptions<ScanServiceConfiguration> CreateOptions(int gracePeriodMs) =>
        Options.Create(
            new ScanServiceConfiguration
            {
                Ip = "127.0.0.1",
                OutputDir = Path.GetTempPath(),
                ScanEndpoint = "/wsd/scan",
                ScanProfiles = [],
                RemovalGracePeriodMs = gracePeriodMs
            }
        );

    [Fact]
    public async Task Schedule_ExecutesRemovalAfterGracePeriod()
    {
        using var tracker = new DeviceRemovalTracker(NullLogger<DeviceManager>.Instance, CreateOptions(50));
        var executed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        tracker.Schedule("dev-1", _ =>
        {
            executed.TrySetResult();
            return Task.CompletedTask;
        });

        await executed.Task.WaitAsync(TimeSpan.FromSeconds(2));
    }

    [Fact]
    public async Task Cancel_PreventsScheduledRemovalFromRunning()
    {
        using var tracker = new DeviceRemovalTracker(NullLogger<DeviceManager>.Instance, CreateOptions(150));
        var executed = false;

        tracker.Schedule("dev-1", _ =>
        {
            executed = true;
            return Task.CompletedTask;
        });

        tracker.Cancel("dev-1");
        await Task.Delay(250);

        Assert.False(executed);
    }

    [Fact]
    public async Task Schedule_ReschedulingCancelsPreviousRemoval()
    {
        using var tracker = new DeviceRemovalTracker(NullLogger<DeviceManager>.Instance, CreateOptions(100));
        var firstRan = false;
        var secondRan = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        tracker.Schedule("dev-1", _ =>
        {
            firstRan = true;
            return Task.CompletedTask;
        });

        tracker.Schedule("dev-1", _ =>
        {
            secondRan.TrySetResult();
            return Task.CompletedTask;
        });

        await secondRan.Task.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.False(firstRan);
    }

    [Fact]
    public async Task Dispose_CancelsPendingRemovals()
    {
        var tracker = new DeviceRemovalTracker(NullLogger<DeviceManager>.Instance, CreateOptions(150));
        var executed = false;

        tracker.Schedule("dev-1", _ =>
        {
            executed = true;
            return Task.CompletedTask;
        });

        tracker.Dispose();
        await Task.Delay(250);

        Assert.False(executed);
    }
}
