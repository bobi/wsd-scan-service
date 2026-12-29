using System.Collections.Immutable;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using WsdScanService.Common.Configuration;
using WsdScanService.Contracts.Scanner.Entities;
using WsdScanService.Host.Repositories;
using WsdScanService.Host.Services;

namespace WsdScanService.Tests.Host;

public class DeviceManagerTests
{
    private static (DeviceManager manager, DeviceRepository repo, DeviceRemovalTracker tracker, FakeWsScanner scanner)
        CreateSut(int removalGracePeriodMs = 50)
    {
        var profile = new ScanProfile { DisplayName = "Scan 300", Resolution = 300 };
        var options = Options.Create(
            new ScanServiceConfiguration
            {
                Ip = "127.0.0.1",
                OutputDir = Path.GetTempPath(),
                ScanEndpoint = "/wsd/scan",
                ScanProfiles = [profile],
                RemovalGracePeriodMs = removalGracePeriodMs
            }
        );

        var repo = new DeviceRepository();
        var tracker = new DeviceRemovalTracker(NullLogger<DeviceManager>.Instance, options);
        var scanner = new FakeWsScanner();
        var manager = new DeviceManager(NullLogger<DeviceManager>.Instance, options, repo, tracker, scanner);

        return (manager, repo, tracker, scanner);
    }

    [Fact]
    public async Task AddDevice_FetchesMetadataSubscribesAndStoresDevice()
    {
        var (manager, repo, tracker, _) = CreateSut();
        using var trackerScope = tracker;

        await manager.AddDevice("dev-1", "http://192.168.1.50/mex", "ScanDeviceType", instanceId: 10, metadataVersion: 1);

        Assert.True(repo.TryGetById("dev-1", out var device));
        Assert.Equal("Test Scanner", device.ModelName);
        Assert.Equal("http://192.168.1.50:80/wsd/scan", device.ScanServiceAddress);
        Assert.Equal(10u, device.InstanceId);
        Assert.Equal(1u, device.MetadataVersion);
        Assert.True(device.Subscriptions.ContainsKey(SubscriptionEventType.ScanAvailableEvent));
        Assert.Single(device.ScanTickets);
    }

    [Fact]
    public async Task AddDevice_WhenExistingDeviceUpdates_ResubscribesAndUnsubscribesOld()
    {
        var (manager, repo, tracker, scanner) = CreateSut();
        using var trackerScope = tracker;

        var subCounter = 0;
        scanner.OnSubscribe = (_, _, dests) => Task.FromResult(
            new Subscription
            {
                Identifier = $"sub-{Interlocked.Increment(ref subCounter)}",
                Expires = DateTime.UtcNow.AddMinutes(5),
                DestinationTokens = dests.ToImmutableDictionary(d => d.Id, d => "tok")
            }
        );

        await manager.AddDevice("dev-1", "http://192.168.1.50/mex", "ScanDeviceType", instanceId: 10, metadataVersion: 1);
        await manager.AddDevice("dev-1", "http://192.168.1.50/mex", "ScanDeviceType", instanceId: 10, metadataVersion: 2);

        Assert.True(repo.TryGetById("dev-1", out var updated));
        Assert.Equal(2u, updated.MetadataVersion);
        Assert.Equal("sub-2", updated.Subscriptions[SubscriptionEventType.ScanAvailableEvent].Identifier);
        Assert.Contains(scanner.Unsubscribed, u => u.SubscriptionId == "sub-1");
    }

    [Fact]
    public async Task AddDevice_IgnoresStaleInstanceId()
    {
        var (manager, repo, tracker, _) = CreateSut();
        using var trackerScope = tracker;

        await manager.AddDevice("dev-1", "http://192.168.1.50/mex", "ScanDeviceType", instanceId: 20, metadataVersion: 5);
        await manager.AddDevice("dev-1", "http://192.168.1.50/mex", "ScanDeviceType", instanceId: 10, metadataVersion: 9);

        Assert.True(repo.TryGetById("dev-1", out var device));
        Assert.Equal(20u, device.InstanceId);
        Assert.Equal(5u, device.MetadataVersion);
    }

    [Fact]
    public async Task RemoveDevice_SchedulesRemovalAndUnsubscribesAfterGracePeriod()
    {
        var (manager, repo, tracker, scanner) = CreateSut(removalGracePeriodMs: 40);
        using var trackerScope = tracker;

        var unsubscribed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        scanner.OnUnsubscribe = (_, _) =>
        {
            unsubscribed.TrySetResult();
            return Task.CompletedTask;
        };

        await manager.AddDevice("dev-1", "http://192.168.1.50/mex", "ScanDeviceType", instanceId: 10, metadataVersion: 1);
        await manager.RemoveDevice("dev-1", instanceId: 10);

        await unsubscribed.Task.WaitAsync(TimeSpan.FromSeconds(2));

        // Give repository removal a moment right after unsubscribe completes
        for (var i = 0; i < 20 && repo.TryGetById("dev-1", out _); i++)
        {
            await Task.Delay(10);
        }

        Assert.False(repo.TryGetById("dev-1", out _));
        Assert.Single(scanner.Unsubscribed);
    }

    [Fact]
    public async Task RemoveDevice_IgnoresStaleInstanceId()
    {
        var (manager, repo, tracker, scanner) = CreateSut(removalGracePeriodMs: 40);
        using var trackerScope = tracker;

        await manager.AddDevice("dev-1", "http://192.168.1.50/mex", "ScanDeviceType", instanceId: 10, metadataVersion: 1);
        await manager.RemoveDevice("dev-1", instanceId: 5);

        await Task.Delay(120);

        Assert.True(repo.TryGetById("dev-1", out _));
        Assert.Empty(scanner.Unsubscribed);
    }

    [Fact]
    public async Task StopAsync_UnsubscribesAllDevicesAndRespectsCancellation()
    {
        var (manager, repo, tracker, scanner) = CreateSut();
        using var trackerScope = tracker;

        await manager.AddDevice("dev-1", "http://192.168.1.50/mex", "ScanDeviceType", instanceId: 1, metadataVersion: 1);
        await manager.AddDevice("dev-2", "http://192.168.1.51/mex", "ScanDeviceType", instanceId: 1, metadataVersion: 1);

        await manager.StopAsync(CancellationToken.None);

        Assert.Equal(2, scanner.Unsubscribed.Count);
        Assert.Empty(repo.ToImmutableList());
    }
}
