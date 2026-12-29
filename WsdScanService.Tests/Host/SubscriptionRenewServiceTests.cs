using System.Collections.Immutable;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using WsdScanService.Common.Configuration;
using WsdScanService.Contracts.Scanner.Entities;
using WsdScanService.Host.Repositories;
using WsdScanService.Host.Services;

namespace WsdScanService.Tests.Host;

public class SubscriptionRenewServiceTests
{
    private static Device CreateDeviceWithExpiry(string id, DateTime expiresUtc) =>
        new()
        {
            DeviceId = id,
            Type = "ScanDeviceType",
            MexAddress = "http://192.168.1.50/mex",
            ModelName = "Canon",
            SerialNumber = "SN1",
            ScanServiceAddress = "http://192.168.1.50/scan",
            Subscriptions = ImmutableDictionary<SubscriptionEventType, Subscription>.Empty.Add(
                SubscriptionEventType.ScanAvailableEvent,
                new Subscription
                {
                    Identifier = $"sub-{id}",
                    Expires = expiresUtc,
                    DestinationTokens = ImmutableDictionary<string, string>.Empty
                }
            )
        };

    [Fact]
    public async Task ExecuteAsync_RenewsExpiringSubscriptionAndSkipsFreshOne()
    {
        var repo = new DeviceRepository();
        repo.Add(CreateDeviceWithExpiry("expiring", DateTime.UtcNow.AddSeconds(10)));
        repo.Add(CreateDeviceWithExpiry("fresh", DateTime.UtcNow.AddMinutes(30)));

        var renewedIds = new List<string>();
        var renewedSignal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var newExpiry = DateTime.UtcNow.AddMinutes(10);

        var scanner = new FakeWsScanner
        {
            OnRenew = (_, subId) =>
            {
                renewedIds.Add(subId);
                renewedSignal.TrySetResult();
                return Task.FromResult(newExpiry);
            }
        };

        var options = Options.Create(
            new ScanServiceConfiguration
            {
                Ip = "127.0.0.1",
                OutputDir = Path.GetTempPath(),
                ScanEndpoint = "/wsd/scan",
                ScanProfiles = [],
                RenewCheckInterval = 60,
                RenewThreshold = 60
            }
        );

        var service = new SubscriptionRenewService(
            NullLogger<SubscriptionRenewService>.Instance,
            options,
            repo,
            scanner
        );

        await service.StartAsync(CancellationToken.None);
        try
        {
            await renewedSignal.Task.WaitAsync(TimeSpan.FromSeconds(3));
            // Let ApplyRenewals complete
            for (var i = 0; i < 20; i++)
            {
                if (repo.TryGetById("expiring", out var d)
                    && d.Subscriptions[SubscriptionEventType.ScanAvailableEvent].Expires == newExpiry)
                {
                    break;
                }

                await Task.Delay(10);
            }
        }
        finally
        {
            await service.StopAsync(CancellationToken.None);
        }

        Assert.Equal(["sub-expiring"], renewedIds);
        Assert.True(repo.TryGetById("expiring", out var updated));
        Assert.Equal(newExpiry, updated.Subscriptions[SubscriptionEventType.ScanAvailableEvent].Expires);
    }
}
