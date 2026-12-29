using System.Collections.Immutable;
using WsdScanService.Contracts.Scanner;
using WsdScanService.Contracts.Scanner.Entities;

namespace WsdScanService.Tests.Host;

internal sealed class FakeWsScanner : IWsScanner
{
    public Func<string, string, Task<ScanDeviceMetadata>>? OnGetMetadata { get; set; }
    public Func<string, SubscriptionEventType, IEnumerable<ScanDestination>, Task<Subscription>>? OnSubscribe { get; set; }
    public Func<string, string, Task>? OnUnsubscribe { get; set; }
    public Func<string, string, Task<DateTime>>? OnRenew { get; set; }
    public Func<string, string, string, ScanTicket, Task<ScanJob>>? OnCreateScanJob { get; set; }
    public Func<string, ScanJob, Task>? OnCancelScanJob { get; set; }
    public Func<string, ScanJob, Task<string>>? OnRetrieveImage { get; set; }

    public List<(string Address, string SubscriptionId)> Unsubscribed { get; } = [];
    public List<(string Address, ScanJob Job)> CancelledJobs { get; } = [];

    public Task<ScanDeviceMetadata> GetScanDeviceMetadataAsync(string deviceId, string mexAddress) =>
        OnGetMetadata?.Invoke(deviceId, mexAddress)
        ?? Task.FromResult(
            new ScanDeviceMetadata
            {
                ModelName = "Test Scanner",
                SerialNumber = "SN-001",
                ScanServiceAddress = "http://192.168.1.50:80/wsd/scan"
            }
        );

    public Task<Subscription> SubscribeAsync(
        string scanServiceAddress,
        SubscriptionEventType eventType,
        IEnumerable<ScanDestination> scanDestinations
    ) =>
        OnSubscribe?.Invoke(scanServiceAddress, eventType, scanDestinations)
        ?? Task.FromResult(
            new Subscription
            {
                Identifier = $"urn:uuid:{Guid.NewGuid()}",
                Expires = DateTime.UtcNow.AddMinutes(5),
                DestinationTokens = scanDestinations.ToImmutableDictionary(d => d.Id, d => $"token-{d.Id}")
            }
        );

    public Task UnsubscribeAsync(string scanServiceAddress, string subscriptionIdentifier)
    {
        Unsubscribed.Add((scanServiceAddress, subscriptionIdentifier));
        return OnUnsubscribe?.Invoke(scanServiceAddress, subscriptionIdentifier) ?? Task.CompletedTask;
    }

    public Task<DateTime> RenewSubscriptionAsync(string scanServiceAddress, string subscriptionIdentifier) =>
        OnRenew?.Invoke(scanServiceAddress, subscriptionIdentifier)
        ?? Task.FromResult(DateTime.UtcNow.AddMinutes(5));

    public Task<ScanJob> CreateScanJobAsync(
        string scanServiceAddress,
        string scanIdentifier,
        string destinationToken,
        ScanTicket scanTicket
    ) =>
        OnCreateScanJob?.Invoke(scanServiceAddress, scanIdentifier, destinationToken, scanTicket)
        ?? Task.FromResult(new ScanJob { JobId = 1, JobToken = "job-token", ImagesToTransfer = 1 });

    public Task CancelScanJobAsync(string scanServiceAddress, ScanJob scanJob)
    {
        CancelledJobs.Add((scanServiceAddress, scanJob));
        return OnCancelScanJob?.Invoke(scanServiceAddress, scanJob) ?? Task.CompletedTask;
    }

    public Task<string> RetrieveImageAsync(string scanServiceAddress, ScanJob scanJob) =>
        OnRetrieveImage?.Invoke(scanServiceAddress, scanJob)
        ?? throw new NotImplementedException();

    public Task GetJobHistoryAsync(string scanServiceAddress) => Task.CompletedTask;
    public Task GetActiveJobsAsync(string scanServiceAddress) => Task.CompletedTask;
}
