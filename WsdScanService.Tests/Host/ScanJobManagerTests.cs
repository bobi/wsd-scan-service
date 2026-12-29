using System.Collections.Immutable;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using WsdScanService.Common.Configuration;
using WsdScanService.Contracts.Scanner.Entities;
using WsdScanService.Host.Repositories;
using WsdScanService.Host.Services;

namespace WsdScanService.Tests.Host;

public class ScanJobManagerTests : IDisposable
{
    private readonly string _outputDir;

    public ScanJobManagerTests()
    {
        _outputDir = Path.Combine(Path.GetTempPath(), $"wsd-scan-tests-{Guid.NewGuid()}");
        Directory.CreateDirectory(_outputDir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_outputDir))
        {
            Directory.Delete(_outputDir, recursive: true);
        }
    }

    private Device CreateDevice(string clientContext = "profile-1") =>
        new()
        {
            DeviceId = "dev-1",
            Type = "ScanDeviceType",
            MexAddress = "http://192.168.1.50:80/mex",
            ModelName = "Canon",
            SerialNumber = "SN1",
            ScanServiceAddress = "http://192.168.1.50:80/scan",
            Subscriptions = ImmutableDictionary<SubscriptionEventType, Subscription>.Empty.Add(
                SubscriptionEventType.ScanAvailableEvent,
                new Subscription
                {
                    Identifier = "sub-1",
                    Expires = DateTime.UtcNow.AddMinutes(5),
                    DestinationTokens = ImmutableDictionary<string, string>.Empty.Add(clientContext, "dest-tok-1")
                }
            ),
            ScanTickets = ImmutableDictionary<string, ScanTicket>.Empty.Add(
                clientContext,
                new ScanTicket(ScanTicket.DefaultScanTicket) { Resolution = 300 }
            )
        };

    private IOptions<ScanServiceConfiguration> CreateOptions() =>
        Options.Create(
            new ScanServiceConfiguration
            {
                Ip = "127.0.0.1",
                OutputDir = _outputDir,
                ScanEndpoint = "/wsd/scan",
                ScanProfiles = []
            }
        );

    [Fact]
    public async Task StartNewJob_RetrievesAllImagesMovesToOutputAndDeletesTempFiles()
    {
        var repo = new DeviceRepository();
        repo.Add(CreateDevice());

        var tempFiles = new List<string>();
        var retrievedCount = 0;

        var scanner = new FakeWsScanner
        {
            OnCreateScanJob = (_, _, _, _) => Task.FromResult(
                new ScanJob { JobId = 42, JobToken = "tok-42", ImagesToTransfer = 2 }
            ),
            OnRetrieveImage = async (_, _) =>
            {
                var idx = Interlocked.Increment(ref retrievedCount);
                // First file has no extension (should default to .jpg), second carries .png
                var ext = idx == 2 ? ".png" : "";
                var tempPath = Path.Combine(Path.GetTempPath(), $"wsd-test-img-{Guid.NewGuid()}{ext}");
                await File.WriteAllBytesAsync(tempPath, [0xFF, 0xD8, 0xFF, (byte)idx]);
                tempFiles.Add(tempPath);
                return tempPath;
            }
        };

        var manager = new ScanJobManager(NullLogger<ScanJobManager>.Instance, CreateOptions(), repo, scanner);
        await manager.StartAsync(CancellationToken.None);

        try
        {
            manager.StartNewJob("192.168.1.50", "profile-1", "scan-id-1", "Platen");

            var deadline = DateTime.UtcNow.AddSeconds(5);
            while (Directory.GetFiles(_outputDir).Length < 2 && DateTime.UtcNow < deadline)
            {
                await Task.Delay(25);
            }
        }
        finally
        {
            await manager.StopAsync(CancellationToken.None);
        }

        var outputFiles = Directory.GetFiles(_outputDir);
        Assert.Equal(2, outputFiles.Length);
        Assert.Contains(outputFiles, f => f.EndsWith(".jpg", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(outputFiles, f => f.EndsWith(".png", StringComparison.OrdinalIgnoreCase));
        Assert.All(tempFiles, f => Assert.False(File.Exists(f)));
        Assert.Empty(scanner.CancelledJobs);
    }

    [Fact]
    public async Task StartNewJob_WhenRetrievedImageIsEmpty_CancelsJobAndCleansTempFile()
    {
        var repo = new DeviceRepository();
        repo.Add(CreateDevice());

        var emptyTempFile = Path.Combine(Path.GetTempPath(), $"wsd-empty-{Guid.NewGuid()}");
        await File.WriteAllBytesAsync(emptyTempFile, []);

        var cancelled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var scanner = new FakeWsScanner
        {
            OnCreateScanJob = (_, _, _, _) => Task.FromResult(
                new ScanJob { JobId = 77, JobToken = "tok-77", ImagesToTransfer = 1 }
            ),
            OnRetrieveImage = (_, _) => Task.FromResult(emptyTempFile),
            OnCancelScanJob = (_, _) =>
            {
                cancelled.TrySetResult();
                return Task.CompletedTask;
            }
        };

        var manager = new ScanJobManager(NullLogger<ScanJobManager>.Instance, CreateOptions(), repo, scanner);
        await manager.StartAsync(CancellationToken.None);

        try
        {
            manager.StartNewJob("192.168.1.50", "profile-1", "scan-id-2", null);
            await cancelled.Task.WaitAsync(TimeSpan.FromSeconds(5));
        }
        finally
        {
            await manager.StopAsync(CancellationToken.None);
        }

        Assert.Single(scanner.CancelledJobs);
        Assert.Equal(77, scanner.CancelledJobs[0].Job.JobId);
        Assert.False(File.Exists(emptyTempFile));
        Assert.Empty(Directory.GetFiles(_outputDir));
    }

    [Fact]
    public async Task StartNewJob_UnknownDeviceAddress_DoesNothing()
    {
        var repo = new DeviceRepository();
        var createCalled = false;
        var scanner = new FakeWsScanner
        {
            OnCreateScanJob = (_, _, _, _) =>
            {
                createCalled = true;
                return Task.FromResult(new ScanJob { JobId = 1, JobToken = "t", ImagesToTransfer = 1 });
            }
        };

        var manager = new ScanJobManager(NullLogger<ScanJobManager>.Instance, CreateOptions(), repo, scanner);
        manager.StartNewJob("10.0.0.99", "profile-1", "scan-id", null);

        await Task.Delay(100);
        Assert.False(createCalled);
    }
}
