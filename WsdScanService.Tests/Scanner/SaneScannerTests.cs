using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using WsdScanService.Common.Configuration;
using WsdScanService.Contracts.Scanner.Entities;
using WsdScanService.Scanner.Services;

namespace WsdScanService.Tests.Scanner;

public class SaneScannerTests
{
    private static SaneScanner CreateScanner(SaneConfiguration? saneConfig = null) =>
        new(
            NullLogger<SaneScanner>.Instance,
            Options.Create(
                new ScanServiceConfiguration
                {
                    Ip = "127.0.0.1",
                    OutputDir = Path.GetTempPath(),
                    ScanEndpoint = "/wsd/scan",
                    ScanProfiles = [],
                    Sane = saneConfig
                }
            )
        );

    [Fact]
    public async Task CreateScanJobAsync_ReturnsValidJobWithPositiveIdAndToken()
    {
        var scanner = CreateScanner(new SaneConfiguration { Device = "pixma:test_{Ip}" });

        var job = await scanner.CreateScanJobAsync(ScanTicket.DefaultScanTicket);

        Assert.True(job.JobId > 0);
        Assert.False(string.IsNullOrWhiteSpace(job.JobToken));
        Assert.Equal(1, job.ImagesToTransfer);
    }

    [Fact]
    public async Task CancelScanJobAsync_RemovesJobSoRetrieveThrows()
    {
        var scanner = CreateScanner(new SaneConfiguration { Device = "pixma:test_{Ip}" });
        var job = await scanner.CreateScanJobAsync(ScanTicket.DefaultScanTicket);

        await scanner.CancelScanJobAsync("http://192.168.1.50/wsd/scan", job);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(
            () => scanner.RetrieveImage("http://192.168.1.50/wsd/scan", job)
        );
        Assert.Contains("Scan job not found", ex.Message);
    }

    [Fact]
    public async Task RetrieveImage_ThrowsWhenSaneDeviceNotConfigured()
    {
        var scanner = CreateScanner(saneConfig: null);
        var job = await scanner.CreateScanJobAsync(ScanTicket.DefaultScanTicket);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(
            () => scanner.RetrieveImage("http://192.168.1.50/wsd/scan", job)
        );
        Assert.Contains("not configured", ex.Message);
    }
}
