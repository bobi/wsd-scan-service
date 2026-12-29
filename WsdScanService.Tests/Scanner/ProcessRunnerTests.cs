using System.Diagnostics;
using Microsoft.Extensions.Logging.Abstractions;
using WsdScanService.Scanner.Utils;

namespace WsdScanService.Tests.Scanner;

public class ProcessRunnerTests
{
    [Fact]
    public void ReplaceNamedParameters_SubstitutesAllTokens()
    {
        var result = ProcessRunner.ReplaceNamedParameters(
            "pixma:MF220_{Ip} -> {OutputPath}",
            new Dictionary<string, string>
            {
                ["Ip"] = "192.168.1.50",
                ["OutputPath"] = "/tmp/out.jpg"
            }
        );

        Assert.Equal("pixma:MF220_192.168.1.50 -> /tmp/out.jpg", result);
    }

    [Fact]
    public async Task RunAsync_SucceedsOnZeroExitCode()
    {
        var info = new ProcessStartInfo
        {
            FileName = "/bin/sh",
            ArgumentList = { "-c", "echo ok" }
        };

        await ProcessRunner.RunAsync(info, "TestOk", TimeSpan.FromSeconds(5), NullLogger.Instance);
    }

    [Fact]
    public async Task RunAsync_ThrowsOnNonZeroExitCode()
    {
        var info = new ProcessStartInfo
        {
            FileName = "/bin/sh",
            ArgumentList = { "-c", "echo err >&2; exit 42" }
        };

        var ex = await Assert.ThrowsAsync<InvalidExitCodeException>(
            () => ProcessRunner.RunAsync(info, "TestFail", TimeSpan.FromSeconds(5), NullLogger.Instance)
        );

        Assert.Contains("42", ex.Message);
    }

    [Fact]
    public async Task RunAsync_KillsProcessAndThrowsOnTimeout()
    {
        var info = new ProcessStartInfo
        {
            FileName = "/bin/sh",
            ArgumentList = { "-c", "sleep 10" }
        };

        var ex = await Assert.ThrowsAsync<InvalidExitCodeException>(
            () => ProcessRunner.RunAsync(info, "TestTimeout", TimeSpan.FromMilliseconds(150), NullLogger.Instance)
        );

        Assert.Contains("timed out", ex.Message);
    }
}
