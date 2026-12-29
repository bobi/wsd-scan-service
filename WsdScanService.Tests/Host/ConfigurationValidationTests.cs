using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using WsdScanService.Common.Configuration;
using WsdScanService.Contracts.Scanner;
using WsdScanService.Host;

namespace WsdScanService.Tests.Host;

public class ConfigurationValidationTests
{
    private static ScanServiceConfiguration BuildAndValidate(Dictionary<string, string?> values)
    {
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(values)
            .Build();

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IWsScanner, FakeWsScanner>();
        services.AddHostServices(config);

        using var provider = services.BuildServiceProvider();
        return provider.GetRequiredService<IOptions<ScanServiceConfiguration>>().Value;
    }

    [Fact]
    public void ValidConfiguration_Succeeds()
    {
        var config = BuildAndValidate(
            new Dictionary<string, string?>
            {
                ["WsdScanService:Ip"] = "127.0.0.1",
                ["WsdScanService:OutputDir"] = Path.GetTempPath(),
                ["WsdScanService:ScanEndpoint"] = "/wsd/scan",
                ["WsdScanService:Sane:UseSaneBackend"] = "true",
                ["WsdScanService:Sane:Device"] = "pixma:test",
                ["WsdScanService:Sane:Format"] = "pnm",
                ["WsdScanService:Sane:ImageConverters:default:Path"] = "magick",
                ["WsdScanService:Sane:ImageConverters:default:Extension"] = "jpg"
            }
        );

        Assert.Equal("127.0.0.1", config.Ip);
    }

    [Fact]
    public void MissingOutputDir_FailsValidation()
    {
        var missingDir = Path.Combine(Path.GetTempPath(), $"does-not-exist-{Guid.NewGuid()}");

        Assert.Throws<OptionsValidationException>(() =>
            BuildAndValidate(
                new Dictionary<string, string?>
                {
                    ["WsdScanService:Ip"] = "127.0.0.1",
                    ["WsdScanService:OutputDir"] = missingDir,
                    ["WsdScanService:ScanEndpoint"] = "/wsd/scan"
                }
            )
        );
    }

    [Fact]
    public void ForcedSaneFormatWithoutDefaultConverter_FailsValidation()
    {
        Assert.Throws<OptionsValidationException>(() =>
            BuildAndValidate(
                new Dictionary<string, string?>
                {
                    ["WsdScanService:Ip"] = "127.0.0.1",
                    ["WsdScanService:OutputDir"] = Path.GetTempPath(),
                    ["WsdScanService:ScanEndpoint"] = "/wsd/scan",
                    ["WsdScanService:Sane:UseSaneBackend"] = "true",
                    ["WsdScanService:Sane:Device"] = "pixma:test",
                    ["WsdScanService:Sane:Format"] = "pnm"
                }
            )
        );
    }

    [Theory]
    [InlineData(".jpg")]
    [InlineData("../png")]
    [InlineData("jp g")]
    public void InvalidConverterExtension_FailsValidation(string badExtension)
    {
        Assert.Throws<OptionsValidationException>(() =>
            BuildAndValidate(
                new Dictionary<string, string?>
                {
                    ["WsdScanService:Ip"] = "127.0.0.1",
                    ["WsdScanService:OutputDir"] = Path.GetTempPath(),
                    ["WsdScanService:ScanEndpoint"] = "/wsd/scan",
                    ["WsdScanService:Wsd:ImageConverters:default:Extension"] = badExtension
                }
            )
        );
    }
}
