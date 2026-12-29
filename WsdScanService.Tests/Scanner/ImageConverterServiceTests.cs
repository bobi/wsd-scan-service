using Microsoft.Extensions.Logging.Abstractions;
using WsdScanService.Common.Configuration;
using WsdScanService.Scanner.Services;
using WsdScanService.Scanner.Utils;

namespace WsdScanService.Tests.Scanner;

public class ImageConverterServiceTests : IDisposable
{
    private readonly List<string> _filesToClean = [];

    public void Dispose()
    {
        foreach (var file in _filesToClean)
        {
            if (File.Exists(file))
            {
                File.Delete(file);
            }
        }
    }

    private string CreateTempInput(string content = "raw-image-bytes")
    {
        var path = Path.Combine(Path.GetTempPath(), $"wsd-conv-in-{Guid.NewGuid()}");
        File.WriteAllText(path, content);
        _filesToClean.Add(path);
        return path;
    }

    [Fact]
    public async Task TransformAsync_WithNoConverters_ReturnsOriginalPath()
    {
        var service = new ImageConverterService(NullLogger<ImageConverterService>.Instance);
        var input = CreateTempInput();

        var result = await service.TransformAsync(input, null, null, TimeSpan.FromSeconds(5));

        Assert.Equal(input, result);
        Assert.True(File.Exists(result));
    }

    [Fact]
    public async Task TransformAsync_WithExtensionOnlyConverter_RenamesInputFile()
    {
        var service = new ImageConverterService(NullLogger<ImageConverterService>.Instance);
        var input = CreateTempInput("pnm-data");
        var converters = new Dictionary<string, ImageConverterConfiguration>
        {
            ["default"] = new() { Extension = "pnm" }
        };

        var result = await service.TransformAsync(input, null, converters, TimeSpan.FromSeconds(5));
        _filesToClean.Add(result);

        Assert.Equal(input + ".pnm", result);
        Assert.False(File.Exists(input));
        Assert.Equal("pnm-data", await File.ReadAllTextAsync(result));
    }

    [Fact]
    public async Task TransformAsync_WithUnknownConverterName_FallsBackToInputUnchanged()
    {
        var service = new ImageConverterService(NullLogger<ImageConverterService>.Instance);
        var input = CreateTempInput();
        var converters = new Dictionary<string, ImageConverterConfiguration>
        {
            ["default"] = new() { Extension = "png" }
        };

        var result = await service.TransformAsync(input, "nonexistent", converters, TimeSpan.FromSeconds(5));

        Assert.Equal(input, result);
        Assert.True(File.Exists(input));
    }

    [Fact]
    public async Task TransformAsync_RunsConverterProcessProducesOutputAndDeletesInput()
    {
        var service = new ImageConverterService(NullLogger<ImageConverterService>.Instance);
        var input = CreateTempInput("hello-image");
        var converters = new Dictionary<string, ImageConverterConfiguration>
        {
            ["copy"] = new()
            {
                Path = "/bin/cp",
                Args = ["{InputPath}", "{OutputPath}"],
                Extension = "png"
            }
        };

        var result = await service.TransformAsync(input, "copy", converters, TimeSpan.FromSeconds(5));
        _filesToClean.Add(result);

        Assert.EndsWith(".png", result);
        Assert.False(File.Exists(input));
        Assert.True(File.Exists(result));
        Assert.Equal("hello-image", await File.ReadAllTextAsync(result));
    }

    [Fact]
    public async Task TransformAsync_WhenConverterFails_DeletesBothInputAndPartialOutput()
    {
        var service = new ImageConverterService(NullLogger<ImageConverterService>.Instance);
        var input = CreateTempInput("hello-image");
        var converters = new Dictionary<string, ImageConverterConfiguration>
        {
            ["broken"] = new()
            {
                Path = "/bin/sh",
                Args = ["-c", "echo partial > \"$1\"; exit 1", "_", "{OutputPath}"],
                Extension = "jpg"
            }
        };

        await Assert.ThrowsAsync<InvalidExitCodeException>(
            () => service.TransformAsync(input, "broken", converters, TimeSpan.FromSeconds(5))
        );

        Assert.False(File.Exists(input));
    }
}
