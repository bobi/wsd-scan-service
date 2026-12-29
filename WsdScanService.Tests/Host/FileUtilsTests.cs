using WsdScanService.Host.Utils;

namespace WsdScanService.Tests.Host;

public class FileUtilsTests : IDisposable
{
    private readonly string _dir;

    public FileUtilsTests()
    {
        _dir = Path.Combine(Path.GetTempPath(), $"wsd-fileutils-{Guid.NewGuid()}");
        Directory.CreateDirectory(_dir);
    }

    public void Dispose()
    {
        if (Directory.Exists(_dir))
        {
            Directory.Delete(_dir, recursive: true);
        }
    }

    [Fact]
    public void MoveToUniqueFile_MovesDirectlyWhenTargetDoesNotExist()
    {
        var source = Path.Combine(_dir, "src.tmp");
        var target = Path.Combine(_dir, "scan.jpg");
        File.WriteAllText(source, "payload");

        var result = FileUtils.MoveToUniqueFile(source, target);

        Assert.Equal(target, result);
        Assert.False(File.Exists(source));
        Assert.Equal("payload", File.ReadAllText(target));
    }

    [Fact]
    public void MoveToUniqueFile_AppendsIncrementingSuffixOnCollision()
    {
        var target = Path.Combine(_dir, "scan.jpg");
        File.WriteAllText(target, "first");
        File.WriteAllText(Path.Combine(_dir, "scan-1.jpg"), "second");

        var source = Path.Combine(_dir, "src.tmp");
        File.WriteAllText(source, "third");

        var result = FileUtils.MoveToUniqueFile(source, target);

        Assert.Equal(Path.Combine(_dir, "scan-2.jpg"), result);
        Assert.Equal("third", File.ReadAllText(result));
    }
}
