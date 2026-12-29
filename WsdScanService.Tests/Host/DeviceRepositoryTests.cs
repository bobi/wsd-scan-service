using WsdScanService.Contracts.Scanner.Entities;
using WsdScanService.Host.Repositories;

namespace WsdScanService.Tests.Host;

public class DeviceRepositoryTests
{
    private static Device CreateDevice(string id = "dev-1", string mexAddress = "http://192.168.1.10:80/wsd/mex") =>
        new()
        {
            DeviceId = id,
            Type = "ScanDeviceType",
            MexAddress = mexAddress,
            ModelName = "Canon MF220",
            SerialNumber = "RUV39748",
            ScanServiceAddress = "http://192.168.1.10:80/wsd/scan",
            InstanceId = 1,
            MetadataVersion = 1
        };

    [Fact]
    public void Add_IndexesDeviceByIdAndHostAddress()
    {
        var repo = new DeviceRepository();
        var device = CreateDevice();

        repo.Add(device);

        Assert.True(repo.TryGetById("dev-1", out var byId));
        Assert.Equal(device, byId);

        Assert.True(repo.TryGetByHostAddress("192.168.1.10", out var byAddress));
        Assert.Equal(device, byAddress);
    }

    [Fact]
    public void Update_EvictsOldHostAddressWhenIpChanges()
    {
        var repo = new DeviceRepository();
        var original = CreateDevice(mexAddress: "http://192.168.1.10:80/wsd/mex");
        repo.Add(original);

        var updated = original with { MexAddress = "http://192.168.1.20:80/wsd/mex", MetadataVersion = 2 };
        repo.Update(updated);

        Assert.False(repo.TryGetByHostAddress("192.168.1.10", out _));
        Assert.True(repo.TryGetByHostAddress("192.168.1.20", out var found));
        Assert.Equal(2u, found.MetadataVersion);
    }

    [Fact]
    public void UpdateAtomic_UpdatesExistingDeviceAndIgnoresUnknownId()
    {
        var repo = new DeviceRepository();
        repo.Add(CreateDevice());

        repo.UpdateAtomic("dev-1", d => d with { MetadataVersion = 99 });
        repo.UpdateAtomic("missing", d => d with { MetadataVersion = 50 });

        Assert.True(repo.TryGetById("dev-1", out var updated));
        Assert.Equal(99u, updated.MetadataVersion);
        Assert.Single(repo.ToImmutableList());
    }

    [Fact]
    public void TryRemoveById_RemovesFromBothIndexes()
    {
        var repo = new DeviceRepository();
        repo.Add(CreateDevice());

        Assert.True(repo.TryRemoveById("dev-1", out var removed));
        Assert.Equal("dev-1", removed.DeviceId);
        Assert.False(repo.TryGetById("dev-1", out _));
        Assert.False(repo.TryGetByHostAddress("192.168.1.10", out _));
    }

    [Fact]
    public void TryRemoveByAddress_RemovesFromBothIndexes()
    {
        var repo = new DeviceRepository();
        repo.Add(CreateDevice());

        Assert.True(repo.TryRemoveByAddress("192.168.1.10", out var removed));
        Assert.Equal("dev-1", removed.DeviceId);
        Assert.False(repo.TryGetById("dev-1", out _));
        Assert.False(repo.TryGetByHostAddress("192.168.1.10", out _));
    }
}
