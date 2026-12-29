using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Logging.Abstractions;
using DiscoveryUdpClient = WsdScanService.Discovery.Services.UdpClient;
using SocketsUdpClient = System.Net.Sockets.UdpClient;

namespace WsdScanService.Tests.Discovery;

public class UdpClientTests
{
    private static (DiscoveryUdpClient client, SocketsUdpClient rawSocket, int boundPort) CreateLoopbackClient()
    {
        var rawSocket = new SocketsUdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var boundPort = ((IPEndPoint)rawSocket.Client.LocalEndPoint!).Port;
        var targetEndPoint = new IPEndPoint(IPAddress.Parse("239.255.255.250"), boundPort);

        var client = new DiscoveryUdpClient(NullLogger<DiscoveryUdpClient>.Instance, targetEndPoint, rawSocket);
        return (client, rawSocket, boundPort);
    }

    [Fact]
    public async Task StopAsync_DisposesUnderlyingSocketAndIsIdempotentWithDispose()
    {
        var (client, rawSocket, _) = CreateLoopbackClient();
        var underlyingSocket = rawSocket.Client;

        await client.StopAsync(CancellationToken.None);

        // Underlying socket should be disposed after StopAsync
        Assert.Null(rawSocket.Client);
        Assert.Throws<ObjectDisposedException>(() => _ = underlyingSocket.LocalEndPoint);

        // Calling Dispose or StopAsync again must be a safe no-op
        client.Dispose();
        await client.StopAsync(CancellationToken.None);
    }

    [Fact]
    public void Dispose_ReleasesSocketEvenWithoutStartAsync()
    {
        var (client, rawSocket, _) = CreateLoopbackClient();
        var underlyingSocket = rawSocket.Client;

        client.Dispose();

        Assert.Null(rawSocket.Client);
        Assert.Throws<ObjectDisposedException>(() => _ = underlyingSocket.LocalEndPoint);
        client.Dispose(); // idempotent
    }

    [Fact]
    public async Task OperationsAfterDispose_ThrowObjectDisposedException()
    {
        var (client, _, _) = CreateLoopbackClient();
        client.Dispose();

        await Assert.ThrowsAsync<ObjectDisposedException>(() => client.StartAsync(CancellationToken.None));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => client.SendAsync(new byte[] { 1, 2, 3 }).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => client.ReceiveAsync().AsTask());
    }

    [Fact]
    public async Task SendAndReceive_WorkOverLoopbackUntilStopped()
    {
        using var receiverSocket = new SocketsUdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var receiverPort = ((IPEndPoint)receiverSocket.Client.LocalEndPoint!).Port;

        using var senderRawSocket = new SocketsUdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var sender = new DiscoveryUdpClient(
            NullLogger<DiscoveryUdpClient>.Instance,
            new IPEndPoint(IPAddress.Loopback, receiverPort),
            senderRawSocket
        );

        var payload = "hello-wsd"u8.ToArray();
        var bytesSent = await sender.SendAsync(payload, CancellationToken.None);

        Assert.Equal(payload.Length, bytesSent);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        var received = await receiverSocket.ReceiveAsync(cts.Token);
        Assert.Equal(payload, received.Buffer);
    }

    [Fact]
    public async Task StopAsync_ReleasesPortForImmediateRebind()
    {
        var rawSocket = new SocketsUdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var port = ((IPEndPoint)rawSocket.Client.LocalEndPoint!).Port;

        var client = new DiscoveryUdpClient(
            NullLogger<DiscoveryUdpClient>.Instance,
            new IPEndPoint(IPAddress.Parse("239.255.255.250"), port),
            rawSocket
        );

        await client.StopAsync(CancellationToken.None);

        // If the socket leaked, rebinding the same exclusive port would throw SocketException
        using var rebound = new SocketsUdpClient(new IPEndPoint(IPAddress.Loopback, port));
        Assert.Equal(port, ((IPEndPoint)rebound.Client.LocalEndPoint!).Port);
    }
}
