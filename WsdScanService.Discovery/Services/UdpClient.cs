using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using WsdScanService.Discovery.Configuration;
using WsdScanService.Discovery.Protocol;
using SocketsUdpClient = System.Net.Sockets.UdpClient;

namespace WsdScanService.Discovery.Services;

internal sealed class UdpClient : IHostedService, IDisposable
{
    private readonly ILogger<UdpClient> _logger;
    private readonly IPEndPoint _multicastAddressEndPoint;
    private readonly SocketsUdpClient _udpClient;
    private bool _joinedMulticastGroup;
    private int _disposed;

    public UdpClient(ILogger<UdpClient> logger, IOptions<DiscoveryConfiguration> configuration)
        : this(logger, CreateMulticastEndPoint(configuration.Value.IpV6))
    {
    }

    internal UdpClient(
        ILogger<UdpClient> logger,
        IPEndPoint multicastAddressEndPoint,
        SocketsUdpClient? udpClient = null
    )
    {
        _logger = logger;
        _multicastAddressEndPoint = multicastAddressEndPoint;
        _udpClient = udpClient ?? new SocketsUdpClient(_multicastAddressEndPoint.Port, _multicastAddressEndPoint.AddressFamily);
        _udpClient.Client.SendTimeout = 5000;
    }

    private static IPEndPoint CreateMulticastEndPoint(bool ipV6) =>
        ipV6
            ? new IPEndPoint(
                IPAddress.Parse(ProtocolConstants.MulticastIPv6Address.Host),
                ProtocolConstants.MulticastIPv6Address.Port
            )
            : new IPEndPoint(
                IPAddress.Parse(ProtocolConstants.MulticastIPv4Address.Host),
                ProtocolConstants.MulticastIPv4Address.Port
            );

    public ValueTask<int> SendAsync(ReadOnlyMemory<byte> data, CancellationToken ctsToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        return _udpClient.SendAsync(data, _multicastAddressEndPoint, ctsToken);
    }

    public ValueTask<UdpReceiveResult> ReceiveAsync(CancellationToken ctsToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        return _udpClient.ReceiveAsync(ctsToken);
    }

    public Task StartAsync(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        _udpClient.JoinMulticastGroup(_multicastAddressEndPoint.Address);
        _joinedMulticastGroup = true;

        _logger.LogInformation(
            "Started announcing and listening on {IpAddress}:{Port}",
            _multicastAddressEndPoint.Address,
            _multicastAddressEndPoint.Port
        );

        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken)
    {
        Dispose();

        return Task.CompletedTask;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        if (_joinedMulticastGroup)
        {
            _joinedMulticastGroup = false;
            try
            {
                _udpClient.DropMulticastGroup(_multicastAddressEndPoint.Address);
            }
            catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
            {
                _logger.LogDebug(
                    ex,
                    "Failed to drop multicast group {IpAddress} during shutdown",
                    _multicastAddressEndPoint.Address
                );
            }
        }

        _udpClient.Dispose();
    }
}