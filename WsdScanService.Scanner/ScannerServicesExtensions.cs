using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using WsdScanService.Common.Configuration;
using WsdScanService.Contracts.Scanner;
using WsdScanService.Scanner.Contracts;
using WsdScanService.Scanner.Services;
using WsdScanService.Scanner.Soap;

namespace WsdScanService.Scanner;

public static class ScannerServicesExtensions
{
    public static IServiceCollection AddScannerServices(
        this IServiceCollection services,
        IConfiguration config
    )
    {
        services.AddSingleton(provider =>
        {
            var handler = new SocketsHttpHandler
            {
                PooledConnectionLifetime = TimeSpan.FromMinutes(2)
            };
            var httpClient = new HttpClient(handler)
            {
                // Per-call timeouts are enforced via CancellationTokenSource in SoapHttpClient
                Timeout = Timeout.InfiniteTimeSpan
            };

            return new SoapHttpClient(
                httpClient,
                provider.GetRequiredService<ILogger<SoapHttpClient>>(),
                ownsClient: true
            );
        });

        services.AddSingleton<WsEventingClientService>();
        services.AddSingleton<WsTransferClientService>();
        services.AddSingleton<WsScanClientService>();

        services.AddSingleton<ImageConverterService>();
        services.AddSingleton<IWsScanner, WsScanner>();

        services.AddSingleton<ISaneScanner, SaneScanner>()
            .AddHostedService(provider => provider.GetRequiredService<ISaneScanner>());

        return services;
    }

    public static IEndpointRouteBuilder ConfigureScannerServices(this IEndpointRouteBuilder app)
    {
        var wsdScanServiceHostConfiguration =
            app.ServiceProvider.GetRequiredService<IOptions<ScanServiceConfiguration>>();

        var soapEndpointPath = wsdScanServiceHostConfiguration.Value.ScanEndpoint;

        app.MapPost(soapEndpointPath, WsScanCallbackEndpoint.HandleAsync);

        return app;
    }
}
