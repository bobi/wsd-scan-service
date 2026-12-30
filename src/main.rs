use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::time::FormatTime;

use wsd_scan_service::config::{AppConfig, CliArgs};
use wsd_scan_service::discovery::run_discovery;
use wsd_scan_service::host::device_manager::DeviceManager;
use wsd_scan_service::host::removal_tracker::DeviceRemovalTracker;
use wsd_scan_service::host::repository::DeviceRepository;
use wsd_scan_service::host::scan_job_manager::ScanJobManager;
use wsd_scan_service::host::subscription_renew::SubscriptionRenewService;
use wsd_scan_service::models::{
    DeviceHandler, ScanJobStarter, ScannerBackend, SubscriptionEndHandler,
};
use wsd_scan_service::scanner::WsScanner;
use wsd_scan_service::scanner::callback::build_callback_router;
use wsd_scan_service::scanner::converter::ImageConverterService;
use wsd_scan_service::scanner::sane::SaneScanner;
use wsd_scan_service::soap::client::SoapHttpClient;

struct LocalTimer;

impl FormatTime for LocalTimer {
    fn format_time(&self, w: &mut Writer<'_>) -> std::fmt::Result {
        write!(w, "{}", chrono::Local::now().format("%Y-%m-%d %H:%M:%S"))
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("warn,wsd_scan_service=info"));
    tracing_subscriber::fmt()
        .with_timer(LocalTimer)
        .with_env_filter(env_filter)
        .with_target(true)
        .init();

    let cli = CliArgs::parse();
    let config = AppConfig::load(&cli)?;

    info!(
        path = %cli.config.display(),
        "Loaded Configuration:\n{}",
        toml::to_string_pretty(&config)?
    );

    let host_ip = config.ip.clone();
    let listen_port = config.port;
    info!(ip = %host_ip, port = listen_port, "Starting WsdScanService");

    let cancel = CancellationToken::new();

    // Scanner & SOAP client
    let soap_client = SoapHttpClient::new()?;
    let sane_scanner = Arc::new(SaneScanner::new(config.sane.clone()));
    let converter = ImageConverterService::from_current_dir();
    let scanner: Arc<dyn ScannerBackend> = Arc::new(WsScanner::new(
        soap_client,
        Arc::clone(&sane_scanner),
        converter,
        config.clone(),
    ));

    // Host services
    let repository = Arc::new(DeviceRepository::new());
    let removal_tracker = Arc::new(DeviceRemovalTracker::new(Duration::from_millis(
        config.removal_grace_ms,
    )));
    let device_manager = Arc::new(DeviceManager::new(
        config.clone(),
        Arc::clone(&repository),
        Arc::clone(&removal_tracker),
        Arc::clone(&scanner),
    ));
    let renew_service = Arc::new(SubscriptionRenewService::new(
        config.clone(),
        Arc::clone(&repository),
        Arc::clone(&scanner),
    ));
    let (scan_job_manager, scan_job_rx) = ScanJobManager::new(
        config.clone(),
        Arc::clone(&repository),
        Arc::clone(&scanner),
        cancel.clone(),
    );

    // Spawn background tasks
    let sane_task = tokio::spawn(Arc::clone(&sane_scanner).run_expiration_loop(cancel.clone()));
    let renew_task = tokio::spawn(Arc::clone(&renew_service).run(cancel.clone()));
    let job_task = tokio::spawn(Arc::clone(&scan_job_manager).run_processor(scan_job_rx));

    let discovery_handler: Arc<dyn DeviceHandler> = device_manager.clone();
    let discovery_cancel = cancel.clone();
    let discovery_cfg = config.discovery.clone();
    let discovery_task = tokio::spawn(async move {
        if let Err(err) = run_discovery(discovery_cfg, discovery_handler, discovery_cancel).await {
            error!(error = %err, "WS-Discovery exited with error");
        }
    });

    // HTTP callback server
    let job_starter: Arc<dyn ScanJobStarter> = scan_job_manager.clone();
    let subscription_end_handler: Arc<dyn SubscriptionEndHandler> = device_manager.clone();
    let app = build_callback_router(&config.endpoint, job_starter, subscription_end_handler);
    let bind_ip: IpAddr = host_ip
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .with_context(|| format!("Invalid listen IP address '{host_ip}'"))?;
    let bind_addr = SocketAddr::new(bind_ip, listen_port);

    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("Failed to bind HTTP callback server on {bind_addr}"))?;

    let http_cancel = cancel.clone();
    let http_task = tokio::spawn(async move {
        if let Err(err) = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            http_cancel.cancelled().await;
        })
        .await
        {
            error!(error = %err, "HTTP callback server exited with error");
        }
    });

    wait_for_shutdown_signal().await;
    info!("Shutdown signal received, stopping services...");
    cancel.cancel();

    let _ = tokio::join!(sane_task, renew_task, job_task, discovery_task, http_task);
    device_manager.shutdown(Duration::from_secs(10)).await;

    info!("WsdScanService stopped cleanly");
    Ok(())
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
