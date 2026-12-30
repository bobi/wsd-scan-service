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
use wsd_scan_service::mfnp::run_mfnp;
use wsd_scan_service::models::{
    DeviceHandler, DirectScanJobStarter, ScanExecutor, ScanJobStarter, SubscriptionEndHandler,
    WsdDeviceClient,
};
use wsd_scan_service::scanner::callback::build_callback_router;
use wsd_scan_service::scanner::converter::ImageConverterService;
use wsd_scan_service::scanner::sane::SaneScanner;
use wsd_scan_service::scanner::{SaneScannerBackend, WsScanner};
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

    let wsd_enabled = config.wsd_enabled();
    let mfnp_enabled = config.mfnp_enabled();
    info!(
        ip = %config.ip,
        port = config.port,
        wsd = wsd_enabled,
        mfnp = mfnp_enabled,
        "Starting WsdScanService"
    );

    let cancel = CancellationToken::new();

    // Scanner & SOAP client
    let soap_client = SoapHttpClient::new()?;
    let sane_scanner = Arc::new(SaneScanner::new(config.sane.clone()));
    let converter = ImageConverterService::from_current_dir();
    let ws_scanner = Arc::new(WsScanner::new(
        soap_client,
        Arc::clone(&sane_scanner),
        converter.clone(),
        config.clone(),
    ));
    let wsd_client: Arc<dyn WsdDeviceClient> = ws_scanner.clone();
    let scan_executor: Arc<dyn ScanExecutor> = ws_scanner;

    // Shared job queue & SANE expiration loop
    let repository = Arc::new(DeviceRepository::new());
    let (scan_job_manager, scan_job_rx) = ScanJobManager::new(
        config.clone(),
        Arc::clone(&repository),
        Arc::clone(&scan_executor),
        cancel.clone(),
    );

    let sane_task = tokio::spawn(Arc::clone(&sane_scanner).run_expiration_loop(cancel.clone()));
    let job_task = tokio::spawn(Arc::clone(&scan_job_manager).run_processor(scan_job_rx));

    // Optional WSD stack (WS-Discovery + WS-Eventing renewal + HTTP callback server)
    let mut wsd_device_manager = None;
    let mut wsd_tasks = Vec::new();
    if wsd_enabled {
        let removal_tracker = Arc::new(DeviceRemovalTracker::new(Duration::from_millis(
            config.removal_grace_ms,
        )));
        let device_manager = Arc::new(DeviceManager::new(
            config.clone(),
            Arc::clone(&repository),
            Arc::clone(&removal_tracker),
            Arc::clone(&wsd_client),
        ));
        let renew_service = Arc::new(SubscriptionRenewService::new(
            config.clone(),
            Arc::clone(&repository),
            Arc::clone(&wsd_client),
        ));

        wsd_tasks.push(tokio::spawn(
            Arc::clone(&renew_service).run(cancel.clone()),
        ));

        let discovery_handler: Arc<dyn DeviceHandler> = device_manager.clone();
        let discovery_cancel = cancel.clone();
        let discovery_cfg = config.discovery.clone();
        wsd_tasks.push(tokio::spawn(async move {
            if let Err(err) =
                run_discovery(discovery_cfg, discovery_handler, discovery_cancel).await
            {
                error!(error = %err, "WS-Discovery exited with error");
            }
        }));

        let job_starter: Arc<dyn ScanJobStarter> = scan_job_manager.clone();
        let subscription_end_handler: Arc<dyn SubscriptionEndHandler> = device_manager.clone();
        let app = build_callback_router(&config.endpoint, job_starter, subscription_end_handler);
        let bind_ip: IpAddr = config
            .ip
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse()
            .with_context(|| format!("Invalid listen IP address '{}'", config.ip))?;
        let bind_addr = SocketAddr::new(bind_ip, config.port);

        let listener = TcpListener::bind(bind_addr)
            .await
            .with_context(|| format!("Failed to bind HTTP callback server on {bind_addr}"))?;

        let http_cancel = cancel.clone();
        wsd_tasks.push(tokio::spawn(async move {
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
        }));

        wsd_device_manager = Some(device_manager);
    } else {
        info!("WSD protocol disabled by configuration");
    }

    // Optional Canon MFNP UDP push-scan stack
    let mfnp_task = if let Some(mfnp_cfg) = config.mfnp.clone().filter(|m| m.enabled) {
        let sane_backend: Arc<dyn ScanExecutor> = Arc::new(SaneScannerBackend::new(
            Arc::clone(&sane_scanner),
            converter,
            config.sane.clone(),
        ));
        let direct_starter: Arc<dyn DirectScanJobStarter> = scan_job_manager.clone();
        let profiles = config.profiles.clone();
        let mfnp_cancel = cancel.clone();
        Some(tokio::spawn(async move {
            if let Err(err) =
                run_mfnp(mfnp_cfg, profiles, direct_starter, sane_backend, mfnp_cancel).await
            {
                error!(error = %err, "Canon MFNP service exited with error");
            }
        }))
    } else {
        None
    };

    wait_for_shutdown_signal().await;
    info!("Shutdown signal received, stopping services...");
    cancel.cancel();

    let _ = tokio::join!(sane_task, job_task);
    for task in wsd_tasks {
        let _ = task.await;
    }
    if let Some(task) = mfnp_task {
        let _ = task.await;
    }
    if let Some(device_manager) = wsd_device_manager {
        device_manager.shutdown(Duration::from_secs(10)).await;
    }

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
