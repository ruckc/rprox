use anyhow::Result;
use clap::Parser;
use tracing_subscriber::EnvFilter;

use rprox::cli::Cli;
use rprox::config::Config;
use rprox::server::Server;
use rprox::tls::{init_crypto_provider, is_fips_enabled};

#[tokio::main]
async fn main() -> Result<()> {
    init_crypto_provider();
    let cli = Cli::parse();

    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(&cli.log_level))
        .unwrap_or_else(|_| EnvFilter::new("info"));

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .compact()
        .init();

    let config = cli.resolve_config()?;

    if cli.validate {
        print_config_summary(&config);
        return Ok(());
    }

    let server = Server::bind(config).await?;
    server.serve(shutdown_signal()).await
}

fn print_config_summary(config: &Config) {
    println!("Configuration valid.");
    println!(
        "  crypto: {}",
        if is_fips_enabled() {
            "AWS-LC FIPS 140-3"
        } else {
            "AWS-LC (post-quantum enabled)"
        }
    );
    println!("  listen: {}", config.listen);
    match &config.tls {
        Some(tls) => {
            let mode = if tls.self_signed {
                "self-signed".to_string()
            } else if let Some(dir) = &tls.cert_dir {
                format!("cert_dir={}", dir.display())
            } else {
                format!(
                    "cert={}",
                    tls.cert
                        .as_deref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default()
                )
            };
            println!(
                "  tls: enabled ({mode}, reload={}, http3={})",
                fmt_opt_dur(tls.reload_interval),
                tls.http3
            );
        }
        None => println!("  tls: disabled (HTTP/1.1 + HTTP/2 h2c)"),
    }
    println!(
        "  shutdown_timeout: {}",
        humantime::format_duration(config.shutdown_timeout)
    );
    println!("  routes ({}):", config.routes.len());
    for route in &config.routes {
        let host = route.host.as_deref().unwrap_or("*");
        let upstreams: Vec<&str> = route.upstreams.iter().map(|u| u.raw.as_str()).collect();
        println!(
            "    - {} [host={} path={}{} proto={:?} -> {}] (connect={}, header={}, idle={}, request={})",
            route.name,
            host,
            route.path_prefix,
            if route.strip_prefix { " strip" } else { "" },
            route.upstream_protocol,
            upstreams.join(", "),
            humantime::format_duration(route.timeouts.connect),
            fmt_opt_dur(route.timeouts.response_header),
            fmt_opt_dur(route.timeouts.idle),
            fmt_opt_dur(route.timeouts.request),
        );
    }
}

fn fmt_opt_dur(dur: Option<std::time::Duration>) -> String {
    match dur {
        Some(d) => humantime::format_duration(d).to_string(),
        None => "none".to_string(),
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}
