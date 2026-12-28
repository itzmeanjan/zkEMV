use std::{net::SocketAddr, path::Path, path::PathBuf, time::Duration};

use clap::Parser;
use emv::{BinTable, CaTable, VerifyingKey, VerifyingKeys};
use zkcard_verifier::{Config, PublicUrl, router};

/// Issues zkCard proof requests and verifies the phone's answers; a local demo.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Address to listen on.
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: SocketAddr,
    /// Where the phone reaches the server, e.g. `https://verifier.example`; challenges are
    /// issued under its origin. Defaults to `http://localhost:<listen port>`, for `adb reverse`.
    #[arg(long)]
    public_url: Option<PublicUrl>,
    /// CA key table, e.g. resources/data/certificate-authority-public-keys.json.
    #[arg(long)]
    ca_keys: PathBuf,
    /// BIN table, the one the app ships: resources/data/bin-table.json.
    #[arg(long)]
    bin_table: PathBuf,
    /// The app's verifying key (.pkv) of a circuit whose proofs are accepted; repeat for each.
    #[arg(long = "verifying-key", required = true)]
    verifying_keys: Vec<PathBuf>,
    /// Seconds a request can be answered.
    #[arg(long, default_value_t = 300)]
    ttl: u64,
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt().init();
    let args = Args::parse();

    let public_url = match args.public_url {
        Some(url) => url,
        None => format!("http://localhost:{}", args.listen.port()).parse()?,
    };
    let verifying_keys = args
        .verifying_keys
        .iter()
        .map(|path| Ok(VerifyingKey::from_bytes(&read(path)?)?))
        .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
    tracing::info!("issuing under origin {}; open {public_url}", public_url.origin().as_ref());
    let app = router(Config {
        public_url,
        ca_table: CaTable::from_json(&read(&args.ca_keys)?)?,
        bin_table: BinTable::from_json(&read(&args.bin_table)?)?,
        verifying_keys: VerifyingKeys::new(verifying_keys)?,
        ttl: Duration::from_secs(args.ttl),
    });

    let listener = tokio::net::TcpListener::bind(args.listen).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
