mod crypto;
mod tun;
mod tunnel;

use std::net::Ipv4Addr;
use std::sync::Arc;

use clap::Parser;
use tokio::net::UdpSocket;

use crate::crypto::CryptoCtx;
use crate::tun::TunConfig;

/// mini-vpn: Rust で作るミニマルな VPN
///
/// TUN デバイスと UDP トンネルを用いた Point-to-Point L3 VPN。
/// パケットは ChaCha20-Poly1305 で暗号化される。
#[derive(Parser)]
#[command(name = "mini-vpn", version, about)]
struct Args {
    /// ローカルの UDP バインドアドレス (例: 0.0.0.0:51820)
    #[arg(short, long)]
    listen: String,

    /// 対向ピアのアドレス (例: 203.0.113.1:51820)
    #[arg(short, long)]
    peer: String,

    /// TUN デバイスに割り当てるアドレス (例: 10.0.0.1)
    #[arg(short = 'a', long)]
    tun_addr: Ipv4Addr,

    /// サブネットマスク (デフォルト: 255.255.255.0)
    #[arg(short = 'm', long, default_value = "255.255.255.0")]
    netmask: Ipv4Addr,

    /// TUN デバイス名 (デフォルト: tun0)
    #[arg(short = 'd', long, default_value = "tun0")]
    tun_dev: String,

    /// 事前共有鍵 (hex エンコード, 64文字 = 32バイト)
    #[arg(short, long)]
    key: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or("info"),
    )
    .init();

    let args = Args::parse();

    // 1. 鍵のデコード
    let key_bytes = hex::decode(&args.key)
        .map_err(|e| anyhow::anyhow!("invalid hex key: {}", e))?;
    let key: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("key must be 32 bytes (64 hex chars)"))?;

    // 2. TUN デバイスの作成（tun2 が自動的にアドレス設定・リンク UP する）
    let tun_cfg = TunConfig {
        name: args.tun_dev,
        address: args.tun_addr,
        netmask: args.netmask,
        mtu: 1400,
    };
    let dev = tun::create_tun(&tun_cfg)?;

    // 3. UDP ソケットのバインド
    let sock = UdpSocket::bind(&args.listen).await?;
    log::info!("Listening on UDP {}", args.listen);

    // 4. 暗号化コンテキスト
    let crypto = Arc::new(CryptoCtx::new(&key));

    // 5. トンネルループ開始
    let peer_addr = args
        .peer
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid peer address: {}", e))?;

    tunnel::run(dev, sock, peer_addr, crypto).await
}