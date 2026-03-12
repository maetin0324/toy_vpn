use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tun2::AsyncDevice;

use crate::crypto::CryptoCtx;
use crate::tun;

/// バッファサイズ（MTU + 暗号化オーバーヘッド分の余裕）
const BUF_SIZE: usize = 2048;

/// VPN トンネルのメインループ
///
/// tun2 の `AsyncDevice` は `AsyncRead + AsyncWrite` を実装しているため、
/// `tokio::io::split` で読み取り・書き込みハーフに分割し、
/// `tokio::select!` で多重化する。
///
/// ```text
/// アプリ → tun0 → [読み取り] → 暗号化 → UDP送信 → 対向
/// 対向  → UDP受信 → [読み取り] → 復号 → tun0 → アプリ
/// ```
pub async fn run(
    dev: AsyncDevice,
    sock: UdpSocket,
    peer_addr: SocketAddr,
    crypto: Arc<CryptoCtx>,
) -> anyhow::Result<()> {
    // AsyncDevice を読み取り側と書き込み側に分割する
    let (mut tun_reader, mut tun_writer) = tokio::io::split(dev);

    let mut tun_buf = vec![0u8; BUF_SIZE];
    let mut udp_buf = vec![0u8; BUF_SIZE];

    log::info!("Tunnel started: peer={}", peer_addr);

    loop {
        tokio::select! {
            // ── TUN → 暗号化 → UDP ──
            result = tun_reader.read(&mut tun_buf) => {
                let n = result?;
                if n == 0 {
                    log::warn!("TUN device closed");
                    break;
                }
                tun::log_ip_header(&tun_buf[..n]);

                let encrypted = crypto.encrypt(&tun_buf[..n]);
                sock.send_to(&encrypted, peer_addr).await?;
                log::trace!(
                    "TUN -> UDP: {} bytes plain, {} bytes encrypted",
                    n, encrypted.len()
                );
            }

            // ── UDP → 復号 → TUN ──
            result = sock.recv_from(&mut udp_buf) => {
                let (n, src_addr) = result?;

                if src_addr != peer_addr {
                    log::warn!("Ignoring packet from unknown: {}", src_addr);
                    continue;
                }

                match crypto.decrypt(&udp_buf[..n]) {
                    Some(plaintext) => {
                        tun::log_ip_header(&plaintext);
                        tun_writer.write_all(&plaintext).await?;
                        log::trace!(
                            "UDP -> TUN: {} bytes encrypted, {} bytes plain",
                            n, plaintext.len()
                        );
                    }
                    None => {
                        log::warn!(
                            "Decrypt failed from {} ({} bytes)",
                            src_addr, n
                        );
                    }
                }
            }
        }
    }

    Ok(())
}