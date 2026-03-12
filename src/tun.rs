use std::net::Ipv4Addr;
use tun2::AsyncDevice;

/// TUN デバイスの設定パラメータ
pub struct TunConfig {
    /// デバイス名 (例: "tun0")
    pub name: String,
    /// デバイスに割り当てる IP アドレス (例: "10.0.0.1")
    pub address: Ipv4Addr,
    /// サブネットマスク (例: "255.255.255.0")
    pub netmask: Ipv4Addr,
    /// MTU (デフォルト: 1400)
    pub mtu: u16,
}

/// tun2 クレートを用いて TUN デバイスを作成する
///
/// `tun2::Configuration` でアドレスやネットマスクを設定し、
/// `create_as_async` で tokio 非同期デバイスを返す。
/// 返される `AsyncDevice` は `AsyncRead + AsyncWrite` を実装している。
pub fn create_tun(cfg: &TunConfig) -> anyhow::Result<AsyncDevice> {
    let mut config = tun2::Configuration::default();

    config
        .name(&cfg.name)
        .address(cfg.address)
        .netmask(cfg.netmask)
        .mtu(cfg.mtu)
        .up();

    #[cfg(target_os = "linux")]
    config.platform_config(|p| {
        p.ensure_root_privileges(true);
    });

    let dev = tun2::create_as_async(&config)
        .map_err(|e| anyhow::anyhow!("failed to create TUN device: {}", e))?;

    log::info!(
        "TUN device '{}' created: address={}, netmask={}, mtu={}",
        cfg.name,
        cfg.address,
        cfg.netmask,
        cfg.mtu,
    );

    Ok(dev)
}

/// IP パケットのヘッダ情報をログに出力する（デバッグ用）
pub fn log_ip_header(buf: &[u8]) {
    if buf.len() < 20 {
        return;
    }
    let version = (buf[0] >> 4) & 0xF;
    let total_len = u16::from_be_bytes([buf[2], buf[3]]);
    let proto = buf[9];
    let src = &buf[12..16];
    let dst = &buf[16..20];
    log::debug!(
        "IPv{} len={} proto={} {}.{}.{}.{} -> {}.{}.{}.{}",
        version,
        total_len,
        proto,
        src[0],
        src[1],
        src[2],
        src[3],
        dst[0],
        dst[1],
        dst[2],
        dst[3],
    );
}