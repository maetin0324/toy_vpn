use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use std::sync::atomic::{AtomicU64, Ordering};

/// AEAD 暗号化コンテキスト
///
/// ChaCha20-Poly1305 を用いてパケットの暗号化・復号を行う。
/// Nonce はカウンタベースで単調増加させる。
///
/// ## パケットフォーマット
///
/// ```text
/// ┌─────────────┬──────────────────────┬──────────────┐
/// │ Nonce (12B) │ Ciphertext (可変長)  │ Tag (16B)    │
/// └─────────────┴──────────────────────┴──────────────┘
/// ```
///
/// Tag は `chacha20poly1305` クレートにより ciphertext に連結される。
pub struct CryptoCtx {
    cipher: ChaCha20Poly1305,
    nonce_counter: AtomicU64,
}

/// Nonce のバイト長
const NONCE_LEN: usize = 12;
/// Poly1305 認証タグのバイト長
const TAG_LEN: usize = 16;
/// 暗号化オーバーヘッド = Nonce + Tag
pub const OVERHEAD: usize = NONCE_LEN + TAG_LEN;

impl CryptoCtx {
    /// 32 バイトの事前共有鍵から暗号化コンテキストを生成する
    pub fn new(key: &[u8; 32]) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(key.into()),
            nonce_counter: AtomicU64::new(0),
        }
    }

    /// カウンタから 12 バイトの Nonce を生成する
    fn make_nonce(counter: u64) -> [u8; NONCE_LEN] {
        let mut nonce = [0u8; NONCE_LEN];
        nonce[4..12].copy_from_slice(&counter.to_be_bytes());
        nonce
    }

    /// 平文を暗号化し、`Nonce || Ciphertext || Tag` を返す
    pub fn encrypt(&self, plaintext: &[u8]) -> Vec<u8> {
        let counter = self.nonce_counter.fetch_add(1, Ordering::Relaxed) + 1;
        let nonce_bytes = Self::make_nonce(counter);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = self
            .cipher
            .encrypt(nonce, plaintext)
            .expect("encryption should not fail");

        let mut packet = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        packet.extend_from_slice(&nonce_bytes);
        packet.extend_from_slice(&ciphertext);
        packet
    }

    /// `Nonce || Ciphertext || Tag` 形式のパケットを復号する
    pub fn decrypt(&self, packet: &[u8]) -> Option<Vec<u8>> {
        if packet.len() < NONCE_LEN + TAG_LEN {
            log::warn!("packet too short: {} bytes", packet.len());
            return None;
        }
        let nonce = Nonce::from_slice(&packet[..NONCE_LEN]);
        match self.cipher.decrypt(nonce, &packet[NONCE_LEN..]) {
            Ok(plaintext) => Some(plaintext),
            Err(_) => {
                log::warn!("decryption failed: tag mismatch");
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrip() {
        let key = [0x42u8; 32];
        let ctx = CryptoCtx::new(&key);
        let plaintext = b"Hello, VPN!";
        let encrypted = ctx.encrypt(plaintext);
        assert_eq!(encrypted.len(), NONCE_LEN + plaintext.len() + TAG_LEN);
        let decrypted = ctx.decrypt(&encrypted).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn tampered_packet_fails() {
        let key = [0x42u8; 32];
        let ctx = CryptoCtx::new(&key);
        let mut encrypted = ctx.encrypt(b"secret");
        encrypted[NONCE_LEN + 3] ^= 0xFF;
        assert!(ctx.decrypt(&encrypted).is_none());
    }

    #[test]
    fn too_short_packet_fails() {
        let key = [0x42u8; 32];
        let ctx = CryptoCtx::new(&key);
        assert!(ctx.decrypt(&[0u8; 10]).is_none());
    }
}