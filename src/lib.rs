//! Shared protocol and encryption helpers for RustDrop.
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use rand::RngCore;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{io, path::Path};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

pub const MAGIC: u32 = 0x5244_5032;
pub const START: u8 = 1;
pub const CHUNK: u8 = 2;
pub const CHUNK_SIZE: u64 = 1024 * 1024;
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferMeta {
    pub id: Uuid,
    pub filename: String,
    pub size: u64,
    pub chunk_size: u64,
    pub chunks: u32,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalTransfer {
    pub source: String,
    pub meta: TransferMeta,
}
pub fn chunk_count(size: u64) -> u32 {
    size.max(1).div_ceil(CHUNK_SIZE) as u32
}
pub fn safe_filename(name: &str) -> io::Result<&str> {
    let p = Path::new(name);
    if name.is_empty()
        || p.components().count() != 1
        || p.file_name().and_then(|v| v.to_str()) != Some(name)
    {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsafe filename",
        ))
    } else {
        Ok(name)
    }
}
fn cipher(password: &str) -> Aes256Gcm {
    let key = Sha256::digest(password.as_bytes());
    Aes256Gcm::new_from_slice(&key).expect("valid SHA-256 key")
}
pub fn crypt(password: &str, nonce: &[u8; 12], bytes: &[u8]) -> io::Result<Vec<u8>> {
    cipher(password)
        .encrypt(Nonce::from_slice(nonce), bytes)
        .map_err(|_| io::Error::other("encryption failed"))
}
pub fn decrypt(password: &str, nonce: &[u8; 12], bytes: &[u8]) -> io::Result<Vec<u8>> {
    cipher(password)
        .decrypt(Nonce::from_slice(nonce), bytes)
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "wrong password or altered chunk",
            )
        })
}
pub fn random_nonce() -> [u8; 12] {
    let mut n = [0; 12];
    rand::thread_rng().fill_bytes(&mut n);
    n
}
pub async fn write_json<W: AsyncWrite + Unpin, T: Serialize>(w: &mut W, v: &T) -> io::Result<()> {
    let b = serde_json::to_vec(v).map_err(io::Error::other)?;
    w.write_u32(b.len() as u32).await?;
    w.write_all(&b).await
}
pub async fn read_json<R: AsyncRead + Unpin, T: DeserializeOwned>(r: &mut R) -> io::Result<T> {
    let n = r.read_u32().await? as usize;
    if n > 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "metadata too large",
        ));
    }
    let mut b = vec![0; n];
    r.read_exact(&mut b).await?;
    serde_json::from_slice(&b).map_err(io::Error::other)
}
