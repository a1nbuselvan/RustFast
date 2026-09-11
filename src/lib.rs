//! Shared protocol, metadata, and encryption helpers for RustFast.

use std::{io, path::Path};

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use rand::RngCore;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

pub const PROTOCOL_MAGIC: u32 = 0x5246_5031; // "RFP1"
pub const REQUEST_MANIFEST: u8 = 1;
pub const REQUEST_CHUNK: u8 = 2;
pub const CHUNK_SIZE: u64 = 1024 * 1024;
pub const MAX_METADATA_SIZE: usize = 1024 * 1024;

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
    pub source_size: u64,
    pub source_modified_millis: u128,
    pub meta: TransferMeta,
}

pub fn chunk_count(size: u64) -> u32 {
    size.max(1).div_ceil(CHUNK_SIZE) as u32
}

pub fn chunk_length(meta: &TransferMeta, index: u32) -> io::Result<usize> {
    if index >= meta.chunks {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid chunk index",
        ));
    }
    let length = if index + 1 == meta.chunks {
        meta.size - meta.chunk_size * index as u64
    } else {
        meta.chunk_size
    };
    usize::try_from(length)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "chunk is too large"))
}

pub fn validate_meta(meta: &TransferMeta) -> io::Result<()> {
    safe_filename(&meta.filename)?;
    if meta.chunk_size != CHUNK_SIZE || meta.chunks != chunk_count(meta.size) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid transfer manifest",
        ));
    }
    Ok(())
}

pub fn safe_filename(name: &str) -> io::Result<&str> {
    let path = Path::new(name);
    let valid = !name.is_empty()
        && path.components().count() == 1
        && path.file_name().and_then(|component| component.to_str()) == Some(name);
    valid
        .then_some(name)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unsafe filename"))
}

pub fn encrypt(password: &str, nonce: &[u8; 12], plaintext: &[u8]) -> io::Result<Vec<u8>> {
    cipher(password)
        .encrypt(Nonce::from_slice(nonce), plaintext)
        .map_err(|_| io::Error::other("chunk encryption failed"))
}

pub fn decrypt(password: &str, nonce: &[u8; 12], ciphertext: &[u8]) -> io::Result<Vec<u8>> {
    cipher(password)
        .decrypt(Nonce::from_slice(nonce), ciphertext)
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "wrong password or altered chunk",
            )
        })
}

pub fn random_nonce() -> [u8; 12] {
    let mut nonce = [0; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    nonce
}

pub async fn write_json<W, T>(writer: &mut W, value: &T) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let bytes = serde_json::to_vec(value).map_err(io::Error::other)?;
    writer.write_u32(bytes.len() as u32).await?;
    writer.write_all(&bytes).await
}

pub async fn read_json<R, T>(reader: &mut R) -> io::Result<T>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let length = reader.read_u32().await? as usize;
    if length > MAX_METADATA_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "metadata is too large",
        ));
    }
    let mut bytes = vec![0; length];
    reader.read_exact(&mut bytes).await?;
    serde_json::from_slice(&bytes).map_err(io::Error::other)
}

fn cipher(password: &str) -> Aes256Gcm {
    let key = Sha256::digest(password.as_bytes());
    Aes256Gcm::new_from_slice(&key).expect("SHA-256 output is a valid AES-256 key")
}
