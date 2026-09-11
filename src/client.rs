use std::{
    io,
    path::{Path, PathBuf},
    time::{Instant, SystemTime},
};

use clap::Parser;
use rustfast::{
    CHUNK_SIZE, LocalTransfer, PROTOCOL_MAGIC, REQUEST_CHUNK, REQUEST_MANIFEST, TransferMeta,
    chunk_count, chunk_length, encrypt, random_nonce, read_json, write_json,
};
use tokio::{
    fs::{self, File},
    io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt},
    net::TcpStream,
    task::JoinSet,
};
use uuid::Uuid;

const MIN_WORKERS: usize = 1;
const MAX_WORKERS: usize = 8;

#[derive(Parser)]
#[command(about = "Send an encrypted RustFast file transfer")]
struct Args {
    /// Receiver address, for example 172.20.10.2:8080.
    server: String,
    /// Path of the file to send.
    file: PathBuf,
    #[arg(long, env = "RUSTFAST_PASSWORD")]
    password: String,
    #[arg(long, default_value_t = 2, value_parser = parse_workers)]
    workers: usize,
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let args = Args::parse();
    require_password(&args.password)?;

    let transfer = load_or_create_transfer(&args.file).await?;
    let missing_chunks = request_missing_chunks(&args.server, &transfer.meta).await?;
    println!(
        "Sending {}: {} chunk(s) pending",
        transfer.meta.filename,
        missing_chunks.len()
    );

    send_missing_chunks(&args, &transfer, missing_chunks).await?;
    println!("Transfer complete: {}", transfer.meta.filename);
    Ok(())
}

fn require_password(password: &str) -> io::Result<()> {
    if password.is_empty() {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "set --password or RUSTFAST_PASSWORD",
        ))
    } else {
        Ok(())
    }
}

fn parse_workers(value: &str) -> Result<usize, String> {
    let workers = value
        .parse::<usize>()
        .map_err(|_| "workers must be a number".to_owned())?;
    if (MIN_WORKERS..=MAX_WORKERS).contains(&workers) {
        Ok(workers)
    } else {
        Err(format!(
            "workers must be between {MIN_WORKERS} and {MAX_WORKERS}"
        ))
    }
}

async fn load_or_create_transfer(path: &Path) -> io::Result<LocalTransfer> {
    let metadata = fs::metadata(path).await?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a regular file",
        ));
    }

    let modified = metadata
        .modified()?
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "file modification time is before 1970",
            )
        })?
        .as_millis();
    let source = path.to_string_lossy().into_owned();
    let sidecar = PathBuf::from(format!("{source}.rustfast.json"));

    if let Ok(bytes) = fs::read(&sidecar).await {
        if let Ok(existing) = serde_json::from_slice::<LocalTransfer>(&bytes) {
            if existing.source == source
                && existing.source_size == metadata.len()
                && existing.source_modified_millis == modified
            {
                return Ok(existing);
            }
        }
    }

    let filename = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "file needs a UTF-8 filename"))?
        .to_owned();
    let transfer = LocalTransfer {
        source,
        source_size: metadata.len(),
        source_modified_millis: modified,
        meta: TransferMeta {
            id: Uuid::new_v4(),
            filename,
            size: metadata.len(),
            chunk_size: CHUNK_SIZE,
            chunks: chunk_count(metadata.len()),
        },
    };
    fs::write(
        sidecar,
        serde_json::to_vec_pretty(&transfer).map_err(io::Error::other)?,
    )
    .await?;
    Ok(transfer)
}

async fn request_missing_chunks(server: &str, meta: &TransferMeta) -> io::Result<Vec<u32>> {
    let mut stream = TcpStream::connect(server).await?;
    stream.write_u32(PROTOCOL_MAGIC).await?;
    stream.write_u8(REQUEST_MANIFEST).await?;
    write_json(&mut stream, meta).await?;
    read_json(&mut stream).await
}

async fn send_missing_chunks(
    args: &Args,
    transfer: &LocalTransfer,
    mut pending: Vec<u32>,
) -> io::Result<()> {
    let mut workers = args.workers;
    let mut sent = 0usize;

    while !pending.is_empty() {
        let batch_size = pending.len().min(workers);
        let batch: Vec<_> = pending.drain(..batch_size).collect();
        let started = Instant::now();
        let mut tasks = JoinSet::new();

        for index in batch {
            let server = args.server.clone();
            let password = args.password.clone();
            let path = args.file.clone();
            let meta = transfer.meta.clone();
            tasks.spawn(async move { send_chunk(&server, &password, &path, &meta, index).await });
        }

        while let Some(result) = tasks.join_next().await {
            result.map_err(io::Error::other)??;
            sent += 1;
        }

        workers = adjust_workers(workers, started.elapsed().as_millis());
        println!(
            "Progress: {sent}/{} chunks (next batch: {workers} worker(s))",
            transfer.meta.chunks
        );
    }
    Ok(())
}

fn adjust_workers(workers: usize, elapsed_millis: u128) -> usize {
    if elapsed_millis < 800 {
        (workers + 1).min(MAX_WORKERS)
    } else if elapsed_millis > 2_000 {
        workers.saturating_sub(1).max(MIN_WORKERS)
    } else {
        workers
    }
}

async fn send_chunk(
    server: &str,
    password: &str,
    path: &Path,
    meta: &TransferMeta,
    index: u32,
) -> io::Result<()> {
    let length = chunk_length(meta, index)?;
    let mut input = File::open(path).await?;
    input
        .seek(std::io::SeekFrom::Start(index as u64 * meta.chunk_size))
        .await?;
    let mut plaintext = vec![0; length];
    input.read_exact(&mut plaintext).await?;

    let nonce = random_nonce();
    let encrypted = encrypt(password, &nonce, &plaintext)?;
    let mut stream = TcpStream::connect(server).await?;
    stream.write_u32(PROTOCOL_MAGIC).await?;
    stream.write_u8(REQUEST_CHUNK).await?;
    write_json(&mut stream, &meta.id).await?;
    stream.write_u32(index).await?;
    stream.write_all(&nonce).await?;
    stream.write_u32(encrypted.len() as u32).await?;
    stream.write_all(&encrypted).await?;
    stream.flush().await?;
    if stream.read_u8().await? != 1 {
        return Err(io::Error::other("receiver rejected chunk"));
    }
    Ok(())
}
