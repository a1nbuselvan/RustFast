use std::{collections::HashMap, io, path::PathBuf, sync::Arc};

use clap::Parser;
use rustfast::{
    PROTOCOL_MAGIC, REQUEST_CHUNK, REQUEST_MANIFEST, TransferMeta, chunk_length, decrypt,
    read_json, validate_meta, write_json,
};
use tokio::{
    fs,
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Mutex,
};
use uuid::Uuid;

const STATE_DIRECTORY: &str = ".rustfast";

#[derive(Parser)]
#[command(about = "Receive encrypted RustFast file transfers")]
struct Args {
    #[arg(long, default_value_t = 8080)]
    port: u16,
    #[arg(long, env = "RUSTFAST_PASSWORD")]
    password: String,
    #[arg(long, default_value = "received_files")]
    output: PathBuf,
}

#[derive(Clone)]
struct ServerState {
    output: PathBuf,
    password: Arc<str>,
    transfers: Arc<Mutex<HashMap<Uuid, TransferMeta>>>,
    assembly_lock: Arc<Mutex<()>>,
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let args = Args::parse();
    require_password(&args.password)?;

    fs::create_dir_all(args.output.join(STATE_DIRECTORY)).await?;
    let state = ServerState {
        output: args.output,
        password: Arc::from(args.password),
        transfers: Arc::new(Mutex::new(HashMap::new())),
        assembly_lock: Arc::new(Mutex::new(())),
    };

    let listener = TcpListener::bind(("0.0.0.0", args.port)).await?;
    println!("RustFast receiver listening on 0.0.0.0:{}", args.port);
    println!("Saving completed files to {}", state.output.display());

    loop {
        let (stream, peer) = listener.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(error) = handle_connection(stream, state).await {
                eprintln!("Transfer from {peer} failed: {error}");
            }
        });
    }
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

async fn handle_connection(mut stream: TcpStream, state: ServerState) -> io::Result<()> {
    if stream.read_u32().await? != PROTOCOL_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a RustFast connection",
        ));
    }

    match stream.read_u8().await? {
        REQUEST_MANIFEST => handle_manifest(&mut stream, state).await,
        REQUEST_CHUNK => receive_chunk(&mut stream, state).await,
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unknown request type",
        )),
    }
}

async fn handle_manifest(stream: &mut TcpStream, state: ServerState) -> io::Result<()> {
    let meta: TransferMeta = read_json(stream).await?;
    validate_meta(&meta)?;
    save_manifest(&state, &meta).await?;
    state.transfers.lock().await.insert(meta.id, meta.clone());

    let missing = missing_chunks(&state, &meta).await?;
    println!(
        "Receiving {}: {} chunk(s) pending",
        meta.filename,
        missing.len()
    );
    write_json(stream, &missing).await
}

async fn receive_chunk(stream: &mut TcpStream, state: ServerState) -> io::Result<()> {
    let id: Uuid = read_json(stream).await?;
    let index = stream.read_u32().await?;
    let meta = transfer_meta(&state, id).await?;
    let expected_length = chunk_length(&meta, index)?;

    let mut nonce = [0; 12];
    stream.read_exact(&mut nonce).await?;
    let encrypted_length = stream.read_u32().await? as usize;
    if encrypted_length > expected_length + 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "encrypted chunk is too large",
        ));
    }
    let mut encrypted = vec![0; encrypted_length];
    stream.read_exact(&mut encrypted).await?;
    let plaintext = decrypt(&state.password, &nonce, &encrypted)?;
    if plaintext.len() != expected_length {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "wrong chunk length",
        ));
    }

    fs::create_dir_all(chunk_directory(&state, id)).await?;
    fs::write(chunk_path(&state, id, index), plaintext).await?;
    stream.write_u8(1).await?;
    stream.flush().await?;

    let _assembly_guard = state.assembly_lock.lock().await;
    if missing_chunks(&state, &meta).await?.is_empty() {
        assemble_file(&state, &meta).await?;
        println!("Completed {}", meta.filename);
    }
    Ok(())
}

async fn transfer_meta(state: &ServerState, id: Uuid) -> io::Result<TransferMeta> {
    if let Some(meta) = state.transfers.lock().await.get(&id).cloned() {
        return Ok(meta);
    }
    load_manifest(state, id)
        .await?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown transfer"))
}

fn state_directory(state: &ServerState) -> PathBuf {
    state.output.join(STATE_DIRECTORY)
}
fn manifest_path(state: &ServerState, id: Uuid) -> PathBuf {
    state_directory(state).join(format!("{id}.json"))
}
fn chunk_directory(state: &ServerState, id: Uuid) -> PathBuf {
    state_directory(state).join(id.to_string())
}
fn chunk_path(state: &ServerState, id: Uuid, index: u32) -> PathBuf {
    chunk_directory(state, id).join(index.to_string())
}

async fn save_manifest(state: &ServerState, meta: &TransferMeta) -> io::Result<()> {
    let bytes = serde_json::to_vec(meta).map_err(io::Error::other)?;
    fs::write(manifest_path(state, meta.id), bytes).await
}

async fn load_manifest(state: &ServerState, id: Uuid) -> io::Result<Option<TransferMeta>> {
    match fs::read(manifest_path(state, id)).await {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(io::Error::other),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

async fn missing_chunks(state: &ServerState, meta: &TransferMeta) -> io::Result<Vec<u32>> {
    let mut missing = Vec::new();
    for index in 0..meta.chunks {
        if fs::metadata(chunk_path(state, meta.id, index))
            .await
            .is_err()
        {
            missing.push(index);
        }
    }
    Ok(missing)
}

async fn assemble_file(state: &ServerState, meta: &TransferMeta) -> io::Result<()> {
    let temporary_path = state.output.join(format!(".{}.partial", meta.id));
    let destination = state.output.join(&meta.filename);
    let mut output = fs::File::create(&temporary_path).await?;
    for index in 0..meta.chunks {
        output
            .write_all(&fs::read(chunk_path(state, meta.id, index)).await?)
            .await?;
    }
    output.flush().await?;
    fs::rename(temporary_path, destination).await
}
