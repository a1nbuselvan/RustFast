use clap::Parser;
use mdns_sd::{ServiceDaemon, ServiceEvent};
use qrcode::render::unicode;
use rustdrop::{
    CHUNK, CHUNK_SIZE, LocalTransfer, MAGIC, START, TransferMeta, chunk_count, crypt, random_nonce,
    read_json, write_json,
};
use std::{
    io,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tokio::{
    fs::{self, File},
    io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt},
    net::TcpStream,
    task::JoinSet,
};
use uuid::Uuid;
#[derive(Parser)]
struct Args {
    #[arg(index = 1)]
    server: Option<String>,
    #[arg(index = 2)]
    file: Option<PathBuf>,
    #[arg(long, env = "RUSTDROP_PASSWORD")]
    password: String,
    #[arg(long, default_value_t = 2)]
    workers: usize,
    #[arg(long)]
    qr: bool,
    #[arg(long, help = "Find the first RustDrop receiver advertised on this LAN")]
    discover: bool,
}
#[tokio::main]
async fn main() -> io::Result<()> {
    let a = Args::parse();
    if a.password.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "set --password or RUSTDROP_PASSWORD",
        ));
    }
    let (server, file) = if a.discover {
        // With `--discover`, the first optional positional is the file path.
        let file = a.file.or_else(|| a.server.map(PathBuf::from));
        (discover()?, file)
    } else {
        (a.server.ok_or_else(usage_error)?, a.file)
    };
    if a.qr {
        show_qr(&server)?
    }
    let file = file.ok_or_else(usage_error)?;
    let local = state(&file).await?;
    let mut todo = begin(&server, &local.meta).await?;
    println!(
        "{}: {} of {} chunks pending",
        local.meta.filename,
        todo.len(),
        local.meta.chunks
    );
    let mut workers = a.workers.clamp(1, 8);
    let mut done = 0;
    while !todo.is_empty() {
        let batch: Vec<_> = todo.drain(..todo.len().min(workers)).collect();
        let t = Instant::now();
        let mut jobs = JoinSet::new();
        for i in batch {
            let server = server.clone();
            let password = a.password.clone();
            let file = file.clone();
            let meta = local.meta.clone();
            jobs.spawn(async move { send(&server, &password, &file, &meta, i).await });
        }
        let mut failed = false;
        while let Some(r) = jobs.join_next().await {
            match r {
                Ok(Ok(())) => done += 1,
                Ok(Err(e)) => {
                    failed = true;
                    eprintln!("chunk error: {e}")
                }
                Err(e) => {
                    failed = true;
                    eprintln!("worker error: {e}")
                }
            }
        }
        if failed {
            return Err(io::Error::other(
                "interrupted; run the same command to resume",
            ));
        }
        if t.elapsed().as_millis() < 800 {
            workers = (workers + 1).min(8);
        } else if t.elapsed().as_millis() > 2_000 {
            workers = workers.saturating_sub(1).max(1);
        }
        println!(
            "Progress {done}/{} chunks; adaptive concurrency: {workers}",
            local.meta.chunks
        );
    }
    println!("Transfer complete: {}", local.meta.filename);
    Ok(())
}
fn usage_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "Usage: client <server-ip:port> <file-path> --password <password>\n   or: client --discover <file-path> --password <password>",
    )
}
fn discover() -> io::Result<String> {
    let daemon = ServiceDaemon::new().map_err(io::Error::other)?;
    let receiver = daemon
        .browse("_rustdrop._tcp.local.")
        .map_err(io::Error::other)?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(ServiceEvent::ServiceResolved(info)) =
            receiver.recv_timeout(Duration::from_millis(500))
        {
            if let Some(address) = info.get_addresses().iter().next() {
                return Ok(format!("{address}:{}", info.get_port()));
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no RustDrop receiver discovered within 5 seconds",
    ))
}
fn show_qr(server: &str) -> io::Result<()> {
    let c = qrcode::QrCode::new(format!("rustdrop://{server}")).map_err(io::Error::other)?;
    println!(
        "Invitation QR (password is not embedded):\n{}",
        c.render::<unicode::Dense1x2>().build()
    );
    Ok(())
}
async fn state(path: &Path) -> io::Result<LocalTransfer> {
    let sidecar = PathBuf::from(format!("{}.rustdrop.json", path.display()));
    let m = fs::metadata(path).await?;
    let name = path
        .file_name()
        .and_then(|x| x.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "UTF-8 filename required"))?
        .to_owned();
    if let Ok(b) = fs::read(&sidecar).await {
        if let Ok(old) = serde_json::from_slice::<LocalTransfer>(&b) {
            if old.source == path.to_string_lossy() && old.meta.size == m.len() {
                return Ok(old);
            }
        }
    }
    let local = LocalTransfer {
        source: path.to_string_lossy().into_owned(),
        meta: TransferMeta {
            id: Uuid::new_v4(),
            filename: name,
            size: m.len(),
            chunk_size: CHUNK_SIZE,
            chunks: chunk_count(m.len()),
        },
    };
    fs::write(
        sidecar,
        serde_json::to_vec_pretty(&local).map_err(io::Error::other)?,
    )
    .await?;
    Ok(local)
}
async fn begin(server: &str, m: &TransferMeta) -> io::Result<Vec<u32>> {
    let mut s = TcpStream::connect(server).await?;
    s.write_u32(MAGIC).await?;
    s.write_u8(START).await?;
    write_json(&mut s, m).await?;
    read_json(&mut s).await
}
async fn send(
    server: &str,
    password: &str,
    path: &Path,
    m: &TransferMeta,
    i: u32,
) -> io::Result<()> {
    let mut f = File::open(path).await?;
    f.seek(std::io::SeekFrom::Start(i as u64 * m.chunk_size))
        .await?;
    let n = if i + 1 == m.chunks {
        m.size - i as u64 * m.chunk_size
    } else {
        m.chunk_size
    } as usize;
    let mut p = vec![0; n];
    f.read_exact(&mut p).await?;
    let nonce = random_nonce();
    let e = crypt(password, &nonce, &p)?;
    let mut s = TcpStream::connect(server).await?;
    s.write_u32(MAGIC).await?;
    s.write_u8(CHUNK).await?;
    write_json(&mut s, &m.id).await?;
    s.write_u32(i).await?;
    s.write_all(&nonce).await?;
    s.write_u32(e.len() as u32).await?;
    s.write_all(&e).await?;
    if s.read_u8().await? != 1 {
        return Err(io::Error::other("server rejected chunk"));
    }
    Ok(())
}
