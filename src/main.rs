use clap::Parser;
use mdns_sd::{ServiceDaemon, ServiceInfo};
use rustdrop::{CHUNK, MAGIC, START, TransferMeta, decrypt, read_json, safe_filename, write_json};
use std::{collections::HashMap, io, path::PathBuf, sync::Arc};
use tokio::{
    fs,
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Mutex,
};
use uuid::Uuid;

#[derive(Parser)]
struct Args {
    #[arg(long, default_value_t = 8080)]
    port: u16,
    #[arg(long, env = "RUSTDROP_PASSWORD")]
    password: String,
    #[arg(long, default_value = "received_files")]
    output: PathBuf,
}
#[derive(Clone)]
struct App {
    output: PathBuf,
    password: String,
    transfers: Arc<Mutex<HashMap<Uuid, TransferMeta>>>,
}
#[tokio::main]
async fn main() -> io::Result<()> {
    let args = Args::parse();
    if args.password.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "set --password or RUSTDROP_PASSWORD",
        ));
    }
    fs::create_dir_all(args.output.join(".rustdrop")).await?;
    let app = App {
        output: args.output,
        password: args.password,
        transfers: Arc::new(Mutex::new(HashMap::new())),
    };
    let _mdns = advertise(args.port)?;
    let listener = TcpListener::bind(("0.0.0.0", args.port)).await?;
    println!(
        "RustFast receiver on tcp://0.0.0.0:{}\nDiscovery: _rustdrop._tcp.local.",
        args.port
    );
    loop {
        let (s, p) = listener.accept().await?;
        let a = app.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(s, a).await {
                eprintln!("{p}: {e}");
            }
        });
    }
}
fn advertise(port: u16) -> io::Result<ServiceDaemon> {
    let d = ServiceDaemon::new().map_err(io::Error::other)?;
    let i = ServiceInfo::new(
        "_rustdrop._tcp.local.",
        "RustDrop",
        "rustdrop.local.",
        "",
        port,
        None,
    )
    .map_err(io::Error::other)?;
    d.register(i).map_err(io::Error::other)?;
    Ok(d)
}
async fn handle(mut s: TcpStream, a: App) -> io::Result<()> {
    if s.read_u32().await? != MAGIC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not RustDrop"));
    }
    match s.read_u8().await? {
        START => {
            let m: TransferMeta = read_json(&mut s).await?;
            safe_filename(&m.filename)?;
            if m.chunks == 0 || m.chunk_size == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad manifest"));
            }
            a.transfers.lock().await.insert(m.id, m.clone());
            save(&a, &m).await?;
            write_json(&mut s, &missing(&a, &m).await?).await?;
        }
        CHUNK => chunk(&mut s, a).await?,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unknown request",
            ));
        }
    };
    Ok(())
}
async fn chunk(s: &mut TcpStream, a: App) -> io::Result<()> {
    let id: Uuid = read_json(s).await?;
    let index = s.read_u32().await?;
    let m = { a.transfers.lock().await.get(&id).cloned() }
        .or(load(&a, id).await?)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown transfer"))?;
    if index >= m.chunks {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad chunk index",
        ));
    }
    let mut n = [0; 12];
    s.read_exact(&mut n).await?;
    let l = s.read_u32().await? as usize;
    if l > m.chunk_size as usize + 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "chunk too large",
        ));
    }
    let mut e = vec![0; l];
    s.read_exact(&mut e).await?;
    let p = decrypt(&a.password, &n, &e)?;
    let want = if index + 1 == m.chunks {
        m.size - m.chunk_size * index as u64
    } else {
        m.chunk_size
    };
    if p.len() as u64 != want {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "wrong chunk length",
        ));
    }
    let d = dir(&a, id);
    fs::create_dir_all(&d).await?;
    fs::write(d.join(index.to_string()), p).await?;
    s.write_u8(1).await?;
    if missing(&a, &m).await?.is_empty() {
        assemble(&a, &m).await?;
        println!("Completed {}", m.filename);
    }
    Ok(())
}
fn dir(a: &App, id: Uuid) -> PathBuf {
    a.output.join(".rustdrop").join(id.to_string())
}
async fn save(a: &App, m: &TransferMeta) -> io::Result<()> {
    fs::write(
        a.output.join(".rustdrop").join(format!("{}.json", m.id)),
        serde_json::to_vec(m).map_err(io::Error::other)?,
    )
    .await
}
async fn load(a: &App, id: Uuid) -> io::Result<Option<TransferMeta>> {
    match fs::read(a.output.join(".rustdrop").join(format!("{id}.json"))).await {
        Ok(b) => Ok(Some(serde_json::from_slice(&b).map_err(io::Error::other)?)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
async fn missing(a: &App, m: &TransferMeta) -> io::Result<Vec<u32>> {
    let mut v = Vec::new();
    for i in 0..m.chunks {
        if fs::metadata(dir(a, m.id).join(i.to_string()))
            .await
            .is_err()
        {
            v.push(i)
        }
    }
    Ok(v)
}
async fn assemble(a: &App, m: &TransferMeta) -> io::Result<()> {
    let mut o = fs::File::create(a.output.join(&m.filename)).await?;
    for i in 0..m.chunks {
        o.write_all(&fs::read(dir(a, m.id).join(i.to_string())).await?)
            .await?
    }
    o.flush().await
}
