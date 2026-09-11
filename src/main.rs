use axum::{Json, Router, extract::State, response::Html, routing::get};
use clap::Parser;
use mdns_sd::{ServiceDaemon, ServiceInfo};
use rustdrop::{CHUNK, MAGIC, START, TransferMeta, decrypt, read_json, safe_filename, write_json};
use serde::Serialize;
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
    #[arg(long, default_value_t = 8081)]
    web_port: u16,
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
#[derive(Serialize)]
struct FileInfo {
    name: String,
    bytes: u64,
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
    let web = Router::new()
        .route("/", get(page))
        .route("/api/files", get(files))
        .with_state(app.clone());
    let web_port = args.web_port;
    tokio::spawn(async move {
        let listener = tokio::net::TcpListener::bind(("0.0.0.0", web_port))
            .await
            .unwrap();
        axum::serve(listener, web).await.unwrap();
    });
    let _mdns = advertise(args.port)?;
    let listener = TcpListener::bind(("0.0.0.0", args.port)).await?;
    println!(
        "RustFast receiver on tcp://0.0.0.0:{}\nWeb GUI: http://127.0.0.1:{}\nDiscovery: _rustdrop._tcp.local.",
        args.port, args.web_port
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
async fn files(State(a): State<App>) -> Json<Vec<FileInfo>> {
    let mut out = Vec::new();
    if let Ok(mut d) = fs::read_dir(&a.output).await {
        while let Ok(Some(e)) = d.next_entry().await {
            if let Ok(m) = e.metadata().await {
                if m.is_file() {
                    out.push(FileInfo {
                        name: e.file_name().to_string_lossy().into_owned(),
                        bytes: m.len(),
                    })
                }
            }
        }
    }
    Json(out)
}
async fn page() -> Html<&'static str> {
    Html(
        r#"<!doctype html>
<title>RustFast</title><meta name="viewport" content="width=device-width,initial-scale=1">
<style>
*{box-sizing:border-box}body{margin:0;background:#e9e6df;color:#111;font-family:Arial,Helvetica,sans-serif}.shell{max-width:1180px;min-height:calc(100vh - 56px);margin:28px auto;padding:28px 34px;border:8px solid #111;background:#f8f7f3;overflow:hidden}.top{display:flex;justify-content:space-between;border-bottom:3px solid #111;padding-bottom:18px}.brand{font-size:42px;font-weight:900;letter-spacing:-3px}.brand span,.red{color:#ff4c56}.sub,.eyebrow,.footer{font-size:11px;font-weight:800;letter-spacing:1.4px}.dot{display:inline-block;width:10px;height:10px;border-radius:50%;background:#42c471;margin-right:8px}.hero{display:grid;grid-template-columns:1fr .8fr;align-items:end;gap:30px;padding:62px 0 30px}.display{font-size:clamp(78px,16vw,210px);line-height:.7;letter-spacing:-13px;font-weight:900}.orbit{width:205px;height:205px;border:5px solid #111;border-radius:50%;margin-left:auto;position:relative;background:#fff}.orbit:before,.orbit:after{content:"";position:absolute;border:4px solid #111;border-radius:50%}.orbit:before{inset:34px}.orbit:after{inset:71px;background:#ff4c56}.orbit b{position:absolute;top:88px;left:-36px;right:-36px;border-top:5px solid #111;transform:rotate(-24deg)}.lead{font-size:21px;font-weight:700;line-height:1.02;max-width:350px}.grid{display:grid;grid-template-columns:1fr 1fr 1.2fr;border-top:3px solid #111}.panel{padding:20px;min-height:215px;border-right:3px solid #111}.panel:last-child{border:0}.big{font-size:33px;font-weight:900;line-height:.95;letter-spacing:-2px;margin:26px 0 16px}.panel p{line-height:1.25}.button{border:3px solid #111;background:#ffeb5c;color:#111;font-size:14px;font-weight:900;padding:12px;box-shadow:4px 4px #111;cursor:pointer}.hint{margin-top:12px;background:#111;color:#fff;padding:11px;font:12px ui-monospace,monospace;word-break:break-word}.files{list-style:none;padding:0;margin:12px 0;max-height:150px;overflow:auto}.files li{display:flex;justify-content:space-between;gap:10px;padding:9px 0;border-top:1px solid #aaa;font-size:14px;font-weight:700}.empty{color:#777;font-style:italic}.footer{display:flex;justify-content:space-between;border-top:3px solid #111;padding-top:14px}@media(max-width:700px){.shell{margin:0;border-width:5px;padding:20px}.hero,.grid{grid-template-columns:1fr}.orbit{display:none}.panel{min-height:auto;border-right:0;border-bottom:3px solid #111}.display{letter-spacing:-8px}}
</style>
<main class="shell"><header class="top"><div><div class="brand">RUST<span>FAST</span></div><div class="sub">LOCAL FILE SHARING SYSTEM</div></div><div class="sub"><i class="dot"></i>RECEIVER READY</div></header><section class="hero"><div class="display">SEND<br><span class="red">FAST.</span></div><div><div class="orbit"><b></b></div><p class="lead">PRIVATE FILE SHARING, <span class="red">BUILT FOR YOUR LOCAL NETWORK.</span></p></div></section><section class="grid"><article class="panel"><div class="eyebrow">01 — RECEIVE</div><div class="big">WAITING FOR<br>YOUR FILES.</div><p>Keep this page open while another device sends files to this laptop.</p></article><article class="panel"><div class="eyebrow">02 — CONNECT</div><div class="big">USE THE<br>SHARED PASSWORD.</div><p>Transfers are encrypted, resumable, and use adaptive chunk workers.</p></article><article class="panel"><div class="eyebrow">03 — SEND FROM ANOTHER LAPTOP</div><button class="button" onclick="copyCommand()">COPY SEND COMMAND</button><div class="hint" id="command">cargo run --bin client -- &lt;this-laptop-ip&gt;:8080 &lt;file&gt; --password &quot;your-password&quot;</div><ul id="files" class="files"><li class="empty">Loading received files…</li></ul></article></section><footer class="footer"><span>RUSTFAST / ENCRYPTED / RESUMABLE</span><span id="count">0 FILES RECEIVED</span></footer></main>
<script>async function refresh(){const a=await fetch('/api/files').then(r=>r.json());files.innerHTML=a.length?a.map(x=>`<li><span>${x.name}</span><span>${x.bytes} B</span></li>`).join(''):'<li class="empty">No completed files yet.</li>';count.textContent=`${a.length} FILE${a.length===1?'':'S'} RECEIVED`}function copyCommand(){navigator.clipboard.writeText(command.textContent);event.target.textContent='COPIED!';setTimeout(()=>event.target.textContent='COPY SEND COMMAND',1200)}refresh();setInterval(refresh,4000)</script>"#,
    )
}
