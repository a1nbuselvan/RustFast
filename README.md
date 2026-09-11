# RustDrop

**RustDrop: Adaptive and Resumable Local File Sharing System** transfers local-network files as encrypted chunks. Interrupted transfers resume automatically when the same client command is run again.

## Run the server

```bash
cargo run --bin server -- --password "choose-a-shared-password"
```

The server listens on TCP `8080`, announces itself as `_rustdrop._tcp.local.`, serves a browser GUI/API on `http://127.0.0.1:8081`, and creates `received_files/` if necessary.

## Send a file

```bash
cargo run --bin client -- <server-ip>:8080 <file-path> --password "choose-a-shared-password"
```

To use LAN discovery instead of entering an address:

```bash
cargo run --bin client -- --discover <file-path> --password "choose-a-shared-password"
```

For two terminals on the same computer:

```bash
cargo run --bin client -- 127.0.0.1:8080 test.txt --password "choose-a-shared-password" --qr
```

The server saves the result as `received_files/<original-filename>`.

## Features and protocol

Each file is split into 1 MiB chunks. The receiver persists chunks and a manifest under `received_files/.rustdrop/`, reports only missing chunk numbers, then reconstructs the original file once all chunks arrive. The client keeps a small `<file>.rustdrop.json` sidecar so a rerun resumes the same transfer.

Chunks use AES-256-GCM with a fresh nonce per chunk; both peers must use the same password. The client starts with the requested number of workers (default 2), increases concurrency after fast batches, and reduces it after slow batches. Metadata and encrypted chunks travel on separate TCP connections using the `RDP2` custom protocol.

`--qr` prints a terminal QR invitation for the endpoint. The HTTP browser GUI lists completed received files; `GET /api/files` provides the same status as JSON.

## Test locally

1. In terminal one, start the server.
2. In terminal two, run the client command above.
3. Confirm `received_files/test.txt` was created.
4. Compare the original and received files:

```bash
cmp test.txt received_files/test.txt
```

No output from `cmp` means the files match.
