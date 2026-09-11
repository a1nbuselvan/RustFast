# RustFast

RustFast is a command-line tool for encrypted, resumable file sharing between two laptops on the same local network.

## What it does

- Transfers files over TCP.
- Splits large files into 1 MiB chunks instead of loading them into memory.
- Encrypts every chunk with AES-256-GCM.
- Resumes an interrupted transfer when you repeat the same client command.
- Adjusts concurrent chunk uploads between 1 and 8 workers.

RustFast is CLI-only. It has no GUI, HTTP server, browser interface, QR flow, or device-discovery service.

## Receiver laptop

Start the receiver and keep the terminal open:

```bash
cargo run --bin server -- --password "your-shared-password"
```

It listens on `0.0.0.0:8080`. This means it accepts connections on every network interface. Find the receiver's Wi-Fi IP address and give that address to the sender. For example, if it is `172.20.10.2`, the sender connects to `172.20.10.2:8080`.

Completed files are saved in `received_files/`.

## Sender laptop

Run this from the RustFast project directory:

```bash
cargo run --bin client -- <receiver-ip>:8080 <file-path> --password "your-shared-password"
```

Example:

```bash
cargo run --bin client -- 172.20.10.2:8080 ~/Downloads/photos.jpg --password "1234"
```

Both laptops must use the same password and be connected to the same Wi-Fi network or hotspot.

## Resume a transfer

If a transfer is interrupted, rerun the exact same client command. RustFast remembers the transfer metadata in a local `<file>.rustfast.json` sidecar file and sends only chunks missing on the receiver.

## Troubleshooting

- Use the receiver laptop's real Wi-Fi address on the client; never use `0.0.0.0` as the destination.
- If the client times out, confirm both devices are on the same network and allow incoming TCP port `8080` through the receiver's firewall.
- Ensure the file path exists and the password is identical on both laptops.
