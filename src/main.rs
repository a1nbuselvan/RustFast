use std::fs::File;
use std::io::{Read, Write};
use std::net::TcpListener;

fn main() {
    let listener = TcpListener::bind("127.0.0.1:9000")
        .expect("Failed to start server");

    println!("RustDrop server is running!");
    println!("Listening on 127.0.0.1:9000");

    for stream in listener.incoming() {
        match stream {
            Ok(mut stream) => {
                println!("Client connected!");

                let mut buffer = Vec::new();

                match stream.read_to_end(&mut buffer) {
                    Ok(_) => {
                        println!("Received {} bytes", buffer.len());

                        let mut file = File::create("received.txt")
                            .expect("Failed to create received file");

                        file.write_all(&buffer)
                            .expect("Failed to write file");

                        println!("File saved as received.txt");
                    }

                    Err(error) => {
                        println!("Failed to receive file: {}", error);
                    }
                }
            }

            Err(error) => {
                println!("Connection failed: {}", error);
            }
        }
    }
}