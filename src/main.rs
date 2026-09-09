use std::io::Read;
use std::net::TcpListener;

fn main() {
    let listener = TcpListener::bind("127.0.0.1:9000")
        .expect("Failed to start server");

    println!("RustDrop server is running!");
    println!("Listening on 127.0.0.1:9000");

    for stream in listener.incoming() {
        match stream {
            Ok(mut stream) => {
                println!("A client connected!");

                let mut buffer = [0; 1024];

                match stream.read(&mut buffer) {
                    Ok(bytes_read) => {
                        let message = String::from_utf8_lossy(&buffer[..bytes_read]);

                        println!("Message received: {}", message);
                    }

                    Err(error) => {
                        println!("Failed to read message: {}", error);
                    }
                }
            }

            Err(error) => {
                println!("Connection failed: {}", error);
            }
        }
    }
}