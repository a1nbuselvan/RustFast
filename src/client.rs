use std::io::Write;
use std::net::TcpStream;

fn main() {
    match TcpStream::connect("127.0.0.1:9000") {
        Ok(mut stream) => {
            println!("Connected to RustDrop server!");

            let message = "Hello from RustDrop!";

            match stream.write_all(message.as_bytes()) {
                Ok(_) => {
                    println!("Message sent!");
                }

                Err(error) => {
                    println!("Failed to send message: {}", error);
                }
            }
        }

        Err(error) => {
            println!("Failed to connect: {}", error);
        }
    }
}