use std::fs;
use std::io::Write;
use std::net::TcpStream;

fn main() {
    match TcpStream::connect("127.0.0.1:9000") {
        Ok(mut stream) => {
            println!("Connected to RustDrop server!");

            let file_data = match fs::read("test.txt") {
                Ok(data) => data,

                Err(error) => {
                    println!("Failed to read file: {}", error);
                    return;
                }
            };

            println!("File size: {} bytes", file_data.len());

            match stream.write_all(&file_data) {
                Ok(_) => {
                    println!("File sent successfully!");
                }

                Err(error) => {
                    println!("Failed to send file: {}", error);
                }
            }
        }

        Err(error) => {
            println!("Failed to connect: {}", error);
        }
    }
}