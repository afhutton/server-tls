use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

const PORT: u16 = 3500;
const MAX_LINE_BYTES: usize = 8192;
const MAX_NAME_CHARS: usize = 16;
const MAX_MESSAGE_CHARS: usize = 1000;

// The certificate and private key files (in the certs folder)
const CERT_FILE: &str = "certs/cert.pem";
const KEY_FILE: &str = "certs/key.pem";

// An encrypted connection to one client
type Tls = StreamOwned<ServerConnection, TcpStream>;

// Everyone in the room: username -> a "mailbox" for sending them lines.
// With TLS, only the client's own thread can write to its connection,
// so other threads drop lines in the mailbox and that thread sends them.
type Clients = Arc<Mutex<HashMap<String, Sender<String>>>>;

fn main() {
    let config = Arc::new(load_tls_config());

    let listener = TcpListener::bind(format!("0.0.0.0:{}", PORT)).expect("Could not start server");
    println!("TLS server listening on port {}", PORT);

    let clients: Clients = Arc::new(Mutex::new(HashMap::new()));

    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let clients = Arc::clone(&clients);
                let config = Arc::clone(&config);
                // Each client gets its own thread
                thread::spawn(move || {
                    handle_client(stream, config, clients);
                });
            }
            Err(e) => println!("Connection failed: {}", e),
        }
    }
}

// Read cert.pem and key.pem and set up TLS
fn load_tls_config() -> ServerConfig {
    let certs: Vec<CertificateDer> = CertificateDer::pem_file_iter(CERT_FILE)
        .expect("Could not open cert.pem")
        .map(|cert| cert.expect("Could not read cert.pem"))
        .collect();

    let key = PrivateKeyDer::from_pem_file(KEY_FILE).expect("Could not read key.pem");

    ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("Certificate or key is invalid")
}

fn handle_client(tcp: TcpStream, config: Arc<ServerConfig>, clients: Clients) {
    let address = match tcp.peer_addr() {
        Ok(a) => a,
        Err(_) => return,
    };
    println!("New connection from {}", address);

    // Stop waiting for data every 50 ms, so this thread can also
    // send lines that other users' threads put in our mailbox
    if tcp.set_read_timeout(Some(Duration::from_millis(50))).is_err() {
        return;
    }

    let connection = match ServerConnection::new(config) {
        Ok(c) => c,
        Err(_) => return,
    };
    let mut tls: Tls = StreamOwned::new(connection, tcp);

    // This client's mailbox
    let (mailbox, inbox): (Sender<String>, Receiver<String>) = mpsc::channel();

    // The username this connection joined with (None = not in the room)
    let mut my_name: Option<String> = None;

    // The line we're building, and space for incoming bytes
    let mut line: Vec<u8> = Vec::new();
    let mut buffer = [0u8; 1024];

    'connection: loop {
        // 1. Send anything waiting in our mailbox
        while let Ok(text) = inbox.try_recv() {
            send(&mut tls, &text);
        }

        // 2. Read whatever the client sent (decrypted for us by TLS)
        let count = match tls.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => n,
            // Nothing arrived in the last 50 ms - go check the mailbox again
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => continue,
            // Handshake failed or the client disconnected
            Err(e) => {
                println!("{} error: {}", address, e);
                break;
            }
        };

        // 3. Build lines one byte at a time. A line ends only at \r\n.
        for &byte in &buffer[..count] {
            line.push(byte);

            if line.ends_with(b"\r\n") {
                line.truncate(line.len() - 2); // remove the \r\n
                println!("{} sent: {:?}", address, String::from_utf8_lossy(&line));

                let keep_going = handle_line(&line, &mut tls, &mailbox, &mut my_name, &clients, address);
                line.clear();
                if !keep_going {
                    break 'connection;
                }
            } else if line.len() >= MAX_LINE_BYTES {
                println!("{} sent a line over {} bytes, closing", address, MAX_LINE_BYTES);
                break 'connection;
            }
        }
    }

    // If they were still in the room (no EXIT), remove them and send LEFT
    if let Some(name) = my_name {
        let mut clients = clients.lock().unwrap();
        remove_user(&mut clients, &name);
    }

    // Close the TLS session and the connection
    tls.conn.send_close_notify();
    let _ = tls.flush();
    let _ = tls.sock.shutdown(Shutdown::Both);
    println!("{} disconnected", address);
}

// Handle one line from a client. Returns false if the connection should close.
fn handle_line(
    bytes: &[u8],
    tls: &mut Tls,
    mailbox: &Sender<String>,
    my_name: &mut Option<String>,
    clients: &Clients,
    address: SocketAddr,
) -> bool {
    // Lock the room while we handle this command, so membership changes are atomic
    let mut clients = clients.lock().unwrap();

    // Not valid UTF-8 -> 500
    let text = match std::str::from_utf8(bytes) {
        Ok(t) => t,
        Err(_) => {
            send(tls, "500");
            return true;
        }
    };

    // Split into the command word and the argument after the first space
    let (command, argument) = match text.find(' ') {
        Some(i) => (&text[..i], Some(&text[i + 1..])),
        None => (text, None),
    };

    match command {
        "JOIN" => join(tls, mailbox, my_name, &mut clients, argument.unwrap_or("")),
        "PUBLIC" => public(tls, my_name, &mut clients, argument.unwrap_or("")),
        "PRIVATE" => private(tls, my_name, &mut clients, argument.unwrap_or("")),
        "EXIT" => {
            // The line must be exactly "EXIT"
            if argument.is_some() {
                send(tls, "500");
            } else {
                if let Some(name) = my_name.take() {
                    remove_user(&mut clients, &name);
                }
                send(tls, "200");
                println!("{} exited", address);
                return false;
            }
        }
        // Anything else (including JOINED and LEFT) is malformed
        _ => send(tls, "500"),
    }

    true
}

fn join(
    tls: &mut Tls,
    mailbox: &Sender<String>,
    my_name: &mut Option<String>,
    clients: &mut HashMap<String, Sender<String>>,
    username: &str,
) {
    // Already in the room -> 500
    if my_name.is_some() {
        send(tls, "500");
        return;
    }

    let length = username.chars().count();

    if length == 0 {
        send(tls, "104");
    } else if length > MAX_NAME_CHARS {
        send(tls, "102");
    } else if !is_valid_name(username) {
        send(tls, "103");
    } else if clients.contains_key(username) {
        send(tls, "101");
    } else {
        // Add them to the room
        clients.insert(username.to_string(), mailbox.clone());
        *my_name = Some(username.to_string());

        send(tls, "100");

        // Tell everyone in the room, including the new user
        send_to_all(clients, &format!("JOINED {}", username));

        println!("{} joined", username);
        print_members(clients);
    }
}

fn public(
    tls: &mut Tls,
    my_name: &Option<String>,
    clients: &mut HashMap<String, Sender<String>>,
    message: &str,
) {
    // Must be in the room
    let sender = match my_name {
        Some(name) => name,
        None => {
            send(tls, "500");
            return;
        }
    };

    if has_newline(message) {
        send(tls, "500");
    } else if message.chars().count() > MAX_MESSAGE_CHARS {
        send(tls, "301");
    } else {
        send(tls, "300");
        // Send to everyone in the room, including the sender
        send_to_all(clients, &format!("PUBLIC {} {}", sender, message));
    }
}

fn private(
    tls: &mut Tls,
    my_name: &Option<String>,
    clients: &mut HashMap<String, Sender<String>>,
    argument: &str,
) {
    // Must be in the room
    let sender = match my_name {
        Some(name) => name,
        None => {
            send(tls, "500");
            return;
        }
    };

    // Recipient is everything up to the next space; the message is after it
    let (recipient, message) = match argument.find(' ') {
        Some(i) => (&argument[..i], &argument[i + 1..]),
        None => (argument, ""),
    };

    let recipient_length = recipient.chars().count();

    if recipient_length == 0 || recipient_length > MAX_NAME_CHARS || !is_valid_name(recipient) {
        send(tls, "403");
    } else if has_newline(message) {
        send(tls, "500");
    } else if message.chars().count() > MAX_MESSAGE_CHARS {
        send(tls, "402");
    } else if !clients.contains_key(recipient) {
        send(tls, "401");
    } else {
        send(tls, "400");
        if let Some(their_mailbox) = clients.get(recipient) {
            let _ = their_mailbox.send(format!("PRIVATE {} {}", sender, message));
        }
    }
}

// Take a user out of the room and tell everyone left
fn remove_user(clients: &mut HashMap<String, Sender<String>>, name: &str) {
    clients.remove(name);
    send_to_all(clients, &format!("LEFT {}", name));

    println!("{} left", name);
    print_members(clients);
}

// Put a line in every room member's mailbox. If one fails we ignore it,
// because the protocol says one failed write doesn't affect anyone else.
fn send_to_all(clients: &HashMap<String, Sender<String>>, line: &str) {
    for mailbox in clients.values() {
        let _ = mailbox.send(line.to_string());
    }
}

// Write one protocol line to this thread's own client
fn send(tls: &mut Tls, line: &str) {
    let _ = tls.write_all(format!("{}\r\n", line).as_bytes());
    let _ = tls.flush();
}

// Only a-z, A-Z, and 0-9 are allowed
fn is_valid_name(name: &str) -> bool {
    name.chars().all(|c| c.is_ascii_alphanumeric())
}

fn has_newline(message: &str) -> bool {
    message.contains('\r') || message.contains('\n')
}

fn print_members(clients: &HashMap<String, Sender<String>>) {
    let mut names: Vec<&String> = clients.keys().collect();
    names.sort();
    println!("Members: {:?}", names);
}
 