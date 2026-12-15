//! CLI entrypoint for the KMJ `OmniDesk` signaling and blind relay server.

fn main() {
    let bind_addr =
        std::env::var("OMNIDESK_RELAY_BIND").unwrap_or_else(|_| "127.0.0.1:21116".to_owned());
    eprintln!("KMJ OmniDesk signaling/relay listening on {bind_addr}");
    if let Err(err) = omnidesk_relay::run_server(&bind_addr) {
        eprintln!("omnidesk-relay failed: {err}");
        std::process::exit(1);
    }
}
