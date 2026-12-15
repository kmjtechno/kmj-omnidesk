//! CLI entrypoint for the KMJ `OmniDesk` signaling and blind relay server.

fn main() {
    let bind_addr =
        std::env::var("OMNIDESK_RELAY_BIND").unwrap_or_else(|_| "127.0.0.1:21116".to_owned());
    let result = std::env::var_os("OMNIDESK_RELAY_PILOT_POLICY").map_or_else(
        || omnidesk_relay::run_server(&bind_addr),
        |policy| {
            omnidesk_relay::authenticated::run_authenticated_pilot(
                &bind_addr,
                std::path::Path::new(&policy),
            )
        },
    );
    if let Err(err) = result {
        eprintln!("omnidesk-relay failed: {err}");
        std::process::exit(1);
    }
}
