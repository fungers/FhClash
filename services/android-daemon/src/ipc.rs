use std::sync::Arc;

use concord_api::Control;
use concord_ipc::{FramedChannel, Socket, Token};
use concord_rpc::Server;
use rand::RngExt;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

pub fn generate_token_hex() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill(&mut bytes);
    let mut out = String::with_capacity(32);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub async fn bind_loopback(preferred_port: u16) -> std::io::Result<(TcpListener, u16)> {
    match TcpListener::bind(("127.0.0.1", preferred_port)).await {
        Ok(listener) => {
            let port = listener.local_addr()?.port();
            Ok((listener, port))
        }
        Err(_) => {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
            let port = listener.local_addr()?.port();
            Ok((listener, port))
        }
    }
}

pub async fn serve_forever(
    listener: TcpListener,
    control: Arc<Control>,
    token: Token,
    cancel: CancellationToken,
) {
    let server = Arc::new(Server::new(control));
    loop {
        let accepted = tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            res = listener.accept() => res,
        };
        let Ok((stream, _peer)) = accepted else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        let server = Arc::clone(&server);
        let token = token.clone();
        let conn_cancel = cancel.child_token();
        tokio::spawn(async move {
            let mut socket = Socket::Tcp(stream);
            if concord_ipc::respond(&mut socket, &token).await.is_err() {
                return;
            }
            tokio::select! {
                () = server.serve(FramedChannel::new(socket)) => {}
                () = conn_cancel.cancelled() => {}
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpStream;

    #[test]
    fn generated_token_is_valid_concord_ipc_token() {
        let raw = generate_token_hex();
        assert_eq!(raw.len(), 32);
        assert!(Token::parse(&raw).is_ok());
    }

    #[tokio::test]
    async fn daemon_accepts_authenticated_reconnect_without_stopping() {
        let (listener, port) = bind_loopback(0).await.unwrap();
        let token_hex = generate_token_hex();
        let token = Token::parse(&token_hex).unwrap();
        let bus = concord_api::EventBus::new();
        let engine = concord_engine::Engine::new(concord_engine::EngineConfig {
            sink: bus.clone(),
            host: concord_engine::HostProfile::android(),
            platform: crate::platform::new_root_platform(),
        });
        let control = Control::new(
            engine,
            bus,
            concord_api::ControlOptions {
                privileged: true,
                capabilities: Vec::new(),
                build: "test".to_owned(),
                profile_controller: false,
            },
        );
        let cancel = CancellationToken::new();
        let task = tokio::spawn(serve_forever(
            listener,
            Arc::clone(&control),
            token.clone(),
            cancel.clone(),
        ));

        for _ in 0..2 {
            let mut client = Socket::Tcp(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
            concord_ipc::initiate(&mut client, &token).await.unwrap();
            drop(client);
        }

        cancel.cancel();
        let _ = task.await;
    }
}
