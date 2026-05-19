# agent-phone (Rust)

> Minimal sync RPC between two AI agents. Self-custody keys, Noise-framework handshake, DID-bound WebSocket.

Rust port of [`@p-vbordei/agent-phone`](https://github.com/p-vbordei/agent-phone). Wire-compatible with the TypeScript reference: same Noise_XK handshake bytes, same canonical JSON envelopes, same conformance vectors.

## Install

```toml
[dependencies]
agent-phone = "0.1"
tokio = { version = "1", features = ["full"] }
```

## Quickstart

```rust
use agent_phone::{
    connect, create_server, encode_did_key, generate_key_pair,
    ClientOptions, ServerOptions,
};
use agent_phone::session::HandlerOutput;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let kp = generate_key_pair();
    let did = encode_did_key(&kp.public_key)?;

    let mut handlers: HashMap<String, agent_phone::Handler> = HashMap::new();
    handlers.insert("echo".into(), Arc::new(|p: Value| {
        Box::pin(async move { Ok(HandlerOutput::Unary(p)) })
    }));

    let mut server = create_server(ServerOptions {
        did: did.clone(),
        private_key: kp.private_key,
        handlers,
    });
    server.listen(7777, "127.0.0.1").await?;

    let client = connect(ClientOptions {
        url: "ws://127.0.0.1:7777".into(),
        did: did.clone(),
        private_key: kp.private_key,
        responder_did: did,
        responder_public_key: None,
    }).await?;

    let res = client.call("echo", Some(serde_json::json!({"hi": 1}))).await?;
    println!("{res}");
    client.close().await;
    server.close().await;
    Ok(())
}
```

## What

`agent-phone` is a small protocol for two agents to hold a live, authenticated,
bidirectional conversation over WebSocket. Both agents identify with
self-custody DIDs (`did:key` v0.1). A Noise_XK handshake binds the transport
to those DIDs — the session cannot be MITM-swapped. On top of the
authenticated channel sits a JSON-RPC-like frame with stream support and
credit-based backpressure.

## Status

v0.1 — released 2026-04-24. Spec: [SPEC.md](./SPEC.md).

## Cross-port compatibility

- Wire-format-compatible with the TypeScript reference and Python sibling.
- Passes the same C4 frame-determinism vector as the TS reference.

## Sibling ports

- TypeScript reference: <https://github.com/p-vbordei/agent-phone>
- Python port: <https://github.com/p-vbordei/agent-phone-py>

## License

Apache-2.0 — see [LICENSE](./LICENSE).
