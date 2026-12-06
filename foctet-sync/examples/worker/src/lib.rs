//! Mutual-TLS Worker gateway with primary D1 or remote libSQL storage.
use foctet_core::PeerIdentity;
use foctet_storage_wire::{
    database::TextDriver,
    workers::{D1Driver, LibsqlDriver},
};
use foctet_sync::{
    gateway::{Gateway, Policy, WorkerBackend},
    rpc::{Request as Operation, handle},
};
use futures_util::StreamExt;
use std::{collections::BTreeMap, time::Duration};
use worker::*;

fn failure(_: impl std::fmt::Display) -> worker::Error {
    worker::Error::RustError("sync configuration or storage failure".into())
}
fn key<const N: usize>(s: &str) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    hex::decode_to_slice(s, &mut bytes).map_err(failure)?;
    Ok(bytes)
}
enum Command {
    Device([u8; 32], Box<Operation>),
    Sweep,
}
async fn execute<D: TextDriver>(driver: D, env: &Env, command: Command) -> Result<Response> {
    let backend = WorkerBackend::open(driver).await.map_err(failure)?;
    let ns = key(&env.var("NAMESPACE")?.to_string())?;
    let authority = PeerIdentity::new(key(&env.var("AUTHORITY")?.to_string())?);
    let policy = Policy {
        allow_unbounded: match env.var("RETENTION")?.to_string().as_str() {
            "ttl-only" => false,
            "allow-unbounded" => true,
            _ => return Err(failure("retention")),
        },
        ..Default::default()
    };
    let mut gateway = Gateway::new(backend, ns, authority, policy).map_err(failure)?;
    let roster = hex::decode(env.var("SIGNED_ROSTER")?.to_string()).map_err(failure)?;
    gateway.install(&roster).await.map_err(failure)?;
    let now = Date::now().as_millis() / 1000;
    match command {
        Command::Sweep => {
            gateway.sweep(now).await.map_err(failure)?;
            Response::empty()
        }
        Command::Device(id, op) => {
            let mut response = Response::from_bytes(
                handle(&mut gateway, id, now, *op)
                    .await
                    .to_bytes()
                    .map_err(failure)?,
            )?;
            response.headers_mut().set("Cache-Control", "no-store")?;
            Ok(response)
        }
    }
}
async fn dispatch(env: &Env, command: Command) -> Result<Response> {
    match env.var("BACKEND")?.to_string().as_str() {
        "d1" => execute(D1Driver::new(env.d1("DB")?), env, command).await,
        "libsql" => {
            execute(
                LibsqlDriver::new(
                    &env.var("LIBSQL_URL")?.to_string(),
                    env.secret("LIBSQL_TOKEN")?.to_string(),
                    768 * 1024,
                    Duration::from_secs(10),
                )
                .map_err(failure)?,
                env,
                command,
            )
            .await
        }
        _ => Err(failure("backend")),
    }
}
#[event(fetch)]
async fn fetch(mut req: Request, env: Env, _ctx: Context) -> Result<Response> {
    if req.path() != "/v1/sync" || req.method() != Method::Post {
        return Response::error("Unknown operation", 404);
    }
    // Read edge-owned connection metadata. HTTP headers cannot supply these fields.
    let field = |object: &wasm_bindgen::JsValue, name: &str| {
        js_sys::Reflect::get(object, &name.into()).ok()
    };
    let tls = field(req.inner().as_ref(), "cf").and_then(|cf| field(&cf, "tlsClientAuth"));
    let Some(tls) = tls else {
        return Response::error("Unauthorized", 403);
    };
    let text = |name: &str| field(&tls, name).and_then(|v| v.as_string());
    if text("certVerified").as_deref() != Some("SUCCESS")
        || text("certRevoked").as_deref() != Some("0")
    {
        return Response::error("Unauthorized", 403);
    }
    let acl: BTreeMap<String, String> =
        serde_json::from_str(&env.var("CERTIFICATE_ACL")?.to_string()).map_err(failure)?;
    let Some(fingerprint) = text("certFingerprintSHA256").map(|s| s.to_ascii_lowercase()) else {
        return Response::error("Unauthorized", 403);
    };
    let Some(identity) = acl.get(&fingerprint) else {
        return Response::error("Unauthorized", 403);
    };
    let mut body = Vec::new();
    let mut stream = req.stream()?;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if chunk.len() > (foctet_sync::MAX_ENVELOPE + 4096).saturating_sub(body.len()) {
            return Response::error("Request too large", 413);
        }
        body.extend_from_slice(&chunk);
    }
    let Ok(op) = Operation::from_bytes(&body) else {
        return Response::error("Invalid request", 400);
    };
    dispatch(&env, Command::Device(key(identity)?, Box::new(op))).await
}
#[event(scheduled)]
async fn scheduled(_event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    if dispatch(&env, Command::Sweep).await.is_err() {
        console_error!("event=sync_sweep_failed");
    }
}
