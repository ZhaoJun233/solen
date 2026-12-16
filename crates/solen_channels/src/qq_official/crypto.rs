//! Authenticate the original bytes before decoding even the opcode.
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde_json::{Value, json};
use solen_core::ports::WebhookRequest;

pub(super) fn key(secret: &str) -> Option<Ed25519KeyPair> {
    if secret.trim().is_empty() {
        return None;
    }
    let mut seed = [0_u8; 32];
    for (dst, src) in seed.iter_mut().zip(secret.bytes().cycle()) {
        *dst = src;
    }
    Ed25519KeyPair::from_seed_unchecked(&seed).ok()
}

pub(super) fn verify(
    r: WebhookRequest<'_>,
    app: &str,
    secret: &str,
    now: i64,
    window: u64,
) -> Option<Ed25519KeyPair> {
    let ts = r.timestamp?;
    let sig = r.signature?;
    if r.auxiliary.is_some_and(|id| id != app)
        || !ts.bytes().all(|b| b.is_ascii_digit())
        || now.abs_diff(ts.parse::<i64>().ok()?) > window
        || sig.len() != 128
    {
        return None;
    }
    let mut bytes = [0_u8; 64];
    hex::decode_to_slice(sig, &mut bytes).ok()?;
    let pair = key(secret)?;
    let input = [ts.as_bytes(), r.body].concat();
    UnparsedPublicKey::new(&ED25519, pair.public_key().as_ref())
        .verify(&input, &bytes)
        .ok()?;
    Some(pair)
}

pub(super) fn challenge(pair: &Ed25519KeyPair, v: &Value) -> Option<Value> {
    let token = v.pointer("/d/plain_token")?.as_str()?;
    let ts = v.pointer("/d/event_ts")?.as_str()?;
    if !(1..=256).contains(&token.len())
        || token.chars().any(char::is_control)
        || !(1..=32).contains(&ts.len())
        || !ts.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let signature = pair
        .try_sign(&[ts.as_bytes(), token.as_bytes()].concat())
        .ok()?;
    Some(json!({"plain_token":token,"signature":hex::encode(signature.as_ref())}))
}
