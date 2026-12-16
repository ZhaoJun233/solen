//! Reject duplicate keys, including escaped aliases, before extracting security-sensitive fields.
use aws_lc_rs::{
    cipher::{AES_256, DecryptionContext, PaddedBlockDecryptingKey, UnboundCipherKey},
    iv::FixedLength,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(Strict).map(Self)
    }
}
struct Strict;
impl<'de> Visitor<'de> for Strict {
    type Value = Value;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("unambiguous JSON")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut input: A) -> Result<Value, A::Error> {
        let mut obj = Map::new();
        while let Some(key) = input.next_key::<String>()? {
            if obj.contains_key(&key) {
                return Err(de::Error::custom("duplicate field"));
            }
            obj.insert(key, input.next_value::<Unique>()?.0);
        }
        Ok(Value::Object(obj))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut input: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(item) = input.next_element::<Unique>()? {
            values.push(item.0);
        }
        Ok(Value::Array(values))
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
}
pub(super) fn object(raw: &[u8]) -> Option<Value> {
    let value = serde_json::from_slice::<Unique>(raw).ok()?.0;
    value.is_object().then_some(value)
}
pub(super) fn verify(ts: &str, nonce: &str, key: &str, body: &[u8], signature: &str) -> bool {
    let mut supplied = [0; 32];
    if hex::decode_to_slice(signature, &mut supplied).is_err() {
        return false;
    }
    let expected: [u8; 32] = Sha256::new()
        .chain_update(ts)
        .chain_update(nonce)
        .chain_update(key)
        .chain_update(body)
        .finalize()
        .into();
    bool::from(expected.as_slice().ct_eq(supplied.as_slice()))
}
pub(super) fn token_matches(expected: &str, input: Option<&str>) -> bool {
    input.is_some_and(|raw| {
        bool::from(
            Sha256::digest(expected)
                .as_slice()
                .ct_eq(Sha256::digest(raw).as_slice()),
        )
    })
}
pub(super) fn decrypt(key: &str, ciphertext: &str) -> Option<Value> {
    let mut buf = STANDARD.decode(ciphertext).ok()?;
    let (iv, data) = buf.split_at_mut_checked(16)?;
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return None;
    }
    let iv: [u8; 16] = iv.try_into().ok()?;
    let key = UnboundCipherKey::new(&AES_256, &Sha256::digest(key)).ok()?;
    let cipher = PaddedBlockDecryptingKey::cbc_pkcs7(key).ok()?;
    object(
        cipher
            .decrypt(data, DecryptionContext::Iv128(FixedLength::from(iv)))
            .ok()?,
    )
}
