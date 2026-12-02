//! Browser entry points for the ristretto profile.
//!
//! The crate does not read the operating system random-number generator.
//! Callers pass the 64-byte blocks from `crypto.getRandomValues`. A bad
//! encoding returns `Err`. There is no default ciphertext.

use vvp_crypto::{
    add_ciphertexts, encrypt, hash_to_scalar, hex_decode, hex_encode, pedersen_h, point_bytes,
    point_from_slice, prove_bit, prove_sum_equal, scalar_from_be_wide, scalar_to_be32, verify_bit,
    verify_sum_equal, Ciphertext, PROFILE,
};
use wasm_bindgen::prelude::*;

fn fail(err: &'static str) -> JsValue {
    JsValue::from_str(err)
}

fn decode_point(hex_str: &str) -> Result<curve25519_dalek::RistrettoPoint, JsValue> {
    let bytes = hex_decode(hex_str).map_err(fail)?;
    point_from_slice(&bytes).map_err(fail)
}

fn decode_wide(hex_str: &str) -> Result<[u8; 64], JsValue> {
    let bytes = hex_decode(hex_str).map_err(fail)?;
    let arr: [u8; 64] = bytes.try_into().map_err(|_| fail("randomness must be 64 bytes"))?;
    Ok(arr)
}

#[wasm_bindgen]
pub fn profile() -> String {
    PROFILE.to_string()
}

#[wasm_bindgen]
pub fn pedersen_h_hex() -> String {
    hex_encode(&point_bytes(&pedersen_h()))
}

/// Hash `label` and the concatenated 32-byte points. The length must be a multiple of 32.
#[wasm_bindgen]
pub fn hash_to_scalar_hex(label: &str, points: &[u8]) -> Result<String, JsValue> {
    if points.len() % 32 != 0 {
        return Err(fail("point byte length is not a multiple of 32"));
    }
    let mut decoded = Vec::with_capacity(points.len() / 32);
    for chunk in points.chunks(32) {
        decoded.push(point_from_slice(chunk).map_err(fail)?);
    }
    Ok(hex_encode(&scalar_to_be32(&hash_to_scalar(label, &decoded))))
}

/// `randomness_hex` is 64 bytes, big-endian, reduced modulo the group order by the caller-supplied value.
#[wasm_bindgen]
pub fn encrypt_hex(pk_hex: &str, message: u64, randomness_hex: &str) -> Result<String, JsValue> {
    let pk = decode_point(pk_hex)?;
    let wide = decode_wide(randomness_hex)?;
    let ct = encrypt(&pk, message, &scalar_from_be_wide(&wide));
    Ok(format!("{},{}", hex_encode(&point_bytes(&ct.a)), hex_encode(&point_bytes(&ct.b))))
}

#[wasm_bindgen]
pub fn verify_bit_hex(
    pk_hex: &str,
    a_hex: &str,
    b_hex: &str,
    t0g: &str,
    t0h: &str,
    t1g: &str,
    t1h: &str,
    c0: &str,
    c1: &str,
    s0: &str,
    s1: &str,
) -> Result<bool, JsValue> {
    let pk = decode_point(pk_hex)?;
    let ct = Ciphertext { a: decode_point(a_hex)?, b: decode_point(b_hex)? };
    let proof = vvp_crypto::BitProof {
        t0g: decode_point(t0g)?,
        t0h: decode_point(t0h)?,
        t1g: decode_point(t1g)?,
        t1h: decode_point(t1h)?,
        c0: scalar_from_canonical(c0)?,
        c1: scalar_from_canonical(c1)?,
        s0: scalar_from_canonical(s0)?,
        s1: scalar_from_canonical(s1)?,
    };
    Ok(verify_bit(&pk, &ct, &proof))
}

fn scalar_from_canonical(hex_str: &str) -> Result<curve25519_dalek::Scalar, JsValue> {
    let bytes = hex_decode(hex_str).map_err(fail)?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| fail("scalar must be 32 bytes"))?;
    vvp_crypto::scalar_from_be32(&arr).map_err(fail)
}

/// Prove a bit. `fake_c_hex`, `fake_s_hex`, and `t_hex` are 64-byte caller randomness.
#[wasm_bindgen]
pub fn prove_bit_hex(
    pk_hex: &str,
    a_hex: &str,
    b_hex: &str,
    message: u8,
    randomness_hex: &str,
    fake_c_hex: &str,
    fake_s_hex: &str,
    t_hex: &str,
) -> Result<String, JsValue> {
    let pk = decode_point(pk_hex)?;
    let ct = Ciphertext { a: decode_point(a_hex)?, b: decode_point(b_hex)? };
    let r = scalar_from_be_wide(&decode_wide(randomness_hex)?);
    let fake_c = decode_wide(fake_c_hex)?;
    let fake_s = decode_wide(fake_s_hex)?;
    let t = decode_wide(t_hex)?;
    let proof = prove_bit(&pk, &ct, message, &r, &fake_c, &fake_s, &t).map_err(fail)?;
    Ok(format!(
        "{},{},{},{},{},{},{},{}",
        hex_encode(&point_bytes(&proof.t0g)),
        hex_encode(&point_bytes(&proof.t0h)),
        hex_encode(&point_bytes(&proof.t1g)),
        hex_encode(&point_bytes(&proof.t1h)),
        hex_encode(&scalar_to_be32(&proof.c0)),
        hex_encode(&scalar_to_be32(&proof.c1)),
        hex_encode(&scalar_to_be32(&proof.s0)),
        hex_encode(&scalar_to_be32(&proof.s1)),
    ))
}

fn decode_ciphertexts(list: &str) -> Result<Vec<Ciphertext>, JsValue> {
    if list.is_empty() {
        return Err(fail("at least one ciphertext is required"));
    }
    let parts: Vec<&str> = list.split(',').collect();
    if parts.len() % 2 != 0 {
        return Err(fail("ciphertext list must be a,b pairs"));
    }
    let mut out = Vec::with_capacity(parts.len() / 2);
    for pair in parts.chunks(2) {
        out.push(Ciphertext { a: decode_point(pair[0])?, b: decode_point(pair[1])? });
    }
    Ok(out)
}

/// Prove that the listed ciphertexts sum to `limit`.
/// `randomness_hex` is the 32-byte canonical sum of the encryption scalars.
/// `t_hex` is 64 bytes of caller randomness. This function does not draw randomness.
#[wasm_bindgen]
pub fn prove_sum_equal_hex(
    h_hex: &str,
    ciphertexts_hex: &str,
    randomness_hex: &str,
    limit: u32,
    t_hex: &str,
) -> Result<String, JsValue> {
    let h = decode_point(h_hex)?;
    let parts = decode_ciphertexts(ciphertexts_hex)?;
    let agg = add_ciphertexts(&parts);
    let randomness = scalar_from_canonical(randomness_hex)?;
    let t = decode_wide(t_hex)?;
    let proof = prove_sum_equal(&h, &agg, &randomness, u64::from(limit), &t);
    Ok(format!(
        "{},{},{},{}",
        hex_encode(&point_bytes(&proof.tg)),
        hex_encode(&point_bytes(&proof.th)),
        hex_encode(&scalar_to_be32(&proof.c)),
        hex_encode(&scalar_to_be32(&proof.s)),
    ))
}

/// Check a sum proof. `proof_hex` is `tg,th,c,s`, each 32 bytes.
#[wasm_bindgen]
pub fn verify_sum_equal_hex(
    h_hex: &str,
    ciphertexts_hex: &str,
    proof_hex: &str,
    limit: u32,
) -> Result<bool, JsValue> {
    let h = decode_point(h_hex)?;
    let parts = decode_ciphertexts(ciphertexts_hex)?;
    let agg = add_ciphertexts(&parts);
    let fields: Vec<&str> = proof_hex.split(',').collect();
    if fields.len() != 4 {
        return Err(fail("sum proof must be tg,th,c,s"));
    }
    let proof = vvp_crypto::SumProof {
        tg: decode_point(fields[0])?,
        th: decode_point(fields[1])?,
        c: scalar_from_canonical(fields[2])?,
        s: scalar_from_canonical(fields[3])?,
    };
    Ok(verify_sum_equal(&h, &agg, &proof, u64::from(limit)))
}
