//! `vvp-ristretto-1` cryptographic core.
//!
//! This crate composes ristretto255 (curve25519-dalek) with the canonical
//! transcript rules in `docs/CRYPTO_SPEC.md`. It does not implement
//! ElectionGuard's finite-field parameter sets. See ADR-0013.
//!
//! Randomness is supplied by the caller. This crate never reads the OS RNG,
//! so a research fixture seed cannot silently become a production secret.

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use sha2::{Digest, Sha512};

pub const PROFILE: &str = "vvp-ristretto-1";
pub const FS_DST: &str = "vvp-fs-v1";
pub const PEDERSEN_H_LABEL: &str = "vvp-everlasting-pedersen-H-v1";
pub const PEDERSEN_H_HEX: &str = "b66dc28b63ecfbb83fa33aad8148a54f17757fce571ad6b8df258d3cfa2a777a";

/// Group order, big-endian decimal, matching CRYPTO_SPEC §1.1.
pub const ORDER_DEC: &str = "7237005577332262213973186563042994240857116359379907606001950938285454250989";

#[derive(Clone, Copy, Debug)]
pub struct Ciphertext {
    pub a: RistrettoPoint,
    pub b: RistrettoPoint,
}

#[derive(Clone, Copy, Debug)]
pub struct BitProof {
    pub t0g: RistrettoPoint,
    pub t0h: RistrettoPoint,
    pub t1g: RistrettoPoint,
    pub t1h: RistrettoPoint,
    pub c0: Scalar,
    pub c1: Scalar,
    pub s0: Scalar,
    pub s1: Scalar,
}

#[derive(Clone, Copy, Debug)]
pub struct DecProof {
    pub tg: RistrettoPoint,
    pub ta: RistrettoPoint,
    pub c: Scalar,
    pub s: Scalar,
}

#[derive(Clone, Debug)]
pub struct TrusteeShare {
    pub index: u32,
    pub share: Scalar,
    pub verification_key: RistrettoPoint,
}

#[derive(Clone, Debug)]
pub struct KeySetup {
    pub public_key: RistrettoPoint,
    pub commitments: Vec<RistrettoPoint>,
    pub threshold: u32,
    pub trustees: Vec<TrusteeShare>,
}

pub fn generator() -> RistrettoPoint {
    RISTRETTO_BASEPOINT_POINT
}

pub fn identity() -> RistrettoPoint {
    RistrettoPoint::identity()
}

/// RFC 9496 `ristretto255_from_hash` over a 64-byte digest.
pub fn from_hash(digest: &[u8; 64]) -> RistrettoPoint {
    RistrettoPoint::from_uniform_bytes(digest)
}

pub fn pedersen_h() -> RistrettoPoint {
    let digest = Sha512::digest(PEDERSEN_H_LABEL.as_bytes());
    let mut wide = [0u8; 64];
    wide.copy_from_slice(&digest);
    let h = from_hash(&wide);
    let got = hex_encode(&h.compress().to_bytes());
    if got != PEDERSEN_H_HEX {
        panic!("Pedersen H mismatch: {got}");
    }
    h
}

pub fn point_bytes(p: &RistrettoPoint) -> [u8; 32] {
    p.compress().to_bytes()
}

pub fn point_from_slice(bytes: &[u8]) -> Result<RistrettoPoint, &'static str> {
    let arr: [u8; 32] = bytes.try_into().map_err(|_| "point must be 32 bytes")?;
    CompressedRistretto(arr)
        .decompress()
        .ok_or("non-canonical or invalid ristretto point")
}

/// Interpret a 64-byte big-endian integer modulo the group order.
pub fn scalar_from_be_wide(bytes: &[u8; 64]) -> Scalar {
    let mut le = *bytes;
    le.reverse();
    Scalar::from_bytes_mod_order_wide(&le)
}

/// Canonical 32-byte big-endian scalar. Rejects values ≥ N (non-canonical).
pub fn scalar_from_be32(bytes: &[u8; 32]) -> Result<Scalar, &'static str> {
    let mut le = *bytes;
    le.reverse();
    // dalek's from_canonical_bytes rejects unreduced LE encodings.
    Option::<Scalar>::from(Scalar::from_canonical_bytes(le)).ok_or("scalar not in range [0, N)")
}

pub fn scalar_to_be32(s: &Scalar) -> [u8; 32] {
    let mut le = s.to_bytes();
    le.reverse();
    le
}

pub fn hash_to_scalar(label: &str, points: &[RistrettoPoint]) -> Scalar {
    let mut hasher = Sha512::new();
    let dst = FS_DST.as_bytes();
    let label_b = label.as_bytes();
    hasher.update((dst.len() as u32).to_be_bytes());
    hasher.update(dst);
    hasher.update((label_b.len() as u32).to_be_bytes());
    hasher.update(label_b);
    hasher.update((points.len() as u32).to_be_bytes());
    for p in points {
        hasher.update(point_bytes(p));
    }
    let digest: [u8; 64] = hasher.finalize().into();
    scalar_from_be_wide(&digest)
}

pub fn encrypt(pk: &RistrettoPoint, m: u64, r: &Scalar) -> Ciphertext {
    let a = generator() * r;
    let b = generator() * Scalar::from(m) + pk * r;
    Ciphertext { a, b }
}

pub fn add_ciphertexts(cts: &[Ciphertext]) -> Ciphertext {
    cts.iter().fold(
        Ciphertext { a: identity(), b: identity() },
        |acc, c| Ciphertext { a: acc.a + c.a, b: acc.b + c.b },
    )
}

fn scalar_from_caller(random64: &[u8; 64]) -> Scalar {
    scalar_from_be_wide(random64)
}

/// Disjunctive Chaum–Pedersen proof that `ct` encrypts `m ∈ {0,1}` under `pk`.
/// `r` is the encryption randomness. `fake_c`, `fake_s`, and `t` are 64-byte
/// big-endian caller randomness (reduced mod N), never drawn inside the crate.
pub fn prove_bit(
    pk: &RistrettoPoint,
    ct: &Ciphertext,
    m: u8,
    r: &Scalar,
    fake_c: &[u8; 64],
    fake_s: &[u8; 64],
    t_bytes: &[u8; 64],
) -> Result<BitProof, &'static str> {
    if m > 1 {
        return Err("prove_bit only accepts a real bit");
    }
    let b0 = ct.b;
    let b1 = ct.b - generator();
    let branches = [b0, b1];
    let real = m as usize;
    let fake = 1 - real;
    let c_fake = scalar_from_caller(fake_c);
    let s_fake = scalar_from_caller(fake_s);
    let tg_fake = generator() * s_fake - ct.a * c_fake;
    let th_fake = *pk * s_fake - branches[fake] * c_fake;
    let t = scalar_from_caller(t_bytes);
    let tg_real = generator() * t;
    let th_real = *pk * t;
    let mut tg = [identity(); 2];
    let mut th = [identity(); 2];
    tg[real] = tg_real;
    th[real] = th_real;
    tg[fake] = tg_fake;
    th[fake] = th_fake;
    let c = hash_to_scalar("ballot-bit", &[*pk, ct.a, ct.b, tg[0], th[0], tg[1], th[1]]);
    let c_real = c - c_fake;
    let s_real = t + c_real * r;
    let mut cs = [c_fake; 2];
    let mut ss = [s_fake; 2];
    cs[real] = c_real;
    ss[real] = s_real;
    Ok(BitProof {
        t0g: tg[0],
        t0h: th[0],
        t1g: tg[1],
        t1h: th[1],
        c0: cs[0],
        c1: cs[1],
        s0: ss[0],
        s1: ss[1],
    })
}

#[derive(Clone, Copy, Debug)]
pub struct SumProof {
    pub tg: RistrettoPoint,
    pub th: RistrettoPoint,
    pub c: Scalar,
    pub s: Scalar,
}

/// Chaum–Pedersen proof that `agg` encrypts exactly `limit` under `h`.
/// `randomness` is the sum of the per-ciphertext encryption scalars.
/// `t_bytes` is 64-byte caller randomness, reduced modulo the group order.
/// The crate does not draw that randomness.
pub fn prove_sum_equal(
    h: &RistrettoPoint,
    agg: &Ciphertext,
    randomness: &Scalar,
    limit: u64,
    t_bytes: &[u8; 64],
) -> SumProof {
    let t = scalar_from_caller(t_bytes);
    let tg = generator() * t;
    let th = *h * t;
    let limit_g = generator() * Scalar::from(limit);
    let c = hash_to_scalar("sum-eq", &[*h, agg.a, agg.b, limit_g, tg, th]);
    let s = t + c * randomness;
    SumProof { tg, th, c, s }
}

pub fn verify_sum_equal(h: &RistrettoPoint, agg: &Ciphertext, proof: &SumProof, limit: u64) -> bool {
    let limit_g = generator() * Scalar::from(limit);
    let target = agg.b - limit_g;
    let c = hash_to_scalar("sum-eq", &[*h, agg.a, agg.b, limit_g, proof.tg, proof.th]);
    if c != proof.c {
        return false;
    }
    generator() * proof.s == proof.tg + agg.a * proof.c
        && *h * proof.s == proof.th + target * proof.c
}

pub fn verify_bit(pk: &RistrettoPoint, ct: &Ciphertext, p: &BitProof) -> bool {
    let b0 = ct.b;
    let b1 = ct.b - generator();
    let c = hash_to_scalar("ballot-bit", &[*pk, ct.a, ct.b, p.t0g, p.t0h, p.t1g, p.t1h]);
    if p.c0 + p.c1 != c {
        return false;
    }
    let checks = [
        (p.s0, p.t0g, p.t0h, p.c0, ct.a, b0),
        (p.s1, p.t1g, p.t1h, p.c1, ct.a, b1),
    ];
    for (s, tg, th, ci, a, bi) in checks {
        if generator() * s != tg + a * ci {
            return false;
        }
        if *pk * s != th + bi * ci {
            return false;
        }
    }
    true
}

pub fn prove_decryption(
    a: &RistrettoPoint,
    pub_key: &RistrettoPoint,
    share: &RistrettoPoint,
    x: &Scalar,
    t_bytes: &[u8; 64],
) -> DecProof {
    let t = scalar_from_caller(t_bytes);
    let tg = generator() * t;
    let ta = *a * t;
    let c = hash_to_scalar("decryption", &[generator(), *a, *pub_key, *share, tg, ta]);
    let s = t + c * x;
    DecProof { tg, ta, c, s }
}

pub fn verify_decryption(
    a: &RistrettoPoint,
    pub_key: &RistrettoPoint,
    share: &RistrettoPoint,
    p: &DecProof,
) -> bool {
    let c = hash_to_scalar("decryption", &[generator(), *a, *pub_key, *share, p.tg, p.ta]);
    if c != p.c {
        return false;
    }
    generator() * p.s == p.tg + pub_key * p.c && *a * p.s == p.ta + share * p.c
}

fn eval_poly(coeffs: &[Scalar], z: Scalar) -> Scalar {
    let mut r = Scalar::ZERO;
    for c in coeffs.iter().rev() {
        r = r * z + c;
    }
    r
}

/// In-process Feldman VSS. The joint secret is the constant coefficient and is
/// not returned. This matches the reference `dkg` structure; it is not a
/// networked multi-party ceremony.
pub fn feldman_vss(n: u32, k: u32, coeff_wide: &[[u8; 64]]) -> Result<KeySetup, &'static str> {
    if k == 0 || k > n || coeff_wide.len() != k as usize {
        return Err("require 1 <= k <= n and one randomness block per coefficient");
    }
    let coeffs: Vec<Scalar> = coeff_wide.iter().map(scalar_from_caller).collect();
    let commitments: Vec<RistrettoPoint> = coeffs.iter().map(|a| generator() * a).collect();
    let mut trustees = Vec::with_capacity(n as usize);
    for i in 1..=n {
        let share = eval_poly(&coeffs, Scalar::from(i));
        trustees.push(TrusteeShare {
            index: i,
            verification_key: generator() * share,
            share,
        });
    }
    Ok(KeySetup {
        public_key: commitments[0],
        commitments,
        threshold: k,
        trustees,
    })
}

pub fn lagrange0(j: u32, set: &[u32]) -> Result<Scalar, &'static str> {
    if !set.contains(&j) {
        return Err("index not in participant set");
    }
    let mut num = Scalar::ONE;
    let mut den = Scalar::ONE;
    for &m in set {
        if m == j {
            continue;
        }
        num *= -Scalar::from(m);
        let diff = Scalar::from(j) - Scalar::from(m);
        den *= diff;
    }
    let inv = den.invert();
    Ok(num * inv)
}

pub fn combine_shares(shares: &[(u32, RistrettoPoint)]) -> Result<RistrettoPoint, &'static str> {
    let set: Vec<u32> = shares.iter().map(|(i, _)| *i).collect();
    let mut acc = identity();
    for (index, point) in shares {
        let lam = lagrange0(*index, &set)?;
        acc += point * lam;
    }
    Ok(acc)
}

/// Brute-force discrete log of a small tally point `M = m·G`.
pub fn discrete_log(target: &RistrettoPoint, max: u64) -> Result<u64, &'static str> {
    let mut acc = identity();
    for i in 0..=max {
        if acc == *target {
            return Ok(i);
        }
        acc += generator();
    }
    Err("discrete log not found")
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, &'static str> {
    if s.len() % 2 != 0 {
        return Err("odd hex length");
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_val(c: u8) -> Result<u8, &'static str> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err("bad hex"),
    }
}

#[cfg(test)]
mod properties;

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(n: u8) -> [u8; 64] {
        let mut b = [0u8; 64];
        b[63] = n;
        // keep it nonzero and varied
        b[0] = n.wrapping_mul(3);
        b[7] = 0x5a;
        b
    }

    #[test]
    fn pins_generator_and_pedersen_h() {
        let g = hex_encode(&point_bytes(&generator()));
        assert_eq!(g, "e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76");
        let h = hex_encode(&point_bytes(&pedersen_h()));
        assert_eq!(h, PEDERSEN_H_HEX);
        assert_eq!(hex_encode(&point_bytes(&identity())), "00".repeat(32));
    }

    #[test]
    fn rejects_bad_point() {
        let mut b = point_bytes(&generator());
        b[0] ^= 0xff;
        assert!(point_from_slice(&b).is_err() || point_from_slice(&b).unwrap() != generator());
        assert!(point_from_slice(&[0u8; 31]).is_err());
    }

    #[test]
    fn bit_proof_roundtrip_and_rejects_a_two() {
        let r = scalar_from_be_wide(&wide(9));
        let x = scalar_from_be_wide(&wide(4));
        let pk = generator() * x;
        let ct = encrypt(&pk, 1, &r);
        let proof = prove_bit(&pk, &ct, 1, &r, &wide(2), &wide(3), &wide(5)).unwrap();
        assert!(verify_bit(&pk, &ct, &proof));
        let mut bad = proof;
        bad.s0 += Scalar::ONE;
        assert!(!verify_bit(&pk, &ct, &bad));

        let ct2 = encrypt(&pk, 2, &r);
        let forged = prove_bit(&pk, &ct2, 1, &r, &wide(2), &wide(3), &wide(5)).unwrap();
        assert!(!verify_bit(&pk, &ct2, &forged), "a ciphertext of 2 must not verify as a bit");
    }

    #[test]
    fn sum_equal_accepts_one_selection_and_rejects_two() {
        let r0 = scalar_from_be_wide(&wide(9));
        let r1 = scalar_from_be_wide(&wide(8));
        let pk = generator() * scalar_from_be_wide(&wide(4));
        let one = add_ciphertexts(&[encrypt(&pk, 1, &r0), encrypt(&pk, 0, &r1)]);
        let randomness = r0 + r1;
        let proof = prove_sum_equal(&pk, &one, &randomness, 1, &wide(5));
        assert!(verify_sum_equal(&pk, &one, &proof, 1));
        assert!(!verify_sum_equal(&pk, &one, &proof, 2), "a proof for 1 must not verify as 2");
        let mut damaged = proof;
        damaged.s += Scalar::ONE;
        assert!(!verify_sum_equal(&pk, &one, &damaged, 1));
        let two = add_ciphertexts(&[encrypt(&pk, 1, &r0), encrypt(&pk, 1, &r1)]);
        let forged = prove_sum_equal(&pk, &two, &randomness, 1, &wide(5));
        assert!(!verify_sum_equal(&pk, &two, &forged, 1), "two selected bits must not prove exactly one");
    }

    #[test]
    fn threshold_tally_does_not_return_the_secret() {
        let setup = feldman_vss(3, 2, &[wide(11), wide(12)]).unwrap();
        assert_eq!(setup.trustees.len(), 3);
        let r = scalar_from_be_wide(&wide(8));
        let ct = encrypt(&setup.public_key, 4, &r);
        let participants = &setup.trustees[..2];
        let shares: Vec<(u32, RistrettoPoint)> = participants
            .iter()
            .map(|t| (t.index, ct.a * t.share))
            .collect();
        for (t, (_, d)) in participants.iter().zip(shares.iter()) {
            let proof = prove_decryption(&ct.a, &t.verification_key, d, &t.share, &wide(15));
            assert!(verify_decryption(&ct.a, &t.verification_key, d, &proof));
        }
        let combined = combine_shares(&shares).unwrap();
        let plain = ct.b - combined;
        assert_eq!(discrete_log(&plain, 10).unwrap(), 4);
        // A single share is not the full decryption.
        let one = ct.b - shares[0].1;
        assert!(discrete_log(&one, 10).is_err());
    }

    #[test]
    fn scalar_rejects_unreduced_32() {
        // N itself as 32-byte BE is unreduced.
        let mut n = hex_decode("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed").unwrap();
        assert_eq!(n.len(), 32);
        let arr: [u8; 32] = n.as_slice().try_into().unwrap();
        assert!(scalar_from_be32(&arr).is_err());
        n[31] = n[31].wrapping_sub(1);
        // not asserting that N-1 works via this particular byte tweak; just that a small scalar works
        let mut small = [0u8; 32];
        small[31] = 7;
        assert!(scalar_from_be32(&small).is_ok());
    }

    #[test]
    fn typescript_fiat_shamir_vectors() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../tests/fixtures/hash-to-scalar.json")).unwrap();
        let g = generator();
        let h = pedersen_h();
        assert_eq!(hex_encode(&point_bytes(&g)), v["g"].as_str().unwrap());
        assert_eq!(hex_encode(&point_bytes(&h)), v["h"].as_str().unwrap());
        assert_eq!(hex_encode(&scalar_to_be32(&hash_to_scalar("ballot-bit", &[g, h]))), v["hashBallotBitGH"].as_str().unwrap());
        assert_eq!(hex_encode(&scalar_to_be32(&hash_to_scalar("probe", &[g]))), v["hashProbeG"].as_str().unwrap());
        assert_eq!(hex_encode(&scalar_to_be32(&hash_to_scalar("decryption", &[g, h]))), v["hashDecryptionGH"].as_str().unwrap());
    }

    fn bit_vector() -> serde_json::Value {
        let r = scalar_from_be_wide(&wide(9));
        let x = scalar_from_be_wide(&wide(4));
        let pk = generator() * x;
        let ct = encrypt(&pk, 1, &r);
        let proof = prove_bit(&pk, &ct, 1, &r, &wide(2), &wide(3), &wide(5)).unwrap();
        assert!(verify_bit(&pk, &ct, &proof));
        serde_json::json!({
            "profile": PROFILE,
            "m": 1,
            "pk": hex_encode(&point_bytes(&pk)),
            "a": hex_encode(&point_bytes(&ct.a)),
            "b": hex_encode(&point_bytes(&ct.b)),
            "t0g": hex_encode(&point_bytes(&proof.t0g)),
            "t0h": hex_encode(&point_bytes(&proof.t0h)),
            "t1g": hex_encode(&point_bytes(&proof.t1g)),
            "t1h": hex_encode(&point_bytes(&proof.t1h)),
            "c0": hex_encode(&scalar_to_be32(&proof.c0)),
            "c1": hex_encode(&scalar_to_be32(&proof.c1)),
            "s0": hex_encode(&scalar_to_be32(&proof.s0)),
            "s1": hex_encode(&scalar_to_be32(&proof.s1))
        })
    }

    #[test]
    fn rust_bit_proof_vector_is_stable() {
        let got = bit_vector();
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/bit-proof.json");
        if std::env::var("VVP_WRITE_VECTOR").is_ok() {
            std::fs::write(path, serde_json::to_string_pretty(&got).unwrap() + "\n").unwrap();
        }
        let raw = std::fs::read_to_string(path).expect("commit tests/fixtures/bit-proof.json");
        let want: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(got, want);
    }
}
