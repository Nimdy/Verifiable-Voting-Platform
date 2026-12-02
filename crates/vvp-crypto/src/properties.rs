//! Deterministic property checks for the ristretto profile.
//!
//! The loop is a fixed-seed xorshift. It is not libFuzzer and it is not a
//! machine-checked proof. Each iteration must return or return an error.
//! A panic is a failure.

use super::*;

fn next(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn fill(state: &mut u64, out: &mut [u8]) {
    for chunk in out.chunks_mut(8) {
        let n = next(state).to_le_bytes();
        chunk.copy_from_slice(&n[..chunk.len()]);
    }
}

#[test]
fn malformed_inputs_do_not_panic() {
    let mut state = 0xdec0_0001_u64;
    let mut rejected_points = 0u32;
    let mut rejected_scalars = 0u32;
    for _ in 0..128 {
        let mut buf = [0u8; 32];
        fill(&mut state, &mut buf);
        if point_from_slice(&buf).is_err() {
            rejected_points += 1;
        }
        if scalar_from_be32(&buf).is_err() {
            rejected_scalars += 1;
        }
        let mut short = [0u8; 31];
        short.copy_from_slice(&buf[..31]);
        assert!(point_from_slice(&short).is_err());
        assert!(hex_decode("abc").is_err());
        assert!(hex_decode("zz").is_err());
    }
    assert!(rejected_points > 0, "the sample never hit an invalid point");
    assert!(point_from_slice(&[0xff; 32]).is_err());
    assert!(scalar_from_be32(&[0xff; 32]).is_err());
    assert!(rejected_scalars > 0);
}

#[test]
fn bit_proofs_round_trip_and_reject_tampering() {
    let mut state = 0x51a7_0002_u64;
    let pk_wide = {
        let mut w = [0u8; 64];
        fill(&mut state, &mut w);
        w
    };
    let pk = generator() * scalar_from_be_wide(&pk_wide);
    for message in [0u8, 1u8] {
        for _ in 0..8 {
            let mut r = [0u8; 64];
            let mut fake_c = [0u8; 64];
            let mut fake_s = [0u8; 64];
            let mut t = [0u8; 64];
            fill(&mut state, &mut r);
            fill(&mut state, &mut fake_c);
            fill(&mut state, &mut fake_s);
            fill(&mut state, &mut t);
            let scalar = scalar_from_be_wide(&r);
            let ct = encrypt(&pk, message as u64, &scalar);
            assert_eq!(ct.a, generator() * scalar);
            let proof = prove_bit(&pk, &ct, message, &scalar, &fake_c, &fake_s, &t).unwrap();
            assert!(verify_bit(&pk, &ct, &proof));
            let mut bad = proof;
            bad.s0 += Scalar::ONE;
            assert!(!verify_bit(&pk, &ct, &bad));
            let mut other = proof;
            other.c0 += Scalar::ONE;
            assert!(!verify_bit(&pk, &ct, &other));
        }
    }
    let ct = encrypt(&pk, 0, &Scalar::ONE);
    assert!(prove_bit(&pk, &ct, 2, &Scalar::ONE, &[0; 64], &[0; 64], &[0; 64]).is_err());
}

#[test]
fn sum_equal_holds_only_for_the_real_total() {
    let mut state = 0x5100_0004_u64;
    let mut secret = [0u8; 64];
    fill(&mut state, &mut secret);
    let pk = generator() * scalar_from_be_wide(&secret);
    for width in 1u64..=4 {
        for ones in 0..=width {
            let mut parts = Vec::new();
            let mut randomness = Scalar::ZERO;
            for index in 0..width {
                let mut wide = [0u8; 64];
                fill(&mut state, &mut wide);
                let r = scalar_from_be_wide(&wide);
                let bit = u64::from(index < ones);
                parts.push(encrypt(&pk, bit, &r));
                randomness += r;
            }
            let agg = add_ciphertexts(&parts);
            let mut t = [0u8; 64];
            fill(&mut state, &mut t);
            let proof = prove_sum_equal(&pk, &agg, &randomness, ones, &t);
            assert!(verify_sum_equal(&pk, &agg, &proof, ones));
            assert!(!verify_sum_equal(&pk, &agg, &proof, ones + 1));
            let mut bad = proof;
            bad.c += Scalar::ONE;
            assert!(!verify_sum_equal(&pk, &agg, &bad, ones));
        }
    }
}

#[test]
fn hash_to_scalar_is_deterministic_and_label_separated() {
    let g = generator();
    let h = pedersen_h();
    let a = hash_to_scalar("ballot-bit", &[g, h]);
    let b = hash_to_scalar("ballot-bit", &[g, h]);
    let c = hash_to_scalar("probe", &[g, h]);
    assert_eq!(a, b);
    assert_ne!(a, c);
}

#[test]
fn threshold_point_shares_combine_without_the_scalar_secret() {
    let mut state = 0x7e51_0003_u64;
    let mut coeff = [[0u8; 64]; 2];
    fill(&mut state, &mut coeff[0]);
    fill(&mut state, &mut coeff[1]);
    let setup = feldman_vss(3, 2, &coeff).unwrap();
    let subset = [setup.trustees[0].clone(), setup.trustees[2].clone()];
    let shares: Vec<(u32, _)> = subset.iter().map(|t| (t.index, generator() * t.share)).collect();
    let opened = combine_shares(&shares).unwrap();
    assert_eq!(opened, setup.public_key);
    assert!(feldman_vss(2, 3, &coeff).is_err());
}

#[test]
fn decryption_proof_rejects_a_wrong_share() {
    let mut t = [0u8; 64];
    t[63] = 9;
    let x = scalar_from_be_wide(&[7u8; 64]);
    let public = generator() * x;
    let a = generator() * Scalar::from(4u32);
    let share = a * x;
    let proof = prove_decryption(&a, &public, &share, &x, &t);
    assert!(verify_decryption(&a, &public, &share, &proof));
    let wrong = a * (x + Scalar::ONE);
    assert!(!verify_decryption(&a, &public, &wrong, &proof));
}

#[test]
fn small_tallies_match_discrete_log() {
    let three = generator() + generator() + generator();
    assert_eq!(discrete_log(&three, 5).unwrap(), 3);
    assert!(discrete_log(&(three + generator() + generator()), 3).is_err());
    assert_eq!(discrete_log(&identity(), 2).unwrap(), 0);
}
