use crate::{constants::*, falcon512::*, shake256::*, tests::test_utils::get_valid_test_vector};

#[test]
fn rejects_partial_and_noncanonical_encodings() {
    let (msg, pk, sig) = get_valid_test_vector();
    let key = pk_to_ntt_fmt(pk.as_slice().try_into().unwrap());
    assert!(verify(&msg, &sig, &key));
    for n in 0..sig.len() {
        assert_eq!(comp_decode(&sig[..n]).1, 0);
    }
    for n in 0..=40 {
        assert!(!verify(&msg[..n], &sig, &key));
    }
    for pad in 1..128 {
        let mut changed = sig.clone();
        *changed.last_mut().unwrap() |= pad;
        assert_eq!(comp_decode(&changed).1, 0);
        assert!(!verify(&msg, &changed, &key));
    }
    assert_eq!(comp_decode(&[0x80, 0x80]).1, 0); // negative zero
    assert_eq!(comp_decode(&[0; 768]).1, 0); // unterminated magnitude
}

#[test]
fn refill_matches_uninterrupted_squeeze() {
    let mut ctx = [0; 26];
    shake_inject(&mut ctx, b"refill");
    shake_flip(&mut ctx);
    let mut expected = [0; N];
    hash_to_point_vartime(&shake_extract(&mut ctx.clone()), &mut expected);
    process_block(&mut ctx);
    let first = ctx;
    let mut actual = [0; N];
    sample_stream(&mut ctx, &first[..SHAKE256_RATE_WORDS], &mut actual);
    assert_eq!(actual, expected);
}

#[test]
fn ct_uses_last_draw_and_ignores_old_scratch() {
    let mut words = [u64::MAX; SHAKE_EXTRACT_OUT_CAPACITY_WORDS];
    for i in 0..N {
        let j = OVER_SAMPLING as usize + i;
        let shift = 16 * (j % 4);
        words[j / 4] &= !(0xffffu64 << shift);
        words[j / 4] |= u64::from((i as u16).swap_bytes()) << shift;
    }
    let mut out = [0; N];
    hash_to_point_ct(&words, &mut out, &mut [999; N]);
    assert_eq!(out, std::array::from_fn(|i| i as u16));
}

#[test]
#[should_panic(expected = "insufficient SHAKE draws")]
fn finite_sampler_exhaustion_is_checked() {
    hash_to_point_vartime(&[u64::MAX; SHAKE_VARTIME_WORDS], &mut [0; N]);
}

#[test]
#[should_panic]
fn short_ct_slice_is_checked() {
    hash_to_point_ct(&[0; 179], &mut [0; N], &mut [0; N]);
}

#[test]
fn public_ntt_roundtrips() {
    for mut poly in [
        [0; N],
        [Q - 1; N],
        std::array::from_fn(|i| ((i * i + 17) % Q as usize) as u16),
    ] {
        let original = poly;
        mq_ntt(&mut poly);
        assert!(poly.iter().all(|&x| x < Q));
        mq_intt(&mut poly);
        assert_eq!(poly, original);
    }
}

#[test]
fn large_norm_saturates() {
    assert_eq!(distance(&[32768; N], &[32768; N]), u32::MAX);
}

#[test]
fn shake_rate_boundaries() {
    // First output lane, generated independently with Python hashlib.shake_256.
    for (n, expected) in [
        (0, 0x138da80b2bddb946u64),
        (1, 0x43725151bf33409bu64),
        (7, 0xf677581e68331439u64),
        (8, 0x16cd71edc72055b7u64),
        (135, 0xec8444d36b50b335u64),
        (136, 0x1fbb087bb8873c60u64),
        (137, 0xf403b60a8081e71du64),
        (271, 0x06755b26370f1c5eu64),
        (272, 0xec81d1f3d58f2211u64),
        (273, 0x54751ef02eddc4e8u64),
    ] {
        let mut storage = [0u64; 27];
        let ctx: &mut [u64; 26] = (&mut storage[1..]).try_into().unwrap();
        shake_inject(ctx, &vec![0x42; n]);
        shake_flip(ctx);
        assert_eq!(shake_extract_vartime(ctx)[0], expected, "len={n}");
    }
}

#[test]
#[ignore = "exhaustive fixture mutations; run with --release -- --ignored exhaustive_fixture"]
fn exhaustive_fixture() {
    let (msg, pk, mut sig) = get_valid_test_vector();
    let key = pk_to_ntt_fmt(pk.as_slice().try_into().unwrap());
    assert!(verify(&msg, &sig, &key));
    let mut swaps = 0;
    for i in 0..sig.len() {
        for bit in 0..8 {
            sig[i] ^= 1 << bit;
            assert!(!verify(&msg, &sig, &key), "changed byte {i}, bit {bit}");
            sig[i] ^= 1 << bit;
        }
        for j in i + 1..sig.len() {
            if sig[i] != sig[j] {
                sig.swap(i, j);
                assert!(!verify(&msg, &sig, &key), "swapped bytes {i} and {j}");
                sig.swap(i, j);
                swaps += 1;
            }
        }
    }
    println!("{} flips and {swaps} distinct-byte swaps", sig.len() * 8);
}

#[test]
#[ignore = "exhaustive Montgomery domain; run in release mode"]
fn exhaustive_montgomery() {
    // Independent ordinary modular multiplication by R^-1 mod Q.
    const R_INV: u32 = 2304;
    assert_eq!((65536 * R_INV) % u32::from(Q), 1);
    for b in 0..Q {
        let factor = (u32::from(b) * R_INV) % u32::from(Q);
        for a in 0..=u16::MAX {
            let expected = ((u32::from(a) * factor) % u32::from(Q)) as u16;
            assert_eq!(crate::utils::mq_montymul(a, b), expected, "a={a} b={b}");
        }
    }
}

#[test]
fn sampler_matches_scalar_across_word_and_rate_boundaries() {
    let mut words = [0u64; SHAKE_EXTRACT_OUT_CAPACITY_WORDS];
    for rejected in 0..=205 {
        // Vary the position of the final acceptance and include both sides of 5q.
        for (i, word) in words.iter_mut().enumerate() {
            *word = 0;
            for k in 0..4 {
                let j = 4 * i + k;
                let x = if j < rejected {
                    5 * Q
                } else if j % 3 == 0 {
                    5 * Q - 1
                } else {
                    j as u16
                };
                *word |= u64::from(x.swap_bytes()) << (16 * k);
            }
        }
        let mut got = [0; N];
        hash_to_point_vartime(&words, &mut got);
        for (i, &v) in got.iter().enumerate() {
            let j = rejected + i;
            assert_eq!(v, if j % 3 == 0 { Q - 1 } else { j as u16 });
        }
    }
}

#[test]
fn norm_decision_matches_exact_arithmetic() {
    fn check(a: &[u16; N], b: &[u16; N]) {
        let exact: i64 = a.iter().chain(b).map(|&x| i64::from(x as i16).pow(2)).sum();
        assert_eq!(is_short(a, b), exact <= 34034726);
    }
    let mut a = [0; N];
    let b = [0; N];
    // Exactly the bound, then one above.
    a[..4].copy_from_slice(&[5833, 102, 12, 17]);
    assert_eq!(distance(&a, &b), 34034726);
    check(&a, &b);
    a[4] = 1;
    check(&a, &b);
    for value in [0, 1, 257, 258, 5833, 5834, 6144, 32767, 32768, 65535] {
        let mut a = [0; N];
        a[19] = value;
        check(&a, &b);
        check(&[value; N], &[value; N]);
    }
}

#[test]
fn decoder_crosses_windows_and_rejects_bad_codes() {
    // Independent MSB-first encoder for all eight alignments and each legal unary length.
    for offset in 0..8 {
        for high in 0..=16 {
            let mut bits = Vec::new();
            let mut expected = [0u16; N];
            for (i, dst) in expected.iter_mut().enumerate() {
                let h = match i {
                    0 => (offset + 3) & 7, // five headers consume 45 bits
                    5..=9 => high,
                    510 | 511 => 15,
                    _ => 0,
                };
                let low = (i % 127 + 1) as u16;
                let mag = h * 128 + low;
                let neg = i % 2 == 1;
                *dst = if neg { mag.wrapping_neg() } else { mag };
                bits.push(neg);
                for k in (0..7).rev() {
                    bits.push((low >> k) & 1 != 0);
                }
                bits.extend(std::iter::repeat(false).take(h as usize));
                bits.push(true);
            }
            let mut bytes = vec![0u8; bits.len().div_ceil(8)];
            for (i, bit) in bits.into_iter().enumerate() {
                bytes[i / 8] |= u8::from(bit) << (7 - i % 8);
            }
            let (decoded, n) = comp_decode(&bytes);
            if high == 16 {
                assert_eq!(n, 0);
            } else {
                assert_eq!(n, bytes.len());
                assert_eq!(decoded, expected);
                assert_eq!(comp_decode(&bytes[..bytes.len() - 1]).1, 0);
                bytes.push(255);
                assert_eq!(comp_decode(&bytes), (expected, n));
            }
        }
    }
    let mut zero = [0u8; 576];
    for i in 0..N {
        let j = i * 9 + 8;
        zero[j / 8] |= 128 >> (j % 8);
    }
    assert_eq!(comp_decode(&zero), ([0; N], 576));
    for i in 0..N {
        let mut invalid = zero;
        invalid[i * 9 / 8] |= 128 >> (i * 9 % 8);
        assert_eq!(comp_decode(&invalid).1, 0);
    }
}

#[test]
fn minimum_size_codes_at_all_positions() {
    // All nonnegative and negative magnitudes, including both extrema.
    let mut bits = [0u8; 576];
    let mut values = [0u16; N];
    for (i, dst) in values.iter_mut().enumerate() {
        let v = (i % 255) as i16 - 127;
        *dst = v as u16;
        let code = (u16::from(v < 0) << 8) | (v.unsigned_abs() << 1) | 1;
        for j in 0..9 {
            let at = 9 * i + j;
            bits[at / 8] |= (((code >> (8 - j)) & 1) as u8) << (7 - at % 8);
        }
    }
    assert_eq!(comp_decode(&bits), (values, 576));
    for i in 0..N {
        let mut bad = bits;
        let at = 9 * i + 8;
        bad[at / 8] ^= 128 >> (at % 8);
        assert_eq!(comp_decode(&bad).1, 0);
    }
}
