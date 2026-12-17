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
