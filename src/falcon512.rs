use crate::{
    constants::{
        errors::E_INVALID_PUBLIC_KEY, FALCON_PK_SIZE, GMB, IGMB, LOGN, M, N, NONCE_LEN,
        OVER_SAMPLING, Q, R2, SIG_COMP_MAXSIZE,
    },
    shake256::{shake_flip, shake_inject},
    utils::{mq_montymul, mq_sub, revert, sign_extend_u16_to_u32, swap_byte_pairs},
};

/// Handles a pair of bytes as a `u64` and converts it to a field element.
///
/// # Parameters
/// - `pair`: The input 64-bit value containing the byte pair to be processed.
///
/// # Returns
/// The resulting field element as `u16`.
#[inline(always)]
fn handle_hash_to_point_bytes_pair(pair: u64) -> u16 {
    let r = pair - (24578 & ((pair.wrapping_sub(24578) >> 63).wrapping_sub(1)));
    let r = r - (24578 & ((r.wrapping_sub(24578) >> 63).wrapping_sub(1)));
    let r = r - (12289 & ((r.wrapping_sub(12289) >> 63).wrapping_sub(1)));
    (r | (pair.wrapping_sub(61445) >> 63).wrapping_sub(1)) as u16
}

const REJECT_THRESHOLD: u16 = 5 * Q;

/// Append accepted raw draws in stream order, stopping at N or the end of the slice.
fn append_draws(extracted: &[u64], x: &mut [u16; N], mut count: usize) -> usize {
    let mut words = extracted.iter();
    // With four free slots no individual draw can overrun the output.
    while count <= N - 4 {
        let Some(&word) = words.next() else {
            return count;
        };
        let swapped = swap_byte_pairs(word);
        for shift in [0, 16, 32, 48] {
            let draw = (swapped >> shift) as u16;
            x[count] = draw;
            count += usize::from(draw < REJECT_THRESHOLD);
        }
    }
    if count == N {
        return count;
    }
    for &word in words {
        let swapped = swap_byte_pairs(word);
        for shift in [0, 16, 32, 48] {
            let draw = (swapped >> shift) as u16;
            if draw < REJECT_THRESHOLD {
                x[count] = draw;
                count += 1;
                if count == N {
                    return count;
                }
            }
        }
    }
    count
}

/// Sample a finite public SHAKE stream. Panics if fewer than N draws are accepted.
/// Verification uses a resumable stream instead.
pub fn hash_to_point_vartime(extracted: &[u64], x: &mut [u16; N]) {
    assert_eq!(append_draws(extracted, x, 0), N, "insufficient SHAKE draws");
    // Only reduce accepted draws. This independent pass can vectorize.
    for c in x {
        *c %= Q;
    }
}

/// The initial batch ends on a rate boundary. Continue with the next permutation
/// if needed, preserving all coefficients already accepted.
pub(crate) fn sample_stream(ctx: &mut [u64; 26], first: &[u64], x: &mut [u16; N]) {
    let mut count = append_draws(first, x, 0);
    while count < N {
        crate::shake256::process_block(ctx);
        count = append_draws(&ctx[..crate::constants::SHAKE256_RATE_WORDS], x, count);
    }
    // Only reduce accepted draws. This independent pass can vectorize.
    for c in x {
        *c %= Q;
    }
}

/// Constant-time: produces a new point from a flipped shake256 context.
///
/// # Parameters
/// - `extracted`: The extracted state from SHAKE256, as a slice of `u64`.
/// - `x`: Output polynomial coefficients (as `[u16; N]`), to be filled.
/// - `tt1`: Temporary storage, as mutable `[u16; N]`.
///
/// # Details
/// Produces a new point from the extracted SHAKE256 state in constant time. Retained as the
/// reference for the variable-time path ([`hash_to_point_vartime`]); see the `hash_to_point`
/// A/B equivalence test.
#[inline(always)]
pub fn hash_to_point_ct(extracted: &[u64], x: &mut [u16; N], tt1: &mut [u16; N]) {
    assert!(extracted.len() >= crate::constants::SHAKE_EXTRACT_OUT_CAPACITY_WORDS);
    let x_ptr = x.as_mut_ptr();
    let tt1_ptr = tt1.as_mut_ptr();

    unsafe {
        let ex_ptr = extracted.as_ptr();
        let mut u = 0usize;

        loop {
            let raw = *ex_ptr.add(u);
            let swapped = swap_byte_pairs(raw);

            let base = u << 2;
            let dest = x_ptr.add(base);

            *dest = handle_hash_to_point_bytes_pair(swapped & 0xffff);
            *dest.add(1) = handle_hash_to_point_bytes_pair((swapped >> 0x10) & 0xffff);
            *dest.add(2) = handle_hash_to_point_bytes_pair((swapped >> 0x20) & 0xffff);
            *dest.add(3) = handle_hash_to_point_bytes_pair(swapped >> 0x30);

            u += 1;

            if u == 0x80{
                break;

            }
        }

        let mut out_base = 0usize;

        loop {
            let raw = *ex_ptr.add(u);
            let swapped = swap_byte_pairs(raw);
            let dest = tt1_ptr.add(out_base);

            *dest = handle_hash_to_point_bytes_pair(swapped & 0xffff);
            *dest.add(1) = handle_hash_to_point_bytes_pair((swapped >> 0x10) & 0xffff);
            *dest.add(2) = handle_hash_to_point_bytes_pair((swapped >> 0x20) & 0xffff);
            *dest.add(3) = handle_hash_to_point_bytes_pair(swapped >> 0x30);

            u += 1;
            out_base += 4;

            if u == 0xB3 {
                break;
            }
        }

        let raw = *ex_ptr.add(0xB3);
        let swapped = swap_byte_pairs(raw) & 0xffff;
        let lane = swapped as u64;

        *tt1_ptr.add(out_base) = handle_hash_to_point_bytes_pair(lane);
    }

    let mut p = 1;

    loop {
        let mut v: u16 = 0;
        let mut u: usize = 0;

        unsafe {
            // skip first round if u < p
            loop {
                // Update v (unsigned arithmetic, subtract mk)
                v = v.wrapping_sub((*x_ptr.add(u) >> 15).wrapping_sub(1));
                u += 1;

                if u == p {
                    break;
                }
            }

            // first loop for `u < _N`
            loop {
                let sv: u16 = *x_ptr.add(u);
                let j = u as u16 - v;
                // mk = (sv >> 15) - 1
                let mut mk = (sv >> 15).wrapping_sub(1);

                // update v (unsigned arithmetic, subtract mk)
                v = v.wrapping_sub(mk);

                // adjust mk with new condition (same shift as before but in uint256)
                mk &= 0u16.wrapping_sub(((j & p as u16) + 0x1ff) >> 0x9);

                let xi = u - p;
                let dv = *x_ptr.add(xi);
                let mk_and_sv_xor_dv = mk & (sv ^ dv);

                *x_ptr.add(xi) = dv ^ mk_and_sv_xor_dv;
                *x_ptr.add(u) = sv ^ mk_and_sv_xor_dv;

                u += 1;

                if u == N {
                    break;
                }
            }

            // sec loop for `u >= _M || (u - p) >= _N`
            loop {
                let tt1i = u - N;
                let sv = *tt1_ptr.add(tt1i);
                let j = u as u16 - v;
                let mut mk = (sv >> 15).wrapping_sub(1);

                v = v.wrapping_sub(mk);

                mk &= 0u16.wrapping_sub(((j & p as u16) + 0x1ff) >> 0x9);

                let xi = u - p;
                let dv = *x_ptr.add(xi);
                let mk_and_sv_xor_dv = mk & (sv ^ dv);

                *x_ptr.add(xi) = dv ^ mk_and_sv_xor_dv;
                *tt1_ptr.add(tt1i) = sv ^ mk_and_sv_xor_dv;

                u += 1;

                if u < M as usize && (u - p) < N {
                    continue;
                }

                break;
            }

            let next_p = p << 0x1;
            let next_p_lt_oversampling = next_p < OVER_SAMPLING as usize;

            if next_p_lt_oversampling {
                // sec loop for `u < _M`
                loop {
                    let u_sub_n = u - N;
                    let sv = *tt1_ptr.add(u_sub_n);
                    let j = u as u16 - v;
                    let mut mk = (sv >> 15).wrapping_sub(1);

                    v = v.wrapping_sub(mk);

                    mk &= 0u16.wrapping_sub(((j & p as u16) + 0x1ff) >> 0x9);

                    let dvi = u_sub_n - p;
                    let dv = *tt1_ptr.add(dvi);
                    let mk_and_sv_xor_dv = mk & (sv ^ dv);

                    *tt1_ptr.add(dvi) = dv ^ mk_and_sv_xor_dv;
                    *tt1_ptr.add(u_sub_n) = sv ^ mk_and_sv_xor_dv;

                    u += 1;

                    if u == M as usize {
                        break;
                    }
                }

                p = next_p;

                continue;
            }

            break;
        }
    }
}

/// One radix-8 forward (DIT) butterfly: eight inputs `a0..a7`, three Montgomery butterfly levels
/// done entirely in registers (= three merged radix-2 stages), seven twiddles. Each level's
/// difference is written with a `+Q` bias so it stays non-negative without a conditional reduction
/// (the subtracted Montgomery product is always `< q`). Inputs `< q`; outputs `< 4q` (each level
/// adds at most `q`). Every Montgomery operand is `< 3q < 5q`, so the single conditional inside
/// [`mq_montymul`] lands the product in `[0, q)`.
///
/// Level 0 pairs (0,4)(1,5)(2,6)(3,7) with `s0`; level 1 pairs (0,2)(1,3) with `sa` and
/// (4,6)(5,7) with `sb`; level 2 pairs (0,1)(2,3)(4,5)(6,7) with `t0..t3`.
#[inline(always)]
fn r8_fwd(
    a0: u16, a1: u16, a2: u16, a3: u16, a4: u16, a5: u16, a6: u16, a7: u16,
    s0: u16, sa: u16, sb: u16, t0: u16, t1: u16, t2: u16, t3: u16,
) -> (u16, u16, u16, u16, u16, u16, u16, u16) {
    let v0 = mq_montymul(a4, s0);
    let b0 = a0 + v0;
    let b4 = a0 + Q - v0;
    let v1 = mq_montymul(a5, s0);
    let b1 = a1 + v1;
    let b5 = a1 + Q - v1;
    let v2 = mq_montymul(a6, s0);
    let b2 = a2 + v2;
    let b6 = a2 + Q - v2;
    let v3 = mq_montymul(a7, s0);
    let b3 = a3 + v3;
    let b7 = a3 + Q - v3;

    let w0 = mq_montymul(b2, sa);
    let c0 = b0 + w0;
    let c2 = b0 + Q - w0;
    let w1 = mq_montymul(b3, sa);
    let c1 = b1 + w1;
    let c3 = b1 + Q - w1;
    let w2 = mq_montymul(b6, sb);
    let c4 = b4 + w2;
    let c6 = b4 + Q - w2;
    let w3 = mq_montymul(b7, sb);
    let c5 = b5 + w3;
    let c7 = b5 + Q - w3;

    let x0 = mq_montymul(c1, t0);
    let x1 = mq_montymul(c3, t1);
    let x2 = mq_montymul(c5, t2);
    let x3 = mq_montymul(c7, t3);

    (
        c0 + x0, c0 + Q - x0, c2 + x1, c2 + Q - x1,
        c4 + x2, c4 + Q - x2, c6 + x3, c6 + Q - x3,
    )
}

/// One radix-8 forward pass over the array, merging stages `k, k+1, k+2` (`k ∈ {0, 3, 6}`). Each
/// group of 8 coefficients is loaded once, transformed in registers, and stored once - so the whole
/// 9-stage forward NTT is **3 passes** over memory instead of 9, cutting load/store traffic ~3×.
/// Twiddles are read from `GMB` at the same offsets the radix-2 transform uses for those stages, so
/// the output ordering is identical (public-key NTT format unchanged).
#[inline(always)]
unsafe fn radix8_pass_fwd(ptr: *mut u16, k: usize) {
    let tk = N >> k; // span of a stage-k block
    let g = tk >> 3; // stride between the 8 butterfly inputs
    let base0 = 1usize << k;
    let base1 = 1usize << (k + 1);
    let base2 = 1usize << (k + 2);
    let nblocks = 1usize << k;

    let mut b = 0usize;
    while b != nblocks {
        let s0 = GMB[base0 + b];
        let sa = GMB[base1 + 2 * b];
        let sb = GMB[base1 + 2 * b + 1];
        let t0 = GMB[base2 + 4 * b];
        let t1 = GMB[base2 + 4 * b + 1];
        let t2 = GMB[base2 + 4 * b + 2];
        let t3 = GMB[base2 + 4 * b + 3];
        let bs = b * tk;

        let mut jo = 0usize;
        while jo != g {
            let i0 = bs + jo;
            let (d0, d1, d2, d3, d4, d5, d6, d7) = r8_fwd(
                *ptr.add(i0), *ptr.add(i0 + g), *ptr.add(i0 + 2 * g), *ptr.add(i0 + 3 * g),
                *ptr.add(i0 + 4 * g), *ptr.add(i0 + 5 * g), *ptr.add(i0 + 6 * g), *ptr.add(i0 + 7 * g),
                s0, sa, sb, t0, t1, t2, t3,
            );
            *ptr.add(i0) = d0;
            *ptr.add(i0 + g) = d1;
            *ptr.add(i0 + 2 * g) = d2;
            *ptr.add(i0 + 3 * g) = d3;
            *ptr.add(i0 + 4 * g) = d4;
            *ptr.add(i0 + 5 * g) = d5;
            *ptr.add(i0 + 6 * g) = d6;
            *ptr.add(i0 + 7 * g) = d7;

            jo += 1;
        }
        b += 1;
    }
}

/// Forward transform on canonical residues. Output is canonical for direct use by mq_intt.
pub fn mq_ntt(p: &mut [u16; N]) {
    mq_ntt_lazy(p);
    for value in p {
        *value %= Q;
    }
}

/// Output is below 4q. Internal callers immediately reduce it via Montgomery multiplication.
#[inline(always)]
fn mq_ntt_lazy(p: &mut [u16; N]) {
    unsafe {
        let ptr = p.as_mut_ptr();

        radix8_pass_fwd(ptr, 0);
        for i in 0..N {
            *ptr.add(i) %= Q;
        }
        radix8_pass_fwd(ptr, 3);
        for i in 0..N {
            *ptr.add(i) %= Q;
        }
        radix8_pass_fwd(ptr, 6);
    }
}

/// One radix-8 inverse (GS) butterfly: three merged radix-2 inverse stages done in registers, the
/// twiddle applied to each level's difference. Inputs `< q`. The "sum" path grows multiplicatively
/// (unlike the forward), so the two level-1 outer sums are folded back to `< 2q` (`% 2q`) before the
/// last level; every Montgomery operand then stays `< 4q < 5q` and every stored output `< 4q < 2^16`.
///
/// Level 0 pairs (0,1)(2,3)(4,5)(6,7) with `sa,sb,sc,sd`; level 1 pairs (0,2)(1,3) with `ua` and
/// (4,6)(5,7) with `ub`; level 2 pairs (0,4)(1,5)(2,6)(3,7) with `s2c`.
#[inline(always)]
fn r8_intt(
    a0: u16, a1: u16, a2: u16, a3: u16, a4: u16, a5: u16, a6: u16, a7: u16,
    sa: u16, sb: u16, sc: u16, sd: u16, ua: u16, ub: u16, s2c: u16,
) -> (u16, u16, u16, u16, u16, u16, u16, u16) {
    let b0 = a0 + a1;
    let b1 = mq_montymul(a0 + Q - a1, sa);
    let b2 = a2 + a3;
    let b3 = mq_montymul(a2 + Q - a3, sb);
    let b4 = a4 + a5;
    let b5 = mq_montymul(a4 + Q - a5, sc);
    let b6 = a6 + a7;
    let b7 = mq_montymul(a6 + Q - a7, sd);

    let c0 = (b0 + b2) % (2 * Q);
    let c2 = mq_montymul(b0 + 2 * Q - b2, ua);
    let c1 = b1 + b3;
    let c3 = mq_montymul(b1 + 2 * Q - b3, ua);
    let c4 = (b4 + b6) % (2 * Q);
    let c6 = mq_montymul(b4 + 2 * Q - b6, ub);
    let c5 = b5 + b7;
    let c7 = mq_montymul(b5 + 2 * Q - b7, ub);

    (
        c0 + c4,
        c1 + c5,
        c2 + c6,
        c3 + c7,
        mq_montymul(c0 + 2 * Q - c4, s2c),
        mq_montymul(c1 + 2 * Q - c5, s2c),
        mq_montymul(c2 + 2 * Q - c6, s2c),
        mq_montymul(c3 + 2 * Q - c7, s2c),
    )
}

/// One radix-8 inverse pass over the array, merging inverse stages `k, k+1, k+2` (`k ∈ {0, 3, 6}`).
/// Like the forward pass it loads/transforms/stores each group of 8 once, so the 9-stage inverse NTT
/// is 3 passes instead of 9. Twiddles come from `IGMB` at the inverse-stage offsets.
#[inline(always)]
unsafe fn radix8_pass_intt(ptr: *mut u16, k: usize) {
    let tk = 1usize << k; // span between the 8 inputs
    // Twiddle bases follow the inverse-NTT table layout (stage s reads IGMB[2^(8-s) + blk]):
    // 256 >> k, 128 >> k, 64 >> k for the three merged stages k, k+1, k+2.
    let base0 = (N >> 1) >> k;
    let base1 = (N >> 2) >> k;
    let base2 = (N >> 3) >> k;
    let nblocks = base2;
    let blocksize = 8 * tk;

    let mut bidx = 0usize;
    while bidx != nblocks {
        let sa = IGMB[base0 + 4 * bidx];
        let sb = IGMB[base0 + 4 * bidx + 1];
        let sc = IGMB[base0 + 4 * bidx + 2];
        let sd = IGMB[base0 + 4 * bidx + 3];
        let ua = IGMB[base1 + 2 * bidx];
        let ub = IGMB[base1 + 2 * bidx + 1];
        let s2c = IGMB[base2 + bidx];
        let pp = bidx * blocksize;

        let mut p = pp;
        let pend = pp + tk;
        while p != pend {
            let (d0, d1, d2, d3, d4, d5, d6, d7) = r8_intt(
                *ptr.add(p), *ptr.add(p + tk), *ptr.add(p + 2 * tk), *ptr.add(p + 3 * tk),
                *ptr.add(p + 4 * tk), *ptr.add(p + 5 * tk), *ptr.add(p + 6 * tk), *ptr.add(p + 7 * tk),
                sa, sb, sc, sd, ua, ub, s2c,
            );
            *ptr.add(p) = d0;
            *ptr.add(p + tk) = d1;
            *ptr.add(p + 2 * tk) = d2;
            *ptr.add(p + 3 * tk) = d3;
            *ptr.add(p + 4 * tk) = d4;
            *ptr.add(p + 5 * tk) = d5;
            *ptr.add(p + 6 * tk) = d6;
            *ptr.add(p + 7 * tk) = d7;

            p += 1;
        }
        bidx += 1;
    }
}

/// Computes the Inverse Number Theoretic Transform (iNTT) on a polynomial in-place.
///
/// Radix-8 (3-stage-merged) inverse transform: 9 inverse stages in 3 register-resident passes, a
/// `% q` pass between them, then the final 1/N (× 0x80) Montgomery scaling that also reduces the
/// last pass's `< 4q` output into `[0, q)`.
///
/// # Arguments
/// * `p` - A mutable slice representing the polynomial coefficients in NTT domain.
#[inline(always)]
pub fn mq_intt(p: &mut [u16; N]) {
    unsafe {
        let ptr = p.as_mut_ptr();

        radix8_pass_intt(ptr, 0);
        for i in 0..N {
            *ptr.add(i) %= Q;
        }
        radix8_pass_intt(ptr, 3);
        for i in 0..N {
            *ptr.add(i) %= Q;
        }
        radix8_pass_intt(ptr, 6);

        // final 1/N scaling (× 0x80); also reduces the < 4q output into [0, q).
        for i in 0..N {
            *ptr.add(i) = mq_montymul(*ptr.add(i), 0x80);
        }
    }
}

/// Converts a polynomial's coefficients to Montgomery representation in-place.
///
/// This operation is required before performing NTT-based polynomial multiplication.
/// It multiplies every coefficient of the polynomial `p` by `R^2 mod Q` using
/// Montgomery multiplication.
///
/// # Arguments
/// * `p` - A mutable slice representing the polynomial to be converted.
#[inline(always)]
pub fn mq_poly_tomonty(p: &mut [u16; N]) {
    unsafe {
        let ptr = p.as_mut_ptr();

        for i in 0..N {
            *ptr.add(i) = mq_montymul(*ptr.add(i), R2);
        }
    }
}

/// Performs pointwise multiplication of two polynomials in NTT form.
///
/// This function takes two polynomials, `f` and `g`, which are already in
/// NTT and Montgomery representation, and computes their product `f[i] * g[i]`
/// for all `i`. The result is written back over the `f` polynomial.
///
/// # Arguments
/// * `f` - A mutable slice for the first polynomial, `f`. The result is stored here.
/// * `g` - An immutable slice for the second polynomial, `g`.
#[inline(always)]
pub fn mq_poly_montymul_ntt(f: &mut [u16; N], g: &[u16; N]) {
    unsafe {
        let f_ptr = f.as_mut_ptr();
        let g_ptr = g.as_ptr();

        for i in 0..N {
            *f_ptr.add(i) = mq_montymul(*f_ptr.add(i), *g_ptr.add(i));
        }
    }
}

/// sub polynomial g from polynomial f
/// result f-g is written over f
///
/// # Arguments
/// * `f` - A mutable slice for the first polynomial, `f`. The result is stored here.
/// * `g` - An immutable slice for the second polynomial, `g`.
#[inline(always)]
pub fn mq_poly_sub(f: &mut [u16; N], g: &[u16; N]) {
    unsafe {
        let f_ptr = f.as_mut_ptr();
        let g_ptr = g.as_ptr();

        for i in 0..N {
            *f_ptr.add(i) = mq_sub(*f_ptr.add(i), *g_ptr.add(i));
        }
    }
}

/// converts a pub key to NTT + Montgomery format
///
/// # Arguments
/// * `pubkey` - A mutable slice of the Falcon public key. The result is stored here.
#[inline(always)]
pub fn to_ntt_monty(pubkey: &mut [u16; N]) {
    mq_ntt_lazy(pubkey);
    mq_poly_tomonty(pubkey);
}

/// Computes the squared Euclidean distance between two vectors, with sign extension.
///
/// # Parameters
/// - `s1`: The first input vector, as `[u16; N]`.
/// - `s2`: The second input vector, as `[u16; N]`.
///
/// # Returns
/// The sum of squared, sign-extended coefficients as a `u32`.
///
/// # Safety
/// Uses unsafe pointer arithmetic for performance.
pub fn distance(s1: &[u16; N], s2: &[u16; N]) -> u32 {
    let mut s: u32 = 0;
    let mut ng: u32 = 0;

    unsafe {
        let s1_ptr = s1.as_ptr();
        let s2_ptr = s2.as_ptr();

        for i in 0..N {
            let z: u32 = sign_extend_u16_to_u32(*s1_ptr.add(i));

            s = s.wrapping_add(z.wrapping_mul(z));
            ng |= s;

            let z: u32 = sign_extend_u16_to_u32(*s2_ptr.add(i));

            s = s.wrapping_add(z.wrapping_mul(z));
            ng |= s;
        }
    }

    ng = (ng >> 31).wrapping_neg();

    s | ng
}

/// Returns true if the given vector (2N coordinates, in two halves) is acceptable as a signature.
///
/// Compares the squared Euclidean norm of the concatenated vectors with an acceptance bound.
///
/// # Parameters
/// - `s1`: The first half of the signature vector, as `[u16; N]`.
/// - `s2`: The second half of the signature vector, as `[u16; N]`.
///
/// # Returns
/// `true` if the vector is considered "short" (acceptable as a signature), otherwise `false`.
pub fn is_short(s1: &[u16; N], s2: &[u16; N]) -> bool {
    // Each lane saturates above the acceptance bound. A saturated lane
    // alone guarantees rejection. All 16 lanes sum exactly in u64.
    let mut acc = [0u32; 16];
    for input in [s1, s2] {
        for chunk in input.chunks_exact(16) {
            for j in 0..16 {
                let v = chunk[j] as i16 as i32;
                acc[j] = acc[j].saturating_add((v * v) as u32);
            }
        }
    }
    acc.iter().map(|&x| x as u64).sum::<u64>() <= 34034726
}

/// Decodes the public key into an internal format.
///
/// # Parameters
/// - `x`: Output polynomial coefficients, as mutable `[u16; N]`.
/// - `input`: Serialized public key bytes, as `[u8; FALCON_PK_SIZE]`.
/// - `offset`: Offset into the input buffer to start decoding from.
///
/// # Returns
/// The number of bytes read from the input buffer.
pub fn mq_decode(x: &mut [u16; N], input: &[u8; FALCON_PK_SIZE], offset: usize) -> usize {
    let mut acc: u64 = 0;
    let mut in_offset = offset;
    let mut acc_len: u8 = 0;
    let mut u = 0;
    // ((_N * 14) + 7) >> 3
    let mut ret = 896;

    loop {
        // byte(0, input[in_offset])
        acc = (acc << 0x8) | (input[in_offset] as u64);

        in_offset += 1;
        acc_len += 8;

        if acc_len < 0xe {
            continue;
        }

        acc_len -= 0xe;

        let w: u16 = ((acc >> acc_len) & 0x3fff) as u16;

        if w < 12289 {
            x[u] = w;

            u += 1;

            if u == N {
                break;
            }

            continue;
        }

        ret = 0;

        break;
    }

    if (acc & (1 << acc_len) - 1) != 0 {
        ret = 0;
    }

    ret
}

/// Decodes a compressed vector from a byte buffer.
///
/// # Parameters
/// - `input`: The input byte buffer to decode from.
///
/// # Returns
/// A tuple containing:
///   - The decoded vector as `[u16; N]`
///   - The number of bytes read, or zero on failure. Callers must check the length.
pub fn comp_decode(input: &[u8]) -> ([u16; N], usize) {
    // Every coefficient has an eight-bit header and at least one unary bit.
    if input.len() < N * 9 / 8 {
        return ([0; N], 0);
    }
    if input.len() == N * 9 / 8 {
        return decode_minimum(input);
    }
    let mut out = [0; N];
    let mut bit = 0usize;
    const GROUP: usize = 5;
    const BULK: usize = N / GROUP * GROUP;

    // The usual five coefficients fit in one big-endian word. A long unary
    // run can cross the window. Retry only that group in pairs if necessary.
    #[inline(always)]
    fn group(input: &[u8], bit: usize, chunk: &mut [u16]) -> Option<usize> {
        let rest = input.get(bit / 8..)?;
        let word = if let Some(bytes) = rest.first_chunk::<8>() {
            u64::from_be_bytes(*bytes)
        } else {
            // Padding cannot fabricate the 1 terminating a unary code.
            let mut tail = [0u8; 8];
            tail[..rest.len()].copy_from_slice(rest);
            u64::from_be_bytes(tail)
        };
        let mut buf = word << (bit & 7);
        let mut used = 0usize;
        let mut invalid = 0u16;
        for item in chunk {
            let high = (buf << 8).leading_zeros();
            let sign = ((buf as i64) >> 63) as u16;
            let mag = ((buf >> 56) as u16 & 127) | ((high as u16) << 7);
            // Negative zero sets every bit. A run above 15 sets bit 11 or higher.
            invalid |= if mag == 0 { sign } else { mag };
            *item = (mag ^ sign).wrapping_sub(sign);
            // The shift may wrap only on a missing terminator, flagged above.
            buf = (buf << 9).wrapping_shl(high);
            used += 9 + high as usize;
        }
        if invalid > 2047 || (bit & 7) + used > 64 {
            return None;
        }
        Some(bit + used)
    }
    #[cold]
    fn retry(input: &[u8], mut bit: usize, chunk: &mut [u16]) -> Option<usize> {
        // At most two 24-bit encodings plus seven leading bits fit comfortably
        // in a word. Failure at this width is always a malformed encoding.
        for pair in chunk.chunks_mut(2) {
            bit = group(input, bit, pair)?;
        }
        Some(bit)
    }
    for chunk in out[..BULK].chunks_exact_mut(GROUP) {
        let Some(next) = group(input, bit, chunk).or_else(|| retry(input, bit, chunk)) else {
            return ([0; N], 0);
        };
        bit = next;
    }
    let Some(bit) = group(input, bit, &mut out[BULK..]) else {
        return ([0; N], 0);
    };
    let bytes = bit.div_ceil(8);
    if input[bytes - 1] & ((1u8 << (bit.wrapping_neg() & 7)) - 1) != 0 {
        return ([0; N], 0);
    }
    (out, bytes)
}

/// At exactly 576 bytes every coefficient must fit in nine bits. Eight
/// consecutive codes occupy nine whole bytes, so each batch starts aligned.
#[cold]
fn decode_minimum(input: &[u8]) -> ([u16; N], usize) {
    let mut out = [0u16; N];
    for (bytes, items) in input.chunks_exact(9).zip(out.chunks_exact_mut(8)) {
        for j in 0..8 {
            let pair = u16::from_be_bytes([bytes[j], bytes[j + 1]]);
            let code = (pair >> (7 - j)) & 0x1ff;
            // Each code ends in a one. The sign-only form encodes negative zero.
            if code & 1 == 0 || code == 0x101 {
                return ([0; N], 0);
            }
            let magnitude = (code >> 1) & 127;
            let sign = (code >> 8).wrapping_neg();
            items[j] = (magnitude ^ sign).wrapping_sub(sign);
        }
    }
    (out, input.len())
}

/// Internal signature verification routine.
///
/// # Parameters
/// - `c0`: Mutable output buffer, as `[u16; N]`.
/// - `s2`: Second part of the signature, as `[u16; N]`.
/// - `h`: Hashed public key, as `[u16; N]`.
/// - `s1`: Mutable first part of the signature, as `[u16; N]`.
///
/// # Returns
/// `true` if the signature is valid, `false` otherwise.
pub fn verify_raw(c0: &mut [u16; N], s2: &[u16; N], h: &[u16; N], s1: &mut [u16; N]) -> bool {
    // reduce s2_ elements modulo q ([0..q-1] range).
    unsafe {
        let s1_ptr = s1.as_mut_ptr();
        let s2_ptr = s2.as_ptr();

        for i in 0..N {
            let ptr = s2_ptr.add(i);

            *s1_ptr.add(i) = (*ptr).wrapping_add(Q & (*ptr >> 15).wrapping_neg());
        }
    }

    // computes -s1_ = s2_*h_ - c0_ mod ph_i mod q (in s1_[]).
    //
    // NB: these tail passes are deliberately *not* fused. In Rust the separate map-style loops each
    // auto-vectorize; folding them into the distance loop (which carries the `s += z²` reduction
    // dependency) and interleaving the branchless Montgomery reduction defeats vectorization and
    // measures ~+5% instructions on a callgrind run.

    mq_ntt_lazy(s1);
    mq_poly_montymul_ntt(s1, h);
    mq_intt(s1);

    // Subtract c0 and normalize into [-q/2, q/2] in one pass. Both are pure element-wise maps (no
    // loop-carried dependency), so fusing them keeps the vectorization and removes one 512-element
    // round-trip - this is *not* the distance loop (which does carry the `s += z²` reduction and
    // must stay separate).
    let q_shr_1 = Q >> 0x1;

    unsafe {
        let s1_ptr = s1.as_mut_ptr();
        let c0_ptr = c0.as_ptr();

        for i in 0..N {
            let v = mq_sub(*s1_ptr.add(i), *c0_ptr.add(i));
            *s1_ptr.add(i) = v.wrapping_sub(Q & (q_shr_1.wrapping_sub(v) >> 15).wrapping_neg());
        }
    }

    is_short(s1, s2)
}

/// Converts a serialized public key to NTT format, verifying structure.
///
/// # Parameters
/// - `pk`: Serialized public key bytes, as `[u8; FALCON_PK_SIZE]`.
///
/// # Returns
/// The decoded public key in NTT format as `[u16; N]`.
///
/// # Panics
/// Panics if the public key is invalid.
pub fn pk_to_ntt_fmt(pk: &[u8; FALCON_PK_SIZE]) -> [u16; N] {
    // 1st byte should have the form "0000nnnn"
    if (pk[0] >> 0x4) != 0 || pk[0] & 0xf != LOGN {
        revert(E_INVALID_PUBLIC_KEY);
    }

    let mut pk_ntt_fmt = [0u16; N];

    // decode public key
    // let sz1 = mq_decode2(ref pk_ntt_fmt, pk.span(), 1);
    let sz1 = mq_decode(&mut pk_ntt_fmt, pk, 1);

    if sz1 != FALCON_PK_SIZE - 1 {
        revert(E_INVALID_PUBLIC_KEY);
    }

    // pk_ntt_fmt now contains decoded public key

    to_ntt_monty(&mut pk_ntt_fmt);

    pk_ntt_fmt
}

/// Verifies that the given signature, message, and public key match.
///
/// # Parameters
/// - `nonce_msg`: Message (and nonce) bytes.
/// - `sig`: Signature bytes.
/// - `pk_ntt_fmt`: Public key in NTT format, as `[u16; N]`.
///
/// # Returns
/// `true` if the signature is valid, otherwise `false`.
///
/// Requires a trusted preprocessed key and a 40-byte nonce followed by a nonempty message.
pub fn verify(nonce_msg: &[u8], sig: &[u8], pk_ntt_fmt: &[u16; N]) -> bool {
    let sig_len = sig.len();

    if sig_len < 1 || sig_len > SIG_COMP_MAXSIZE as usize || nonce_msg.len() <= NONCE_LEN as usize {
        return false;
    }

    // sigLen (supplied arg) typical value is in the order of 650 to 660,
    // yielding cb_sig_proper in the order of 609 to 619
    let (decoded_sig, sz2) = comp_decode(&sig);

    if sz2 != sig_len {
        return false;
    }

    // decoded_sig now contains decoded signature

    let mut shake_ctx = [0u64; 26];

    shake_inject(&mut shake_ctx, &nonce_msg);
    shake_flip(&mut shake_ctx);

    let mut hash_nonce_msg = [0u16; N];
    // Consume whole SHAKE rate blocks directly until N public draws are accepted.
    sample_stream(&mut shake_ctx, &[], &mut hash_nonce_msg);

    let mut s1 = [0u16; N];

    verify_raw(&mut hash_nonce_msg, &decoded_sig, pk_ntt_fmt, &mut s1)
}
