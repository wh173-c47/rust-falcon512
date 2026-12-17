# Falcon-512 verification benchmarks

Base archive SHA-256 `81d10fdfbde10f80ec97853cb2f2a17a7bcb6d49c4838f3b446e9537fd6b9131`. This is the security-fixed revision derived from 44f74b9. Figures from the earlier repository README use a different baseline and machine.

## Final measurements

Linux x86-64 guest, Intel Xeon Platinum 8573C, rustc 1.100.1, opt-level 3, fat LTO, one codegen unit, panic abort, overflow checks off. Both CPU configurations ran on the same host pinned to logical CPU 2. The portable configuration selects the x86-64 instruction set.

For each target, 31 paired rounds randomize the order of baseline and final binaries. Each invocation checks all 100 KATs and changed messages, warms up with 2,000 mixed verifications and times 2,000 calls per workload using Instant and black_box. Key preprocessing and input setup are outside the timed section. The 100-vector mix repeats the fixture order 20 times. Times include the loop and result assertion. The last CSV column times the decoder alone as a control.

Latency savings use the ratio of medians. The empirical range is the 10th to 90th percentile of per-round latency savings. Wins count paired rounds with lower latency. These are local timing results and can vary with CPU, compiler and VM load.

| Target | Workload | Fixed ns | Final ns | Saved | Range | Wins | Final ops/s |
|---|---|---:|---:|---:|---:|---:|---:|
| native | KAT 0 | 10,918.3 | 7,453.5 | 31.7% | 22.1 to 37.1% | 31/31 | 134,165 |
| native | KAT 99 | 22,564.9 | 15,787.1 | 30.0% | 20.2 to 33.2% | 30/31 | 63,343 |
| native | 100 KATs | 21,577.3 | 16,653.1 | 22.8% | 9.5 to 30.7% | 31/31 | 60,049 |
| x86-64 | KAT 0 | 10,709.9 | 8,731.4 | 18.5% | 11.3 to 29.4% | 30/31 | 114,529 |
| x86-64 | KAT 99 | 21,659.4 | 18,446.7 | 14.8% | 6.2 to 22.4% | 31/31 | 54,210 |
| x86-64 | 100 KATs | 22,183.8 | 18,508.9 | 16.6% | 8.7 to 26.2% | 29/31 | 54,028 |

GNU size reports native benchmark executable text of 415,271 to 347,247 bytes (16.4% smaller). This includes the Rust harness and runtime.

GNU size reports x86-64 benchmark executable text of 411,607 to 340,783 bytes (17.2% smaller). This includes the Rust harness and runtime.

## Candidate runs

Percentages below are changes in median latency against the baseline in the same file. Negative is faster. Early screens used native code generation without fat LTO. Combo, confirmation and final runs used fat LTO. Screening is exploratory. The confirmation run overlapped some validation work at the start. Only the separate final measurements above are used for headline results.

| Run | Candidate | KAT 0 | KAT 99 | Mix |
|---|---|---:|---:|---:|
| screening | compact | +4.3% | -17.4% | -11.1% |
| screening | outline | +2.3% | -6.9% | -5.4% |
| screening | reservoir | +10.9% | -0.8% | -11.6% |
| screening | store | +1.2% | -2.1% | +4.2% |
| screening | stream | +0.2% | -3.9% | -2.0% |
| screening | sum | -1.9% | -1.5% | -2.2% |
| screening | window | +14.4% | +8.8% | -19.7% |
| second | batch | -3.1% | -1.5% | -0.7% |
| second | compact | -5.5% | -15.7% | -13.9% |
| second | fastsum | -1.4% | -2.5% | -2.9% |
| second | pair | +8.9% | +5.6% | -13.5% |
| second | round4 | -9.8% | -15.2% | -7.7% |
| second | round6 | -6.9% | -11.3% | -6.7% |
| second | round8 | +2.8% | -9.4% | -3.9% |
| second | stream | +3.1% | +1.0% | +1.2% |
| second | sum | +2.5% | -0.1% | -3.0% |
| third | compact | -9.3% | -16.3% | -9.1% |
| third | compact-batch | -15.5% | -17.9% | -11.6% |
| third | compact-redc | -23.4% | -22.4% | -18.3% |
| third | compact-shoup | -11.7% | -14.4% | -12.9% |
| third | compact-window | +3.7% | -11.0% | -26.7% |
| third | redc | -15.3% | -8.0% | -3.9% |
| third | shoup | -4.0% | -2.0% | -1.9% |
| combo-native | compact | -7.9% | -18.1% | -13.0% |
| combo-native | compact-redc | -23.0% | -26.0% | -20.0% |
| combo-native | compact-redc-batch | -32.4% | -29.6% | -22.7% |
| combo-native | compact-redc-stream | -29.7% | -26.8% | -22.2% |
| combo-native | redc | -15.6% | -11.9% | -7.8% |
| combo-x86-64 | compact | -0.4% | -16.0% | -10.3% |
| combo-x86-64 | compact-redc | -15.6% | -17.7% | -17.1% |
| combo-x86-64 | compact-redc-batch | -14.2% | -18.6% | -18.5% |
| combo-x86-64 | compact-redc-stream | -13.4% | -16.7% | -16.2% |
| combo-x86-64 | redc | -13.1% | -10.0% | -6.7% |
| confirm-native | compact-redc | -26.3% | -26.0% | -19.5% |
| confirm-native | compact-redc-batch | -30.7% | -26.1% | -22.7% |
| confirm-native | compact-redc-batch-stream | -28.0% | -28.1% | -24.1% |
| confirm-x86-64 | compact-redc | -13.5% | -15.5% | -12.9% |
| confirm-x86-64 | compact-redc-batch | -8.9% | -14.9% | -16.3% |
| confirm-x86-64 | compact-redc-batch-stream | -20.2% | -17.4% | -16.2% |

## Selection and validation

- **compact** processes the 24 Keccak rounds as twelve pairs. Each pair restores the expected lane layout. The alternatives were outlining the permutation (outline) and unrolling 4, 6 or 8 rounds per iteration (round4/6/8).
- **redc** uses subtractive Montgomery reduction with the original radix, twiddle tables and canonical outputs. **shoup** used a different table representation. It was less compelling than redc.
- **batch** consumes groups of four while there are at least four free slots. Rejected public draws leave the write cursor unchanged. The tail checks each acceptance. **store** tried the unconditional store alone.
- **stream** consumes each SHAKE block directly, removing the 153-word temporary (1,224 bytes at source level). No stack high-water or RSS claim is implied. Stream alone was inconclusive. With the batch path it gave the best portable KAT 0 and strong mixed performance. The buffered batch variant sometimes won the native repeated short case. The combined choice favors the six workloads and smaller working buffer over a single microbenchmark.
- **window**, **pair** and **reservoir** are decoder alternatives. Rotating-input gains came with fixed-input losses. **sum** and **fastsum** tried different norm accumulation strategies with inconsistent results. The delivered code keeps the fixed decoder and norm.
- The final patch changes no public function signatures. It preserves explicit wrapping, canonical decoding, refill behavior and the preprocessed public key layout. This is a public-input verification path.
- Native test harness compiled directly with rustc. Checked and optimized configurations each passed 112 tests including all 100 KATs through verify and exact norms. Two opt-in tests passed in the optimized configuration. One exhausts 65,536 by 12,289 Montgomery inputs against independent modular multiplication. The other rejects 4,920 single-bit flips and 188,056 swaps of unequal bytes on fixture 0.
- Differential tests compared 4,097 SHAKE outputs and NTT/inverse pairs, 100 key conversions and 10,000 changed messages/signatures between snapshots. Z3 returned unsat for the local arithmetic bounds in lazy_ntt_bounds.smt2 via the system C API. The Python wrapper requires z3-solver. No full cryptographic proof is claimed.
- The dependency-free harness omits the rand-based tests. No Cargo dev dependencies, Callgrind, Miri, Solana CU measurements or actual non-x86 hardware were available. The project pin remains Rust 1.82. The measured compiler is newer.

## Reproduce

Run from the evidence directory on Linux with rustc, Python 3, taskset and GNU size. Use a fresh copy of the evidence directory for each replay. Pass the extracted baseline and final repository roots, each containing src. The script builds separate artifacts and writes replay CSVs without replacing the original measurements.

```bash
CORE=2 bash replay.sh /path/to/fixed /path/to/optimized
```

The report table uses ratios of medians. The stats.py diagnostic also prints the median of paired percentage changes, which can differ slightly. The checked test harness copies sources into a temporary directory to exclude only modules requiring rand. The comparison harness uses a fixed xorshift sequence for deterministic test data.
