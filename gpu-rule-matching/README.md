# GPU rule matching: code and measurements

Code, scripts and raw data for the paper:

> Faisal Mughal, "When Does GPU Rule Matching Pay? A Measured Comparison Against Linear Scan and Tuple Space Search," 2026.

The paper asks one question: when is it faster to match a packet against a firewall rule list on a GPU than on a CPU? We measured it on one host. The answer is narrow, and it depends mostly on what you compare the GPU with.

## What was measured

Host: Intel Core i7-2600K (8 hardware threads), NVIDIA GeForce RTX 2060 6 GB, driver 535.288.01, CUDA 12.0, Ubuntu Linux, Python 3.12. Medians of 30 timed calls after five warm-up calls, for 100 to 1,000,000 rules.

**Against a linear scan.** With 1,024 packets per call and 5,000 rules or more, the GPU matcher is 2.2 to 5.0 times faster than the same scan on eight CPU threads.

| Rules | CPU, 1 thread (ms) | CPU, 8 threads (ms) | GPU (ms) |
|---:|---:|---:|---:|
| 1,000 | 0.71 | 0.44 | 0.20 |
| 10,000 | 7.01 | 1.81 | 0.45 |
| 100,000 | 85.44 | 16.45 | 3.30 |
| 1,000,000 | 1925 | 299 | 76.88 |

**Against tuple space search.** On a second rule set with 83 tuples, with 1,024 packets per call, the GPU is faster at 1,000 and 10,000 rules. Tuple space search is faster at 50,000 rules and every larger size measured.

| Rules | Tuple space search, 8 threads (ms) | GPU (ms) | GPU time / tuple space search time |
|---:|---:|---:|---:|
| 1,000 | 0.496 | 0.195 | 0.4 |
| 10,000 | 0.536 | 0.458 | 0.9 |
| 50,000 | 0.581 | 1.775 | 3.1 |
| 100,000 | 0.605 | 3.397 | 5.6 |
| 1,000,000 | 0.897 | 76.9 | 85.7 |

**One packet per call.** The CPU scan is faster than the GPU for short lists. The GPU passes one CPU thread between 30,000 and 50,000 rules, and eight threads somewhere above 100,000. On the 83-tuple rule set, tuple space search is faster than the GPU at every size, for single packets and for batches of 64.

**The step in GPU time.** With 1,024 packets per call, GPU time starts to jump within 2.2% of 131,072 rules, which is how many 24-byte rules fit in the card's 3 MiB L2 cache. The cache itself was not instrumented, so this rests on bandwidth arithmetic.

## What is in this folder

| Path | Contents | Paper section |
|---|---|---|
| `aquafw.sh` | One script that unpacks every source file, builds the libraries, runs the benchmarks and installs the inline prototype | all |
| `src/` | The same source files taken out of `aquafw.sh`, unchanged, so they can be read here. The script is the original. | |
| `src/cuda/aqua_match.cu` | GPU matcher, one thread per rule and packet | III-B |
| `src/cpu/aqua_match_cpu.c`, `aqua_match_cpu_mt.c` | Linear scan on one thread, and with OpenMP | IV-A |
| `src/cpu/aqua_tss.c` | Tuple space search | IV-E |
| `src/cpu/aqua_noop.c`, `aqua_membw.c` | Empty library for call overhead, memory bandwidth test | IV-A, IV-D |
| `src/bench/bench.py`, `src/service/aqua_rules.py` | Timing harness, answer checks, rule and packet generators | IV-A, IV-E |
| `src/service/aqua_service.py`, `src/agent/`, `src/rules/rules.yml` | GPU verdict service, firewall agent, nftables rules and test policy | III-C, IV-F |
| `data/` | Raw measurements, one row per timed call | IV |
| `paper/` | Scripts that compute the paper's numbers and draw Fig. 1 from the CSVs. The LaTeX template will be added with the final paper. | all |

### Data files

| File | Rows | What it holds |
|---|---:|---|
| `bench_results.csv` | 3,870 | 3,780 timed calls to the GPU matcher and both linear scans on the first rule set, including the fine sweep around 131,072 rules, and 90 calls that measure harness overhead (`noop`) |
| `bench_results_tss.csv` | 1,260 | Tuple space search on the first rule set |
| `bench_results_diverse.csv` | 3,150 | All five backends on the second rule set (83 tuples) |
| `bench_results_membw.csv` | 120 | Memory bandwidth of the CPU host |

The first three files share these columns: start time of the sweep, host, backend, device, resident threads, rules in the list, packets per call, repetition, wall time and kernel time. Times are in milliseconds. The backends are `gpu`, `cpu` (one thread), `cpumt` (eight threads), `tss` and `tssmt` (tuple space search on one and eight threads). The bandwidth file gives threads, buffer size in MiB and GB/s.

## Run the measurements

You need Ubuntu, an NVIDIA GPU with its driver, and a normal user account with sudo. `gpu-install` installs packages and a system service that listens on UDP port 9000, so read the script first. Results go to `~/aquafw/`, and each run adds to the CSV that is there, so start with no old CSV files.

```bash
bash aquafw.sh gpu-install     # build, then check that GPU and CPU give the same answers
bash aquafw.sh bench noop      # harness overhead
bash aquafw.sh bench membw     # memory bandwidth
bash aquafw.sh bench gpu       # 100 to 1,000,000 rules; then the same with cpu and cpumt
bash aquafw.sh bench tss       # tuple space search, both rule sets
```

These extra sweeps are also in `bench_results.csv`. Run the first one with `cpu` and `cpumt` as well.

```bash
bash aquafw.sh bench gpu --sizes 100000,150000,200000,250000 --batches 1024
bash aquafw.sh bench gpu --sizes 120000,128000,131072,132000,136000,144000 --batches 1024
bash aquafw.sh bench gpu --sizes 144000,136000,134000,132000,131072,128000,124000,120000,110000 --batches 1024
```

## Rebuild the paper's numbers

`stats.py` computes the medians and `fig.py` draws Fig. 1. This needs Python 3 with matplotlib.

```bash
cd paper && cp ../data/*.csv .
python3 fig.py
```

`build.py` fills the tables and every other number into the LaTeX template, so it runs once the template is here.

## Limits

- One host and one GPU model. The CPU is from 2011 and the GPU from 2019, so a current CPU would narrow every ratio here.
- The rules are synthetic. In the first rule set they are cheap to test, which favours the CPU scans.
- The tuple space search is one untuned implementation of our own. It is not Open vSwitch's, and TupleMerge and decision trees were not measured.
- The timings cover matching only, without packet I/O.
- The inline prototype was checked for correctness on four flows. It is not a performance design.
- No zero-copy NIC path, GPU connection table or post-quantum tunnel is part of this code, and no security-effectiveness figure is claimed.
- The containerlab topology used for the inline test is not included, so that test can't be repeated from this folder alone.
- The 192.168.86.x addresses in the script are private lab defaults. Set `GPU_HOST` to your own.

## Licence

Copyright 2026 Faisal Mughal. The code is under Apache 2.0 (see `LICENSE`). The CSV files in `data/` are under CC BY 4.0. The text of the paper is not covered by either licence.
