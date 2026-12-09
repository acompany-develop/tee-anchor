# TEE Anchor Benchmarks
**This folder contains the code used for the TEE Anchor performance evaluation in the paper. The assumed paths have not been cleaned up, and some parts assume integration into [Humane-RAFW-MAA](https://github.com/acompany-develop/Humane-RAFW-MAA) or [Humane-RAFW-TDX](https://github.com/acompany-develop/Humane-RAFW-TDX). In addition, all of the explanations below were written by Claude. Please treat this document and the benchmark code as reference material only.**

A collection of scripts that measure the per-command cost of TEE Anchor across SGX / TDX /
SEV-SNP / Arm CCA. The main goal is to measure **the cost difference between a "conventional
RA verifier" and "TEE Anchor verification (organizational endorsement chain + Chip ID
matching)"**, but the one-shot cost of the issuer-side commands (`ca-init` / `provision` /
`revoke`+`crl-issue`) can be measured as well.

## Comparison targets for the verifier side (`verify`)

| TEE | Conventional RA baseline | TEE Anchor | Measurement method | Script |
|-----|--------------------------|-----------|--------------------|--------|
| SEV-SNP | `snpguest verify` | `tee-anchor verify --tee-type snp` | `hyperfine` A/B | `snp/verify/bench_snp.sh` |
| Arm CCA | `evcli cca check` | `tee-anchor verify --tee-type cca` | `hyperfine` A/B | `cca/verify/bench_cca.sh` |
| Intel TDX | DCAP QVL (`verify_quote` + appraise) | `tee-anchor verify --tee-type tdx` | In-process loop measurement | `tdx/verify/rp_client.py` |
| Intel SGX (MAA) | Quote submission to MAA + JWT/Enclave verification | `tee-anchor verify --tee-type sgx` | In-process loop measurement | `sgx/verify/client_app.cpp` |

## Measuring the issuer-side commands

| Command | What is measured | TEE-dependent | Script |
|---------|------------------|---------------|--------|
| `provision` (sgx/tdx/cca/snp) | Evidence → endorsement certificate issuance | Yes | `<tee>/provision/bench_provision.sh` |
| `ca-init` | Organizational Root CA key + self-signed certificate | No | `ca-init/bench_ca_init.sh` |
| `revoke` + `crl-issue` | Append to revocation DB → sign and issue CRL (one set) | No | `revoke-crl/bench_revoke_crl.sh` |

---

## Layout

```
benchmark/
├── README.md
├── snp/
│   ├── verify/bench_snp.sh           SNP verify: snpguest (conventional) vs tee-anchor (own implementation) (hyperfine A/B/C)
│   └── provision/bench_provision.sh  SNP provision: report+certs → endorsement issuance
├── cca/
│   ├── verify/bench_cca.sh           CCA verify: evcli vs tee-anchor (hyperfine A/B)
│   ├── verify/gen_cpak_key.py        CCA: generate cpak.jwk/pem from the pinned CPAK (input for evcli)
│   └── provision/bench_provision.sh  CCA provision: token → endorsement issuance
├── tdx/
│   ├── verify/rp_client.py           TDX verify: A/B measurement integrated into the Humane-RAFW-TDX RP (MIT)
│   └── provision/bench_provision.sh  TDX provision: Quote → endorsement issuance
├── sgx/
│   ├── verify/client_app.cpp         SGX (MAA) verify: A/B/C measurement integrated into the Humane-RAFW-MAA Client_App
│   └── provision/bench_provision.sh  SGX provision: Quote → endorsement issuance
├── ca-init/bench_ca_init.sh          ca-init measurement (TEE-independent; compares curves P-256/384/521)
└── revoke-crl/bench_revoke_crl.sh    Measures revoke + crl-issue as one set (TEE-independent)
```

> **Split by command**: TEE-dependent commands (`verify` / `provision`) have `verify/` and
> `provision/` subfolders under each TEE folder. TEE-independent commands (`ca-init`,
> `revoke`+`crl-issue`) live in their own dedicated folders.

---

## Common notes

### Locating the `tee-anchor` binary

Each script invokes the `tee-anchor` binary built at the repository root. It can be specified
explicitly with `TEE_ANCHOR=<path>`; otherwise the scripts search, in order, "the path relative
to the script (repository root)" → `~/Develop/tee-anchor/tee-anchor` → `tee-anchor` on PATH.

```bash
# Build at the repository root
make            # → ./tee-anchor
```

### Measurement tools (hyperfine / bash fallback)

`provision` / `ca-init` / `revoke-crl`, which measure one-shot CLI invocations, and
`snp/verify` use **hyperfine**. In environments without hyperfine, `provision` / `ca-init` /
`revoke-crl` **automatically fall back to a simple bash loop measurement** (based on
`date +%s%N`; requires `gawk`). `snp/verify/bench_snp.sh` requires hyperfine.

```bash
sudo apt-get install hyperfine     # Recommended (more rigorous statistics)
```

### Default iteration counts

| Script | WARMUP | RUNS | Environment variables |
|--------|--------|------|-----------------------|
| `*/provision/bench_provision.sh` | 20 | 200 | `WARMUP` / `RUNS` |
| `ca-init/bench_ca_init.sh` | 20 | 200 | `WARMUP` / `RUNS` |
| `revoke-crl/bench_revoke_crl.sh` | 20 | 200 | `WARMUP` / `RUNS` |
| `snp/verify/bench_snp.sh` | 5 | 50 | `WARMUP` / `RUNS` |
| `tdx/verify/rp_client.py` | 5 | 50 | `BENCH_WARMUP` / `BENCH_RUNS` |
| `sgx/verify/client_app.cpp` | 5 | 15 | `BENCH_WARMUP` / `BENCH_RUNS` |

> MAA (SGX) involves network round trips, so it uses fewer iterations. So that `provision`
> can be compared fairly across TEEs, all four provision scripts use the same settings
> (warmup=20 / runs=200).

---

## Verifier side — `verify`

### SEV-SNP — `snp/verify/bench_snp.sh`

Beforehand, prepare a bundle from the SNP CVM (`report.bin` / `certs/{ark,ask,vcek}.pem` /
`snp_endorsement.crt` / `ca.crt`) in `~/snp_verify_bundle`, and build `snpguest` (see
"Generating SNP inputs" below for how to produce the evidence).

```bash
./snp/verify/bench_snp.sh
RUNS=200 WARMUP=20 BUNDLE_DIR=/path/to/bundle ./snp/verify/bench_snp.sh
```

Measured: `A. snpguest verify certs` / `B. snpguest verify attestation` /
`C. tee-anchor verify (snp)`. A/B are the vendor verification of the **conventional approach**
(fork/exec of the vendor tool snpguest twice). C has tee-anchor perform the equivalent vendor
verification (ARK pin + chain + Report signature) **in-process** with OpenSSL, and then also
performs the organizational endorsement chain + Chip ID matching within the same single process
(snpguest is never launched). **The benefit of eliminating subprocesses relative to the
conventional approach (A+B as separate processes) can roughly be read as the difference between
(A+B) and C.**

### Arm CCA — `cca/verify/bench_cca.sh`

1. Bring `cca-token.cbor` from the CCA machine (Realm) into `~/cca_verify_bundle`.
2. Generate the CPAK public key for evcli:
   ```bash
   python3 cca/verify/gen_cpak_key.py      # ~/cca_verify_bundle/cpak.jwk, cpak.pem
   ```
3. Issue the organizational endorsement:
   ```bash
   tee-anchor ca-init   --out-dir ~/cca_verify_bundle
   tee-anchor provision --tee-type cca --report ~/cca_verify_bundle/cca-token.cbor \
       --ca-key ~/cca_verify_bundle/ca.key --ca-cert ~/cca_verify_bundle/ca.crt \
       --out ~/cca_verify_bundle/cca_endorsement.crt
   ```
4. Measure:
   ```bash
   ./cca/verify/bench_cca.sh
   ```

**Important (interpretation)**: For CCA, tee-anchor does not call evcli; it is an independent
implementation that performs COSE/ES384 verification itself. Therefore `B − A` is not an
intrinsic overhead but **a comparison of the total execution time of evcli (Go) and tee-anchor
(C++)**, confounded by the Go runtime startup cost. The paper states this explicitly.

> evcli rejects the token's new profile `tag:arm.com,2023:cca_platform#1.0.0` unless it is
> built with `ccatoken v1.4.0` or later. A plain `go install evcli@latest` (v0.0.2) will not
> work. Use an evcli rebuilt with ccatoken v1.4.0.

### Intel TDX — `tdx/verify/rp_client.py`

This is a version of `relying-party/rp_client.py` from Humane-RAFW-TDX with the benchmark
integrated (MIT). **It does not run standalone**: it requires `qvl_wrapper.py` /
`libqvlwrapper.so` / `settings.toml` / `reference.toml` / a running attester, so put it back
into Humane-RAFW-TDX's `relying-party/` and run it there.

`do_RA` performs one normal RA and makes the trust decision, and then runs `run_benchmark()`
only when `BENCH=1`. The Quote is obtained once at the beginning of do_RA and reused; only the
verification stage is measured in a loop:

- **A**: Conventional RA = `verify_quote` (DCAP QVL) + `appraise_quote`
- **B**: A + `tee-anchor verify --tee-type tdx` via `subprocess`
- **Δ = B − A**: Additional cost of retrofitting TEE Anchor (including subprocess startup)

```bash
# With this rp_client.py placed in Humane-RAFW-TDX/relying-party/
BENCH=1 BENCH_RUNS=50 BENCH_WARMUP=5 \
  ORG_CERT=./tdx_endorsement.crt ORG_CA=./ca.crt \
  TEE_ANCHOR=/path/to/tee-anchor \
  ./venv/bin/python3 rp_client.py
```

Environment variables: `BENCH` (enabled when =1) `BENCH_RUNS` `BENCH_WARMUP` `BENCH_OUT`
(default ./bench_tdx.json) `QUOTE_OUT` `TEE_ANCHOR` `ORG_CERT` `ORG_CA`.

**Note (interpretation)**: Unlike SNP, this is not nested; it is an **additive overhead** where
tee-anchor is added independently of the conventional RA over the same Quote. Since tee-anchor's
TDX verify validates the PCK chain offline using the certificates embedded in the Quote, Δ
includes no additional network round trips.

### Intel SGX (MAA) — `sgx/verify/client_app.cpp`

This is a version of `Client_App/client_app.cpp` from Humane-RAFW-MAA with A/B/C measurement
integrated. **It cannot be built or run standalone**: it requires the SGX SDK, OpenSSL, the
`common/` utilities, a running SGX server (attester), and reachability to Azure MAA, so
**replace the original file in Humane-RAFW-MAA's `Client_App/` with this `client_app.cpp`**,
rerun `make`, and then run it.

`do_RA` performs one normal RA and makes the trust decision, and then runs `run_benchmark()`
only when `BENCH=1`. MAA involves a network round trip every time (both Quote verification and
JWK retrieval query MAA), so unlike TDX's "obtain the Quote once → loop only the verification
stage", this **reuses the once-obtained Quote while looping the conventional RA, including
re-submission to MAA**. Because the queries are expensive, the loop count is kept to around 20
including warmup:

- **A**: Conventional RA = `send_quote_to_maa` (Quote verification at MAA) + `process_ra_report` (JWK retrieval, JWT signature verification, Enclave identity verification)
- **B**: A + `tee-anchor verify --tee-type sgx` via `system()` (no CRL)
- **C**: A + `tee-anchor verify --tee-type sgx --crl <ORG_CRL>` via `system()` (**only when `ORG_CRL` is set**)
- **Δ = B − A**: Additional cost of retrofitting TEE Anchor (including subprocess startup)
- **Δ' = C − A** / **CRL increment = C − B**: Additional cost when a revocation list is supplied

```bash
# After replacing Humane-RAFW-MAA/Client_App/client_app.cpp with this file and running make,
# in Client_App/ (the directory containing settings_client.ini):
BENCH=1 BENCH_RUNS=15 BENCH_WARMUP=5 \
  ORG_CERT=./sgx_endorsement.crt ORG_CA=./ca.crt \
  ORG_CRL=./crl.pem \                  # ← if set, the CRL scenario (C) is also measured
  TEE_ANCHOR=/path/to/tee-anchor \
  ./client_app
```

Environment variables: `BENCH` (enabled when =1) `BENCH_RUNS` (default 15) `BENCH_WARMUP`
(default 5) `BENCH_OUT` (default ./bench_sgx.json) `QUOTE_OUT` (default ./quote.dat)
`TEE_ANCHOR` `ORG_CERT` (default ./sgx_endorsement.crt) `ORG_CA` (default ./ca.crt) `ORG_CRL`
(optional; C is skipped if unset). Issue `ORG_CERT` beforehand with
`tee-anchor provision --tee-type sgx --report ... `, and `ORG_CRL` with
`tee-anchor crl-issue ...` (C exits 0 if the target is not revoked, and exits 24 if it is
revoked).

**Note (interpretation)**: Like TDX, this is an **additive overhead**, but it differs from TDX
(local DCAP QVL) in that baseline A is remote verification involving network round trips to MAA.
Therefore, comparing Δ (tee-anchor's SGX verify, which validates the PCK chain embedded in the
Quote offline) with A is **also confounded by the structural difference between local and
remote verification**. The paper states this explicitly.

> **Reference values (this development machine, warmup=5 runs=15, ORG_CRL = CRL with 4 entries)**:
> A≈117.3ms / B≈123.1ms (Δ≈**5.72ms**, 4.9% of conventional RA) / C≈123.6ms.
> **CRL increment (C−B)≈0.52ms** (CRL loading + CRL signature verification by the CA + leaf
> revocation lookup).
> Note that the absolute value and variance of A fluctuate depending on MAA network latency.

---

## Issuer side — `provision` (sgx / tdx / cca / snp)

`<tee>/provision/bench_provision.sh` measures the one-shot cost of
`tee-anchor provision --tee-type <tee>` (evidence parsing and vendor verification → Chip ID
extraction → signing and writing the organizational endorsement certificate with the CA key).
All four follow the same approach:

- The signing CA (ca.key/ca.crt) is prepared by running `ca-init` **only once at the start of
  the script** (**the CA generation cost is not included in the measurement**).
- Since `provision` writes the endorsement certificate to `--out` every time, **`--out` is
  deleted right before each trial (outside the measured interval)** (`--prepare` for hyperfine,
  `rm -f` before each iteration for the bash fallback). The goal is to measure a fresh, new
  issuance every time.
- Before measuring, `provision → verify` is run once to show **whether the issued endorsement
  passes Chip ID matching (sanity check)**.
- The default is **warmup=20 / runs=200**. Can be overridden with `WARMUP` / `RUNS` /
  `TEE_ANCHOR` / `CA_CURVE` (default P-384) / `OUT_PREFIX` (default bench_provision). Results
  are written to `bench_provision.{md,json}`.

The only per-TEE differences are **the input (evidence) and the internal vendor verification
method**:

| TEE | Input flags | Default input lookup | Internal vendor verification |
|-----|-------------|----------------------|------------------------------|
| SGX | `--report <file>` | `QUOTE=` / `Humane-RAFW-MAA/quote.dat` | In-process verification of the PCK chain embedded in the Quote |
| TDX | `--report <file>` | `QUOTE=` / `Humane-RAFW-TDX/.../quote.dat` | In-process verification of the PCK chain embedded in the TD Quote (v4/v5) |
| CCA | `--report <file>` | `TOKEN=` / `~/cca_verify_bundle/cca-token.cbor` | In-process COSE/ES384 verification with the pinned CPAK |
| SNP | `--report <file>` `--certs <dir>` | `report.bin` / `certs/` in `BUNDLE_DIR=` (default `~/snp_verify_bundle`) | **In-process** verification of ARK pin matching + ARK→ASK→VCEK chain + Report signature |

```bash
# SGX
QUOTE=/path/to/quote.dat ./sgx/provision/bench_provision.sh
# TDX
QUOTE=/path/to/td_quote.dat ./tdx/provision/bench_provision.sh
# CCA
TOKEN=/path/to/cca-token.cbor ./cca/provision/bench_provision.sh
# SNP (picks up report.bin / certs/ from BUNDLE_DIR)
./snp/provision/bench_provision.sh
RUNS=200 WARMUP=20 BUNDLE_DIR=/path/to/bundle ./snp/provision/bench_provision.sh
```

> **Note on cross-TEE comparison (interpretation)**: SGX/TDX verify the PCK chain embedded in
> the Quote, CCA verifies with the pinned CPAK, and SNP verifies the ARK pin + VCEK chain +
> Report signature, **all in-process** (an earlier version fork/exec'd snpguest twice for SNP
> only, but this was replaced with our own implementation, so the asymmetry has been
> eliminated). The four can be compared under the same conditions.

### Generating SNP inputs

Both the SNP `verify` and `provision` benchmarks take `~/snp_verify_bundle/{report.bin, certs/}`
as input (they assume these already exist and do not generate them). These are generated with
snpguest on a SEV-SNP CVM. A sample procedure is in `provision/sev-snp/snp_sample/get_attestation.sh`
(under `provision/` at the repository root). In short:

```bash
SNPGUEST=~/snpguest/target/release/snpguest
cd ~/snp_verify_bundle
sudo "$SNPGUEST" report report.bin request-data.txt --random   # the /dev/sev-guest ioctl requires sudo
sudo chown "$(id -u):$(id -g)" report.bin request-data.txt
"$SNPGUEST" fetch ca pem  certs --report report.bin            # ark.pem / ask.pem
"$SNPGUEST" fetch vcek pem certs report.bin                    # vcek.pem
"$SNPGUEST" verify certs       certs                           # sanity
"$SNPGUEST" verify attestation certs report.bin               # sanity
```

For the `verify` benchmark, `snp_endorsement.crt` and `ca.crt` must also be placed in the
bundle (issued with `ca-init` + `provision --tee-type snp`).

---

## Issuer side — `ca-init` / `revoke`+`crl-issue` (TEE-independent)

### `ca-init` — `ca-init/bench_ca_init.sh`

`tee-anchor ca-init` (organizational Root CA key generation + self-signed certificate).
**TEE-independent**. Each curve (P-256 / P-384 = default / P-521) is measured as an independent
command to see the difference in key generation cost.

```bash
./ca-init/bench_ca_init.sh
RUNS=200 WARMUP=20 ./ca-init/bench_ca_init.sh
```

**Eliminating the effect of existing files**: Measuring overwrites with `--force` may take a
different code path from the intended "new issuance into an empty directory", and the existing
file state would also distort the measurement. Therefore, **`ca.key`/`ca.crt` are deleted right
before each trial (outside the measured interval)** to measure a fresh new issuance every time
(`--prepare` for hyperfine, `rm -f` before each iteration for bash; `--force` is not used).

### `revoke` + `crl-issue` — `revoke-crl/bench_revoke_crl.sh`

The **revocation part** of the certificate lifecycle is measured as **one set**: `revoke`
(append to the revocation DB) → `crl-issue` (sign and issue a CRL from the DB), rather than
individually. revoke/crl-issue are also **TEE-independent** pure PKI operations. The signing CA
and the endorsement to be revoked are prepared only once at the start (their generation cost is
not included in the measurement; `QUOTE=` is used to issue the endorsement).

```bash
./revoke-crl/bench_revoke_crl.sh                    # default WARMUP=20 RUNS=200
QUOTE=/path/to/quote.dat ./revoke-crl/bench_revoke_crl.sh
RUNS=200 WARMUP=20 ./revoke-crl/bench_revoke_crl.sh
```

**Eliminating the effect of existing state**: The cost of `crl-issue` depends on the number of
entries in the revocation DB. Repeatedly revoking into the same DB would make the DB grow
monotonically and distort the measurement, so **the revocation DB and CRL output are deleted
right before each trial (outside the measured interval)**, measuring the cost of the set under
identical conditions every time: "empty DB → revoke 1 entry → issue a CRL with 1 entry"
(`--prepare` for hyperfine, `rm -f` before each iteration for bash). With hyperfine,
`revoke && crl-issue` is measured as a single command sequence through the shell (`-N` is not
used because of `&&`).

> **Reference values (this development machine, hyperfine, warmup=20 runs=200)**:
> revoke+crl-issue set ≈ **7.07 ± 0.15 ms** (median 7.04 / min 6.88 / max 8.67).
> ca-init: P-256≈4.8ms / P-384≈6.5ms / P-521≈5.1ms; provision (sgx)≈6.8ms.
> (OpenSSL has no dedicated assembly for P-384, so it is slower than P-521.)
> In environments without `hyperfine`, each script automatically falls back to the simple bash
> measurement.

---

## What is not committed

Secrets, environment-specific files, and regenerable artifacts are not included in the
repository (already in `.gitignore`):

- The private key `ca.key`, the PCCS Intel API key, etc.
- Evidence/inputs: `quote.dat` / `report.bin` / `cca-token.cbor` / `certs/`, each `*_endorsement.crt`, `ca.crt`
- Generated keys `cpak.jwk` / `cpak.pem` (regenerated with `gen_cpak_key.py`)
- Environment-specific settings `settings.toml` / `reference.toml`
- Measurement results `bench_*.json` / `bench_*.md` (put them in a separate `results/` if needed)
- `venv/` / `*.so` / `__pycache__/`
