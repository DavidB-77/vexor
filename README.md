<p align="center">
  <img src=".github/vexor-banner.svg" alt="" width="100%">
</p>

# Vexor

<p align="center">
  <a href="https://github.com/DavidB-77/vexor/releases"><img src="https://img.shields.io/github/v/tag/DavidB-77/vexor?label=release&color=38BDF8" alt="latest release tag"></a>
  <a href="https://github.com/DavidB-77/vexor/actions/workflows/build.yml"><img src="https://github.com/DavidB-77/vexor/actions/workflows/build.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://www.validators.app/validators/3J2jADiEoKMaooCQbkyr9aLnjAb5ApDWfVvKgzyK2fbP?network=testnet"><img src="https://img.shields.io/badge/testnet-not%20voting%20%C2%B7%20Alpenglow%20in%20progress-lightgrey" alt="Vexor is not voting on testnet right now: the validator is offline and Alpenglow (Votor) support is in progress"></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="license Apache-2.0"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/DavidB-77/vexor"><img src="https://api.scorecard.dev/projects/github.com/DavidB-77/vexor/badge" alt="OpenSSF Scorecard"></a>
</p>

<p align="center">
  <a href="https://vexornode.xyz">Website</a> · <a href="https://x.com/vexornode">X</a> · <a href="./SECURITY.md">Security policy</a>
</p>

<!-- Badge policy: every badge above states something true and verifiable today.
     Scorecard is a real, unfakeable, ecosystem-standard signal (branch
     protection, SAST, pinned deps, token perms, etc.) computed by
     scorecard.dev, not asserted by this README.
     Post-flip additions worth enrolling for next: OpenSSF Best Practices
     badge (bestpractices.dev self-assessment), codecov once coverage CI
     exists. -->
<!-- Checked 2026-12-07: the testnet badge is static and says "not voting".
     Turn it back into a live claim only once Vexor votes on testnet again.
     Conformance is a dated line in the Status paragraph below, not a badge. -->

An independent, Zig-native Solana validator, built to match the behavior of
the Agave validator byte for byte. Architecture and design notes:
[docs.vexornode.xyz](https://docs.vexornode.xyz/architecture/overview/).

**Status: testnet-only, 0.9.x pre-production.** Mainnet is out of scope.
`1.0.0` is reserved for the production-grade milestone.

Conformance (measured 2026-07-19 against Agave 4.2.0-beta.1 with the official
harness): 85.82% raw, 92.74% consensus. Re-measurement against 4.5.0-rc.1 is
pending. Details: [conformance](https://docs.vexornode.xyz/reliability/conformance/).

## Attribution

Vexor is an independent Zig implementation, checked against Agave as the
reference client. Some parts began as ports of Apache-2.0 code from Sig and
Firedancer, and blst is vendored; [`NOTICE`](./NOTICE) and
[`PROVENANCE.md`](./PROVENANCE.md) list each one.

## Building

1. Install **Zig 0.15.2** (pinned, other versions are not supported). See
   [ziglang.org/download](https://ziglang.org/download/).
2. Clone this repository.
3. Build:
   ```
   zig build -Dprod -Dpure_zig --release=safe
   ```
   `-Dprod` bundles the canonical production feature-flag set (each flag
   remains individually overridable, e.g. `-Dprod -Dfec_dedup=false`).
   `-Dpure_zig` is accepted for compatibility with existing recipes but is a
   no-op: crypto is pure-Zig unconditionally. A production deploy also pins
   `-Dcpu=znver4` for the target hardware; portable builds (including CI) use
   the default target or an explicit `-Dcpu=x86_64_v2` baseline. See
   `.github/workflows/build.yml`.
4. Debug builds are unsuitable for testnet use; always build `--release=safe`
   for anything that touches the live cluster.

More on building: [build guide](https://docs.vexornode.xyz/operating/build/).

## Testing

```
zig build test-migrated
```

Runs the full aggregate KAT (known-answer-test) suite across every migrated
subsystem. Individual subsystems also expose their own narrower `zig build
test-<name>` steps (see `build.zig`) for faster iteration on one area.

## Live-proven capabilities

Cluster-attested results, with methodology and citations, are on the docs
site: [What We've Accomplished](https://docs.vexornode.xyz/status/accomplished/).

## Ecosystem

Parts of Vexor are developed and published as standalone libraries:

- [`zbpf`](https://github.com/DavidB-77/zbpf): a standalone sBPF virtual
  machine in Zig, with the ELF loader, verifier, interpreter, syscalls, CPI,
  and native builtins. 1065 tests across 31 build steps.
- [`zolcrypt`](https://github.com/DavidB-77/zolcrypt): pure-Zig cryptography
  extracted from the validator, including ed25519 (strict verification by
  default, matching Agave), secp256k1/r1, bn254, blake3, and the LtHash
  accumulator.
- [`vexor-zig-sdk`](https://github.com/DavidB-77/vexor-zig-sdk): an
  exploratory SDK for writing Solana on-chain programs in Zig, with a
  constraint DSL, IDL generation, and SPL bindings.

## Hardware

Developed and run on one reference machine; minimum requirements have not
been characterized. See [hardware](https://docs.vexornode.xyz/operating/hardware/).

## License

Vexor is licensed under the [Apache License 2.0](./LICENSE).

---

Follow Vexor: [vexornode.xyz](https://vexornode.xyz) · [X @vexornode](https://x.com/vexornode)
