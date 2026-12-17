# veil-pivot

[日本語](README.md) · [Design](DESIGN.md) · [Development](docs/development.md) · [Verification plan](docs/verification.md) · [Implementation guide](IMPLEMENTATION_PROMPT.md) · [MIT](LICENSE)

Someone is already inside the VPN. Can they read business data? Can you restore the last backup somewhere else?

Veil Pivot is an isolated lab that compares a perimeter network with per-application authorization. Each trial connects an access decision to its audit records and the bytes recovered from a backup.

> **Validated in isolated x86_64 Linux guests on two physical hosts.** The `plan` command compares 256 configurations. The lab repeats ten configurations 60 times each. The tables below are model predictions. See the [verification record](docs/verification.md) for measured results and test conditions.

Final acceptance covered L01–L06 on both hosts. All four completed runs passed `verify`, and the 67,200 trial rows agreed after excluding run IDs and timestamps. Regression checks covered truncated manifests, split audit diagnostics, loss of route monitoring during a trial stream, and symbolic and multiple hard links. AArch64 validation covered compilation and linting.

GitHub v0.1.0 distributes the MIT-licensed source. Follow the [lab setup](lab/README.md) to build the worker image and matching CLI and register the locally built image.

## Check the workspace

Use rustup to install the pinned toolchain and fetch locked dependencies once. The local checks run offline without Docker.

For the pre-commit OSV-Scanner update and Markdown checks, see the [contribution guide](CONTRIBUTING.md#in-english).

```sh
rustup toolchain install 1.100.1 --profile minimal --component clippy,rustfmt --no-self-update
rustup run 1.100.1 cargo fetch --locked
sh scripts/check.sh
rustup run 1.100.1 cargo run --locked --offline -p veil-pivot -- --version
```

The script checks dependency direction, worker and host features, formatting, Clippy and tests. A fresh advisory scan is a [separate step](docs/development.md).

## Can you recover the original if the latest version changes?

Keep the storage preconditions fixed and vary two controls independently. Each experiment has three synthetic objects.

| Block changes by the business role | Protect original versions | Latest contents match | Restored copies match |
|---|---|---:|---:|
| Yes | Yes | 3/3 | 3/3 |
| Yes | No | 3/3 | 3/3 |
| No | Yes | **1/3** | **3/3** |
| No | No | 0/3 | 0/3 |

The first two rows hide the effect of retention. In the third, two new versions become current while all three originals remain recoverable. The lab checks **current contents, retained originals and restored copies** separately. The [design](DESIGN.md) specifies the exact bytes and SHA-256 digests.

## What can the entry role reach?

| Question | A · Perimeter | B · Per-application authorization |
|---|---|---|
| Directly visible entry points | 6/6 | Identity sign-in only, 1/6 |
| Can the role read the business API? | Yes | Blocked by identity or device binding |
| Does the sequence reach backup changes? | Three changes accepted | Prerequisite missing, untested |
| What if the storage precondition is supplied independently? | Originals unavailable | Changes denied, 3/3 restored |
| Can legitimate users read, write and administer? | All three allowed | All three allowed |

An unattempted operation earns no credit for blocking or recovery. The lab keeps the entry sequence, isolated layer checks and legitimate controls separate.

- The model examines 256 combinations of eight controls and 1,024 pairs that differ in one control. It reports minimal sufficient sets for a stated goal and a counterexample for each removed condition.
- The [Linux lab](docs/isolation.md) runs ten configurations 60 times each on a single offline machine. It compares each layer’s audit records with the collector’s observations and reopens recovered files to check their contents.
- [Evidence verification](docs/evidence-v1.md) reconstructs JSON and Markdown reports from the decisions, observations and digests.

## Run the policy model

The model runs without Docker once the development dependencies are available.

```sh
rustup run 1.100.1 cargo run --locked --offline -p veil-pivot -- plan --format md
rustup run 1.100.1 cargo run --locked --offline -p veil-pivot -- plan --format json
```

### Run the isolated Linux lab

Prepare a dedicated offline Linux machine and load the registered image as described in the [lab setup](lab/README.md). Choose an unused output ID.

```sh
veil-pivot doctor
veil-pivot run --out study-01
veil-pivot verify --out study-01
```

The reports are written to `out/study-01/report.md` and `report.json`. Use SIGINT or SIGTERM to stop a run.

## Scope and contributions

The model uses built-in synthetic fixtures only. It accepts no real destinations, credentials, sessions or backup paths. It models VPN entry, identity and storage controls as policy decisions. It cannot establish vendor security, real incident probabilities or recovery times. The [production mapping](docs/production-map.md) explains what to check separately.

The Rust workspace separates pure evaluation, evidence, the isolated worker and the CLI. Shell is reserved for supporting tasks. The detailed specifications are in Japanese.

[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [MIT License](LICENSE)
