# Edge kit

An edge kit is the folder from which one Heimdall command edge is installed. `gates edge-kit` derives it from the published release of a mapping stream. It reads files only and connects to nothing. What the release does not say is left for a person: the broker and server addresses, who may command each piece of equipment with which values, and which certificate belongs to the plant. A new kit starts nothing, permits nothing, and never writes a key. The gate `scripts/run-command-work-order-gate.sh` installs its edge from a kit.

## Build

```text
gates edge-kit build <registry> --stream <id> --group <id> --edge <id> --out <dir> \
  [--broker <url>] [--server <opc.tcp url>] [--grants <earlier grants.csv>]
```

The command verifies the stream head and takes every work-order command binding (2.31.0 or 2.32.0) that names the group and edge.

| File | Contents |
| --- | --- |
| `edge.env` | Heimdall environment: signing bars on, command ledger and its signed head required; `MQTT_URL` and `OPCUA_URL` are `FILL-IN` unless given; relative paths start at the kit folder. |
| `policy/grants.csv` | One row per piece of equipment, unfilled. |
| `trust/candidates/<sha1>.der` | Server certificates named by the release. |
| `trust/trusted/certs/` | Empty directory for verified server certificates. |
| `CHECKLIST.md` | On-site installation steps in order. |
| `kit.json` | Stream, group, edge, and release the kit was built from. |

Build refuses with `edge-kit.edge-unknown`, `edge-kit.no-work-order-commands` (the edge only has commands of an older contract), `edge-kit.servers` (equipment sits on more than one OPC UA server; Heimdall opens one session, so make one edge per server), or `edge-kit.out-exists`. Methods bound under contracts 2.25.0 and 2.26.0 are listed as `notCovered`; their rules are written by hand.

A candidate certificate is not trusted by itself. On site, a person compares it with the certificate the server presents and moves it to `trust/trusted/certs/`. The edge's key is minted on site with `EdgeIdentity` in the folder `identity`, and the key that signs its [command ledger](COMMAND-LEDGER.md) with `EdgeLedger seal`.

## The table of grants

`policy/grants.csv` has the columns `equipment,method,principal,allowed`, where `allowed` is a `;`-separated list. Run `gates edge-kit policy <kit> [--replace]` to write `policy/policy.json`. A row with both `principal` and `allowed` empty grants nothing, so the unfilled table produces a policy that permits nothing.

Policy generation refuses a half-filled row (`edge-kit.grant-incomplete`), equipment or a Method absent from the current release (`edge-kit.grant-outside-release`), a principal without a registered key (`edge-kit.principal-unregistered`), or a repeated row (`edge-kit.grant-duplicate`). An existing policy is replaced only with `--replace`. Heimdall reads the policy at start, so restart it after a change.

## Check

`gates edge-kit check <kit>` compares the folder against the current release and exits 0 when `ready` is true, or 1 otherwise. It reports `equipment` and `granted`, so an edge may start with one tool and grow.

| Finding | Meaning |
| --- | --- |
| `env.unfilled`, `env.edge`, `env.signing-off` | `edge.env` has `FILL-IN` values, mismatches the edge, or disables signing. |
| `identity.missing`, `identity.expired`, `identity.unreadable` | The edge identity is absent, expired, or cannot be read. |
| `identity.uri` | The identity certificate carries another application URI. |
| `ledger.not-sealed` | The command ledger has no signed head. |
| `ledger.untrusted` | The ledger does not match its head, or the head is signed by a key not present in `identity/edge-keys.jsonl`; the rule follows. |
| `ledger.unset` | `COMMAND_LEDGER_PATH` is missing. |
| `trust.missing` | A certificate named by the release is not trusted. |
| `trust.unlisted` | A trusted certificate is not named by the release. |
| `trust.unreadable` | A certificate in the trust store cannot be read. |
| `policy.missing`, `policy.invalid`, `policy.no-values` | Policy is absent, malformed, or omits allowed values. |
| `policy.outside-release` | Policy names equipment or a Method not in the current release. |
| `policy.principal-unregistered` | Policy names a principal with no registered key. |
| `policy.principal-not-granted` | Principal lacks a `propose_command` grant for the stream. |
| `work-order.no-attester` | Nobody with a registered key may sign work permits for an issuer named by the release. |

The check does not contact the server or the broker. `mimir preflight` compares a submission with the running server.

## The next release

Heimdall reads the current release itself, so a kit is rebuilt only when equipment or Methods change. Passing `--grants <earlier grants.csv>` carries answers over by equipment and Method. The build report lists `carriedOver`, `added`, and `noLongerReleased`.

## Limits of a mapping bundle

A proposal lists at most 8,192 documents, and all files together are at most 32 MiB. The approval receipt and `release.json` are at most 4 MiB each. For the first release of a stream, `gates mapping validate` computes the least `release.json` could weigh and refuses `mapping.release-limit` before review. For later releases, the size depends on the base release, so `approve` checks it.

Measured with synthetic nutrunners of five signals and one Method each, 100 produce a receipt of 1.16 MB and 170 produce one of 1.97 MB. Give each line its own stream.
