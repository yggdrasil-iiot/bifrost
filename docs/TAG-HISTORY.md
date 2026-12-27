# Tag history

`gates tag-history` places an OPC UA tag on a single time axis. It combines the values that were read, the commands that asked to change the tag (including refused commands), and the mapping release that declared it at the time.

## Usage

```
gates tag-history <registry> --stream <id> --ledger <dir> --samples <file.jsonl|dir>... [--tag <node>]... --out <dir>
```

Without `--tag`, the command covers every tag that a release allows a command to change. This includes destinations of write definitions and effects of 2.32.0 command bindings.

## Inputs

The command takes three inputs:

- Mapping registry (`<registry>`): every release of the stream given by `--stream` is verified against its approval and file list.
- Edge command ledgers (`--ledger`): each directory holds one hash chain. A broken chain is refused.
- Recorded device messages (`--samples`): JSON Lines files or directories of files, either bare or wrapped in the `{offset, key, value}` envelope of a topic recording. A message sent again after a reconnect keeps its number and is counted once. One number with two different contents is refused.

## How a change is judged

Samples and the readings an edge took before and after its own commands are ordered by the OPC UA server timestamp.

Two consecutive `Good` values that differ record a change occurring after the first reading and no later than the second. The time between those two readings is `resolutionMs`. A value with a status other than `Good` is recorded as a gap (`observedGap`), not a change.

Each change receives a verdict:

- `explained`: the change falls between a command's pre- and post-readings and ends at the value the command left. `cmdId` identifies that command.
- `not-in-ledger`: no command in the ledger accounts for the change. This is not treated as a violation, because an operator at a panel can change a tag without the edge.
- `undecided`: the change cannot be assigned a verdict and carries a reason.

A change that occurs immediately after a command's own reading carries `replaces`, naming the `cmdId` whose value it undid.

Tags that no command may change, such as a torque reading, are listed and not judged (`notJudged` is `not-a-target`). If the equipment has a Method whose link does not declare effects, `notJudged` is `effects-undeclared` and the exit code is `1`.

## Undecided reasons

| Reason | Meaning |
| --- | --- |
| `no-definition` | The change occurred before the first mapping release. |
| `ledger-incomplete` | The ledger for an edge named by the release is missing, starts later, or lost entries around the time of the change. |
| `command-unconfirmed` | A command was sent and its result was not read. It accounts for one change. |
| `effects-undeclared` | A Method link does not declare what it changes. |
| `clock` | A reading has no server timestamp, or both ends of the change fall in the same millisecond. |

## Output

The `--out` directory receives two files:

- `history.jsonl`: CloudEvents 1.0 events of four types: `bifrost.tag-history.definition`, `bifrost.tag-history.reading`, `bifrost.tag-history.command`, and `bifrost.tag-history.change`. Repeated samples of the same value are folded into one reading event with a count, first time, and last time.
- `manifest.json`: the SHA-256 digest of every input file and of `history.jsonl`, and in `ledgerEnds` whether each ledger's end is `sealed`, `entries-missing`, or `unattested`.

Output is deterministic. The same inputs produce the same bytes.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Every judged change is `explained`. |
| `1` | At least one change is `not-in-ledger` or `undecided`, or `notJudged` is `effects-undeclared`. |
| `2` | Usage error, a refused input, or more samples than the memory holds. |

## What it does not see

- A value that changed and changed back between two readings.
- A ledger without a signed head whose end was cut off: its lost commands leave their changes as `not-in-ledger`, and `ledgerEnds` in `manifest.json` says `unattested`. With a signed head, the same loss is detected (`entries-missing`) and those changes are marked `undecided` with `ledger-incomplete`.
- A ledger and its signed head restored together to an earlier state; `gates command-log audit --witness` finds that.
