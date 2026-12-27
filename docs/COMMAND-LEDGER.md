# Command ledger

Heimdall writes one JSON line before a command touches the plant (`intent`) and one after (`outcome`), to `<COMMAND_LEDGER_PATH>/commands/<group>/<edge>/<UTC day>.jsonl`. Each entry carries the hash of the one before. The chain shows an edit, a deletion in the middle, and a reorder. It does not show that the last entries are gone. The signed head does.

## The signed head

`ledger.head` is a small file beside the segments. It holds the segment, number of entries, bytes, running number (`seq`), hash of the last entry, `reservedFrom` (latest start of validity of any reserved command), and `floor`. It is signed with an Ed25519 key that belongs to this edge's ledger only.

Each append runs in this order:

1. Write the next head to `ledger.head.next`.
2. Append the entry to the segment.
3. Replace `ledger.head` with `ledger.head.next`.

Each step is forced to disk before the next starts. After a power loss at any step, the edge finishes or takes back at most one entry on its own. What it takes back is kept beside the segment as `<day>.torn-<bytes>`. Every other difference refuses every command.

## Turn it on

Stop the edge and run:

```sh
java -cp bifrost-heimdall.jar yggdrasil.bifrost.heimdall.EdgeLedger seal <key dir> <ledger dir> <group> <edge>
```

This command makes the key if there is none, checks the whole existing chain, signs the first head, and prints one line. Add that line to `<registry>/identity/edge-keys.jsonl`. That file is separate from `authorized-keys.jsonl`, so a ledger key can approve nothing.

Set `REQUIRE_COMMAND_LEDGER_HEAD=on` and `HEIMDALL_LEDGER_KEY_DIR` (default: `HEIMDALL_IDENTITY_DIR`). The setting is off by default; an edge kit sets it on. Setting it on implies `REQUIRE_COMMAND_LEDGER`.

Commands whose `notBefore` is at or before the seal are refused, so make commands after sealing. Turning the setting off on a sealed ledger does not get past the head: an edge that does not use the key writes no entry to it (`command.ledger.sealed`) and refuses every Method command.

## When the ledger does not match its head

Heimdall still starts. It answers every command with `command.ledger.untrusted: <rule>`, log-only or not, and reports `ledger_trusted 0` and unhealthy on its health endpoint. It writes nothing to the ledger. It reads the files again at each command, so putting the missing file back is enough and no restart is needed.

A second process on the same sealed ledger does not start (`command.ledger.in-use`).

| Rule | Meaning |
| --- | --- |
| `command.ledger.behind-head` | Entries the head counts are gone. |
| `command.ledger.ahead-of-head` | Entries were added that the edge did not sign. |
| `command.ledger.tail-mismatch` | Same place, other content. |
| `command.ledger.head-missing` | `ledger.head` is missing. |
| `command.ledger.head-unreadable` | `ledger.head` cannot be read. |
| `command.ledger.head-signature` | `ledger.head` signature is not valid. |
| `command.ledger.head-other-edge` | `ledger.head` belongs to another edge. |
| `command.ledger.rolled-back` | Files and head went back while the edge was running. |
| `command.ledger.earlier-days-missing` | An earlier day that may hold a reservation is not there. |
| `command.ledger.day-mismatch` | A segment was renamed to an earlier day. |
| `command.ledger.before-seal` | The command's validity began at or before the floor. |

## Accept a loss

When the missing entries cannot be brought back, stop the edge, audit against the witness, and run:

```sh
java -cp bifrost-heimdall.jar yggdrasil.bifrost.heimdall.EdgeLedger seal <key dir> <ledger dir> <group> <edge> --accept-loss "<why>"
```

This writes an entry with phase `reseal` that holds the number of lost entries and the reason, continues the running number, keeps the old head as `ledger.head.replaced-<seq>`, and raises the floor to `reservedFrom` of the old head. No command that could have been among the lost ones runs again; commands valid from before then must be made again.

Keep the previous day's segment at the edge when archiving, because a command valid from before midnight looks there.

## Change the key

With the edge stopped, run:

```sh
java -cp bifrost-heimdall.jar yggdrasil.bifrost.heimdall.EdgeLedger rotate-key <key dir> <ledger dir> <group> <edge>
```

Register the new line beside the old one before starting. Two changes need at least one entry between them.

## Read it somewhere else

```sh
gates command-log audit <edge folder> --keys <registry> [--witness <folder outside the edge>]
```

Exit codes:

- `0`: nothing missing.
- `1`: missing, changed, or no head.
- `2`: usage or unreadable.

A copy taken while the edge runs may hold entries later than its head; they are counted, not refused. The older `gates command-log verify` checks one segment's chain only. `gates tag-history` uses the head too: a change that falls where entries were lost is `undecided`, not `not-in-ledger`.

## What a witness adds

Files and head put back together to an earlier state agree with each other, and the edge cannot tell after a restart. `--witness` keeps the last seen number and hash in a folder outside the edge and reports `command.ledger.rolled-back` or `command.ledger.rewritten` at the next audit. The time between two audits is how long such a loss can go unnoticed. An accepted loss is reported once as `command.ledger.loss-accepted`.

## Cost

The files are read once when Heimdall starts. A command reads no segment, however many commands the day has had.

Time for the two entries of one Method command, median and 99th percentile, by the number of entries the day's file already holds:

| Entries in the file | Reading the file at each command (earlier versions) | Without a head | With a head |
| ---: | ---: | ---: | ---: |
| 0 | 17 / 70 ms | 4 / 20 ms | 14 / 29 ms |
| 10,000 | 124 / 208 ms | 3 / 17 ms | 18 / 37 ms |
| 50,000 | 794 / 970 ms | 3 / 9 ms | 29 / 106 ms |

Opening a file of 50,000 entries takes 1 to 2 seconds. Measured on a Windows development PC with other work running; the disk's flush time dominates the last column.
