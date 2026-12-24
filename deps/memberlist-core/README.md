# memberlist-core, patched

serf runs its gossip over `memberlist-core`, which in 0.8.5 can panic in the push/pull
state exchange after dead peers are reaped:

```
panicked at memberlist-core-0.8.5/src/state.rs:444:36:
index out of bounds: the len is 2 but the index is 4
```

The push/pull ticker is a single task that nothing restarts, so after the panic the
node stops its periodic full state sync for good while the rest of TNG keeps running.
OHTTP keys that peers share through serf then reach this node late, if at all, and
clients get `422`s for keys it has not seen. Scale-downs set it off.

`generated/` is the crate as published to crates.io, with the patches below. The root
`Cargo.toml` swaps it in for the crates.io release with `[patch.crates-io]`; serf and the
rest of memberlist are unchanged, and so is the wire protocol.

| | |
|---|---|
| Upstream | https://github.com/al8n/memberlist, `memberlist-core` |
| Revision | 0.8.5 from crates.io, published from `3a1750ce42902ff6aab735fd15f57e6609f361a3` (the tip of the `0.8` branch) |
| License | MPL-2.0. Text in `generated/licenses/`, with a `NOTICE.txt` that says where the modified source is |

No release fixes it. The `0.8` branch still has the bug, and `main` is an unreleased
rewrite that is not wire-compatible with 0.8 and that serf 0.5.2 cannot use. Drop this
directory once a 0.8 release serf accepts carries the fix.

## Local modifications

All of them are in `patches/`, applied in the order `patches/series` lists:

1. `0001` rebuilds `node_map` in `reset_nodes`. Reaping swaps dead nodes to the end of the
   node list without updating `node_map`, then trims them, so a surviving node can be left
   pointing past the end of the list.
2. `0002` adds `reset_nodes_then_push_pull` to the crate's exported test cases. It reaps
   dead nodes and then runs a push/pull, which panics as above without `0001`.

The test cases need a transport, and memberlist-net depends on memberlist-core, so tng runs
this one over memberlist-net's TCP transport, as upstream's `memberlist` crate does:

```
cargo test -p tng --lib test_memberlist_push_pull_after_reaping_dead_nodes
```

## Updating

Never edit `generated/`. Change the patches, then run `./update.sh`, which rebuilds
`generated/` from the published crate plus the series. CI runs it too and fails if
`generated/` would change.

To edit a patch, `./update.sh --keep /tmp/memberlist-core` leaves a git repository with
the published crate as the first commit and one commit per patch. Amend or rebase there,
then export the series again (the command is in `update.sh`). If a patch was added, removed or
renamed, update `patches/series` and delete the old file; `update.sh` refuses a patch the
series does not list.

To move to a new release, update `CRATE_VERSION`, `CRATE_SHA256` (the checksum Cargo.lock
would record for it) and `UPSTREAM_REV` in `update.sh`, then run `./update.sh` and resolve
any patch that no longer applies.
