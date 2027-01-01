# Changelog

All notable changes to Tallow Copy (`tallowx`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.9.0] - Unreleased

The first release with downloads. Earlier versions ran from a checkout of the Tallow-Copy repository.

### Changed

- **Moved into the [tallowsphere](https://github.com/aamirmanisa/tallowsphere) workspace** as `crates/tallow-copy`, with its git history. Releases use `tallow-copy-v*` tags there.
- **`tallowx` is now one executable with the engine inside.** It replaces the `tallowx` shell script, which needed a separate `tallow` install, and it runs on Windows without a Unix shell. Commands, flags, exit codes and file formats are the same.
- **Compiled code is built in on Linux and macOS**, and Windows uses the interpreter. There is no `build/tallowx` to make or keep current. `TALLOWX_PLANE=native|interpret` still picks a plane.
- **`send`, `receive` and `discover` use encrypted QUIC by default**, because the engine inside supports it. The published 1.8.0 engine did not.
- **`tallowx-net` is a separate file that belongs beside `tallowx`.** Only `--tcp` transfers use it. It is no longer compiled on first use, so `rustc` is not needed.
- The Arch package builds from the workspace and no longer needs an engine installed.
- **A run that leaves something out now exits `1`.** `copy`, `plan` and `verify` used to skip dangling links, names that are not valid UTF-8, devices and pipes with a warning and exit `0`. The rest is still copied, but nothing is pruned. `pack` and `send` refuse such a source.
- `move` copies files that sit behind a link to a folder but no longer deletes them at their real place. Only the link goes.
- `receive` accepts only a sender that proves its device certificate, and extra connections only from that same device.

### Fixed

- **An encrypted `send` could report a failure after every file had arrived.** The receiver closed the connection while its last message was still on the way. It now waits for the sender to finish first.
- **An encrypted `send` of more than about 25 MB stopped and never finished.** The receiver did not read each chunk to its end, so QUIC stopped the sender at 100 chunks. Large transfers also spent most of their time looking up chunks, and now do not.
- An encrypted `send` that ran for more than 5 seconds could hang when it opened a second connection, because the receiver had stopped listening for one.
- On Windows, saved peers are kept under the user profile when `HOME` is not set, and no longer in the current directory.
- An encrypted `receive` no longer leaves `.tallowx-parts` and `.tallowx-recv-*` behind in the destination.
- `unpack`, `copy` and `move` verify new files before they replace existing ones, empty files can be packed, and a move onto the source itself is refused.
- `pack` reads the archive back and compares every file before it reports success, and puts it in place only then. A full disk no longer leaves a short archive that counts as verified.
- `copy --delete` prunes nothing when part of the source could not be read.
- Names that the destination cannot tell apart, such as `A` and `a` on many network shares, are refused instead of replacing each other. On Windows, `unpack` and `receive` also refuse names that it would store under another name, such as `a.`.
- `copy` and `move` refuse a destination that leads back into the source through a link.
- `receive` checks every name before it asks for data, and replaces files only after all of them have passed their hash check.
