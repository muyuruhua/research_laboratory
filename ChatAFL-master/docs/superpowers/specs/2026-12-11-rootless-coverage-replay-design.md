# Rootless coverage replay design

## Goal

Complete strict coverage replay for BFTPD and ProFTPD on the native backend without treating fuzzing artifacts as coverage success.

## Evidence and constraints

- BFTPD's four initial seed sessions fail because the FTP child cannot enter its configured jail under proot (`421 Unable to change root directory. Operation not permitted`). The newer GCC-built binary runs with the rootfs libc, ruling out the earlier ABI hypothesis.
- ProFTPD's overlong-close behavioral probe fails before accepting corpus coverage: `server_ready=false`, client exit 125, and `error opening scoreboard: Bad address`. Several proot/config variants reproduced it.
- The remote host permits `unshare --user --map-root-user`; a process in that namespace can call real `chroot(2)` as mapped UID 0. Mount namespaces and tmpfs/bind mounts are unavailable to this account.
- Coverage remains complete only when existing terminal/replay gates report complete. No probe is weakened, bypassed, or relabeled.

## Chosen architecture

Keep fuzzing execution unchanged. Run coverage replay's target server and replay client inside a per-replay rootless user namespace created with `unshare --user --map-root-user`. Execute target binaries directly from the staged native trial tree, without proot emulation, so kernel chroot and filesystem operations apply normally. Do not require a mount namespace, bind mount, host root, Docker, or persistent namespace. Keep reset, gcov collection/import, replay ledgers, and evidence hashing in the existing coverage controller, outside the isolated process after it exits.

The namespace runner is an explicit replay capability. If user namespaces are unavailable or setup fails, replay fails closed with an actionable diagnostic; it must not silently fall back to proot and claim complete coverage. Namespace execution must preserve the replay environment, working directory, port, timeout, signal handling, and separate client/server logs.

## Target behavior

- **BFTPD:** server starts with the current `DO_CHROOT=yes` configuration; login sessions enter the jail and write gcov data through the existing mirrored `GCOV_PREFIX` layout. Require complete frame ledgers and terminal acceptance.
- **ProFTPD:** server binds and passes its existing overlong-close behavioral probe; scoreboard and pid files remain within the writable trial tree. Require the existing close/reset evidence, normal server readiness, complete replay, and terminal acceptance.

Target configuration may be changed only when evidence shows the current trial paths are incompatible with direct namespace execution. Changes must retain the target's security behavior and must not disable chroot or waive the behavioral probe.

## Failure and cleanup

Every replay process is owned by the controller process group and is reaped on success, timeout, signal, or namespace setup error. Namespace startup errors, missing replay inputs, incomplete ledgers, absent gcda, and target readiness failures remain explicit incomplete/failure states in the terminal report.

## Acceptance

1. Unit tests prove namespace command construction, environment/cwd forwarding, fail-closed behavior, timeout cleanup, and unchanged strict gate behavior.
2. Remote BFTPD and ProFTPD short replays both pass the existing behavioral and terminal checks with coverage replay complete; archive or `fuzzer_stats` alone never counts.
3. Existing local test suite, shell syntax checks, and diff checks pass.

## Out of scope

Changing fuzzing execution, relaxing coverage acceptance, making the namespace persistent, using privileged containers, changing unrelated targets, or claiming the entire 9×4 matrix from these two targeted repairs.
