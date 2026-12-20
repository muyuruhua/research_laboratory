# Native integration smoke tests

The default `tests/` suite uses an isolated fake rootfs for forked-daapd. Its D-Bus probe only reports Avahi after the fake Avahi process has been started with the expected proot binds, D-Bus address, and daemon flags. This makes the service bootstrap contract testable on both Docker hosts and remote native hosts without presenting a simulated run as a real Avahi test.

To run the real four-fuzzer smoke against installed image rootfs, set `NATIVE_REMOTE_IMAGE_ROOTS` and run:

```bash
NATIVE_REMOTE_IMAGE_ROOTS="$HOME/.cache/chatafl/native-rootfs" \
  python3 tests/integration/forked_daapd_remote_avahi_smoke.py
```

On a Docker host, export just the two required images and transfer the bundle to the native host:

```bash
NATIVE_EXPORT_TARGETS=forked-daapd \
NATIVE_EXPORT_STATEAFL_TARGETS=forked-daapd \
  bash benchmark/scripts/execution/export_native_rootfs.sh /tmp/forked-daapd-native-rootfs.tar.gz

# On the native host, after transferring the archive:
mkdir -p "$HOME/.cache/chatafl/native-rootfs"
tar -xzf /tmp/forked-daapd-native-rootfs.tar.gz -C "$HOME/.cache/chatafl/native-rootfs"
NATIVE_REMOTE_IMAGE_ROOTS="$HOME/.cache/chatafl/native-rootfs" \
  python3 tests/integration/forked_daapd_remote_avahi_smoke.py
```

The rootfs directory must contain both `forked-daapd/rootfs` and `forked-daapd-stateafl/rootfs`. The host also needs `proot`, `dbus-daemon`, and `dbus-send`. This command fails with a setup error when those assets are missing; it does not skip. It runs all four fuzzer arms for up to 15 seconds each and writes normal native result records. It defaults to `CHATAFL_MOCK_LLM=1` with a call cap of one, so this Avahi smoke does not send requests to an LLM service; override those variables explicitly only when testing the live LLM path too.
