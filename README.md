# connectorhost

`airlock-host` is the mandatory local runtime for Airlock Go connectors. It
owns one Airlock host credential, multiplexes work to supervised connector child
processes, and keeps independent installations under an explicitly selected
state directory.

Connector children use the V2 framed stdin/stdout protocol from
`github.com/airlockrun/agentsdk/connector/protocol`. Connector stderr is written
to per-installation logs. The host does not install per-connector systemd,
launchd, or Windows service definitions.

Connector artifacts are trusted native code. They run with the same OS-user
privileges as `airlock-host`, so the child protocol isolates control flow but is
not a security sandbox. A connector can read or modify any same-user state,
including the host state directory and credential. Install artifacts only from
trusted Airlock builds and protect the host account as one trust domain.

## CLI

```text
airlock-host [--user] enroll --airlock https://airlock.example [--mode full|manage|updates|none]
airlock-host [--user] unenroll --delete-connectors
airlock-host [--user | --state-dir DIR] access get
airlock-host [--user | --state-dir DIR] access set full|manage|updates|none
airlock-host [--user | --state-dir DIR] connector list
airlock-host [--user | --state-dir DIR] connector status [ID] [--json]
airlock-host [--user | --state-dir DIR] connector install ./connector [--name NAME] [--settings settings.json] [--sha256 HEX]
airlock-host [--user | --state-dir DIR] connector update ID ./connector [--settings settings.json] [--sha256 HEX]
airlock-host [--user | --state-dir DIR] connector rollback ID
airlock-host [--user | --state-dir DIR] connector start ID --sha256 EXPECTED
airlock-host [--user | --state-dir DIR] connector remove ID
airlock-host [--user] service install|start|stop|status|uninstall
airlock-host [--user] service enroll --airlock https://airlock.example [--mode full|manage|updates|none]
airlock-host --state-dir DIR enroll --airlock https://airlock.example [--mode full|manage|updates|none]
airlock-host --state-dir DIR unenroll --delete-connectors
airlock-host --state-dir DIR serve [--control-port PORT]
```

Without `--state-dir` or `--user`, `enroll` targets the managed machine service
and starts it if necessary. Interactive enrollment asks which remote management
mode to use. Pass `--mode` explicitly for scripts and other noninteractive
input.

Each state root has an exclusive process lock. Run multiple host instances with
different `--state-dir` values and control ports. The serving process listens on
TCP4 `127.0.0.1:42927` by default and writes a private, authenticated runtime
descriptor under its state root. Local commands use that control endpoint first
and open the store directly only when no daemon owns it. State and connector records are atomically
written with private permissions. Artifacts live in
`connectors/<installation>/artifacts/<sha256>/`, child idempotency state lives in
`connectors/<installation>/state/`, and stderr logs live in `logs/`.

## Local access

The remote access mode defaults to `full` and is never changed by an Airlock
response. Local lifecycle commands are authorized by access to the host OS
account and state root, so they remain available in every mode.

Local lifecycle changes atomically write a bounded inventory outbox alongside
connector state. The host retries the latest mutation for each installation
until Airlock acknowledges its revision; removals remain as tombstones after
their connector directories are deleted. A new local installation enters
compact heartbeat only after its first inventory upsert is acknowledged.

- `full` allows remote shell, install, remove, update, and rollback.
- `manage` allows remote install, update, rollback, and remove, but no shell. Removal is allowed even when the installation is already absent.
- `updates` allows update and rollback of existing installations.
- `none` rejects all remote management.
- Ordinary connector jobs and cancellations are independent of management mode.

Full shell work has all privileges of the host OS account. Machine-managed
installations use the dedicated `airlock-host` account on Linux and the
`AirlockHost` virtual service account on Windows. Linux user services run as the
login user. Shell execution uses an explicit executable and arguments, enforces
the job deadline, terminates the process tree through a guarded process group or
Windows Job Object, and bounds aggregate stdout and stderr.

A running remote shell retains its exact job/attempt ownership without holding
the connector lifecycle lock. It can invoke authenticated local status, update,
rollback, or removal commands on the same state root. Those commands serialize
with other local lifecycle work. Interrupted-journal recovery skips only the
exact live shell attempt; cancellation still targets that shell's process tree.
Another remote management attempt is rejected while that shell executes.

## Artifacts

Remote artifact downloads require an exact HTTPS URL and reject redirects.
Local lifecycle commands copy a regular local file into private staging and may
pin its expected SHA-256 with `--sha256`. Both sources use the same bounded
copy, hash, manifest inspection, target validation, and activation pipeline.
When a managed service is running, the CLI streams the artifact over the
authenticated loopback control channel instead of requiring the service account
to read the invoking user's source path.
The host durably selects the candidate and records a recovery hold before stopping
the prior process or launching the candidate. A matching readiness handshake and
durable successful settlement release that hold. Failure or interruption retains
the selected candidate, prior binary/manifest/settings/origins, diagnostic evidence
and a recovery hold. No executable is launched as compensation. Selected does not
mean running or ready; external effects are not rolled back.

Inspect `connector status ID --json`, repair the environment, then deliberately
invoke `connector start ID --sha256 EXPECTED` to retry the selected bytes with
their persisted settings, or install a repaired build. Start requires the running
daemon and the recorded cleanup assurance. Verified cleanup is preferred. Where
verified platform containment is unavailable, an exact best-effort attempt receipt
permits intentional recovery with possible surviving descendants; it is not
stopped-tree proof. Daemon/service restart does not
clear a hold.
Explicit rollback selects the retained previous slot through the same activation
state machine; failure holds rather than restarting its source. Retained V1 bytes
cannot execute under the V2 host.

A failed manifest inspection can retain staged bytes and bounded digest/error
evidence without an installed manifest. Explicit `connector remove ID` releases
that known inspection evidence only after verified cleanup or a kernel reboot.
Automatic staging cleanup preserves bytes while inspection termination is uncertain.
Successful best-effort inspection also retains the exact staged executable path;
selection copies those bytes into the artifact slot instead of unlinking evidence.
Text status reports cleanup assurance; JSON status includes process evidence and
the `bestEffortCleanup` qualifier. Inspection failures report fallback uncertainty.

Linux native execution requires procfs. With usable pidfd/subreaper support, a same-binary
execution guard uses a child subreaper and pidfds to reap the complete descendant
tree, including escaped sessions, before recording a stopped witness. No cgroup
delegation, extra service or new privilege is required. A missing witness or lost
guard remains uncertain; an empty supervisor map or numeric PID is not cleanup
proof. Schema-4 migration checkpoints uncontained installations against the current
kernel boot and holds them until a subsequent host reboot and explicit recovery.
Darwin and Linux without usable pidfd/subreaper containment use labelled best-effort
process-group cleanup. The direct root remains unreaped until signalling ends, so
PID/group reuse cannot redirect the signal. Detached descendants may survive.
Only intentional recovery may accept an exact completed attempt receipt; automatic
replacement still requires verified cleanup or a kernel reboot. Missing, foreign,
unfinished and failed receipts remain uncertain. A stronger new guard does not
erase an earlier residual-descendant qualifier. Darwin cross-builds do not establish
native runtime verification.

With Job Objects available, the Windows guard starts connector and manifest processes suspended, assigns them
to a kill-on-close Job Object, and resumes the sole primary thread only after the
assignment succeeds. Zero-active-process accounting precedes its stopped witness.
Cross-compilation verifies the Windows build, but
Job Object assignment and suspended-thread resumption can only be exercised by
tests running on native Windows; builds without a native Windows test run retain
that runtime-verification limitation.

When Job Object creation is unavailable, best-effort cleanup terminates only the
original root process handle. Descendants may survive; its exact attempt receipt
permits intentional recovery without claiming descendant termination. Each guard's
cleanup method is fixed by its durable execution record, not switched during cleanup.

The artifact input has no server signature field. Size and SHA-256 are the
mandatory verification boundary until the control-plane contract supplies a
signature and trust root.

## Control plane

The host opens one outbound WSS connection at `/api/hosts/v1/connect` using its
bearer credential and the `airlock.host.v2` WebSocket subprotocol. Every JSON
message carries that exact protocol identity, a correlation ID, and exactly one
typed payload. Unknown fields, incompatible versions, oversized messages, and
queue overflow close the session. The host rejects redirects.

The session multiplexes sync, inventory mutations, heartbeat/lease renewal,
progress, completions, and work demand. A host has at most one outstanding demand;
each delivery consumes that demand. Airlock bounds active connector claims to 32
per host in the database, and serializes management work per host. A ten-second
heartbeat renews explicit attempt-token pairs independently of the twenty-second
inventory sync. Dispatch does not trigger an inventory sync. Inventory mutation
acknowledgements persist authorized storage origins; recovery holds inhibit every
automatic launch path, including configuration refresh.

Child stdout writes a durable `outbox/` queue bounded to 512 entries and 64 MiB,
with capacity reserved for terminal outcomes. Network delivery runs separately.
Completions remain in the queue and lease-renewal reports until acknowledged;
reconnection and restart replay their exact payloads. Airlock persists completion
receipts so an identical latest-attempt completion can be acknowledged after its
lease or deadline. Changed outcomes and superseded attempts are rejected.
Explicitly rejected output is logged and retained in `outbox/*.rejected` for
operator inspection, independently of pending queue capacity. Rejected retention
is bounded to 128 files and 16 MiB; oldest payloads are removed with a warning.
Local persistence failures stop the host instead of losing
outcomes silently. Management outcomes and inventory revisions have their own
durable journals.

Management protocol 3 is required independently of WSS `airlock.host.v2` and child
V2. Deploy matching SDK/server/host builds, drain outstanding effects, preserve the
state root, and obtain fresh acknowledged per-installation inventory before remote
update/adoption. Schema 4 cannot be opened by an older host. Package downgrade is
not recovery; preserve/restore state only through an operator-reviewed procedure.

Remote lifecycle settlement atomically records its exact success or failure receipt
and complete active/rollback inventory with the job-attempt fence. The management
delivery journal mirrors that immutable receipt and revision. Completion
acknowledgement precedes inventory delivery, and the
new artifact enters compact sync only after inventory acknowledgement. Both
acknowledgements can be retried after reconnect or process restart without
reapplying the lifecycle operation.

Admitted management runs use the host lifetime and their job deadline, not the
connection lifetime. Reconnecting does not cancel running shell or lifecycle
work. Cancellation notices alternate fairly with new work claims so an
unresponsive connector cannot block other host work.

Only enrollment uses HTTPS requests at `/api/hosts/v1/enroll/device-code` and
`/api/hosts/v1/enroll/complete`. Runtime HTTP polling endpoints are not exposed.
Reverse proxies must support WebSocket upgrades and long-lived connections.

The host binary has no self-update path. Update `airlock-host` through the
machine's external package or service manager.

## Managed service installation

The `.deb` and `.rpm` packages install the release binary at
`/usr/bin/airlock-host`, create the dedicated account and machine state,
install and enable the systemd unit, and start the host in its safe unenrolled
state. Package installation never contacts Airlock. After verifying the release
checksum and installing the package, enroll the machine:

```sh
sudo airlock-host enroll --airlock https://airlock.example
```

The interactive flow offers `full` (1), `manage` (2), `updates` (3),
and `none` (4). Noninteractive enrollment must select it directly, for example:

```sh
sudo airlock-host enroll --airlock https://airlock.example --mode updates
```

The running service waits for explicit enrollment before connecting to Airlock.
Package upgrades refresh the managed binary and restart an already-running
service automatically.

For a manually extracted archive, `service install` creates the dedicated
account, machine state, and native service definition, and copies the verified
binary to its managed location. It does not start the service:

```sh
sudo ./airlock-host service install
sudo airlock-host service start
sudo airlock-host enroll --airlock https://airlock.example
```

On Linux, a login user can install an independent systemd user service without
root access or a package. The global `--user` flag precedes the command and
selects the same user service for lifecycle, enrollment, access, and connector
operations:

```sh
./airlock-host --user service install
airlock-host --user service start
airlock-host --user enroll --airlock https://airlock.example
airlock-host --user connector list
```

The user service installs its executable at `~/.local/bin/airlock-host`, stores
its independent identity and connector inventory under `~/.config/airlock/host`,
and installs its unit under `~/.config/systemd/user`. Custom
`XDG_CONFIG_HOME` values are not supported for managed user services because
the CLI and the running systemd user manager must use the same unit search path.
The service uses a kernel-assigned local control port, so it can run alongside
the machine service and other users' services. It runs connectors with the
login user's permissions.

An enabled user service starts with that user's systemd manager. Keeping it
running after logout or starting it before login requires the administrator to
enable lingering separately, for example with `loginctl enable-linger`; Airlock
does not change that account-wide setting. Linux package upgrades manage only
the machine service. Refresh a user service's private executable by rerunning
`/usr/bin/airlock-host --user service install`, then restart the user service.

`service uninstall` removes the systemd or Windows SCM registration but
intentionally preserves the managed binary and credential-bearing state. The
same applies to a Linux user service; uninstalling it does not change lingering.
Use `airlock-host unenroll --delete-connectors` to permanently remove the local
host identity, connector installations, artifacts, child state, and queued
outcomes. The command stops and safely restarts a running managed service;
standalone `--state-dir` hosts must be stopped first. Ordinary package removal
and RPM erase preserve state, while Debian package purge permanently removes it.

## Container image

Release tags publish a Linux amd64, arm64, and ARMv7 image at
`ghcr.io/airlockrun/connectorhost:<version>`. The image runs as UID/GID 65532,
uses `/var/lib/airlock-host` as its state volume, and starts a standalone host.
Enroll a new persistent volume before starting the long-running container:

```sh
docker volume create airlock-host-state
docker run --rm -it \
  --mount source=airlock-host-state,target=/var/lib/airlock-host \
  ghcr.io/airlockrun/connectorhost:v0.1.0-rc.7 \
  enroll --airlock https://airlock.example --mode none
docker run -d --name airlock-host --restart unless-stopped \
  --mount source=airlock-host-state,target=/var/lib/airlock-host \
  ghcr.io/airlockrun/connectorhost:v0.1.0-rc.7
```

The image contains a POSIX shell for authorized `full`-mode shell work. Bind
mounts must grant UID/GID 65532 read, write, and execute access. Stop the
container before using a one-shot `unenroll --delete-connectors` container with
the same volume. Container removal preserves the volume.

Windows ZIP archives contain `install-airlock-host.ps1`. Run it from an
elevated PowerShell session after verifying `SHA256SUMS`; it delegates native
registration and state ACL setup to `airlock-host service install` and starts
the safe unenrolled service. The script is also published as a separate release
artifact; place it beside the matching `airlock-host.exe` or pass
`-BinaryPath` explicitly.

The current release workflow does not Authenticode-sign the Windows executable
or PowerShell script. `SHA256SUMS` detects corruption after obtaining all files
from the same trusted GitHub Release, but it is not an independent publisher
signature.

The Linux packages are standalone GitHub Release assets, not an APT or RPM
repository, and this workflow does not package-sign them. Repository metadata
and signing are required before advertising package-manager update feeds.

Windows releases do not include an MSI. An MSI would require a pinned Windows
installer toolchain plus Authenticode signing for both the executable and final
installer. Shipping an unsigned MSI or hiding service registration in an
installer custom action would provide misleading trust and failure semantics.

## Builds and releases

CI runs the full test suite natively on Linux, macOS, and Windows, runs the Go
race detector on Linux, and uploads cross-compiled archives for Linux amd64,
arm64, and ARMv7 plus macOS and Windows amd64/arm64. It also builds `.deb` and
`.rpm` packages for every Linux architecture, validates package metadata,
archive contents, and checksums, and publishes the multi-architecture container
image.

The `release` GitHub workflow validates the version in `version.go`, refuses to
reuse an existing tag, creates an annotated tag, and publishes those archives
with `SHA256SUMS` to a GitHub Release. `SHA256SUMS` covers archives, Linux
packages, and the Windows install script. `publish-binaries` can resume a draft
release after an upload failure, but it refuses to replace assets on a published
release.
