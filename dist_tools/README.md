# LiteBox Windows release

A release contains one runner binary and one digest-pinned image reference. The image stays
unmodified: there is no rootfs tarball, no packaged OS and no image mutation.

## Contents

- `litebox_runner_linux_on_windows_userland.exe`: the runner. It pulls raw OCI layers by digest,
  caches them in `.litebox-cache/`, mounts them with whiteout merging and boots the image's own
  ENTRYPOINT/CMD/ENV and `/init` as pid 1.
- `webtop-image.ref`: the pinned image digest for `linuxserver/webtop`.
- `run-webtop.ps1` / `run-webtop.cmd`: launchers. `--publish` maps guest ports onto `127.0.0.1`.
- `smoke-image.ref`: the digest used by the release's raw-OCI smoke check.

## Usage

```powershell
.\run-webtop.ps1
```

Directly:

```powershell
$ref = Get-Content webtop-image.ref
.\litebox_runner_linux_on_windows_userland.exe --oci-image $ref --publish 3000:3000 --publish 3001:3001
```

## Networking

`--publish H:G` binds `127.0.0.1:H` and injects each accepted connection into the guest's own
userspace TCP stack at port G (`litebox_userspace_net`). Guest outbound TCP and UDP go through the
same gateway. No Administrator privileges, driver or TUN device is needed.

## Security boundary

LiteBox is a syscall-compatibility layer, not a security sandbox. The runner has the privileges of
the account that launched it. Run only mutually trusted guest workloads.
