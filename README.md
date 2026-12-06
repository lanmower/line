# LiteBox

LiteBox (forked) runs the unmodified `linuxserver/webtop` OCI image on Windows x86-64 as a
minimal reverse-wine: the image's own layers, ENTRYPOINT/CMD/ENV and `/init` run in ordinary
userspace, with syscalls intercepted in memory. No Docker daemon, Podman, runc, root, TUN device,
driver or hypervisor is needed.

- The image is pinned by digest in `dist_tools/webtop-image.ref`.
- `docker.io` is only a registry hostname. LiteBox pulls manifests and blobs itself.
- Published ports (`--publish H:G`) are ordinary `127.0.0.1` listeners bridged into the guest.
- The release is the runner binary plus the pinned reference and launchers. See `dist_tools/`.

The workspace is described in `AGENTS.md`. Licensed under the MIT license (see `LICENSE`).
