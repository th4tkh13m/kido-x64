# kido

kido runs macOS command-line tools in small Darwin VMs on Apple Silicon Macs and ARM64 Linux hosts,
and on x86_64 Linux hosts, natively with an x86_64 Darwin image or by emulating the arm64 one.
`kido run` starts a container, `kido build` makes an image and `kido push` shares it. Each container
boots a real Darwin kernel (XNU) in around a second.

```console
$ kido run --rm darwin sw_vers
ProductName:	KidoDarwin
ProductVersion:	26.5
BuildVersion:	25F74
$ kido run --rm darwin uname -a
Darwin kido 25.5.0 Darwin Kernel Version 25.5.0: Mon Nov 23 13:26:52 UTC 2026; nixbld1:xnu-12377.121.6~1/RELEASE_ARM64_VIRT arm64
```

## Quick start

You need an Apple Silicon Mac with macOS 15 or later, or an ARM64 Linux host with `/dev/kvm` access.
kido never needs root.

```sh
curl -fsSL https://kido.sh/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
kido run --rm darwin sw_vers
```

The script installs kido into `~/.local` and checks the release's signature. Then it runs
`kido setup`, which pulls the Darwin image, a download of about 30 MB.

With Homebrew, run `brew install kido-sh/tap/kido` and then `kido setup`.

### x86_64 Linux

kido runs two kinds of Darwin image on an x86_64 Linux host:

- **Native x86_64** (recommended): KidoDarwin built for x86_64 from
  [darwin-x64](https://github.com/th4tkh13m/darwin-x64), an x86_64 XNU kernel and userland that run
  macOS x86_64 command-line tools. kido boots it with `qemu-system-x86_64` and OVMF under KVM, as
  fast as the arm64 image on Apple Silicon (`kido run` of one command takes about 2.5 s).
- **arm64**, the published `ghcr.io/kido-sh/darwin`, under QEMU's TCG emulator: macOS arm64 tools,
  several times slower. kido picks QEMU and TCG for it by itself.

```sh
sudo pacman -S qemu-system-x86 edk2-ovmf qemu-system-aarch64 qemu-img go   # Arch, CachyOS
sudo apt install qemu-system-x86 ovmf qemu-system-arm qemu-utils golang-go # Debian, Ubuntu

git clone https://github.com/th4tkh13m/kido-x64.git && cd kido-x64
make                              # bin/kido, bin/kido-agent and bin/kido-vmm for linux/amd64
make install PREFIX=~/.local
kido doctor                       # Native x86_64: KVM with qemu-system-x86_64 and OVMF

# the native image, built with Nix from darwin-x64
git clone https://github.com/th4tkh13m/darwin-x64.git && cd darwin-x64
nix build .#oci-x86_64 && tar -C result -cf darwin-x86_64.tar . && kido load -i darwin-x86_64.tar
kido run --rm darwin uname -m     # x86_64
```

A native image carries the label `sh.kido.arch=x86_64` (and the OCI platform `darwin/amd64`); kido
then boots it with `qemu-system-x86_64 -machine q35 -accel kvm -cpu host`, OVMF from the usual
distribution paths (or `KIDO_OVMF_CODE` and `KIDO_OVMF_VARS`), and hands the boot-args to the loader
through QEMU's fw_cfg. Builds keep the label, and `kido push`/`pull`/`save`/`load` carry the
platform, a pull preferring the host's own architecture when an index has both.

On both kinds `-v` mounts are live: kido-vmm here is not a VMM but QEMU's vhost-user-fs backend
(`kido-vmm --vhost-user-fs`), serving kido's own virtio-fs. Without kido-vmm, or with
`--copy-mounts`, files are copied in and out. `kido snapshot create` and `kido fork` work on QEMU
containers too (both kinds), through QEMU's own state migration: a fork of a native x86_64 container
starts in under a second. Like on the other backends, a container with live mounts cannot be
snapshotted. `kl` works on native x86_64 images with x86_64 packages from a repository you build and sign with
darwin-x64's `scripts/kl-x86_64-repo.sh` (kl.kido.sh publishes arm64 only). Metal GPU acceleration
needs kido-vmm's arm64 KVM VMM and is not available on x86_64 hosts.

## Examples

Open a shell:

```console
$ kido run -it --rm darwin /bin/sh
```

Keep a container running, run commands in it and copy files into it:

```console
$ kido run -d --name box darwin sleep 600
$ kido exec box sw_vers -productName
KidoDarwin
$ echo hello > hello.txt
$ kido cp hello.txt box:/tmp/
$ kido exec box cat /tmp/hello.txt
hello
$ kido rm -f box
```

Put your own macOS tool in an image. This Kidofile adds yq. The binary is yq's official macOS
arm64 release.

```
FROM darwin
COPY yq /usr/local/bin/yq
ENTRYPOINT ["/usr/local/bin/yq"]
```

```console
$ curl -fsSL -o yq https://github.com/mikefarah/yq/releases/latest/download/yq_darwin_arm64
$ chmod +x yq
$ kido build -t yq .
$ echo 'kernel: xnu' | kido run --rm -i yq .kernel
xnu
```

Share images through any OCI registry, such as GitHub's:

```console
$ kido login ghcr.io
$ kido push yq ghcr.io/YOUR-NAME/yq
$ kido pull ghcr.io/YOUR-NAME/yq
```

[docs/usage.md](docs/usage.md) covers every command, networks, ports and `-v`.

## How it works

Each container is its own small VM, with its own kernel, memory and disk. On macOS, kido starts it
with Apple's Virtualization.framework. On ARM64 Linux, kido uses its built-in KVM VMM with no QEMU
required. Set `KIDO_BACKEND=qemu` to use QEMU instead. The system inside is
[KidoDarwin](https://github.com/th4tkh13m/darwin-x64). It has Apple's open-source XNU kernel, launchd and
a small set of Unix tools. A small agent in the VM runs your commands. kido talks to it over an
encrypted and authenticated channel. [docs/security.md](docs/security.md) explains how.

## What runs

- macOS arm64 command-line tools run unchanged, if KidoDarwin has the functions and libraries they
  use. Universal binaries run their arm64 part.
- Some tools still stop at launch with `Symbol not found` or `image not loaded`. Please
  [open an issue](https://github.com/th4tkh13m/darwin-x64/issues) with the tool's name.
- Apple's own binaries do not run, because they are built for arm64e.
- Tools built only for x86_64 do not run, because there is no Rosetta. GUI apps do not run either.
- `-v` mounts a directory live on both macOS (Virtualization.framework) and ARM64 Linux (built-in
  VirtIO-FS in `kido-vmm`). Files, mounts on QEMU or older images without VirtIO-FS support, and
  mounts created with `--copy-mounts` are copied in and out.
- Metal 3 compute GPU acceleration is supported on Apple Silicon macOS (host Metal) and supported
  ARM64 Linux Vulkan GPUs (see [Supported Linux Hardware](https://kido.sh/docs/linux-hardware/gpu/)).
  There is no USB passthrough.

kido is experimental. Commands and the image format may still change. Want to try arm64 Darwin and
Metal 3 compute without installing anything? Boot it in your browser at
[play.kido.sh](https://play.kido.sh) ([kido-sh/kido-wasm](https://github.com/kido-sh/kido-wasm)).

## System libraries (kl)

The base image is kept small (~30 MB). `kl`, KidoDarwin's signed system package manager, ships in
the base image and installs permissive, zero-GPL macOS system libraries and runtimes from
`https://kl.kido.sh` into their standard Darwin paths:

```console
$ kido run -it --rm darwin /bin/sh
# kl update
# kl add standard swift-runtime
# python3 --version
Python 3.13.14
```

Both portable `arm64` and Apple Silicon `arm64e` (PAC) packages are published. See
[docs/kl.md](docs/kl.md) and [kido.sh/docs/kl](https://kido.sh/docs/kl/) for commands, mirror
configuration, and the Ed25519 + SHA-256 verification model.

## Troubleshooting

Run `kido doctor`. Every failed check prints its fix.
[docs/troubleshooting.md](docs/troubleshooting.md) covers the rest.

## License

kido is licensed under the Apache License 2.0. See [LICENSE](LICENSE). The Darwin image and QEMU
are separate downloads with their own licenses. The image's licenses are listed in
[KidoDarwin's LICENSING.md](https://github.com/th4tkh13m/darwin-x64/blob/main/LICENSING.md). QEMU is
licensed under the GNU General Public License, version 2.

## Acknowledgements

kido's Darwin system builds on [PureDarwin](https://github.com/PureDarwin/PureDarwin), on
[xnu-loader](https://github.com/PureDarwin/xnu-loader) by Vali0004, on Apple's
[open-source releases](https://opensource.apple.com/) and on NeoDarwin's
[corecrypto](https://github.com/NeoDarwinOS/corecrypto). Thank you all.

kido is an independent project. It is not affiliated with Apple, PureDarwin or NeoDarwin.
