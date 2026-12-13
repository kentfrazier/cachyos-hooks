# cachyos-hooks

Pacman hooks for setting up system identification files and other features of CachyOS.

File name | Description
:--- | :---
cachyos-branding | Fixes files like `os-release`, `lsb-release`, `issues` for CachyOS.
cachyos-branding.hook | Runs `cachyos-branding` script after the `cachyos-hooks` package is updated.
cachyos-plymouth-initramfs.hook | Replaces plymouth script to update initrd with ``update-initramfs``
cachyos-reboot-required | Notifies user to reboot after essential system files have been updated.
cachyos-reboot-required.hook | Runs `cachyos-reboot-required` after any listed essential system files have been updated.
lsb-release.hook | Runs `cachyos-branding` script after package `lsb-release` has been updated.
os-release.hook | Runs `cachyos-branding` scirpt after package `filesystem` has been updated.
update-initramfs | Helper script for autodetecting and using installed initramfs generator
po/ | Translations of the `cachyos-reboot-required` notification (gettext domain `cachyos-reboot-required`).
boot_deployment.py | Reference helper for checking fresh and retained kernel evidence in a verification provider.
examples/ | Opt-in hooks for provider integration.
tests/ | Unit tests for kernel evidence reconciliation.

## Opt-in Limine deployment tracking

The example pre-transaction hook marks the deployment pending for Limine's
mkinitcpio rebuild and deployment triggers and the additional paths listed in
the hook. Its filename orders it before the standard Limine removal and
deployment hooks. The provider is responsible for verifying the full set of
boot inputs, including changes made outside pacman.
[Pending deployment hook](examples/05-cachyos-boot-deployment-pending.hook)

The example is for provider integration. Use a Limine build that reports
the mkinitcpio install status to post-hooks. The VM pilot uses upstream
commit `7138f95`, which comes after the `1.41.0` release. Activate these
components in order.
[Limine hook status](https://gitlab.com/Zesko/limine-entry-tool/-/commit/7138f958fd109cd294dade17f2fe7cde5768dd53)

1. Install a compatible provider of `/usr/bin/cachyos-boot-check`.
2. Install the pending hook in `/etc/pacman.d/hooks/`.
3. Enable the provider's Limine pre- and post-hooks and its generator integration.

Verify a full rebuild before relying on reboot advice. Each advisory you use
must consult `/usr/bin/cachyos-boot-check`. Use a checker-aware
`cachyos-reboot-required` for the pacman notification and a checker-aware
`cachy-update` for the updater's reboot prompt.

The hook calls `/usr/bin/cachyos-boot-check begin` and passes matched pacman
targets on standard input. `begin` must drain the stream even if it discards
the targets. Before returning success, it must write the pending record and bind
the evidence to the active transaction. Pacman aborts a matching transaction
before changing packages if `begin` fails. An EFI-only update, kernel removal,
or configuration change without a verified rebuild can leave the deployment
pending until the provider verifies a full rebuild.

### Evidence for targeted kernel rebuilds

A kernel selected for rebuild needs fresh evidence from the current transaction,
including when pacman reinstalls the same version. The provider uses the effective
transaction targets to decide which kernels need fresh output. It checks each fresh
report against the published image. Without verified targets, require fresh builds
for all required kernels.

`boot_deployment.py` is reference code for provider developers. A provider
supplies the runtime executable and can use this helper to check whether the
evidence covers all required kernels. It must establish which transaction
ran and that the prior record was complete on the same root and boot
filesystems. For an untouched kernel, it must verify that the shared inputs,
per-kernel inputs, deployed files, and menu entry still match that record. It
must check the selected boot entry and that the pending and Limine boot hooks
were active. If any evidence is missing, leave verification pending.

For reuse, bind the recorded input inventory to the producer profile, deployment
generation, kernel release and image hashes. The inventory must cover the
effective configuration, the selected files, and discovery results such as an
optional file being absent. Revalidate these observations against the current
system before comparing digests. A changed shared observation can require a new
build for several kernels. An unverified observation leaves reuse pending.

Run the reconciliation tests with `python3 -B -m unittest discover -s tests`.

A checker-only update can proceed if the package owns no matched paths and
the transaction changes no tracked boot inputs. A bundled upgrade that changes
tracked files still runs the installed checker before package writes.

Before removing the checker, switching bootloaders, or repairing an unsupported
boot layout, disable its integration in reverse activation order.

1. Disable the provider's Limine pre- and post-hooks in `/etc/boot/hooks/` by
   appending `.disabled` or removing their execute permissions. Remove the
   provider's generator integration and restore the original generator.
2. Disable the pacman pending hook. Rename an administrator-installed copy in
   `/etc/pacman.d/hooks/` so its name no longer ends in `.hook`. To mask a
   package-managed copy in `/usr/share/libalpm/hooks/`, create a same-name
   symlink to `/dev/null` in `/etc/pacman.d/hooks/`.

In the VM example, the checker writes a fresh pending pair before building
if the existing records are missing, stale, or already marked complete, or
if the pacman lock cannot be inspected. A manual rebuild while a pacman lock
still exists also stays unverified. Run a full Limine rebuild after the
package operation finishes or a stale lock is resolved.

The example advisory consumers use the installed pacman hook to detect
whether verification is enabled. If the hook stays disabled throughout an
update, they use their usual reboot advice. When re-enabling the integration,
verify a full rebuild before relying on reboot advice.

With Snapper, this example sorts ahead of the snapshot and boot-lock wait
hooks. Leave the example inactive on that layout until the provider
integration establishes the correct snapshot and lock ordering.
