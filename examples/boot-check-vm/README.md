# Boot checker VM pilot

This pilot uses the pending hook and reconciliation rules from CachyOS #28
with Limine’s existing boot hooks. The VM uses UEFI, an ext4 root, a single
FAT ESP at `/boot`, and standard and LTS CachyOS kernels. It supports regular
mkinitcpio images. The checker and guest runner require the disposable guest.
[CachyOS #28](https://github.com/CachyOS/cachyos-hooks/pull/28)

The pacman hook marks deployment pending before package writes. The Limine
pre-hook prepares verification under the boot partition lock. The generator
wrapper registers each regular build and puts its report in that installer’s
private workspace. The final post-hook requires `KERNEL_INSTALL_STATUS=success`,
matches reports to the published images, and checks evidence for any retained
kernel before syncing and recording completion. An unfamiliar executable boot
hook leaves verification pending because an earlier hook can warn while
Limine still reports success.

The VM used the unmodified Limine installer at `7138f95` and the native
mkinitcpio report prototype at `33dabb8`. This source snapshot contains the
provider and runner from those tests. The production generator report interface
and checker packaging are open. [Limine hook status](https://gitlab.com/Zesko/limine-entry-tool/-/commit/7138f958fd109cd294dade17f2fe7cde5768dd53)

Run the reconciliation and validator tests from the repository root.

```sh
python3 -B -m unittest discover -s tests
(cd examples/boot-check-vm && python3 -B -m unittest discover -s validator)
```

The integration run used `guest-run-checker mkinitcpio-post-hook-report`
from read-only media with the frozen guest and signed packages. All 15
scenarios passed. The LTS-only upgrade reused the standard kernel’s earlier
evidence. Missing evidence and an unverified post-hook warning withheld
both advisories. The recovered guest booted the upgraded LTS kernel with
zero failed units.
