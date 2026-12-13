# Boot checker VM pilot

This pilot uses the pending hook and reconciliation rules from CachyOS #28
with Limine’s existing boot hooks. The VM uses UEFI, an ext4 root, a single
FAT ESP at `/boot`, and standard and LTS CachyOS kernels. It supports regular
mkinitcpio images. The checker and guest runner require the disposable guest.
[CachyOS #28](https://github.com/CachyOS/cachyos-hooks/pull/28)

The pacman hook marks deployment pending before package writes. The Limine
pre-hook confirms the pending record during a package transaction and marks a
manual rebuild pending under the same boot partition lock. If that step fails,
the hook stops the rebuild and warns against rebooting. Once pending state is
established, missing verification inputs can leave the result pending while
the images build.

The generator wrapper registers each regular build and puts its report in the
installer’s private workspace. The final post-hook requires
`KERNEL_INSTALL_STATUS=success`, matches reports to the published images, and
checks evidence for any retained kernel before syncing and recording completion.
Fallback and UKI builds are outside the pilot. An unfamiliar executable boot
hook also leaves verification pending because an earlier hook can warn while
Limine still reports success. The final hook lets Limine report its own failure
and clear any queued kernel removals. After cleanup, run a full rebuild to
verify the new deployment.

The VM used the unmodified Limine installer at `7138f95` and the native
mkinitcpio report prototype at `33dabb8`. This source snapshot contains the
provider and runner from those tests. The production generator report interface
and checker packaging are open. [Limine hook status](https://gitlab.com/Zesko/limine-entry-tool/-/commit/7138f958fd109cd294dade17f2fe7cde5768dd53)

The handoff workspace's staging script assembles the frozen guest profile.

- It installs `guest-limine-status-hook` as
  `/etc/boot/hooks/pre.d/05-cachyos-boot-prepare` and
  `/etc/boot/hooks/post.d/99-cachyos-boot-complete`.
- It installs the generator wrapper as `/usr/bin/mkinitcpio`. The wrapper calls
  the native report prototype at `/usr/local/lib/boot-integrity-test/mkinitcpio`.
  The adapter uses the pinned installer's lock on file descriptor 200 and its
  `--kernel RELEASE --no-cmdline --generate IMAGE` argument order.
- It writes `limine-post-hook-status` and `stock-profile.json` under
  `/usr/local/lib/boot-integrity-test/python/`. The marker selects this profile
  and the JSON file lists the expected programs and allowed boot hooks.

Run the reconciliation and validator tests from the repository root.

```sh
python3 -B -m unittest discover -s tests
(cd examples/boot-check-vm && python3 -B -m unittest discover -s validator)
```

The integration run used `guest-run-checker mkinitcpio-post-hook-report`
from read-only media with the frozen guest and signed packages. All 21
scenarios passed. The LTS-only upgrade reused the standard kernel’s earlier
evidence. Missing evidence and an unfamiliar warning hook withheld both
reboot advisories. Limine cleared the queued removals, reported the injected
generator failure, and deployed a fallback image. All three runs kept
verification pending. A regular rebuild restored verification after each.

The recovered guest booted the upgraded LTS kernel with zero failed units.
The checker returned `unknown` on cold boot until Limine initialized the
volatile boot partition lock. It then verified the same deployment.
