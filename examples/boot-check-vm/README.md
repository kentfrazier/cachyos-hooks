# Boot checker VM pilot

This pilot uses the pending hook and reconciliation rules from CachyOS #28
with Limine’s existing boot hooks. The VM uses UEFI, an ext4 root, a single
FAT ESP at `/boot`, and standard and LTS CachyOS kernels. It supports regular
mkinitcpio images. The checker and guest runner require the disposable guest.
[CachyOS #28](https://github.com/CachyOS/cachyos-hooks/pull/28)

The pacman hook marks deployment pending before package writes. The Limine
pre-hook checks that the pending record belongs to the current transaction.
If the records are missing, stale, or already complete, or the pacman lock
cannot be inspected, it writes a new pending pair and lets the images build
while verification stays pending.
A manual rebuild creates a new pending pair under the boot lock. It stays
unverified if a pacman lock is still present. Run a full rebuild after the
package operation finishes or a stale lock is resolved.

The checker holds the boot lock while it inspects the deployment and replays
the reports. It checks the pacman lock and installed database again after
comparing the receipts and before returning a valid result. When recording
completion, it repeats the check after syncing and before writing the receipts.

If the checker cannot establish pending state, the pre-hook stops the rebuild
and warns against rebooting. By then, pacman may have replaced the kernel
modules while the older boot images are still in place. Restore the checker
or repair the reported lock or record error, then run a full rebuild to
repair and verify the deployment.

The generator wrapper registers each regular build and puts its report in the
installer’s private workspace. The final post-hook requires
`KERNEL_INSTALL_STATUS=success`, matches reports to the published images, and
checks evidence for any retained kernel before syncing and recording completion.
Fallback and UKI builds are outside the pilot. The checker looks for fallback
output in the installer workspace even when registration failed. An unfamiliar
executable boot hook also leaves verification pending because an earlier hook
can warn while Limine still reports success. The checker defers verification
if it cannot inspect a hook or the pacman lock. It also defers if the removal
queue exists or cannot be checked. The final hook lets Limine report its own
failure and clear any queued kernel removals. After cleanup, run a full rebuild
to verify the new deployment.

The VM used the unmodified Limine installer at `7138f95` and the native
mkinitcpio report prototype at `33dabb8` from the handoff workspace's
unpublished `mkinitcpio-input-report` checkout. This snapshot contains the
provider and runner from those tests. The production generator report interface
and checker packaging are open.
[Limine hook status](https://gitlab.com/Zesko/limine-entry-tool/-/commit/7138f958fd109cd294dade17f2fe7cde5768dd53)

The handoff workspace's local `tests-support/stage-integration` script
assembles the frozen guest profile.

- It installs `guest-limine-status-hook` as
  `/etc/boot/hooks/pre.d/05-cachyos-boot-prepare` and
  `/etc/boot/hooks/post.d/99-cachyos-boot-complete`.
- It installs the generator wrapper as `/usr/bin/mkinitcpio`. The wrapper calls
  the native report prototype at `/usr/local/lib/boot-integrity-test/mkinitcpio`.
  The adapters use the pinned installer's lock on file descriptor 200. The
  installer calls them directly, so they pass their parent PID to the checker.
  The generator wrapper expects `--kernel RELEASE --no-cmdline --generate IMAGE`.
- It writes `limine-post-hook-status` and `stock-profile.json` under
  `/usr/local/lib/boot-integrity-test/python/`. The marker selects this profile
  and the JSON file lists the expected programs and allowed boot hooks.

Run the reconciliation and validator tests from the repository root.

```sh
python3 -B -m unittest discover -s tests
(cd examples/boot-check-vm && python3 -B -m unittest discover -s validator)
```

The full integration run at `3adb278` used
`guest-run-checker mkinitcpio-post-hook-report` from read-only media with the
frozen guest and signed packages. All 23 scenarios passed. The LTS-only
upgrade reused the standard kernel’s earlier
evidence. Missing evidence and an unfamiliar warning hook withheld both
reboot advisories. When a temporary test hook discarded the pacman ticket
before Limine ran, LTS rebuilt and both opted-in advisories stayed blocked.
Limine also cleared the queued removals, reported a generator failure
injected after report registration, and deployed a fallback image. Each of
these runs kept verification pending. Regular rebuilds restored verification.

The recovered guest booted the upgraded LTS kernel with zero failed units.
The checker returned `unknown` on cold boot until Limine initialized the
volatile boot partition lock. It then verified the same deployment.

Separate fixtures injected I/O errors while inspecting the removal queue,
pacman lock, boot hooks, and configuration directories. The validator
suite passed on CPython 3.11 through 3.15.

Six targeted VM cases passed again after the final package-state check was
added. They covered a full rebuild, an LTS-only upgrade, recovery after a
missing pacman ticket, and queued removal cleanup. A separate fixture
started a pacman lock during report replay and withheld both a valid reply
and a completion write.
