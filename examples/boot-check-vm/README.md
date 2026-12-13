# Boot checker VM pilot

This snapshot is the review base for the previously tested stock mkinitcpio
profile. It builds on the pending hook and reconciliation rules from
CachyOS #28. The VM uses UEFI, an ext4 root, a single FAT ESP at `/boot`,
and standard and LTS CachyOS kernels. The checker’s runtime and guest runner
are restricted to the disposable VM. [CachyOS #28](https://github.com/CachyOS/cachyos-hooks/pull/28)

The baseline uses the earlier Limine helper at `b8c16d4` and the native
mkinitcpio report prototype at `33dabb8`. The source snapshot comes from the
verified media used for the opted-in advisory tests.

Run the reconciliation and validator tests from the repository root.

```sh
python3 -B -m unittest discover -s tests
(cd examples/boot-check-vm && python3 -B -m unittest discover -s validator)
```

The transaction runner expects the frozen guest, pinned packages, and
read-only integration media. The source and Python tests in this directory
can be reviewed independently of that VM setup.
